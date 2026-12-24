//! Host-only evidence of protected task failures and read-only operation views.
//!
//! The task runner keeps a bounded tail of its program's standard error. After
//! an unsuccessful exit it hands the raw tail to the controller over a private
//! pipe and lets its cgroup be killed at once. The controller redacts the tail
//! against the secrets relevant to the task and writes it root-only into the
//! operation journal. The text is never placed in a receipt or any other
//! caller-facing output; only `operation show --stderr` returns it, and only
//! when it was redacted.
use super::{
    controller,
    model::{MAX_DOCUMENT_BYTES, SecretGrant},
    observation,
    store::{self, Operation, Store},
    validation::*,
};
use anyhow::{Result, anyhow, ensure};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::{Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{
            fs::{MetadataExt, OpenOptionsExt},
            process::ExitStatusExt,
        },
    },
    path::Path,
    process::{Child, Command, ExitStatus, Stdio},
    sync::{Arc, Condvar, Mutex, PoisonError},
    time::{Duration, Instant},
};

/// Bytes of standard error retained from the end of the stream.
pub(crate) const TAIL_BYTES: usize = 16 << 10;
/// Longest wait for end of file once the program has exited. Without
/// descendants holding the pipe end of file is immediate; with them, waiting
/// longer only delays the kill of the task's cgroup.
pub(crate) const EOF_WAIT: Duration = Duration::from_millis(250);
/// Time left before the absolute task deadline that the wait never uses.
pub(crate) const DEADLINE_MARGIN: Duration = Duration::from_millis(500);
/// The runner's end of the report pipe.
const REPORT_FD: i32 = 3;
const READ_BYTES: usize = 8 << 10;
const HEADER_BYTES: usize = 1024;
/// Redaction can lengthen short secrets into markers; the stored text keeps
/// at most this many bytes from its end.
const STORED_TAIL_BYTES: usize = 64 << 10;
const TASKS: [&str; 3] = ["backup", "prepare", "reconcile"];
const LIST_LIMIT: usize = 200;

#[derive(Default)]
struct Shared {
    tail: Vec<u8>,
    bytes_seen: u64,
    eof: bool,
}

/// A drained standard error stream. The reader keeps consuming until end of
/// file so the program never blocks on a full pipe, but holds only the tail.
pub(crate) struct Tail {
    state: Arc<(Mutex<Shared>, Condvar)>,
}

/// What the reader had seen when it was sampled.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Capture {
    pub tail: Vec<u8>,
    pub bytes_seen: u64,
    pub eof: bool,
}
impl Capture {
    pub fn truncated(&self) -> bool {
        self.bytes_seen > self.tail.len() as u64
    }
}

impl Tail {
    fn drain(mut source: impl Read + Send + 'static) -> std::io::Result<Self> {
        let state = Arc::new((
            Mutex::new(Shared {
                tail: Vec::with_capacity(TAIL_BYTES + READ_BYTES),
                ..Default::default()
            }),
            Condvar::new(),
        ));
        let shared = state.clone();
        std::thread::Builder::new()
            .name("komizo-task-stderr".into())
            .stack_size(64 << 10)
            .spawn(move || {
                let (lock, done) = &*shared;
                let mut buffer = vec![0_u8; READ_BYTES];
                loop {
                    let read = match source.read(&mut buffer) {
                        Ok(0) => break,
                        Ok(read) => read,
                        Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(_) => break,
                    };
                    let mut captured = lock.lock().unwrap_or_else(PoisonError::into_inner);
                    captured.bytes_seen = captured.bytes_seen.saturating_add(read as u64);
                    captured.tail.extend_from_slice(&buffer[..read]);
                    let excess = captured.tail.len().saturating_sub(TAIL_BYTES);
                    captured.tail.drain(..excess);
                }
                lock.lock().unwrap_or_else(PoisonError::into_inner).eof = true;
                done.notify_all();
            })?;
        Ok(Self { state })
    }

    /// Wait at most `wait` for end of file, then copy what has been seen.
    /// The reader keeps draining afterwards if descendants hold the pipe.
    pub(crate) fn sample(&self, wait: Duration) -> Capture {
        let (lock, done) = &*self.state;
        let deadline = Instant::now() + wait;
        let mut captured = lock.lock().unwrap_or_else(PoisonError::into_inner);
        while !captured.eof {
            let Some(left) = deadline.checked_duration_since(Instant::now()) else {
                break;
            };
            if left.is_zero() {
                break;
            }
            captured = done
                .wait_timeout(captured, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
        Capture {
            tail: captured.tail.clone(),
            bytes_seen: captured.bytes_seen,
            eof: captured.eof,
        }
    }
}

/// Spawn `command` with its standard error drained into a bounded tail. If
/// the pipe or its reader cannot be created, standard error is discarded as
/// before and no tail is kept.
pub(crate) fn spawn(command: &mut Command) -> std::io::Result<(Child, Option<Tail>)> {
    let tail = match std::io::pipe() {
        Ok((reader, writer)) => match Tail::drain(reader) {
            Ok(tail) => {
                command.stderr(writer);
                Some(tail)
            }
            Err(_) => {
                command.stderr(Stdio::null());
                None
            }
        },
        Err(_) => {
            command.stderr(Stdio::null());
            None
        }
    };
    let child = command.spawn();
    // Release this process's write end: end of file must depend only on the
    // program and its descendants.
    command.stderr(Stdio::null());
    Ok((child?, tail))
}

/// How long a failed runner waits for end of file with `left` before its
/// absolute deadline.
pub(crate) fn eof_wait(left: Duration) -> Duration {
    EOF_WAIT.min(left.saturating_sub(DEADLINE_MARGIN))
}

/// What a finished program reports to the controller. A success reports
/// nothing and never waits.
pub(crate) fn report(status: ExitStatus, tail: Option<&Tail>, left: Duration) -> Option<Vec<u8>> {
    if status.success() {
        return None;
    }
    let capture = tail.map(|tail| tail.sample(eof_wait(left)));
    let header = json!({
        "exit_code":status.code(),"signal":status.signal(),"captured":capture.is_some(),
        "bytes_seen":capture.as_ref().map_or(0, |c| c.bytes_seen),
        "eof":capture.as_ref().is_some_and(|c| c.eof),
        "tail_bytes":capture.as_ref().map_or(0, |c| c.tail.len()),
    });
    let mut frame = serde_json::to_vec(&header).ok()?;
    frame.push(b'\n');
    if let Some(capture) = capture {
        frame.extend_from_slice(&capture.tail);
    }
    Some(frame)
}

/// The runner's end of the report pipe, when its controller passed one.
pub(crate) struct Reporter(File);
impl Reporter {
    /// Take descriptor three if it is a pipe. It is closed on exec, so the
    /// program never inherits it, and it never blocks: a frame that does not
    /// fit in the empty pipe is dropped.
    pub(crate) fn inherited() -> Option<Self> {
        let mut stat: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(REPORT_FD, &mut stat) } != 0
            || stat.st_mode & libc::S_IFMT != libc::S_IFIFO
        {
            return None;
        }
        let flags = unsafe { libc::fcntl(REPORT_FD, libc::F_GETFL) };
        if flags < 0
            || unsafe { libc::fcntl(REPORT_FD, libc::F_SETFD, libc::FD_CLOEXEC) } != 0
            || unsafe { libc::fcntl(REPORT_FD, libc::F_SETFL, flags | libc::O_NONBLOCK) } != 0
        {
            return None;
        }
        Some(Self(unsafe { File::from_raw_fd(REPORT_FD) }))
    }
    pub(crate) fn send(mut self, frame: &[u8]) {
        let _ = self.0.write_all(frame);
    }
}

/// The controller's end of the report pipe.
pub(crate) struct Receiver(std::io::PipeReader);

/// A report pipe for one task runner. The writer goes to the runner as
/// descriptor three and must not stay open in the controller.
pub(crate) fn channel() -> Option<(Receiver, std::io::PipeWriter)> {
    let (reader, writer) = std::io::pipe().ok()?;
    let flags = unsafe { libc::fcntl(reader.as_raw_fd(), libc::F_GETFL) };
    if flags < 0
        || unsafe { libc::fcntl(reader.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) } != 0
    {
        return None;
    }
    Some((Receiver(reader), writer))
}

/// A decoded runner report.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Report {
    exit_code: Option<i32>,
    signal: Option<i32>,
    capture: Option<Capture>,
}

impl Receiver {
    /// Read the report after the runner has exited: nonblocking and bounded.
    fn take(mut self) -> Option<Report> {
        let limit = HEADER_BYTES + TAIL_BYTES + 1;
        let mut body = Vec::new();
        let mut buffer = [0_u8; 4096];
        while body.len() < limit {
            match self.0.read(&mut buffer) {
                Ok(0) => break,
                Ok(read) => body.extend_from_slice(&buffer[..read.min(limit - body.len())]),
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => break,
            }
        }
        decode_report(&body)
    }
}

fn decode_report(body: &[u8]) -> Option<Report> {
    let end = body.iter().take(HEADER_BYTES).position(|b| *b == b'\n')?;
    let header = bounded_value(&body[..end], HEADER_BYTES).ok()?;
    let tail = &body[end + 1..];
    let number = |key: &str| -> Option<Option<i32>> {
        match &header[key] {
            Value::Null => Some(None),
            value => Some(Some(i32::try_from(value.as_i64()?).ok()?)),
        }
    };
    let captured = header["captured"].as_bool()?;
    let length = usize::try_from(header["tail_bytes"].as_u64()?).ok()?;
    let bytes_seen = header["bytes_seen"].as_u64()?;
    let eof = header["eof"].as_bool()?;
    if length > TAIL_BYTES
        || tail.len() != length
        || (length as u64) > bytes_seen
        || (!captured && (length != 0 || bytes_seen != 0 || eof))
    {
        return None;
    }
    Some(Report {
        exit_code: number("exit_code")?,
        signal: number("signal")?,
        capture: captured.then(|| Capture {
            tail: tail.to_vec(),
            bytes_seen,
            eof,
        }),
    })
}

fn decode(capture: &Capture) -> String {
    let mut bytes = capture.tail.as_slice();
    if capture.truncated() {
        let first = bytes
            .iter()
            .position(|b| b & 0xc0 != 0x80)
            .unwrap_or(bytes.len());
        bytes = &bytes[first..];
    }
    if !capture.eof
        && let Err(error) = std::str::from_utf8(bytes)
        && error.error_len().is_none()
    {
        // The sample can stop inside a character; drop the incomplete end.
        bytes = &bytes[..error.valid_up_to()];
    }
    String::from_utf8_lossy(bytes).into_owned()
}

fn keep_end(mut text: String) -> String {
    if text.len() > STORED_TAIL_BYTES {
        let mut start = text.len() - STORED_TAIL_BYTES;
        while !text.is_char_boundary(start) {
            start += 1;
        }
        text.drain(..start);
    }
    text
}

/// Most secret values one redaction applies; see
/// `observation::within_redaction_limits` for the pattern limit.
#[cfg(test)]
const MAX_SECRET_VALUES: usize = observation::MAX_SECRET_VALUES;
/// Largest secret file read for redaction.
const MAX_SECRET_BYTES: usize = 128 << 10;

/// Why a diagnostic's text was withheld. A closed code: never a path, a
/// value or error text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Unavailable {
    /// An installed instance record of the same application cannot be read
    /// or does not validate.
    InstanceRecordUnreadable,
    /// The release document an installed instance names cannot be read.
    ReleaseRecordUnreadable,
    /// A preparation request's secret grants do not parse or name a path
    /// that is not absolute.
    GrantInventoryInvalid,
    SecretSourceMissing,
    /// A link, foreign owner, writable mode, extra hard link or not a file.
    SecretSourceUnsafe,
    SecretSourceOversized,
    SecretSourceUnreadable,
    /// An installed snapshot no longer matches its recorded digest.
    SecretSourceChanged,
    SecretSourceNotText,
    /// More values, or a longer pattern, than one redaction applies.
    TooManyValues,
}
impl Unavailable {
    const ALL: [Self; 10] = [
        Self::InstanceRecordUnreadable,
        Self::ReleaseRecordUnreadable,
        Self::GrantInventoryInvalid,
        Self::SecretSourceMissing,
        Self::SecretSourceUnsafe,
        Self::SecretSourceOversized,
        Self::SecretSourceUnreadable,
        Self::SecretSourceChanged,
        Self::SecretSourceNotText,
        Self::TooManyValues,
    ];
    fn code(self) -> &'static str {
        match self {
            Self::InstanceRecordUnreadable => "instance_record_unreadable",
            Self::ReleaseRecordUnreadable => "release_record_unreadable",
            Self::GrantInventoryInvalid => "grant_inventory_invalid",
            Self::SecretSourceMissing => "secret_source_missing",
            Self::SecretSourceUnsafe => "secret_source_unsafe",
            Self::SecretSourceOversized => "secret_source_oversized",
            Self::SecretSourceUnreadable => "secret_source_unreadable",
            Self::SecretSourceChanged => "secret_source_changed",
            Self::SecretSourceNotText => "secret_source_not_text",
            Self::TooManyValues => "too_many_values",
        }
    }
}

/// One secret file's bytes, or why it cannot serve redaction.
fn secret_source(path: &Path) -> std::result::Result<Vec<u8>, Unavailable> {
    match protected_bytes(path, MAX_SECRET_BYTES) {
        Ok(Some(body)) => Ok(body),
        Ok(None) => Err(Unavailable::SecretSourceMissing),
        Err(Bad::Unsafe) => Err(Unavailable::SecretSourceUnsafe),
        Err(Bad::Oversized) => Err(Unavailable::SecretSourceOversized),
        Err(Bad::Invalid | Bad::Unreadable) => Err(Unavailable::SecretSourceUnreadable),
    }
}

/// Installed instance records of `application` only. Records are attributed
/// by file name, `<application>--<instance>.json`, without reading them:
/// another application's record is never read, and its failure never
/// withholds this application's text. A name that matches this prefix but
/// whose readable record names another application (one whose name extends
/// this one with a double hyphen) is skipped. A matching record that cannot
/// be read or validated withholds the text, since it may hold this
/// application's secrets. A file whose name attributes it to no application
/// counts against none.
fn installed_records(
    store: &Store,
    application: &str,
) -> std::result::Result<Vec<store::Installed>, Unavailable> {
    let unreadable = Unavailable::InstanceRecordUnreadable;
    let directory = store.root.join("instances");
    let mut records = Vec::new();
    for entry in std::fs::read_dir(&directory).map_err(|_| unreadable)? {
        let entry = entry.map_err(|_| unreadable)?;
        let Some(instance) = entry
            .file_name()
            .to_str()
            .and_then(|file| file.strip_suffix(".json"))
            .and_then(|stem| stem.strip_prefix(application))
            .and_then(|rest| rest.strip_prefix("--"))
            .filter(|instance| name(instance))
            .map(str::to_owned)
        else {
            continue;
        };
        let Some(body) =
            protected_bytes(&entry.path(), MAX_DOCUMENT_BYTES).map_err(|_| unreadable)?
        else {
            // Removed after listing.
            continue;
        };
        let value = bounded_value(&body, MAX_DOCUMENT_BYTES).map_err(|_| unreadable)?;
        if value["application"]
            .as_str()
            .is_some_and(|other| other != application)
        {
            continue;
        }
        match store.installed(application, &instance) {
            Ok(Some(record)) => records.push(record),
            Ok(None) => {}
            Err(_) => return Err(unreadable),
        }
    }
    Ok(records)
}

/// Values of every secret relevant to the task, and the sources that
/// yielded at least one value: every installed secret snapshot of the
/// application, whatever the instance, and for preview preparation the
/// grants named in its request. Any source that cannot be read completely,
/// verified or turned into values withholds the text, with its reason.
fn secret_values(
    store: &Store,
    application: &str,
    instance: &str,
    task: &str,
    request: &Value,
) -> std::result::Result<(BTreeSet<String>, Vec<&'static str>), Unavailable> {
    let mut values = BTreeSet::new();
    let mut sources = Vec::new();
    let mut installed_values = 0;
    for installed in installed_records(store, application)? {
        // A removed instance holds no installed secrets.
        if installed.removed {
            continue;
        }
        let document = store
            .release(&installed.release_digest)
            .map_err(|_| Unavailable::ReleaseRecordUnreadable)?;
        // The same environment-file rule as `observation::installed_secret_values`.
        let environment = document
            .release
            .workload
            .services
            .values()
            .chain(document.release.workload.jobs.values())
            .flat_map(|c| c.environment_files.iter())
            .collect::<BTreeSet<_>>();
        for (alias, snapshot) in &installed.secret_snapshots {
            let body = secret_source(Path::new(&snapshot.path))?;
            if document_digest(&body) != snapshot.sha256 {
                return Err(Unavailable::SecretSourceChanged);
            }
            installed_values +=
                observation::secret_file_values(&body, environment.contains(alias), &mut values)
                    .ok_or(Unavailable::SecretSourceNotText)?;
        }
    }
    if installed_values > 0 {
        sources.push("installed_snapshots");
    }
    if task == "prepare" {
        let grants: BTreeMap<String, SecretGrant> =
            serde_json::from_value(request["secrets"].clone())
                .map_err(|_| Unavailable::GrantInventoryInvalid)?;
        let mut granted = 0;
        for grant in grants.values() {
            let path = grant.path.replace("{instance}", instance);
            if !absolute(&path) {
                return Err(Unavailable::GrantInventoryInvalid);
            }
            let body = secret_source(Path::new(&path))?;
            granted += observation::secret_file_values(&body, grant.environment_file, &mut values)
                .ok_or(Unavailable::SecretSourceNotText)?;
        }
        if granted > 0 {
            sources.push("preview_grants");
        }
    }
    Ok((values, sources))
}

/// Redact `capture` against the task's secrets, or say why not.
fn redacted(
    store: &Store,
    application: &str,
    instance: &str,
    task: &str,
    request: &Value,
    capture: &Capture,
) -> std::result::Result<(String, Vec<&'static str>), Unavailable> {
    let (values, sources) = secret_values(store, application, instance, task, request)?;
    if !observation::within_redaction_limits(&values) {
        return Err(Unavailable::TooManyValues);
    }
    // Within these limits the engine does not refuse: it compiles no
    // pattern and its own capacity is far larger. Any error is still a
    // capacity refusal and withholds the text.
    let text =
        observation::redact_values(values, &decode(capture), capture.truncated(), !capture.eof)
            .map_err(|_| Unavailable::TooManyValues)?;
    Ok((text, sources))
}

/// Journal path of one task's diagnostic.
pub(crate) fn diagnostic_path(
    store: &Store,
    operation_id: &str,
    task: &str,
) -> Result<std::path::PathBuf> {
    ensure!(
        hex(operation_id, 32) && TASKS.contains(&task),
        "invalid task diagnostic scope"
    );
    Ok(store
        .root
        .join("journal")
        .join(operation_id)
        .join(format!("{task}-diagnostic.json")))
}

/// Write `journal/<operation>/<task>-diagnostic.json`, root-only. The text is
/// stored only when every relevant secret source was read and verified.
fn record(
    store: &Store,
    operation_id: &str,
    task: &str,
    request: &[u8],
    report: &Report,
) -> Result<()> {
    let path = diagnostic_path(store, operation_id, task)?;
    let scope = bounded_value(request, MAX_DOCUMENT_BYTES)?;
    let (application, instance) = (
        scope["application"]
            .as_str()
            .filter(|n| name(n))
            .ok_or_else(|| anyhow!("task scope application missing"))?,
        scope["instance"]
            .as_str()
            .filter(|n| name(n))
            .ok_or_else(|| anyhow!("task scope instance missing"))?,
    );
    let (tail, redaction, sources, reason) = match &report.capture {
        None => (None, "not_captured", Vec::new(), None),
        Some(capture) => match redacted(store, application, instance, task, &scope, capture) {
            Ok((text, sources)) => (Some(keep_end(text)), "redacted", sources, None),
            Err(reason) => (None, "unavailable", Vec::new(), Some(reason.code())),
        },
    };
    let capture = report.capture.as_ref();
    let body = json!({
        "kind":"komizo.task-diagnostic","version":1,"operation_id":operation_id,"task":task,
        "exit_code":report.exit_code,"signal":report.signal,
        "stderr_tail":tail,"redaction":redaction,"redaction_sources":sources,
        "unavailable_reason":reason,
        "bytes_seen":capture.map_or(0, |c| c.bytes_seen),
        "truncated":capture.is_some_and(Capture::truncated),
        "eof":capture.is_some_and(|c| c.eof),
        "observed_at":controller::now()?,
    });
    store::atomic(&path, &serde_json::to_vec(&body)?, 0o600)
}

/// Keep a failed runner's report. Called by the controller after the runner
/// has exited and its cgroup has been killed. Best effort: a missing report
/// or a failed write never changes the task outcome. Returns the program's
/// own exit code and signal from the report, so the operation's failure
/// reason names the same status as this record.
pub(crate) fn keep(
    store: &Store,
    operation_id: &str,
    task: &str,
    request: &[u8],
    receiver: Receiver,
) -> Option<(Option<i32>, Option<i32>)> {
    let report = receiver.take()?;
    let _ = record(store, operation_id, task, request, &report);
    Some((report.exit_code, report.signal))
}

// ---------------------------------------------------------------------------
// Read-only operation views.

/// Why a journal item could not be shown. Never error text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Bad {
    /// A link, foreign owner, writable mode, extra hard link or not a file.
    Unsafe,
    Oversized,
    Invalid,
    Unreadable,
}
impl Bad {
    fn marker(self) -> &'static str {
        match self {
            Self::Unsafe => "unsafe",
            Self::Oversized => "oversized",
            Self::Invalid => "invalid",
            Self::Unreadable => "unreadable",
        }
    }
}

/// One protected JSON document: absent, readable, or a closed reason.
fn document(path: &Path, maximum: usize) -> std::result::Result<Option<Value>, Bad> {
    let Some(body) = protected_bytes(path, maximum)? else {
        return Ok(None);
    };
    bounded_value(&body, maximum)
        .map(Some)
        .map_err(|_| Bad::Invalid)
}

/// One protected file's bytes: absent, read, or a closed reason. The checks
/// are those of `store::read_protected`, with the refusal kept apart.
fn protected_bytes(path: &Path, maximum: usize) -> std::result::Result<Option<Vec<u8>>, Bad> {
    let file = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) if error.raw_os_error() == Some(libc::ELOOP) => {
            return Err(Bad::Unsafe);
        }
        Err(_) => return Err(Bad::Unreadable),
    };
    let metadata = file.metadata().map_err(|_| Bad::Unreadable)?;
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o022 != 0
        || metadata.nlink() > 1
    {
        return Err(Bad::Unsafe);
    }
    if metadata.len() > maximum as u64 {
        return Err(Bad::Oversized);
    }
    let mut body = Vec::new();
    file.take(maximum as u64 + 1)
        .read_to_end(&mut body)
        .map_err(|_| Bad::Unreadable)?;
    if body.len() > maximum {
        return Err(Bad::Oversized);
    }
    Ok(Some(body))
}

/// Closed per-item markers of one answer, keyed by item path.
#[derive(Default)]
struct Errors(BTreeMap<String, &'static str>);
impl Errors {
    fn slot(&mut self, key: &str, read: std::result::Result<Option<Value>, Bad>) -> Value {
        match read {
            Ok(value) => value.unwrap_or(Value::Null),
            Err(reason) => {
                self.0.insert(key.to_owned(), reason.marker());
                Value::Null
            }
        }
    }
}

fn operation_record(root: &Path, id: &str) -> std::result::Result<Option<Operation>, Bad> {
    let Some(value) = document(
        &root.join("operations").join(format!("{id}.json")),
        MAX_DOCUMENT_BYTES,
    )?
    else {
        return Ok(None);
    };
    let operation: Operation = serde_json::from_value(value).map_err(|_| Bad::Invalid)?;
    if operation.validate().is_err() || operation.operation_id != id {
        return Err(Bad::Invalid);
    }
    Ok(Some(operation))
}

/// Whether an owner reconciliation resolved `operation`; `None` with a
/// marker when the record cannot be judged.
fn reconciled(root: &Path, operation: &Operation, errors: &mut Errors) -> Option<bool> {
    let path = root
        .join("reconciliations")
        .join(format!("{}.json", operation.operation_id));
    let record = match document(&path, 4096) {
        Ok(None) => return Some(false),
        Ok(Some(record)) => record,
        Err(reason) => {
            errors.0.insert("reconciliation".into(), reason.marker());
            return None;
        }
    };
    let resolved = record["resolved_by"]
        .as_str()
        .filter(|id| hex(id, 32))
        .and_then(|id| operation_record(root, id).ok().flatten());
    match resolved {
        Some(resolved) => Some(
            resolved.application == operation.application
                && resolved.instance == operation.instance
                && resolved.ok,
        ),
        None => {
            errors.0.insert("reconciliation".into(), "invalid");
            None
        }
    }
}

fn unresolved(root: &Path, operation: &Operation, errors: &mut Errors) -> Option<bool> {
    if !operation.reconciliation_required && operation.terminal() {
        return Some(false);
    }
    reconciled(root, operation, errors).map(|resolved| !resolved)
}

fn present(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok()
}

/// The diagnostic as `operation show` presents it: metadata, the stored
/// text's length and digest, and the text itself only when asked for and
/// recorded as redacted.
fn diagnostic_view(record: Value, with_stderr: bool) -> std::result::Result<Value, Bad> {
    if record["kind"] != "komizo.task-diagnostic" || record["version"] != 1 {
        return Err(Bad::Invalid);
    }
    let text = record["stderr_tail"].as_str();
    let included = with_stderr && record["redaction"] == "redacted" && text.is_some();
    // Only a code of the closed set is shown; anything else is invalid.
    let reason = match &record["unavailable_reason"] {
        Value::Null => None,
        Value::String(code) => Some(
            Unavailable::ALL
                .iter()
                .map(|reason| reason.code())
                .find(|known| known == code)
                .ok_or(Bad::Invalid)?,
        ),
        _ => return Err(Bad::Invalid),
    };
    Ok(json!({
        "exit_code":record["exit_code"],"signal":record["signal"],
        "bytes_seen":record["bytes_seen"],"truncated":record["truncated"],"eof":record["eof"],
        "redaction":record["redaction"],"redaction_sources":record["redaction_sources"],
        "unavailable_reason":reason,
        "observed_at":record["observed_at"],
        "stored_tail_bytes":text.map(str::len),
        "stored_tail_sha256":text.map(|t| document_digest(t.as_bytes())),
        "stderr_included":included,
        "stderr_tail":if included { record["stderr_tail"].clone() } else { Value::Null },
    }))
}

fn show(root: &Path, operation_id: &str, with_stderr: bool) -> Result<Value> {
    ensure!(hex(operation_id, 32), "invalid operation identity");
    let mut errors = Errors::default();
    let operation = match operation_record(root, operation_id) {
        Ok(None) => return Err(anyhow!("unknown operation")),
        Ok(Some(operation)) => Some(operation),
        Err(reason) => {
            errors.0.insert("operation".into(), reason.marker());
            None
        }
    };
    let unresolved = operation
        .as_ref()
        .and_then(|operation| unresolved(root, operation, &mut errors));
    let journal = root.join("journal").join(operation_id);
    let mut tasks = BTreeMap::new();
    for task in TASKS {
        let key = |item: &str| format!("tasks.{task}.{item}");
        let started = present(&journal.join(format!("{task}-started.json")));
        let intended = present(&journal.join(format!("{task}-task.json")));
        let diagnostic_file = journal.join(format!("{task}-diagnostic.json"));
        if !(started || intended || present(&diagnostic_file)) {
            continue;
        }
        let completed = errors.slot(
            &key("completed"),
            document(&journal.join(format!("{task}-completed.json")), 16384),
        );
        let reconciled = errors.slot(
            &key("reconciled"),
            document(&journal.join(format!("{task}-reconciled.json")), 16384),
        );
        let diagnostic = errors.slot(
            &key("diagnostic"),
            document(&diagnostic_file, 1 << 20)
                .and_then(|record| record.map(|r| diagnostic_view(r, with_stderr)).transpose()),
        );
        tasks.insert(
            task,
            json!({"started":started,"completed":completed,"reconciled":reconciled,"diagnostic":diagnostic}),
        );
    }
    let mut retention = BTreeMap::new();
    match std::fs::read_dir(&journal) {
        Ok(entries) => {
            for entry in entries.flatten() {
                let Some(stage) = entry
                    .file_name()
                    .to_str()
                    .and_then(|n| n.strip_prefix("retention-"))
                    .and_then(|n| n.strip_suffix(".json"))
                    .filter(|stage| name(stage))
                    .map(str::to_owned)
                else {
                    continue;
                };
                // Stages are a short fixed set; a stray file cannot make
                // the answer unbounded.
                if retention.len() >= 16 {
                    break;
                }
                let value = errors.slot(
                    &format!("retention.{stage}"),
                    document(&entry.path(), 1 << 20),
                );
                retention.insert(stage, value);
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => {
            errors.0.insert("retention".into(), "unreadable");
        }
    }
    let admission = errors.slot(
        "admission",
        document(&journal.join("admission.json"), 16384),
    );
    let failure = errors.slot("failure", document(&journal.join("failure.json"), 16384));
    let reconciliation = errors.slot(
        "reconciliation_record",
        document(
            &root
                .join("reconciliations")
                .join(format!("{operation_id}.json")),
            4096,
        ),
    );
    let store = Store {
        root: root.to_owned(),
    };
    let mut jobs = Vec::new();
    let mut repair = None;
    if let Some(operation) = &operation {
        let (application, instance) = (&operation.application, &operation.instance);
        match super::jobs::recorded(&store, application, instance, operation_id) {
            Ok(recorded) => jobs = recorded,
            Err(_) => {
                errors.0.insert("jobs".into(), "unreadable");
            }
        }
        let deadline = Instant::now() + Duration::from_secs(20);
        match super::repair::of(&store, operation, deadline) {
            Ok(needed) => repair = needed,
            // An operation with a proven end needs no repair.
            Err(_) if unresolved == Some(false) => {}
            Err(_) => {
                errors.0.insert("repair".into(), "unreadable");
            }
        }
    }
    Ok(json!({
        "kind":"komizo.operation-evidence","version":1,"observed_at":controller::now()?,
        "jobs":jobs,"repair":repair,
        "operation_id":operation_id,"unresolved":unresolved,"operation":operation,
        "admission":admission,"failure":failure,
        "tasks":tasks,"retention":retention,"reconciliation":reconciliation,
        "errors":errors.0,
    }))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Selection {
    All,
    Unresolved,
    Failed,
}
impl Selection {
    fn label(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Unresolved => "unresolved",
            Self::Failed => "failed",
        }
    }
}

/// Parse `[--application A] [--unresolved|--failed]` in any order.
pub fn selection(flags: &[String]) -> Result<(Option<&str>, Selection)> {
    let mut application = None;
    let mut selection = Selection::All;
    let mut index = 0;
    while index < flags.len() {
        match flags[index].as_str() {
            "--application" if application.is_none() => {
                let value = flags
                    .get(index + 1)
                    .filter(|value| name(value))
                    .ok_or_else(|| anyhow!("operations needs a valid application name"))?;
                application = Some(value.as_str());
                index += 2;
            }
            "--unresolved" if selection == Selection::All => {
                selection = Selection::Unresolved;
                index += 1;
            }
            "--failed" if selection == Selection::All => {
                selection = Selection::Failed;
                index += 1;
            }
            _ => {
                return Err(anyhow!(
                    "operations accepts only --application APP and one of --unresolved or --failed"
                ));
            }
        }
    }
    Ok((application, selection))
}

/// Parse `show ID [--stderr]`.
pub fn show_arguments(flags: &[String]) -> Result<(&str, bool)> {
    match flags {
        [show, id] if show == "show" && hex(id, 32) => Ok((id, false)),
        [show, id, stderr] if show == "show" && hex(id, 32) && stderr == "--stderr" => {
            Ok((id, true))
        }
        _ => Err(anyhow!(
            "operation requires show, its exact operation identity and optionally --stderr"
        )),
    }
}

fn list(root: &Path, application: Option<&str>, selection: Selection) -> Result<Value> {
    ensure!(
        application.is_none_or(name),
        "invalid operation application scope"
    );
    let mut top = Errors::default();
    let mut ids = Vec::new();
    match std::fs::read_dir(root.join("operations")) {
        Ok(entries) => {
            for entry in entries.flatten() {
                // Pending atomic writes and foreign members are not records.
                if let Some(id) = entry
                    .file_name()
                    .to_str()
                    .and_then(|n| n.strip_suffix(".json"))
                    .filter(|id| hex(id, 32))
                {
                    ids.push(id.to_owned());
                }
            }
        }
        Err(_) => {
            top.0.insert("operations".into(), "unreadable");
        }
    }
    ids.sort();
    let mut rows = Vec::new();
    for id in ids {
        let mut errors = Errors::default();
        let operation = match operation_record(root, &id) {
            Ok(None) => continue,
            Ok(Some(operation)) => Some(operation),
            Err(reason) => {
                errors.0.insert("operation".into(), reason.marker());
                None
            }
        };
        // A record that cannot be read is shown under every selection: it
        // may belong to the scope and it needs attention.
        if let Some(operation) = &operation
            && application.is_some_and(|a| a != operation.application)
        {
            continue;
        }
        let unresolved = operation
            .as_ref()
            .and_then(|operation| unresolved(root, operation, &mut errors));
        let failed = operation.as_ref().map(|o| o.terminal() && !o.ok);
        let keep = match selection {
            Selection::All => true,
            Selection::Unresolved => unresolved != Some(false),
            Selection::Failed => failed != Some(false),
        };
        if !keep {
            continue;
        }
        let journal = root.join("journal").join(&id);
        let admission = errors.slot(
            "admission",
            document(&journal.join("admission.json"), 16384),
        );
        let failure = errors.slot("failure", document(&journal.join("failure.json"), 16384));
        let diagnostics = TASKS
            .into_iter()
            .filter(|task| present(&journal.join(format!("{task}-diagnostic.json"))))
            .collect::<Vec<_>>();
        rows.push(json!({
            "operation_id":id,
            "application":operation.as_ref().map(|o| &o.application),
            "instance":operation.as_ref().map(|o| &o.instance),
            "action":admission["action"],"admitted_at":admission["evidence"]["admitted_at"],
            "phase":operation.as_ref().map(|o| &o.phase),"ok":operation.as_ref().map(|o| o.ok),
            "reconciliation_required":operation.as_ref().map(|o| o.reconciliation_required),
            "unresolved":unresolved,
            "release_digest":operation.as_ref().map(|o| &o.release_digest),
            "failure_code":failure["code"],
            "task_diagnostics":diagnostics,"errors":errors.0,
        }));
    }
    // Newest admission first; records without an admission time come last.
    rows.sort_by(|a, b| {
        b["admitted_at"]
            .as_i64()
            .cmp(&a["admitted_at"].as_i64())
            .then_with(|| a["operation_id"].as_str().cmp(&b["operation_id"].as_str()))
    });
    let matched = rows.len();
    rows.truncate(LIST_LIMIT);
    Ok(json!({
        "kind":"komizo.operations","version":1,"observed_at":controller::now()?,
        "application":application,"selection":selection.label(),
        "matched":matched,"truncated":matched > LIST_LIMIT,"operations":rows,
        "errors":top.0,
    }))
}

/// Host command `operation show ID [--stderr]` or `operations [...]` over
/// the state directory `root`. Read-only; takes no locks.
pub fn command(root: &Path, mode: &str, flags: &[String], output: &mut dyn Write) -> Result<()> {
    let value = match mode {
        "operation" => {
            let (id, with_stderr) = show_arguments(flags)?;
            show(root, id, with_stderr)?
        }
        "operations" => {
            let (application, selection) = selection(flags)?;
            list(root, application, selection)?
        }
        _ => return Err(anyhow!("unsupported operation evidence command")),
    };
    serde_json::to_writer(&mut *output, &value)?;
    output.write_all(b"\n")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::deployment::store::Installed;

    fn shell(script: &str) -> Command {
        let mut command = Command::new("/bin/sh");
        command.args(["-c", script]);
        command
    }

    #[test]
    fn a_noisy_program_is_drained_while_only_the_bounded_tail_is_kept() {
        // Streamed in 4 KiB writes: 1024 of them, 4 MiB in total.
        let started = Instant::now();
        let (mut child, tail) = spawn(&mut shell(
            "i=0; while [ $i -lt 1024 ]; do head -c 4096 /dev/zero; i=$((i+1)); done >&2; printf end >&2; exit 3",
        ))
        .unwrap();
        let status = child.wait().unwrap();
        let capture = tail.unwrap().sample(EOF_WAIT);
        assert_eq!(status.code(), Some(3));
        assert!(capture.eof);
        assert_eq!(capture.bytes_seen, 4 * 1024 * 1024 + 3);
        assert_eq!(capture.tail.len(), TAIL_BYTES);
        assert!(capture.truncated());
        assert!(capture.tail.ends_with(b"end"));
        assert!(started.elapsed() < Duration::from_secs(20));
    }

    /// A child that leaves a descendant holding its standard error.
    fn held(script: &str) -> (Child, Tail) {
        let (child, tail) = spawn(&mut shell(script)).unwrap();
        (child, tail.unwrap())
    }
    fn release(tail: &Tail) {
        // The reader may not have consumed the line yet.
        let started = Instant::now();
        let pid: i32 = loop {
            let text = String::from_utf8(tail.sample(Duration::ZERO).tail).unwrap();
            if let Some(pid) = text.lines().find_map(|l| l.strip_prefix("pid ")) {
                break pid.parse().unwrap();
            }
            assert!(started.elapsed() < Duration::from_secs(5));
            std::thread::sleep(Duration::from_millis(5));
        };
        unsafe {
            libc::kill(pid, libc::SIGKILL);
        }
        assert!(tail.sample(Duration::from_secs(5)).eof);
    }

    #[test]
    fn a_descendant_holding_the_pipe_cannot_hold_the_sample() {
        let (mut child, tail) = held("sleep 20 & echo \"pid $!\" >&2; exit 1");
        assert_eq!(child.wait().unwrap().code(), Some(1));
        let started = Instant::now();
        let frame = report(
            ExitStatus::from_raw(1 << 8),
            Some(&tail),
            Duration::from_secs(60),
        )
        .unwrap();
        let elapsed = started.elapsed();
        assert!(elapsed >= EOF_WAIT && elapsed < EOF_WAIT + Duration::from_millis(500));
        let decoded = decode_report(&frame).unwrap();
        let capture = decoded.capture.unwrap();
        assert!(!capture.eof && !capture.truncated());
        release(&tail);
    }

    #[test]
    fn a_successful_task_reports_nothing_and_never_waits() {
        let (mut child, tail) = held("sleep 20 & echo \"pid $!\" >&2; exit 0");
        assert!(child.wait().unwrap().success());
        let started = Instant::now();
        assert!(
            report(
                ExitStatus::from_raw(0),
                Some(&tail),
                Duration::from_secs(60)
            )
            .is_none()
        );
        assert!(started.elapsed() < Duration::from_millis(50));
        release(&tail);
    }

    #[test]
    fn the_end_of_file_wait_keeps_its_deadline_margin() {
        assert_eq!(eof_wait(Duration::from_secs(60)), EOF_WAIT);
        assert_eq!(
            eof_wait(Duration::from_millis(700)),
            Duration::from_millis(200)
        );
        assert_eq!(eof_wait(DEADLINE_MARGIN), Duration::ZERO);
        assert_eq!(eof_wait(Duration::from_millis(100)), Duration::ZERO);
        assert_eq!(eof_wait(Duration::ZERO), Duration::ZERO);
        // With no time left a failure still reports at once.
        let (mut child, tail) = held("sleep 20 & echo \"pid $!\" >&2; exit 2");
        child.wait().unwrap();
        let started = Instant::now();
        assert!(
            report(
                ExitStatus::from_raw(2 << 8),
                Some(&tail),
                Duration::from_millis(400)
            )
            .is_some()
        );
        assert!(started.elapsed() < Duration::from_millis(50));
        release(&tail);
    }

    #[test]
    fn reports_cross_the_pipe_and_malformed_frames_are_dropped() {
        let (receiver, mut writer) = channel().unwrap();
        let (mut child, tail) = spawn(&mut shell("printf 'bad thing' >&2; kill -TERM $$")).unwrap();
        let status = child.wait().unwrap();
        let frame = report(status, tail.as_ref(), Duration::from_secs(60)).unwrap();
        writer.write_all(&frame).unwrap();
        drop(writer);
        let report = receiver.take().unwrap();
        assert_eq!(report.exit_code, None);
        assert_eq!(report.signal, Some(libc::SIGTERM));
        assert_eq!(
            report.capture,
            Some(Capture {
                tail: b"bad thing".to_vec(),
                bytes_seen: 9,
                eof: true
            })
        );
        let uncaptured = report_without_tail();
        assert_eq!(decode_report(&uncaptured).unwrap().capture, None);
        for bad in [
            b"".to_vec(),
            b"{}\n".to_vec(),
            // Shorter tail than announced: a partial write.
            br#"{"exit_code":1,"signal":null,"captured":true,"bytes_seen":9,"eof":true,"tail_bytes":9}
bad"#
                .to_vec(),
            // A tail longer than the bound.
            [
                format!(r#"{{"exit_code":1,"signal":null,"captured":true,"bytes_seen":99999,"eof":true,"tail_bytes":{}}}"#, TAIL_BYTES + 1).into_bytes(),
                b"\n".to_vec(),
                vec![b'x'; TAIL_BYTES + 1],
            ]
            .concat(),
        ] {
            assert_eq!(decode_report(&bad), None);
        }
        // An empty pipe whose writer is gone is no report, and never blocks.
        let (receiver, writer) = channel().unwrap();
        drop(writer);
        assert_eq!(receiver.take(), None);
        let (receiver, _writer) = channel().unwrap();
        assert_eq!(receiver.take(), None);
    }

    fn report_without_tail() -> Vec<u8> {
        report(ExitStatus::from_raw(1 << 8), None, Duration::from_secs(60)).unwrap()
    }

    #[test]
    fn decoding_drops_split_characters_only_at_cut_ends() {
        let bytes = "é tail é".as_bytes();
        let capture = |tail: &[u8], bytes_seen: u64, eof: bool| Capture {
            tail: tail.to_vec(),
            bytes_seen,
            eof,
        };
        assert_eq!(decode(&capture(&bytes[1..], 100, true)), " tail é");
        assert_eq!(
            decode(&capture(bytes, bytes.len() as u64, true)),
            "é tail é"
        );
        let cut = &bytes[..bytes.len() - 1];
        assert_eq!(decode(&capture(cut, cut.len() as u64, false)), "é tail ");
        assert_eq!(
            decode(&capture(cut, cut.len() as u64, true)),
            "é tail \u{fffd}"
        );
        assert_eq!(
            keep_end("x".repeat(STORED_TAIL_BYTES + 5)).len(),
            STORED_TAIL_BYTES
        );
    }

    struct Fixture {
        directory: tempfile::TempDir,
        store: Store,
    }
    impl Fixture {
        fn new() -> Self {
            let directory =
                tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
            let store = Store::new(directory.path().join("state")).unwrap();
            for name in ["journal", "reconciliations"] {
                store::protected_directory(&store.root.join(name)).unwrap();
            }
            Self { directory, store }
        }
        fn root(&self) -> &Path {
            &self.store.root
        }
        fn operation(
            &self,
            tag: char,
            instance: &str,
            phases: &[&str],
            action: &str,
            at: i64,
        ) -> String {
            let operation_id = tag.to_string().repeat(32);
            let mut operation = Operation {
                kind: "komizo.operation".into(),
                version: 1,
                operation_id: operation_id.clone(),
                application: "mailroom".into(),
                instance: instance.into(),
                release_digest: "absent".into(),
                phase: "admitted".into(),
                ok: false,
                previous_release_digest: None,
                reconciliation_required: false,
                backup: None,
            };
            for phase in phases {
                operation.transition(phase).unwrap();
            }
            self.store.create_operation(&operation).unwrap();
            self.write(
                &operation_id,
                "admission.json",
                &json!({"kind":"komizo.admission","version":1,"operation_id":operation_id,"action":action,"evidence":{"admitted_at":at}}),
            );
            operation_id
        }
        fn write(&self, id: &str, name: &str, value: &Value) {
            store::atomic(
                &self.root().join("journal").join(id).join(name),
                &serde_json::to_vec(value).unwrap(),
                0o600,
            )
            .unwrap();
        }
        fn install(&self, instance: &str, secret: &[u8]) -> std::path::PathBuf {
            self.install_for("mailroom", instance, secret)
        }
        fn install_for(
            &self,
            application: &str,
            instance: &str,
            secret: &[u8],
        ) -> std::path::PathBuf {
            let document = read_release(include_bytes!(
                "../../tests/fixtures/deployment/release.json"
            ))
            .unwrap();
            self.store.save_release(&document).unwrap();
            let path = self
                .directory
                .path()
                .join(format!("{application}.{instance}.env"));
            store::atomic(&path, secret, 0o600).unwrap();
            let mut installed = Installed {
                kind: "komizo.installed".into(),
                version: 1,
                application: application.into(),
                instance: instance.into(),
                release_digest: document.digest.clone(),
                operation_id: "1".repeat(32),
                desired_running: true,
                removed: false,
                expires_at: None,
                resources: store::Resources::default(),
                secret_snapshots: Default::default(),
            };
            installed.secret_snapshots.insert(
                "runtime".into(),
                super::super::secrets::Snapshot {
                    generation: "2".repeat(32),
                    path: path.to_str().unwrap().into(),
                    sha256: document_digest(secret),
                },
            );
            self.store.save_installed(&installed).unwrap();
            path
        }
    }

    fn request(instance: &str, secrets: Value) -> Vec<u8> {
        serde_json::to_vec(&json!({"application":"mailroom","instance":instance,"operation_id":"9".repeat(32),"secrets":secrets})).unwrap()
    }
    fn failed(tail: &[u8], bytes_seen: u64, eof: bool) -> Report {
        Report {
            exit_code: Some(3),
            signal: None,
            capture: Some(Capture {
                tail: tail.to_vec(),
                bytes_seen,
                eof,
            }),
        }
    }
    fn stored(fixture: &Fixture, id: &str, task: &str) -> Value {
        serde_json::from_slice(
            &std::fs::read(diagnostic_path(&fixture.store, id, task).unwrap()).unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn a_diagnostic_is_root_only_and_redacts_installed_secrets_at_both_cut_ends() {
        let fixture = Fixture::new();
        let store = &fixture.store;
        let secret = fixture.install("production", b"PRIVATE_TOKEN=private-token-value\n");
        let id = fixture.operation(
            'a',
            "production",
            &["staging", "jobs", "failed"],
            "backup",
            10,
        );
        let input = request("production", json!({}));

        // The front was discarded inside a secret and the sample stopped
        // inside another occurrence before the stream ended.
        let text = b"value leaked private-token-value\ntoken is private-token-val";
        record(store, &id, "backup", &input, &failed(text, 100, false)).unwrap();
        let path = diagnostic_path(store, &id, "backup").unwrap();
        let metadata = std::fs::metadata(&path).unwrap();
        assert_eq!(metadata.mode() & 0o777, 0o600);
        assert_eq!(metadata.uid(), unsafe { libc::geteuid() });
        let value = stored(&fixture, &id, "backup");
        assert_eq!(
            value["stderr_tail"],
            "[redacted] leaked [redacted]\ntoken is [redacted]"
        );
        assert_eq!(value["redaction"], "redacted");
        assert_eq!(value["redaction_sources"], json!(["installed_snapshots"]));
        assert_eq!(value["exit_code"], 3);
        assert_eq!(value["signal"], Value::Null);
        assert_eq!(value["bytes_seen"], 100);
        assert_eq!(value["truncated"], true);
        assert_eq!(value["eof"], false);
        let mut fields = value
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect::<Vec<_>>();
        fields.sort();
        assert_eq!(
            fields,
            [
                "bytes_seen",
                "eof",
                "exit_code",
                "kind",
                "observed_at",
                "operation_id",
                "redaction",
                "redaction_sources",
                "signal",
                "stderr_tail",
                "task",
                "truncated",
                "unavailable_reason",
                "version"
            ]
        );
        assert_eq!(value["unavailable_reason"], Value::Null);
        // A true end of stream is not a cut: ordinary text stays.
        record(store, &id, "backup", &input, &failed(b"done priv", 9, true)).unwrap();
        assert_eq!(stored(&fixture, &id, "backup")["stderr_tail"], "done priv");

        // A secret that no longer verifies withholds the whole tail.
        store::atomic(&secret, b"PRIVATE_TOKEN=rotated\n", 0o600).unwrap();
        record(store, &id, "backup", &input, &failed(b"text", 4, true)).unwrap();
        let value = stored(&fixture, &id, "backup");
        assert_eq!(value["stderr_tail"], Value::Null);
        assert_eq!(value["redaction"], "unavailable");
        assert_eq!(value["redaction_sources"], json!([]));
        assert_eq!(value["unavailable_reason"], "secret_source_changed");

        let uncaptured = Report {
            exit_code: None,
            signal: Some(9),
            capture: None,
        };
        record(store, &id, "backup", &input, &uncaptured).unwrap();
        let value = stored(&fixture, &id, "backup");
        assert_eq!(
            (value["redaction"].as_str(), value["signal"].as_i64()),
            (Some("not_captured"), Some(9))
        );
        assert_eq!(value["unavailable_reason"], Value::Null);
    }

    #[test]
    fn preview_preparation_redacts_against_its_own_grants() {
        let fixture = Fixture::new();
        let store = &fixture.store;
        let id = fixture.operation('b', "pr-1", &["staging", "jobs", "failed"], "deploy", 20);
        let template = fixture.directory.path().join("{instance}.grant");
        store::atomic(
            &fixture.directory.path().join("pr-1.grant"),
            b"DATABASE_PASSWORD=preview-password\n",
            0o600,
        )
        .unwrap();
        let grants = json!({"database":{"path":template.to_str().unwrap(),"environment_file":true,"generation":"g1"}});
        record(
            store,
            &id,
            "prepare",
            &request("pr-1", grants),
            &failed(b"login preview-password failed", 29, true),
        )
        .unwrap();
        let value = stored(&fixture, &id, "prepare");
        assert_eq!(value["stderr_tail"], "login [redacted] failed");
        assert_eq!(value["redaction"], "redacted");
        assert_eq!(value["redaction_sources"], json!(["preview_grants"]));

        // A grant that cannot be read withholds the text.
        let missing =
            json!({"database":{"path":"/nonexistent/{instance}.grant","generation":"g1"}});
        record(
            store,
            &id,
            "prepare",
            &request("pr-1", missing),
            &failed(b"x", 1, true),
        )
        .unwrap();
        assert_eq!(stored(&fixture, &id, "prepare")["redaction"], "unavailable");
        // A request without its grant inventory cannot be judged either.
        record(
            store,
            &id,
            "prepare",
            &request("pr-1", Value::Null),
            &failed(b"x", 1, true),
        )
        .unwrap();
        assert_eq!(stored(&fixture, &id, "prepare")["stderr_tail"], Value::Null);
    }

    /// Record one prepare failure for preview `pr-1` with `grants`, bounded
    /// by its own timeout so a blocking open fails instead of hanging.
    fn prepare_state(fixture: &Fixture, id: &str, grants: Value, tail: &[u8]) -> Value {
        let store = fixture.store.clone();
        let (owned, input) = (id.to_owned(), request("pr-1", grants));
        let report = failed(tail, tail.len() as u64, true);
        let (sender, receiver) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = sender.send(record(&store, &owned, "prepare", &input, &report).is_ok());
        });
        assert_eq!(
            receiver.recv_timeout(Duration::from_secs(10)),
            Ok(true),
            "record blocked"
        );
        stored(fixture, id, "prepare")
    }
    fn grant(path: &Path) -> Value {
        json!({"database":{"path":path.to_str().unwrap(),"environment_file":true,"generation":"g1"}})
    }

    #[test]
    fn a_fifo_at_a_grant_path_cannot_block_the_controller() {
        let fixture = Fixture::new();
        let id = fixture.operation('b', "pr-1", &["staging", "jobs", "failed"], "deploy", 20);
        let fifo = fixture.directory.path().join("pr-1.fifo");
        let name = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        let started = Instant::now();
        assert!(store::read_protected(&fifo, 4096).is_err());
        assert!(started.elapsed() < Duration::from_secs(2));
        let value = prepare_state(&fixture, &id, grant(&fifo), b"text");
        assert_eq!(value["redaction"], "unavailable");
        assert_eq!(value["stderr_tail"], Value::Null);
    }

    #[test]
    fn production_secrets_are_redacted_in_a_preview_preparation() {
        let fixture = Fixture::new();
        fixture.install("production", b"PRIVATE_TOKEN=production-token-value\n");
        let id = fixture.operation('b', "pr-1", &["staging", "jobs", "failed"], "deploy", 20);
        // No grants: only the application's installed secrets are relevant.
        let value = prepare_state(&fixture, &id, json!({}), b"used production-token-value");
        assert_eq!(value["stderr_tail"], "used [redacted]");
        assert_eq!(value["redaction"], "redacted");
        assert_eq!(value["redaction_sources"], json!(["installed_snapshots"]));
        // Other applications' secrets are not this task's.
        let path = fixture.directory.path().join("pr-1.grant");
        store::atomic(&path, b"PREVIEW=preview-value\n", 0o600).unwrap();
        let template = fixture.directory.path().join("{instance}.grant");
        let value = prepare_state(&fixture, &id, grant(&template), b"preview-value");
        assert_eq!(value["stderr_tail"], "[redacted]");
        assert_eq!(
            value["redaction_sources"],
            json!(["installed_snapshots", "preview_grants"])
        );
    }

    #[test]
    fn sources_are_listed_only_when_they_yield_values() {
        let fixture = Fixture::new();
        let id = fixture.operation('b', "pr-1", &["staging", "jobs", "failed"], "deploy", 20);
        let value = prepare_state(&fixture, &id, json!({}), b"plain");
        assert_eq!(
            (
                value["redaction"].as_str(),
                value["redaction_sources"].clone()
            ),
            (Some("redacted"), json!([]))
        );
        let empty = fixture.directory.path().join("pr-1.grant");
        store::atomic(&empty, b"# no assignments\n", 0o600).unwrap();
        let value = prepare_state(&fixture, &id, grant(&empty), b"plain");
        assert_eq!(value["redaction_sources"], json!([]));
        assert_eq!(value["stderr_tail"], "plain");
    }

    #[test]
    fn every_incomplete_secret_source_makes_the_text_unavailable() {
        let fixture = Fixture::new();
        let id = fixture.operation('b', "pr-1", &["staging", "jobs", "failed"], "deploy", 20);
        let directory = fixture.directory.path();
        let unavailable = |grants: Value, reason: &str| {
            let value = prepare_state(&fixture, &id, grants, b"secret text");
            assert_eq!(value["redaction"], "unavailable", "{value}");
            assert_eq!(value["stderr_tail"], Value::Null);
            assert_eq!(value["redaction_sources"], json!([]));
            assert_eq!(value["unavailable_reason"], reason, "{value}");
        };
        // Missing, linked, writable, not a file, oversized, unreadable and
        // non-text grants.
        unavailable(
            grant(&directory.join("absent.grant")),
            "secret_source_missing",
        );
        let target = directory.join("target.grant");
        store::atomic(&target, b"A=b\n", 0o600).unwrap();
        let link = directory.join("link.grant");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        unavailable(grant(&link), "secret_source_unsafe");
        let writable = directory.join("writable.grant");
        store::atomic(&writable, b"A=b\n", 0o666).unwrap();
        unavailable(grant(&writable), "secret_source_unsafe");
        unavailable(grant(directory), "secret_source_unsafe");
        let large = directory.join("large.grant");
        store::atomic(&large, &vec![b'a'; (128 << 10) + 1], 0o600).unwrap();
        unavailable(grant(&large), "secret_source_oversized");
        // A path through a file cannot be opened at all.
        unavailable(
            grant(&target.join("below.grant")),
            "secret_source_unreadable",
        );
        let binary = directory.join("binary.grant");
        store::atomic(&binary, b"A=\xff\xfe\n", 0o600).unwrap();
        unavailable(grant(&binary), "secret_source_not_text");
        let relative = json!({"database":{"path":"relative/{instance}","generation":"g1"}});
        unavailable(relative, "grant_inventory_invalid");
        unavailable(Value::Null, "grant_inventory_invalid");

        // An installed snapshot of the same application that is not text,
        // missing or changed withholds the text too.
        let snapshot = fixture.install("production", b"\xff\xfe");
        unavailable(json!({}), "secret_source_not_text");
        std::fs::remove_file(&snapshot).unwrap();
        unavailable(json!({}), "secret_source_missing");
        store::atomic(&snapshot, b"PRIVATE_TOKEN=changed\n", 0o600).unwrap();
        unavailable(json!({}), "secret_source_changed");
        // So does a release document that cannot be read.
        let installed = fixture
            .store
            .installed("mailroom", "production")
            .unwrap()
            .unwrap();
        let release = fixture
            .root()
            .join("releases")
            .join(format!("{}.json", &installed.release_digest[7..]));
        std::fs::remove_file(release).unwrap();
        unavailable(json!({}), "release_record_unreadable");
    }

    #[test]
    fn more_values_than_one_redaction_applies_make_the_text_unavailable() {
        let fixture = Fixture::new();
        let id = fixture.operation('b', "pr-1", &["staging", "jobs", "failed"], "deploy", 20);
        let directory = fixture.directory.path();
        let reason = |grants: Value| {
            let value = prepare_state(&fixture, &id, grants, b"secret text");
            // Text is stored exactly when no reason is given.
            assert_eq!(
                value["stderr_tail"].is_null(),
                !value["unavailable_reason"].is_null()
            );
            value["unavailable_reason"].clone()
        };
        // One value more than the count limit.
        let many = directory.join("many.grant");
        let body = (0..=MAX_SECRET_VALUES)
            .map(|n| format!("V{n}=value-{n}\n"))
            .collect::<String>();
        store::atomic(&many, body.as_bytes(), 0o600).unwrap();
        assert_eq!(reason(grant(&many)), "too_many_values");
        // Exactly the count limit is applied.
        let limit = directory.join("limit.grant");
        let body = (1..=MAX_SECRET_VALUES)
            .map(|n| format!("V{n}=value-{n}\n"))
            .collect::<String>();
        store::atomic(&limit, body.as_bytes(), 0o600).unwrap();
        assert_eq!(reason(grant(&limit)), Value::Null);
        // Two values that each fit a file but together pass the pattern limit.
        let (first, second) = (
            directory.join("first.grant"),
            directory.join("second.grant"),
        );
        store::atomic(&first, &vec![b'a'; 70 << 10], 0o600).unwrap();
        store::atomic(&second, &vec![b'b'; 70 << 10], 0o600).unwrap();
        let grants = json!({
            "first":{"path":first.to_str().unwrap(),"environment_file":false,"generation":"g1"},
            "second":{"path":second.to_str().unwrap(),"environment_file":false,"generation":"g1"},
        });
        assert_eq!(reason(grants), "too_many_values");
    }

    #[test]
    fn only_the_application_own_instance_records_can_withhold_its_text() {
        let fixture = Fixture::new();
        fixture.install("production", b"PRIVATE_TOKEN=own-token-value\n");
        let id = fixture.operation('b', "pr-1", &["staging", "jobs", "failed"], "deploy", 20);
        let instances = fixture.root().join("instances");
        // Another application's unreadable record, a record of an
        // application whose name extends this one, and a file that names no
        // application are not this task's.
        store::atomic(&instances.join("otherapp--production.json"), b"{", 0o600).unwrap();
        let extended = fixture.install_for("mailroom--x", "production", b"X=extended-value\n");
        std::fs::remove_file(extended).unwrap();
        store::atomic(&instances.join("stray.json"), b"{", 0o600).unwrap();
        std::fs::create_dir(instances.join("directory")).unwrap();
        let value = prepare_state(&fixture, &id, json!({}), b"used own-token-value");
        assert_eq!(value["redaction"], "redacted", "{value}");
        assert_eq!(value["stderr_tail"], "used [redacted]");
        assert_eq!(value["redaction_sources"], json!(["installed_snapshots"]));
        // An unreadable record of the same application withholds the text.
        let own = instances.join("mailroom--pr-2.json");
        store::atomic(&own, b"{", 0o600).unwrap();
        let value = prepare_state(&fixture, &id, json!({}), b"used own-token-value");
        assert_eq!(value["stderr_tail"], Value::Null);
        assert_eq!(value["unavailable_reason"], "instance_record_unreadable");
        // As does one that names this application at another key.
        let mut moved = fixture
            .store
            .installed("mailroom", "production")
            .unwrap()
            .unwrap();
        moved.instance = "pr-3".into();
        store::atomic(&own, &serde_json::to_vec(&moved).unwrap(), 0o600).unwrap();
        let value = prepare_state(&fixture, &id, json!({}), b"text");
        assert_eq!(value["unavailable_reason"], "instance_record_unreadable");
    }

    #[test]
    fn keeping_a_report_returns_the_program_status() {
        let fixture = Fixture::new();
        let id = fixture.operation(
            'c',
            "production",
            &["staging", "jobs", "failed"],
            "backup",
            10,
        );
        let input = request("production", json!({}));
        let (receiver, mut writer) = channel().unwrap();
        writer
            .write_all(
                &report(ExitStatus::from_raw(3 << 8), None, Duration::from_secs(60)).unwrap(),
            )
            .unwrap();
        drop(writer);
        let status = keep(&fixture.store, &id, "backup", &input, receiver);
        assert_eq!(status, Some((Some(3), None)));
        assert_eq!(stored(&fixture, &id, "backup")["exit_code"], 3);
        let (receiver, writer) = channel().unwrap();
        drop(writer);
        assert_eq!(keep(&fixture.store, &id, "backup", &input, receiver), None);
    }

    #[test]
    fn keeping_a_report_is_best_effort() {
        let fixture = Fixture::new();
        let store = &fixture.store;
        let id = fixture.operation(
            'c',
            "production",
            &["staging", "jobs", "failed"],
            "backup",
            10,
        );
        let frame = report_without_tail();
        // The journal path is a file: the write fails and nothing changes.
        let blocked = "d".repeat(32);
        std::fs::write(store.root.join("journal").join(&blocked), b"").unwrap();
        let (receiver, mut writer) = channel().unwrap();
        writer.write_all(&frame).unwrap();
        drop(writer);
        keep(
            store,
            blocked.as_str(),
            "backup",
            &request("production", json!({})),
            receiver,
        );
        assert!(!store.root.join("journal").join(&blocked).is_dir());
        // A runner that sent nothing leaves no file.
        let (receiver, writer) = channel().unwrap();
        drop(writer);
        keep(
            store,
            &id,
            "backup",
            &request("production", json!({})),
            receiver,
        );
        assert!(!diagnostic_path(store, &id, "backup").unwrap().exists());
        let (receiver, mut writer) = channel().unwrap();
        writer.write_all(&frame).unwrap();
        drop(writer);
        keep(
            store,
            &id,
            "backup",
            &request("production", json!({})),
            receiver,
        );
        assert_eq!(stored(&fixture, &id, "backup")["redaction"], "not_captured");
    }

    fn run(root: &Path, mode: &str, flags: &[&str]) -> Value {
        let mut output = Vec::new();
        command(
            root,
            mode,
            &flags.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>(),
            &mut output,
        )
        .unwrap();
        assert!(output.ends_with(b"\n"));
        serde_json::from_slice(&output).unwrap()
    }

    #[test]
    fn operation_show_returns_text_only_when_asked_and_redacted() {
        let fixture = Fixture::new();
        fixture.install("production", b"PRIVATE_TOKEN=private-token-value\n");
        let id = fixture.operation(
            'a',
            "production",
            &["staging", "jobs", "failed"],
            "backup",
            10,
        );
        record(
            &fixture.store,
            &id,
            "backup",
            &request("production", json!({})),
            &failed(b"leaked private-token-value", 26, true),
        )
        .unwrap();
        let quiet = run(fixture.root(), "operation", &["show", &id]);
        assert_eq!(quiet["kind"], "komizo.operation-evidence");
        assert_eq!(quiet["operation"]["phase"], "failed");
        assert_eq!(quiet["admission"]["action"], "backup");
        assert_eq!(quiet["unresolved"], false);
        assert_eq!(quiet["errors"], json!({}));
        let diagnostic = &quiet["tasks"]["backup"]["diagnostic"];
        assert_eq!(diagnostic["stderr_tail"], Value::Null);
        assert_eq!(diagnostic["stderr_included"], false);
        assert_eq!(diagnostic["exit_code"], 3);
        assert_eq!(diagnostic["redaction"], "redacted");
        let text = "leaked [redacted]";
        assert_eq!(diagnostic["stored_tail_bytes"], text.len());
        assert_eq!(
            diagnostic["stored_tail_sha256"],
            document_digest(text.as_bytes())
        );
        assert!(!serde_json::to_string(&quiet).unwrap().contains("leaked"));
        let loud = run(fixture.root(), "operation", &["show", &id, "--stderr"]);
        assert_eq!(loud["tasks"]["backup"]["diagnostic"]["stderr_tail"], text);
        assert_eq!(
            loud["tasks"]["backup"]["diagnostic"]["stderr_included"],
            true
        );

        // Text in any other state is never returned, even if present.
        fixture.write(
            &id,
            "backup-diagnostic.json",
            &json!({"kind":"komizo.task-diagnostic","version":1,"redaction":"unavailable","stderr_tail":"raw secret"}),
        );
        let loud = run(fixture.root(), "operation", &["show", &id, "--stderr"]);
        assert_eq!(
            loud["tasks"]["backup"]["diagnostic"]["stderr_tail"],
            Value::Null
        );
        assert!(!serde_json::to_string(&loud).unwrap().contains("raw secret"));
        assert_eq!(
            loud["tasks"]["backup"]["diagnostic"]["unavailable_reason"],
            Value::Null
        );
        // A withheld text shows its closed reason; any other value is invalid.
        fixture.write(
            &id,
            "backup-diagnostic.json",
            &json!({"kind":"komizo.task-diagnostic","version":1,"redaction":"unavailable","stderr_tail":null,"unavailable_reason":"too_many_values"}),
        );
        let shown = run(fixture.root(), "operation", &["show", &id]);
        assert_eq!(
            shown["tasks"]["backup"]["diagnostic"]["unavailable_reason"],
            "too_many_values"
        );
        fixture.write(
            &id,
            "backup-diagnostic.json",
            &json!({"kind":"komizo.task-diagnostic","version":1,"redaction":"unavailable","stderr_tail":null,"unavailable_reason":"/a/path"}),
        );
        let shown = run(fixture.root(), "operation", &["show", &id]);
        assert_eq!(shown["tasks"]["backup"]["diagnostic"], Value::Null);
        assert_eq!(shown["errors"]["tasks.backup.diagnostic"], "invalid");
        assert!(!serde_json::to_string(&shown).unwrap().contains("/a/path"));
        fixture.write(
            &id,
            "backup-diagnostic.json",
            &json!({"kind":"komizo.task-diagnostic","version":1,"redaction":"unavailable","stderr_tail":"raw secret"}),
        );
        let listed = run(fixture.root(), "operations", &[]);
        assert!(
            !serde_json::to_string(&listed)
                .unwrap()
                .contains("raw secret")
        );
        assert_eq!(
            listed["operations"][0]["task_diagnostics"],
            json!(["backup"])
        );
    }

    #[test]
    fn operation_views_are_selective_and_ordered() {
        let fixture = Fixture::new();
        let ready = fixture.operation('a', "production", &["ready"], "deploy", 30);
        let failed = fixture.operation('b', "pr-1", &["staging", "failed"], "deploy", 20);
        let blocked = fixture.operation(
            'c',
            "production",
            &["staging", "jobs", "needs_reconciliation"],
            "backup",
            10,
        );
        let running = fixture.operation('d', "production", &["staging"], "deploy", 40);
        fixture.write(
            failed.as_str(),
            "failure.json",
            &json!({"kind":"komizo.failure","code":"staging_failed"}),
        );
        fixture.write(
            ready.as_str(),
            "retention-after-deploy.json",
            &json!({"kind":"komizo.retention","outcome":"collected"}),
        );
        let ids = |value: &Value| {
            value["operations"]
                .as_array()
                .unwrap()
                .iter()
                .map(|row| row["operation_id"].as_str().unwrap().to_owned())
                .collect::<Vec<_>>()
        };
        let all = run(fixture.root(), "operations", &[]);
        assert_eq!(all["kind"], "komizo.operations");
        assert_eq!(all["selection"], "all");
        assert_eq!(
            (all["matched"].as_u64(), all["truncated"].as_bool()),
            (Some(4), Some(false))
        );
        assert_eq!(
            ids(&all),
            [
                running.as_str(),
                ready.as_str(),
                failed.as_str(),
                blocked.as_str()
            ]
        );
        let row = &all["operations"][2];
        assert_eq!(row["failure_code"], "staging_failed");
        assert_eq!(row["action"], "deploy");
        assert_eq!(row["admitted_at"], 20);
        assert_eq!(row["errors"], json!({}));
        assert_eq!(
            ids(&run(fixture.root(), "operations", &["--failed"])),
            [failed.as_str(), blocked.as_str()]
        );
        assert_eq!(
            ids(&run(fixture.root(), "operations", &["--unresolved"])),
            [running.as_str(), blocked.as_str()]
        );
        assert!(
            ids(&run(
                fixture.root(),
                "operations",
                &["--application", "pgbox"]
            ))
            .is_empty()
        );
        store::atomic(
            &fixture
                .root()
                .join("reconciliations")
                .join(format!("{blocked}.json")),
            format!(r#"{{"resolved_by":"{ready}","outcome":"recovered"}}"#).as_bytes(),
            0o600,
        )
        .unwrap();
        assert_eq!(
            ids(&run(fixture.root(), "operations", &["--unresolved"])),
            [running.as_str()]
        );
        let shown = run(fixture.root(), "operation", &["show", ready.as_str()]);
        assert_eq!(shown["retention"]["after-deploy"]["outcome"], "collected");
        assert_eq!(shown["tasks"], json!({}));
        assert_eq!(
            run(fixture.root(), "operation", &["show", blocked.as_str()])["reconciliation"]["outcome"],
            "recovered"
        );
        for (mode, flags) in [
            ("operation", vec!["show", "bad"]),
            ("operation", vec!["show"]),
            ("operation", vec!["show", ready.as_str(), "--text"]),
            ("operations", vec!["--failed", "--unresolved"]),
            ("operations", vec!["--application", "../x"]),
        ] {
            let flags = flags.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
            assert!(command(fixture.root(), mode, &flags, &mut Vec::new()).is_err());
        }
        let missing = "e".repeat(32);
        let error = command(
            fixture.root(),
            "operation",
            &["show".into(), missing],
            &mut Vec::new(),
        );
        assert_eq!(error.unwrap_err().to_string(), "unknown operation");
    }

    #[test]
    fn one_bad_file_degrades_only_its_own_item() {
        let fixture = Fixture::new();
        let mut ids = Vec::new();
        for tag in "0123456789abcdef".chars() {
            ids.push(fixture.operation(tag, "production", &["staging", "failed"], "deploy", 100));
        }
        let journal = fixture.root().join("journal");
        // An oversized admission.
        store::atomic(
            &journal.join(&ids[1]).join("admission.json"),
            &vec![b' '; 20000],
            0o600,
        )
        .unwrap();
        // A record awaiting reconciliation whose resolver is malformed.
        let mut operation = fixture.store.operation(&ids[3]).unwrap();
        operation.phase = "needs_reconciliation".into();
        operation.reconciliation_required = true;
        fixture.store.save_operation(&operation).unwrap();
        store::atomic(
            &fixture
                .root()
                .join("reconciliations")
                .join(format!("{}.json", ids[3])),
            br#"{"resolved_by":"not-an-operation"}"#,
            0o600,
        )
        .unwrap();
        // A malformed operation record.
        std::fs::write(
            fixture
                .root()
                .join("operations")
                .join(format!("{}.json", ids[4])),
            b"{",
        )
        .unwrap();
        // A symlinked diagnostic, an invalid failure and a symlinked retention record.
        std::os::unix::fs::symlink(
            "/etc/hostname",
            journal.join(&ids[5]).join("backup-diagnostic.json"),
        )
        .unwrap();
        std::fs::write(journal.join(&ids[5]).join("failure.json"), b"not json").unwrap();
        std::os::unix::fs::symlink(
            "/etc/hostname",
            journal.join(&ids[5]).join("retention-staging.json"),
        )
        .unwrap();
        // Stray ledger members are not records.
        std::fs::write(fixture.root().join("operations").join("notes.txt"), b"x").unwrap();

        let listed = run(fixture.root(), "operations", &[]);
        assert_eq!(listed["matched"], ids.len());
        assert_eq!(listed["errors"], json!({}));
        let row = |id: &str| {
            listed["operations"]
                .as_array()
                .unwrap()
                .iter()
                .find(|row| row["operation_id"] == id)
                .unwrap()
                .clone()
        };
        assert_eq!(row(&ids[0])["errors"], json!({}));
        assert_eq!(row(&ids[0])["phase"], "failed");
        assert_eq!(row(&ids[1])["errors"], json!({"admission":"oversized"}));
        assert_eq!(row(&ids[1])["phase"], "failed");
        assert_eq!(row(&ids[3])["errors"], json!({"reconciliation":"invalid"}));
        assert_eq!(row(&ids[3])["unresolved"], Value::Null);
        assert_eq!(row(&ids[4])["errors"], json!({"operation":"invalid"}));
        assert_eq!(row(&ids[4])["phase"], Value::Null);
        assert_eq!(row(&ids[5])["errors"], json!({"failure":"invalid"}));
        assert_eq!(row(&ids[5])["task_diagnostics"], json!(["backup"]));
        // Unjudgeable rows stay visible under the narrowing selections.
        let unresolved = run(fixture.root(), "operations", &["--unresolved"]);
        let listed_ids = unresolved["operations"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["operation_id"].as_str().unwrap().to_owned())
            .collect::<BTreeSet<_>>();
        assert!(listed_ids.contains(&ids[3]) && listed_ids.contains(&ids[4]));
        assert!(!listed_ids.contains(&ids[0]));

        let shown = run(fixture.root(), "operation", &["show", &ids[5], "--stderr"]);
        assert_eq!(
            shown["errors"],
            json!({"failure":"invalid","retention.staging":"unsafe","tasks.backup.diagnostic":"unsafe"})
        );
        assert_eq!(shown["operation"]["phase"], "failed");
        assert_eq!(shown["tasks"]["backup"]["diagnostic"], Value::Null);
        assert_eq!(
            run(fixture.root(), "operation", &["show", &ids[4]])["errors"],
            json!({"operation":"invalid"})
        );
        assert_eq!(
            run(fixture.root(), "operation", &["show", &ids[1]])["errors"],
            json!({"admission":"oversized"})
        );
        // Journals may vanish between listing and reading.
        std::fs::remove_dir_all(journal.join(&ids[0])).unwrap();
        let shown = run(fixture.root(), "operation", &["show", &ids[0]]);
        assert_eq!(
            (shown["admission"].is_null(), shown["errors"].clone()),
            (true, json!({}))
        );
    }

    #[test]
    fn selection_flags_are_closed() {
        let args = |values: &[&str]| values.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        assert_eq!(selection(&args(&[])).unwrap(), (None, Selection::All));
        assert_eq!(
            selection(&args(&["--failed", "--application", "mailroom"])).unwrap(),
            (Some("mailroom"), Selection::Failed)
        );
        assert_eq!(
            selection(&args(&["--unresolved"])).unwrap(),
            (None, Selection::Unresolved)
        );
        for bad in [
            vec!["--failed", "--unresolved"],
            vec!["--application"],
            vec!["--application", "../x"],
            vec!["--application", "a", "--application", "b"],
            vec!["--all"],
        ] {
            assert!(selection(&args(&bad)).is_err());
        }
        let id = "a".repeat(32);
        assert_eq!(
            show_arguments(&args(&["show", &id])).unwrap(),
            (id.as_str(), false)
        );
        assert_eq!(
            show_arguments(&args(&["show", &id, "--stderr"])).unwrap(),
            (id.as_str(), true)
        );
        assert!(show_arguments(&args(&["show", &id, "--stderr", "--stderr"])).is_err());
    }
}
