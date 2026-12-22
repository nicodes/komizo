//! Host-only evidence of protected task failures and read-only operation views.
//!
//! A task diagnostic keeps a bounded tail of the program's standard error so
//! an owner can explain a failure. It is written root-only into the operation
//! journal, redacted against installed secret values on a best-effort basis,
//! and never placed in a receipt or any other caller-facing output.
use super::{
    controller, observation,
    store::{self, Store},
    validation::*,
};
use anyhow::{Result, anyhow, ensure};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    io::Read,
    os::unix::process::ExitStatusExt,
    path::Path,
    process::{Child, Command, ExitStatus, Stdio},
    sync::{Arc, Condvar, Mutex, PoisonError},
    time::{Duration, Instant},
};

/// Bytes of standard error retained from the end of the stream.
pub(crate) const TAIL_BYTES: usize = 16 << 10;
/// Longest wait for end of file once the program has exited. Descendants
/// may still hold the pipe; the task's absolute deadline still applies.
pub(crate) const EOF_WAIT: Duration = Duration::from_secs(2);
const READ_BYTES: usize = 8 << 10;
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

fn decode(bytes: &[u8], truncated: bool) -> String {
    let first = if truncated {
        bytes
            .iter()
            .position(|b| b & 0xc0 != 0x80)
            .unwrap_or(bytes.len())
    } else {
        0
    };
    String::from_utf8_lossy(&bytes[first..]).into_owned()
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

/// The tail text and how it was redacted. When installed secret values
/// cannot be read and verified, the text is withheld entirely.
fn redacted(
    store: &Store,
    application: &str,
    instance: &str,
    capture: &Capture,
) -> (Option<String>, &'static str) {
    let text = decode(&capture.tail, capture.truncated());
    match store.installed(application, instance) {
        Ok(None) => (Some(keep_end(text)), "not_installed"),
        Ok(Some(installed)) => match store
            .release(&installed.release_digest)
            .and_then(|document| {
                observation::redact_capture(&installed, &document, &text, capture.truncated())
            }) {
            Ok(text) => (Some(keep_end(text)), "installed_secrets"),
            Err(_) => (None, "unavailable"),
        },
        Err(_) => (None, "unavailable"),
    }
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

/// Write `journal/<operation>/<task>-diagnostic.json`, root-only.
pub(crate) fn record(
    store: &Store,
    application: &str,
    instance: &str,
    operation_id: &str,
    task: &str,
    status: ExitStatus,
    capture: Option<&Capture>,
) -> Result<()> {
    let path = diagnostic_path(store, operation_id, task)?;
    let (tail, redaction) = match capture {
        Some(capture) => redacted(store, application, instance, capture),
        None => (None, "not_captured"),
    };
    let body = json!({
        "kind":"komizo.task-diagnostic","version":1,"operation_id":operation_id,"task":task,
        "exit_code":status.code(),"signal":status.signal(),
        "stderr_tail":tail,"redaction":redaction,
        "bytes_seen":capture.map_or(0, |c| c.bytes_seen),
        "truncated":capture.is_some_and(Capture::truncated),
        "eof":capture.is_some_and(|c| c.eof),
        "observed_at":controller::now()?,
    });
    store::atomic(&path, &serde_json::to_vec(&body)?, 0o600)
}

fn missing(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound)
    })
}

/// A journal document, or `None` when it is absent or vanished meanwhile.
fn optional(path: &Path, maximum: usize) -> Result<Option<Value>> {
    match store::read_protected(path, maximum) {
        Ok(body) => Ok(Some(bounded_value(&body, maximum)?)),
        Err(error) if missing(&error) => Ok(None),
        Err(error) => Err(error),
    }
}

fn reconciled(store: &Store, operation: &store::Operation) -> Result<bool> {
    match store.reconciled(&operation.operation_id, operation) {
        Ok(value) => Ok(value),
        Err(error) if missing(&error) => Ok(false),
        Err(error) => Err(error),
    }
}

fn unresolved(store: &Store, operation: &store::Operation) -> Result<bool> {
    Ok((operation.reconciliation_required || !operation.terminal())
        && !reconciled(store, operation)?)
}

fn owner_store() -> Result<Store> {
    ensure!(
        unsafe { libc::geteuid() } == 0,
        "operation evidence requires the owner identity"
    );
    Store::new(Path::new(observation::STATE).into())
}

/// `komizo-box operation show ID`
pub fn show(operation_id: &str) -> Result<Value> {
    show_in(&owner_store()?, operation_id)
}

pub(crate) fn show_in(store: &Store, operation_id: &str) -> Result<Value> {
    ensure!(hex(operation_id, 32), "invalid operation identity");
    let operation = match store.operation(operation_id) {
        Ok(operation) => operation,
        Err(error) if missing(&error) => return Err(anyhow!("unknown operation")),
        Err(error) => return Err(error),
    };
    let journal = store.root.join("journal").join(operation_id);
    let mut tasks = BTreeMap::new();
    for task in TASKS {
        let started = journal.join(format!("{task}-started.json")).try_exists()?;
        let completed = optional(&journal.join(format!("{task}-completed.json")), 16384)?;
        let reconciled = optional(&journal.join(format!("{task}-reconciled.json")), 16384)?;
        let diagnostic = optional(&diagnostic_path(store, operation_id, task)?, 1 << 20)?;
        let intended = journal.join(format!("{task}-task.json")).try_exists()?;
        if intended
            || started
            || completed.is_some()
            || reconciled.is_some()
            || diagnostic.is_some()
        {
            tasks.insert(
                task,
                json!({"started":started,"completed":completed,"reconciled":reconciled,"diagnostic":diagnostic}),
            );
        }
    }
    let mut retention = BTreeMap::new();
    match std::fs::read_dir(&journal) {
        Ok(entries) => {
            for entry in entries {
                let entry = entry?;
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
                // Stages are a short fixed set; never let a stray file
                // make the whole view unreadable or unbounded.
                if retention.len() >= 16 {
                    break;
                }
                if let Some(value) = optional(&entry.path(), 1 << 20)? {
                    retention.insert(stage, value);
                }
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let reconciliation = optional(
        &store
            .root
            .join("reconciliations")
            .join(format!("{operation_id}.json")),
        4096,
    )?;
    Ok(json!({
        "kind":"komizo.operation-evidence","version":1,"observed_at":controller::now()?,
        "unresolved":unresolved(store, &operation)?,
        "operation":operation,
        "admission":optional(&journal.join("admission.json"), 16384)?,
        "failure":optional(&journal.join("failure.json"), 16384)?,
        "tasks":tasks,"retention":retention,"reconciliation":reconciliation,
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

/// `komizo-box operations [--application A] [--unresolved|--failed]`
pub fn list(application: Option<&str>, selection: Selection) -> Result<Value> {
    list_in(&owner_store()?, application, selection)
}

pub(crate) fn list_in(
    store: &Store,
    application: Option<&str>,
    selection: Selection,
) -> Result<Value> {
    ensure!(
        application.is_none_or(name),
        "invalid operation application scope"
    );
    let mut rows = Vec::new();
    for id in store.operation_ids()? {
        let operation = match store.operation(&id) {
            Ok(operation) => operation,
            Err(error) if missing(&error) => continue,
            Err(error) => return Err(error),
        };
        if application.is_some_and(|a| a != operation.application) {
            continue;
        }
        let unresolved = unresolved(store, &operation)?;
        let failed = operation.terminal() && !operation.ok;
        if (selection == Selection::Unresolved && !unresolved)
            || (selection == Selection::Failed && !failed)
        {
            continue;
        }
        let journal = store.root.join("journal").join(&id);
        let admission = optional(&journal.join("admission.json"), 16384)?.unwrap_or(Value::Null);
        let failure = optional(&journal.join("failure.json"), 16384)?.unwrap_or(Value::Null);
        let mut diagnostics = Vec::new();
        for task in TASKS {
            if diagnostic_path(store, &id, task)?.try_exists()? {
                diagnostics.push(task);
            }
        }
        rows.push(json!({
            "operation_id":id,"application":operation.application,"instance":operation.instance,
            "action":admission["action"],"admitted_at":admission["evidence"]["admitted_at"],
            "phase":operation.phase,"ok":operation.ok,
            "reconciliation_required":operation.reconciliation_required,"unresolved":unresolved,
            "release_digest":operation.release_digest,"failure_code":failure["code"],
            "task_diagnostics":diagnostics,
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
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::deployment::store::{Installed, Operation};
    use std::os::unix::fs::MetadataExt;

    fn shell(script: &str) -> Command {
        let mut command = Command::new("/bin/sh");
        command.args(["-c", script]);
        command
    }

    #[test]
    fn a_noisy_program_is_drained_while_only_the_bounded_tail_is_kept() {
        let started = Instant::now();
        let (mut child, tail) = spawn(&mut shell(
            "head -c 8000000 /dev/zero >&2; printf end >&2; exit 3",
        ))
        .unwrap();
        let status = child.wait().unwrap();
        let capture = tail.unwrap().sample(EOF_WAIT);
        assert_eq!(status.code(), Some(3));
        assert!(capture.eof);
        assert_eq!(capture.bytes_seen, 8_000_003);
        assert_eq!(capture.tail.len(), TAIL_BYTES);
        assert!(capture.truncated());
        assert!(capture.tail.ends_with(b"end"));
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    #[test]
    fn a_descendant_holding_the_pipe_cannot_hold_the_sample() {
        let (mut child, tail) =
            spawn(&mut shell("sleep 20 & echo \"pid $!\" >&2; exit 1")).unwrap();
        assert_eq!(child.wait().unwrap().code(), Some(1));
        let tail = tail.unwrap();
        let started = Instant::now();
        let capture = tail.sample(Duration::from_millis(200));
        assert!(started.elapsed() < Duration::from_secs(2));
        assert!(!capture.eof);
        assert!(!capture.truncated());
        let text = String::from_utf8(capture.tail).unwrap();
        let pid: i32 = text.trim().strip_prefix("pid ").unwrap().parse().unwrap();
        unsafe {
            libc::kill(pid, libc::SIGKILL);
        }
        assert!(tail.sample(Duration::from_secs(5)).eof);
    }

    #[test]
    fn a_quiet_program_reaches_end_of_file_with_an_empty_tail() {
        let (mut child, tail) = spawn(&mut shell("exit 0")).unwrap();
        assert!(child.wait().unwrap().success());
        let capture = tail.unwrap().sample(EOF_WAIT);
        assert!(capture.eof && capture.tail.is_empty() && capture.bytes_seen == 0);
    }

    #[test]
    fn decoding_skips_a_split_character_only_at_a_truncated_front() {
        let bytes = "é tail".as_bytes();
        assert_eq!(decode(&bytes[1..], true), " tail");
        assert_eq!(decode(bytes, false), "é tail");
        assert_eq!(
            keep_end("x".repeat(STORED_TAIL_BYTES + 5)).len(),
            STORED_TAIL_BYTES
        );
    }

    struct Fixture {
        _directory: tempfile::TempDir,
        store: Store,
    }
    impl Fixture {
        fn new() -> Self {
            let directory =
                tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
            let store = Store::new(directory.path().join("state")).unwrap();
            Self {
                _directory: directory,
                store,
            }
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
            store::atomic(
                &self.store.root.join("journal").join(&operation_id).join("admission.json"),
                &serde_json::to_vec(&json!({"kind":"komizo.admission","action":action,"evidence":{"admitted_at":at}}))
                    .unwrap(),
                0o600,
            )
            .unwrap();
            operation_id
        }
    }

    fn exit(code: i32) -> ExitStatus {
        ExitStatus::from_raw(code << 8)
    }

    #[test]
    fn a_diagnostic_is_root_only_and_redacts_installed_secret_values() {
        let fixture = Fixture::new();
        let store = &fixture.store;
        let document = read_release(include_bytes!(
            "../../tests/fixtures/deployment/release.json"
        ))
        .unwrap();
        store.save_release(&document).unwrap();
        let secret = fixture._directory.path().join("runtime.env");
        let body = b"PRIVATE_TOKEN=private-token-value\n";
        store::atomic(&secret, body, 0o600).unwrap();
        let mut installed = Installed {
            kind: "komizo.installed".into(),
            version: 1,
            application: "mailroom".into(),
            instance: "production".into(),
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
                path: secret.to_str().unwrap().into(),
                sha256: document_digest(body),
            },
        );
        store.save_installed(&installed).unwrap();
        let id = fixture.operation(
            'a',
            "production",
            &["staging", "jobs", "failed"],
            "backup",
            10,
        );

        let capture = Capture {
            tail: b"value leaked private-token-value\nfailed\n".to_vec(),
            bytes_seen: 100,
            eof: true,
        };
        record(
            store,
            "mailroom",
            "production",
            &id,
            "backup",
            exit(3),
            Some(&capture),
        )
        .unwrap();
        let path = diagnostic_path(store, &id, "backup").unwrap();
        let metadata = std::fs::metadata(&path).unwrap();
        assert_eq!(metadata.mode() & 0o777, 0o600);
        assert_eq!(metadata.uid(), unsafe { libc::geteuid() });
        let value: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        // A truncated front may begin inside a secret; its suffix is redacted.
        assert_eq!(
            value["stderr_tail"],
            "[redacted] leaked [redacted]\nfailed\n"
        );
        assert_eq!(value["redaction"], "installed_secrets");
        assert_eq!(value["exit_code"], 3);
        assert_eq!(value["signal"], Value::Null);
        assert_eq!(value["bytes_seen"], 100);
        assert_eq!(value["truncated"], true);
        assert_eq!(value["eof"], true);
        assert_eq!(value["kind"], "komizo.task-diagnostic");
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
                "signal",
                "stderr_tail",
                "task",
                "truncated",
                "version"
            ]
        );

        // A secret that can no longer be verified withholds the whole tail.
        store::atomic(&secret, b"PRIVATE_TOKEN=rotated\n", 0o600).unwrap();
        record(
            store,
            "mailroom",
            "production",
            &id,
            "backup",
            ExitStatus::from_raw(9),
            Some(&capture),
        )
        .unwrap();
        let value: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(value["stderr_tail"], Value::Null);
        assert_eq!(value["redaction"], "unavailable");
        assert_eq!(value["exit_code"], Value::Null);
        assert_eq!(value["signal"], 9);

        // Without an installed instance there is nothing to redact against.
        let preview = fixture.operation('b', "pr-1", &["staging", "jobs", "failed"], "deploy", 20);
        let quiet = Capture {
            tail: b"plain".to_vec(),
            bytes_seen: 5,
            eof: false,
        };
        record(
            store,
            "mailroom",
            "pr-1",
            &preview,
            "prepare",
            exit(1),
            Some(&quiet),
        )
        .unwrap();
        let value: Value = serde_json::from_slice(
            &std::fs::read(diagnostic_path(store, &preview, "prepare").unwrap()).unwrap(),
        )
        .unwrap();
        assert_eq!(value["stderr_tail"], "plain");
        assert_eq!(value["redaction"], "not_installed");
        assert_eq!(value["truncated"], false);
        assert_eq!(value["eof"], false);

        let shown = show_in(store, &id).unwrap();
        assert_eq!(shown["kind"], "komizo.operation-evidence");
        assert_eq!(shown["operation"]["phase"], "failed");
        assert_eq!(shown["admission"]["action"], "backup");
        assert_eq!(shown["failure"], Value::Null);
        assert_eq!(shown["tasks"]["backup"]["diagnostic"]["signal"], 9);
        assert_eq!(shown["tasks"]["backup"]["started"], false);
        assert!(shown["tasks"].get("prepare").is_none());
        assert_eq!(shown["unresolved"], false);
    }

    #[test]
    fn operation_views_are_read_only_selective_and_tolerate_vanished_files() {
        let fixture = Fixture::new();
        let store = &fixture.store;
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
        let journal = store.root.join("journal");
        store::atomic(
            &journal.join(&failed).join("failure.json"),
            br#"{"kind":"komizo.failure","code":"staging_failed"}"#,
            0o600,
        )
        .unwrap();
        store::atomic(
            &journal.join(&blocked).join("backup-diagnostic.json"),
            br#"{"kind":"komizo.task-diagnostic"}"#,
            0o600,
        )
        .unwrap();
        store::atomic(
            &journal.join(&ready).join("retention-after-deploy.json"),
            br#"{"kind":"komizo.retention","outcome":"collected"}"#,
            0o600,
        )
        .unwrap();
        let ids = |value: &Value| {
            value["operations"]
                .as_array()
                .unwrap()
                .iter()
                .map(|row| row["operation_id"].as_str().unwrap().to_owned())
                .collect::<Vec<_>>()
        };
        let all = list_in(store, None, Selection::All).unwrap();
        assert_eq!(all["kind"], "komizo.operations");
        assert_eq!(all["selection"], "all");
        assert_eq!(all["matched"], 4);
        assert_eq!(all["truncated"], false);
        assert_eq!(
            ids(&all),
            [
                running.clone(),
                ready.clone(),
                failed.clone(),
                blocked.clone()
            ]
        );
        let row = &all["operations"][2];
        assert_eq!(row["failure_code"], "staging_failed");
        assert_eq!(row["action"], "deploy");
        assert_eq!(row["admitted_at"], 20);
        assert_eq!(all["operations"][3]["task_diagnostics"], json!(["backup"]));
        assert_eq!(
            ids(&list_in(store, None, Selection::Failed).unwrap()),
            [failed.clone(), blocked.clone()]
        );
        assert_eq!(
            ids(&list_in(store, None, Selection::Unresolved).unwrap()),
            [running.clone(), blocked.clone()]
        );
        assert!(ids(&list_in(store, Some("pgbox"), Selection::All).unwrap()).is_empty());
        assert!(list_in(store, Some("../x"), Selection::All).is_err());

        // An owner reconciliation resolves the blocked operation.
        store::atomic(
            &store
                .root
                .join("reconciliations")
                .join(format!("{blocked}.json")),
            format!(r#"{{"resolved_by":"{ready}","outcome":"recovered"}}"#).as_bytes(),
            0o600,
        )
        .unwrap();
        assert_eq!(
            ids(&list_in(store, None, Selection::Unresolved).unwrap()),
            [running.as_str()]
        );

        let shown = show_in(store, &ready).unwrap();
        assert_eq!(shown["retention"]["after-deploy"]["outcome"], "collected");
        assert_eq!(shown["tasks"], json!({}));
        assert_eq!(
            show_in(store, &blocked).unwrap()["reconciliation"]["outcome"],
            "recovered"
        );

        // Journals and records may vanish between listing and reading.
        std::fs::remove_dir_all(journal.join(&failed)).unwrap();
        let after = list_in(store, None, Selection::All).unwrap();
        assert_eq!(after["matched"], 4);
        assert_eq!(
            after["operations"].as_array().unwrap().last().unwrap()["operation_id"],
            failed
        );
        assert!(show_in(store, &failed).unwrap()["admission"].is_null());
        std::fs::remove_file(
            store
                .root
                .join("operations")
                .join(format!("{running}.json")),
        )
        .unwrap();
        assert_eq!(list_in(store, None, Selection::All).unwrap()["matched"], 3);
        assert_eq!(
            show_in(store, &running).unwrap_err().to_string(),
            "unknown operation"
        );
        assert!(show_in(store, "bad").is_err());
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
    }
}
