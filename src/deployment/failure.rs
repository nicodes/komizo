//! Typed failure reasons a caller may see. A reason carries only author-written
//! codes, numbers and names checked by `name()` or `hex()`; never error text,
//! paths, native output or values derived from secrets.
use super::{
    controller,
    store::{atomic, protected_directory, read_protected},
    validation::{hex, name},
};
use anyhow::Result;
use serde_json::{Map, Value, json};
use std::{
    io::Write,
    path::{Path, PathBuf},
    sync::Mutex,
};

/// One diagnostic line, excluding its newline.
pub const MAX_DIAGNOSTIC_BYTES: usize = 4096;
/// Admission refusals the host keeps, oldest replaced first.
pub const REFUSAL_RING: u64 = 64;
/// One refusal journal entry.
pub const MAX_REFUSAL_BYTES: usize = 4096;
const REFUSAL_CONTEXT_BYTES: usize = 1536;

/// A short identifier that passed `name()` or is a 32-digit operation identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Name(String);
impl Name {
    pub fn new(value: &str) -> Option<Self> {
        name(value).then(|| Self(value.into()))
    }
    pub fn operation(value: &str) -> Option<Self> {
        hex(value, 32).then(|| Self(value.into()))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pool {
    Production,
    Previews,
    Startup,
    Host,
    Instances,
}
impl Pool {
    fn key(self) -> &'static str {
        match self {
            Self::Production => "production",
            Self::Previews => "previews",
            Self::Startup => "startup",
            Self::Host => "host",
            Self::Instances => "instances",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reason {
    DiskReserve {
        required_bytes: u64,
        available_bytes: u64,
        artifact: Option<Name>,
    },
    /// `own` is the candidate's own requirement in the pool; `required` is
    /// the pool's total with the candidate and `available` the pool's bound.
    /// Bytes, except for `Pool::Instances`, which counts instances.
    Capacity {
        pool: Pool,
        own: u64,
        required: u64,
        available: u64,
    },
    PreviewCapacity,
    ArtifactTooLarge,
    RegistryUnavailable,
    DeadlineExceeded,
    Startup {
        service: Option<Name>,
        stage: &'static str,
        category: &'static str,
    },
    TaskFailed {
        task: Option<Name>,
        exit_code: Option<i32>,
        signal: Option<i32>,
    },
    InstanceNeedsReconciliation {
        operation_id: Option<Name>,
    },
    /// This job of the release already ended without success. It needs another
    /// image, command or setting before the release can be deployed.
    JobMustChange {
        job: Option<Name>,
    },
    /// A start runs no job, and this job of the release did not complete.
    JobNotCompleted {
        job: Option<Name>,
    },
    /// The instance is held, and this deployment may not repair it.
    RepairRefused {
        operation_id: Option<Name>,
        /// The fact that did not hold, or the step that failed.
        refusal: &'static str,
        /// The fact could not be observed.
        unproven: bool,
    },
    ActiveOperation,
    TargetChanged,
    SecretMissing {
        alias: Option<Name>,
    },
    /// The operation with this id may have been admitted or may be in
    /// admission; inspect it before retrying.
    AcknowledgmentUncertain,
    Unclassified,
}

impl Reason {
    pub fn code(&self) -> &'static str {
        match self {
            Self::DiskReserve { .. } => "disk_reserve",
            Self::Capacity { .. } => "capacity",
            Self::PreviewCapacity => "preview_capacity",
            Self::ArtifactTooLarge => "artifact_too_large",
            Self::RegistryUnavailable => "registry_unavailable",
            Self::DeadlineExceeded => "deadline_exceeded",
            Self::Startup { .. } => "startup",
            Self::TaskFailed { .. } => "task_failed",
            Self::InstanceNeedsReconciliation { .. } => "instance_needs_reconciliation",
            Self::JobMustChange { .. } => "job_must_change",
            Self::JobNotCompleted { .. } => "job_not_completed",
            Self::RepairRefused { .. } => "repair_refused",
            Self::ActiveOperation => "active_operation",
            Self::TargetChanged => "target_changed",
            Self::SecretMissing { .. } => "secret_missing",
            Self::AcknowledgmentUncertain => "acknowledgment_uncertain",
            Self::Unclassified => "unclassified",
        }
    }

    pub fn facts(&self) -> Map<String, Value> {
        let mut facts = Map::new();
        let mut put = |key: &str, value: Value| {
            facts.insert(key.into(), value);
        };
        let named = |value: &Option<Name>| value.as_ref().map(|n| json!(n.as_str()));
        match self {
            Self::DiskReserve {
                required_bytes,
                available_bytes,
                artifact,
            } => {
                put("required_bytes", json!(required_bytes));
                put("available_bytes", json!(available_bytes));
                if let Some(artifact) = named(artifact) {
                    put("artifact", artifact);
                }
            }
            Self::Capacity {
                pool,
                own,
                required,
                available,
            } => {
                put("pool", json!(pool.key()));
                if *pool == Pool::Instances {
                    put("instances", json!(required));
                    put("max_instances", json!(available));
                } else {
                    put("required_bytes", json!(own));
                    put("pool_required_bytes", json!(required));
                    put("pool_available_bytes", json!(available));
                }
            }
            Self::Startup {
                service,
                stage,
                category,
            } => {
                if let Some(service) = named(service) {
                    put("service", service);
                }
                put("stage", json!(stage));
                put("category", json!(category));
            }
            Self::TaskFailed {
                task,
                exit_code,
                signal,
            } => {
                if let Some(task) = named(task) {
                    put("task", task);
                }
                if let Some(code) = exit_code.filter(|n| *n >= 0) {
                    put("exit_code", json!(code));
                }
                if let Some(signal) = signal.filter(|n| *n >= 0) {
                    put("signal", json!(signal));
                }
            }
            Self::InstanceNeedsReconciliation { operation_id } => {
                if let Some(id) = named(operation_id) {
                    put("operation_id", id);
                }
            }
            Self::JobMustChange { job } | Self::JobNotCompleted { job } => {
                if let Some(job) = named(job) {
                    put("job", job);
                }
            }
            Self::RepairRefused {
                operation_id,
                refusal,
                unproven,
            } => {
                if let Some(id) = named(operation_id) {
                    put("operation_id", id);
                }
                put("refusal", json!(refusal));
                if *unproven {
                    put("proof", json!("unavailable"));
                }
            }
            Self::SecretMissing { alias } => {
                if let Some(alias) = named(alias) {
                    put("alias", alias);
                }
            }
            Self::PreviewCapacity
            | Self::ArtifactTooLarge
            | Self::RegistryUnavailable
            | Self::DeadlineExceeded
            | Self::ActiveOperation
            | Self::TargetChanged
            | Self::AcknowledgmentUncertain
            | Self::Unclassified => {}
        }
        facts
    }

    /// The facts a caller may see. The line can reach public workflow logs,
    /// so it carries nothing about the host or other applications: no free
    /// space, pool totals or pool bounds. The owner-only records keep those.
    pub fn public_facts(&self) -> Map<String, Value> {
        let allowed: &[&str] = match self {
            Self::DiskReserve { .. } => &["required_bytes", "artifact"],
            Self::Capacity { .. } => &["pool", "required_bytes"],
            _ => return self.facts(),
        };
        let mut facts = self.facts();
        facts.retain(|key, _| allowed.contains(&key.as_str()));
        facts
    }

    pub fn task_failed(task: &str, exit_code: Option<i32>, signal: Option<i32>) -> Self {
        Self::TaskFailed {
            task: Name::new(task),
            exit_code,
            signal,
        }
    }
}

/// An error with a typed reason. Its text is the fixed message the code
/// already used, so journals and existing matches read as before.
#[derive(Debug)]
pub struct Failure {
    pub reason: Reason,
    message: &'static str,
}
impl Failure {
    pub fn new(reason: Reason, message: &'static str) -> Self {
        Self { reason, message }
    }
}
impl std::fmt::Display for Failure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.message)
    }
}
impl std::error::Error for Failure {}

/// A context on an operation error after which the backend proved that the
/// operation left nothing behind. The worker then ends a standalone backup
/// as `failed` instead of awaiting owner reconciliation.
#[derive(Debug)]
pub struct Settled;
impl std::fmt::Display for Settled {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("failed backup left nothing behind")
    }
}

/// Marks a failed deployment or start after which the instance is proven to be
/// as it was before it: the previous release runs again, or nothing changed.
/// Only this ends such an operation as `failed` once its effects began.
#[derive(Clone, Copy, Debug)]
pub struct Returned;
impl std::fmt::Display for Returned {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("the instance is as it was before the failed operation")
    }
}
pub fn returned(error: &anyhow::Error) -> bool {
    error.downcast_ref::<Returned>().is_some()
}

/// Finds the marker at any depth of the error's context chain, not only
/// outermost. That is safe because only the native standalone backup
/// attaches it, after its proofs, and the worker honours it only for a
/// `backup` request whose operation is still in `jobs`.
pub fn settled(error: &anyhow::Error) -> bool {
    error.downcast_ref::<Settled>().is_some()
}

/// The reason an error carries, by downcast. Anything untyped is unclassified.
pub fn reason(error: &anyhow::Error) -> Reason {
    if let Some(failure) = error.downcast_ref::<Failure>().or_else(|| {
        error
            .chain()
            .find_map(|cause| cause.downcast_ref::<Failure>())
    }) {
        return failure.reason.clone();
    }
    if let Some(startup) = error.downcast_ref::<super::native::StartupFailure>() {
        return startup.reason();
    }
    Reason::Unclassified
}

/// Name the artifact a disk refusal was measured for.
pub fn artifact(mut error: anyhow::Error, key: &str) -> anyhow::Error {
    if let Some(Failure {
        reason: Reason::DiskReserve { artifact, .. },
        ..
    }) = error.downcast_mut::<Failure>()
    {
        *artifact = Name::new(key);
    }
    error
}

fn valid_phase(phase: &str) -> bool {
    phase.len() <= 32
        && phase.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
        && phase.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
}

/// The line the daemon sends before its response frame.
#[derive(Clone, Debug)]
pub struct Diagnostic(Vec<u8>);
impl Diagnostic {
    /// For a refusal raised after authentication and before any operation
    /// record exists. It never names an operation; its code matches the frame.
    pub fn refusal(reason: &Reason) -> Self {
        Self::build(None, None, "request_refused", reason)
    }
    /// For a refusal while an operation with this id may have been admitted
    /// or may be in admission, by this copy of the request or another one.
    /// The caller must inspect it before retrying.
    pub fn uncertain(operation_id: &str, phase: Option<&str>) -> Self {
        Self::build(
            Name::operation(operation_id),
            phase.filter(|p| valid_phase(p)),
            "request_refused",
            &Reason::AcknowledgmentUncertain,
        )
    }
    /// For a failed operation. Its code matches the code in `failure.json`.
    pub fn failure(operation_id: &str, phase: &str, reason: &Reason) -> Self {
        let phase = valid_phase(phase).then_some(phase);
        let code = phase.map_or_else(|| "operation_failed".into(), |p| format!("{p}_failed"));
        Self::build(Name::operation(operation_id), phase, &code, reason)
    }
    fn build(operation_id: Option<Name>, phase: Option<&str>, code: &str, reason: &Reason) -> Self {
        let mut value = json!({"kind":"komizo.diagnostic","version":1});
        if let Some(id) = &operation_id {
            value["operation_id"] = json!(id.as_str());
        }
        if let Some(phase) = phase {
            value["phase"] = json!(phase);
        }
        value["code"] = json!(code);
        value["reason"] = json!(reason.code());
        value["facts"] = Value::Object(reason.public_facts());
        let line = serde_json::to_vec(&value).unwrap_or_default();
        if line.is_empty() || line.len() > MAX_DIAGNOSTIC_BYTES {
            return Self::build(operation_id, phase, code, &Reason::Unclassified);
        }
        Self(line)
    }
    /// The same line with more facts, if it still fits.
    pub fn with(self, more: Map<String, Value>) -> Self {
        let Ok(mut value) = serde_json::from_slice::<Value>(&self.0) else {
            return self;
        };
        let Some(facts) = value["facts"].as_object_mut() else {
            return self;
        };
        facts.extend(more);
        // The delivery action accepts at most 16 facts.
        if facts.len() > 16 {
            return self;
        }
        match serde_json::to_vec(&value) {
            Ok(line) if line.len() <= MAX_DIAGNOSTIC_BYTES => Self(line),
            _ => self,
        }
    }
    pub fn line(&self) -> &[u8] {
        &self.0
    }
    pub fn write(&self, stream: &mut dyn Write) -> std::io::Result<()> {
        stream.write_all(&self.0)?;
        stream.write_all(b"\n")
    }
}
impl std::fmt::Display for Diagnostic {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("host refused an authenticated admission")
    }
}
impl std::error::Error for Diagnostic {}

/// A response line is a diagnostic only when it is small, strict JSON and of
/// the diagnostic kind.
pub fn is_diagnostic(line: &[u8]) -> bool {
    line.len() <= MAX_DIAGNOSTIC_BYTES
        && crate::strict::value(line, MAX_DIAGNOSTIC_BYTES)
            .is_ok_and(|value| value["kind"] == "komizo.diagnostic" && value["version"] == 1)
}

/// Copy the diagnostic line of a remote stderr. As with `submit`, exactly
/// one is accepted; with none or several, nothing is relayed.
pub fn relay(stderr: &[u8], output: &mut dyn Write) -> std::io::Result<()> {
    let mut lines = stderr
        .split(|b| *b == b'\n')
        .filter(|line| line.starts_with(b"{") && is_diagnostic(line));
    if let (Some(line), None) = (lines.next(), lines.next()) {
        output.write_all(line)?;
        output.write_all(b"\n")?;
    }
    Ok(())
}

/// Error text considered for redaction.
const REDACTION_INPUT_BYTES: usize = 8 << 10;
/// Private values an admitted request can carry: its proof, its release
/// proof token, the registry username and token, and each secret-set value,
/// each raw and, when short enough to appear whole in the redacted input,
/// JSON-escaped.
const PRIVATE_VALUES: usize = 2 * (4 + super::authority::MAX_SECRET_UPDATES);
/// Raw values all come from one admitted document; escaped forms are kept
/// only up to the input bound.
const PRIVATE_BYTES: usize = super::model::MAX_DOCUMENT_BYTES
    + (4 + super::authority::MAX_SECRET_UPDATES) * REDACTION_INPUT_BYTES;

/// The secret values of an authenticated body: its bearer proof, the bearer
/// token of its release proof, registry credentials and secret-set values,
/// raw and JSON-escaped.
pub fn private_strings(body: &Value) -> Vec<String> {
    let mut values = vec![
        &body["proof"],
        &body["release_proof"]["proof"],
        &body["registry"]["username"],
        &body["registry"]["token"],
    ];
    if let Some(updates) = body["secret_updates"].as_array() {
        values.extend(updates.iter().map(|update| &update["value"]));
    }
    let mut strings = Vec::new();
    for text in values.into_iter().filter_map(Value::as_str) {
        if text.is_empty() {
            continue;
        }
        if text.len() <= REDACTION_INPUT_BYTES
            && let Ok(quoted) = serde_json::to_string(text)
        {
            let escaped = &quoted[1..quoted.len() - 1];
            if escaped != text && escaped.len() <= REDACTION_INPUT_BYTES {
                strings.push(escaped.to_owned());
            }
        }
        strings.push(text.to_owned());
    }
    strings
}

/// Redact private values from at most `REDACTION_INPUT_BYTES` of `text` in
/// one pass, then keep at most `limit` characters. The caps admit every
/// request the controller accepts; `None` means the values exceed them.
/// A value longer than the input cannot occur in it whole, so it only
/// widens the cut made when the input was truncated.
pub fn redact_bounded(text: &str, private: &[String], limit: usize) -> Option<String> {
    if private.len() > PRIVATE_VALUES
        || private.iter().map(String::len).sum::<usize>() > PRIVATE_BYTES
    {
        return None;
    }
    let mut end = text.len().min(REDACTION_INPUT_BYTES);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    if end < text.len() {
        // An occurrence the input bound cuts is left as a prefix of its value
        // at the end of the input. Drop the longest such prefix.
        let cut = private
            .iter()
            .map(|value| super::observation::secret_prefix_suffix(value, &text[..end]))
            .max()
            .unwrap_or(0);
        end -= cut;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
    }
    let matchable = private
        .iter()
        .filter(|value| value.len() <= end)
        .cloned()
        .collect::<Vec<_>>();
    let redacted = super::observation::replace_values(&text[..end], &matchable).ok()?;
    Some(redacted.chars().take(limit).collect())
}

/// At most `REDACTION_INPUT_BYTES` plus one character of an error chain,
/// without formatting the rest of it.
pub fn bounded_text(error: &anyhow::Error) -> String {
    struct Bounded(String);
    impl std::fmt::Write for Bounded {
        fn write_str(&mut self, text: &str) -> std::fmt::Result {
            for c in text.chars() {
                if self.0.len() > REDACTION_INPUT_BYTES {
                    return Err(std::fmt::Error);
                }
                self.0.push(c);
            }
            Ok(())
        }
    }
    let mut text = Bounded(String::new());
    let _ = std::fmt::write(&mut text, format_args!("{error:#}"));
    text.0
}

/// Which step refused an unauthenticated request. A closed set: nothing a
/// caller wrote, apart from validated names, is kept for these refusals.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    Document,
    Policy,
    Authority,
    Replay,
}
impl Step {
    pub fn key(self) -> &'static str {
        match self {
            Self::Document => "document",
            Self::Policy => "policy",
            Self::Authority => "authority",
            Self::Replay => "replay",
        }
    }
}

/// A refusal raised after the request authenticated.
pub struct Refusal<'a> {
    pub peer_uid: u32,
    pub application: &'a str,
    pub action: &'a str,
    pub operation_id: Option<&'a str>,
    pub private: &'a [String],
    pub error: &'a anyhow::Error,
}

/// A root-only ring of recent refusals: at most `REFUSAL_RING` entries of at
/// most `MAX_REFUSAL_BYTES` each. Authenticated refusals are written durably
/// with their redacted context; unauthenticated ones go to their own ring,
/// hold no text and are not synced, so a flood of them is cheap and cannot
/// evict authenticated entries.
pub struct RefusalJournal {
    directory: PathBuf,
    durable: bool,
    next: Mutex<Option<u64>>,
}
impl RefusalJournal {
    pub fn authenticated(state: &Path) -> Self {
        Self::new(state.join("refusals").join("authenticated"), true)
    }
    pub fn unauthenticated(state: &Path) -> Self {
        Self::new(state.join("refusals").join("unauthenticated"), false)
    }
    fn new(directory: PathBuf, durable: bool) -> Self {
        Self {
            directory,
            durable,
            next: Mutex::new(None),
        }
    }

    fn slot(&self, sequence: u64) -> PathBuf {
        self.directory
            .join(format!("{:02}.json", sequence % REFUSAL_RING))
    }

    fn resume(&self) -> u64 {
        (0..REFUSAL_RING)
            .filter_map(|slot| {
                let body = read_protected(&self.slot(slot), MAX_REFUSAL_BYTES).ok()?;
                crate::strict::value(&body, MAX_REFUSAL_BYTES).ok()?["sequence"].as_u64()
            })
            .max()
            .map_or(0, |last| last.saturating_add(1))
    }

    fn write(&self, mut value: Value) -> Result<()> {
        let mut next = self.next.lock().unwrap_or_else(|error| error.into_inner());
        protected_directory(&self.directory)?;
        let sequence = match *next {
            Some(sequence) => sequence,
            None => self.resume(),
        };
        value["sequence"] = json!(sequence);
        value["observed_at"] = json!(controller::now()?);
        let mut body = serde_json::to_vec(&value)?;
        if body.len() > MAX_REFUSAL_BYTES && value.get("context").is_some() {
            value["context"] = json!("");
            body = serde_json::to_vec(&value)?;
        }
        anyhow::ensure!(
            body.len() <= MAX_REFUSAL_BYTES,
            "refusal record exceeds its bound"
        );
        let path = self.slot(sequence);
        if self.durable {
            atomic(&path, &body, 0o600)?;
        } else {
            use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
                .open(&path)?;
            let metadata = file.metadata()?;
            anyhow::ensure!(
                metadata.is_file()
                    && metadata.uid() == unsafe { libc::geteuid() }
                    && metadata.mode() & 0o077 == 0,
                "refusing unsafe refusal journal entry"
            );
            file.write_all(&body)?;
        }
        *next = Some(sequence.wrapping_add(1));
        Ok(())
    }

    pub fn record_unauthenticated(
        &self,
        peer_uid: u32,
        step: Step,
        application: Option<&str>,
        action: Option<&str>,
    ) -> Result<()> {
        let mut value = json!({"kind":"komizo.refusal","version":1,"authenticated":false,
            "peer_uid":peer_uid,"step":step.key()});
        for (key, field) in [("application", application), ("action", action)] {
            if let Some(field) = field.and_then(Name::new) {
                value[key] = json!(field.as_str());
            }
        }
        self.write(value)
    }

    pub fn record(&self, refusal: &Refusal<'_>) -> Result<()> {
        let reason = reason(refusal.error);
        let mut value = json!({"kind":"komizo.refusal","version":1,"authenticated":true,
            "peer_uid":refusal.peer_uid,"reason":reason.code(),"facts":reason.facts()});
        for (key, field) in [
            ("application", Name::new(refusal.application)),
            ("action", Name::new(refusal.action)),
            (
                "operation_id",
                refusal.operation_id.and_then(Name::operation),
            ),
        ] {
            if let Some(field) = field {
                value[key] = json!(field.as_str());
            }
        }
        let context = redact_bounded(
            &bounded_text(refusal.error),
            refusal.private,
            REFUSAL_CONTEXT_BYTES,
        )
        .unwrap_or_default();
        value["context"] = json!(
            context
                .chars()
                .map(|c| if c.is_ascii_graphic() || c == ' ' {
                    c
                } else {
                    '?'
                })
                .collect::<String>()
        );
        self.write(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PRIVATE: &str = "PRIVATE_TOKEN /protected/path engine output\nline";

    fn line(diagnostic: &Diagnostic) -> Value {
        serde_json::from_slice(diagnostic.line()).unwrap()
    }

    #[test]
    fn diagnostic_carries_typed_facts_and_never_error_text() {
        let error = anyhow::Error::new(Failure::new(
            Reason::DiskReserve {
                required_bytes: 10,
                available_bytes: 4,
                artifact: None,
            },
            "disk reserve refuses artifact staging",
        ))
        .context(PRIVATE);
        let error = artifact(error, "web");
        let reason = reason(&error);
        let diagnostic = Diagnostic::failure(&"a".repeat(32), "staging", &reason);
        assert_eq!(
            line(&diagnostic),
            json!({"kind":"komizo.diagnostic","version":1,"operation_id":"a".repeat(32),
                "phase":"staging","code":"staging_failed","reason":"disk_reserve",
                "facts":{"required_bytes":10,"artifact":"web"}})
        );
        assert_eq!(
            Value::Object(reason.facts()),
            json!({"required_bytes":10,"available_bytes":4,"artifact":"web"})
        );
        let text = String::from_utf8(diagnostic.line().to_vec()).unwrap();
        assert!(!text.contains("PRIVATE") && !text.contains("disk reserve refuses"));
        assert!(is_diagnostic(diagnostic.line()));

        let untyped = anyhow::anyhow!("{PRIVATE}").context(PRIVATE);
        let refusal = Diagnostic::refusal(&super::reason(&untyped));
        assert_eq!(
            line(&refusal),
            json!({"kind":"komizo.diagnostic","version":1,"code":"request_refused",
                "reason":"unclassified","facts":{}})
        );
        assert!(!String::from_utf8_lossy(refusal.line()).contains("PRIVATE"));
    }

    #[test]
    fn the_line_carries_only_facts_about_the_callers_own_request() {
        let name = |value: &str| Name::new(value);
        let cases = [
            (
                Reason::DiskReserve {
                    required_bytes: 10,
                    available_bytes: 4,
                    artifact: name("web"),
                },
                json!({"required_bytes":10,"artifact":"web"}),
            ),
            (
                Reason::Capacity {
                    pool: Pool::Previews,
                    own: 3,
                    required: 30,
                    available: 20,
                },
                json!({"pool":"previews","required_bytes":3}),
            ),
            (
                Reason::Capacity {
                    pool: Pool::Instances,
                    own: 1,
                    required: 9,
                    available: 8,
                },
                json!({"pool":"instances"}),
            ),
            (Reason::PreviewCapacity, json!({})),
            (Reason::ArtifactTooLarge, json!({})),
            (Reason::RegistryUnavailable, json!({})),
            (Reason::DeadlineExceeded, json!({})),
            (
                Reason::Startup {
                    service: name("api"),
                    stage: "readiness",
                    category: "unhealthy",
                },
                json!({"service":"api","stage":"readiness","category":"unhealthy"}),
            ),
            (
                Reason::TaskFailed {
                    task: name("backup"),
                    exit_code: Some(3),
                    signal: None,
                },
                json!({"task":"backup","exit_code":3}),
            ),
            (
                Reason::TaskFailed {
                    task: name("backup"),
                    exit_code: None,
                    signal: Some(9),
                },
                json!({"task":"backup","signal":9}),
            ),
            (
                Reason::InstanceNeedsReconciliation {
                    operation_id: Name::operation(&"b".repeat(32)),
                },
                json!({"operation_id":"b".repeat(32)}),
            ),
            (Reason::ActiveOperation, json!({})),
            (Reason::TargetChanged, json!({})),
            (
                Reason::SecretMissing {
                    alias: name("runtime"),
                },
                json!({"alias":"runtime"}),
            ),
            (Reason::AcknowledgmentUncertain, json!({})),
            (Reason::Unclassified, json!({})),
        ];
        for (reason, facts) in cases {
            assert_eq!(Value::Object(reason.public_facts()), facts, "{reason:?}");
            assert_eq!(line(&Diagnostic::refusal(&reason))["facts"], facts);
        }
        assert_eq!(
            Value::Object(
                Reason::Capacity {
                    pool: Pool::Host,
                    own: 3,
                    required: 30,
                    available: 20,
                }
                .facts()
            ),
            json!({"pool":"host","required_bytes":3,"pool_required_bytes":30,"pool_available_bytes":20})
        );
    }

    #[test]
    fn names_that_fail_validation_are_dropped_not_disclosed() {
        let reason = Reason::SecretMissing {
            alias: Name::new("../PRIVATE"),
        };
        assert_eq!(reason.facts(), Map::new());
        let reason = Reason::InstanceNeedsReconciliation {
            operation_id: Name::operation("not-an-identity"),
        };
        assert_eq!(reason.facts(), Map::new());
        let reason = Reason::TaskFailed {
            task: Name::new("Backup_1"),
            exit_code: Some(-1),
            signal: None,
        };
        assert_eq!(reason.facts(), Map::new());
        let diagnostic = Diagnostic::failure("PRIVATE", "bad\nphase", &Reason::Unclassified);
        assert_eq!(
            line(&diagnostic),
            json!({"kind":"komizo.diagnostic","version":1,"code":"operation_failed",
                "reason":"unclassified","facts":{}})
        );
    }

    #[test]
    fn relay_copies_exactly_one_bounded_diagnostic_line() {
        let good = Diagnostic::refusal(&Reason::ActiveOperation);
        let mut stderr = b"komizo-box: host refused submission\n".to_vec();
        stderr.extend_from_slice(good.line());
        stderr.extend_from_slice(b"\n{\"kind\":\"komizo.diagnostic\",\"version\":1,\"pad\":\"");
        stderr.extend_from_slice("x".repeat(MAX_DIAGNOSTIC_BYTES).as_bytes());
        stderr.extend_from_slice(b"\"}\n{\"kind\":\"other\"}\n");
        let mut relayed = Vec::new();
        relay(&stderr, &mut relayed).unwrap();
        let mut expected = good.line().to_vec();
        expected.push(b'\n');
        assert_eq!(relayed, expected);
        stderr.extend_from_slice(good.line());
        let mut relayed = Vec::new();
        relay(&stderr, &mut relayed).unwrap();
        assert!(relayed.is_empty(), "two diagnostic lines relayed one");
    }

    #[test]
    fn redaction_is_one_pass_and_bounded_for_adversarial_values() {
        // Values that are pieces of the marker would grow the text on every
        // sequential replacement. One pass cannot.
        let mut private = [
            "[redacted]",
            "[red",
            "reda",
            "edac",
            "dact",
            "acte",
            "cted",
            "ted]",
        ]
        .map(str::to_owned)
        .to_vec();
        private.extend((0..36).map(|n| format!("{n:04}")));
        let text = "[redacted]reda cted ".repeat(REDACTION_INPUT_BYTES / 20 + 64);
        let once = super::super::observation::replace_values(&text[..400], &private).unwrap();
        assert!(once.len() <= 400 / 4 * 10);
        let bounded = redact_bounded(&text, &private, usize::MAX).unwrap();
        assert!(bounded.len() <= REDACTION_INPUT_BYTES / 4 * 10);
        assert!(
            redact_bounded(&text, &private, 100)
                .unwrap()
                .chars()
                .count()
                <= 100
        );
        assert_eq!(
            super::super::observation::secret_prefix_suffix("abcabd", "xxabcab"),
            5
        );
        assert_eq!(
            super::super::observation::secret_prefix_suffix("aaab", "aaaa"),
            3
        );
        assert_eq!(
            super::super::observation::secret_prefix_suffix("abc", "abcx"),
            0
        );
        assert_eq!(
            super::super::observation::secret_prefix_suffix("abc", "xabc"),
            3
        );
        let too_many = (0..PRIVATE_VALUES + 1)
            .map(|n| format!("{n:05}"))
            .collect::<Vec<_>>();
        assert!(redact_bounded("text", &too_many, 100).is_none());
        let too_large = vec!["x".repeat(PRIVATE_BYTES + 1)];
        assert!(redact_bounded("text", &too_large, 100).is_none());
        // A value cut by the input bound leaves no prefix behind.
        let secret = "SECRETVALUE".repeat(8);
        let cut = format!("{}{secret}", "a".repeat(REDACTION_INPUT_BYTES - 5));
        let kept = redact_bounded(&cut, std::slice::from_ref(&secret), usize::MAX).unwrap();
        assert!(!kept.contains('S'));
        // Escaped forms of a value are redacted too.
        let private = private_strings(&json!({"proof":"a\"b\nc"}));
        let escaped = redact_bounded("invalid type: string \"a\\\"b\\nc\"", &private, 100).unwrap();
        assert!(!escaped.contains("a\\\"b"), "{escaped}");
        let long = anyhow::anyhow!("{}", "x".repeat(4 * REDACTION_INPUT_BYTES));
        assert!(bounded_text(&long).len() <= REDACTION_INPUT_BYTES + 4);
    }

    #[test]
    fn the_largest_admitted_request_always_redacts() {
        use super::super::authority::{MAX_SECRET_UPDATES, MAX_SECRET_VALUE_BYTES};
        // 32 secret values of 128 KiB (4 MiB), a 16 KiB registry token, a
        // 256-byte username, an 8 KiB proof and a 4 KiB release proof token:
        // about 4.04 MiB in total,
        // each value containing escapable characters.
        let value = |seed: usize, size: usize| {
            let mut text = format!("v{seed:02}\"\\\n");
            text.extend(std::iter::repeat_n('s', size - text.len()));
            text
        };
        let short = value(99, 64);
        let mut updates = (0..MAX_SECRET_UPDATES - 1)
            .map(|n| {
                json!({"reference":"runtime","expected_generation":"a".repeat(32),
                "format":"opaque","value":value(n, MAX_SECRET_VALUE_BYTES)})
            })
            .collect::<Vec<_>>();
        updates.push(
            json!({"reference":"short","expected_generation":"a".repeat(32),
            "format":"opaque","value":short.clone()}),
        );
        let token = value(98, 16 << 10);
        let proof = value(97, REDACTION_INPUT_BYTES);
        let release_token = value(95, REDACTION_INPUT_BYTES / 2);
        let body = json!({"proof":proof.clone(),"release_proof":{"kind":"komizo.release-proof",
            "run_id":"12345","proof":release_token.clone()},"registry":{"server":"registry.example",
            "username":value(96, 256),"token":token.clone()},"secret_updates":updates});
        let private = private_strings(&body);
        assert!(private.len() <= PRIVATE_VALUES);
        assert!(private.iter().map(String::len).sum::<usize>() <= PRIVATE_BYTES);
        assert!(
            !private
                .iter()
                .any(|v| v == "runtime" || v == "registry.example")
        );
        assert!(!private.iter().any(|v| v == "12345"));
        assert!(private.contains(&release_token));
        let redacted =
            redact_bounded(&format!("proof {release_token} refused"), &private, 64).unwrap();
        assert_eq!(redacted, "proof [redacted] refused");
        let escaped = serde_json::to_string(&short).unwrap();
        let text = format!(
            "refused {short} then {} and {proof}{}",
            &escaped[1..escaped.len() - 1],
            &token[..token.len() / 2]
        );
        let redacted = redact_bounded(&text, &private, usize::MAX).unwrap();
        assert!(
            !redacted.contains("v99") && !redacted.contains("v98"),
            "{redacted}"
        );
        assert!(!redacted.contains("v97") && !redacted.contains("sss"));
        assert_eq!(redacted, "refused [redacted] then [redacted] and ");
        // A failed owner secret-set keeps its diagnostic.
        let request: crate::deployment::Request = serde_json::from_value(json!({
            "kind":"komizo.request","version":1,"authority":"owner","application":"mailroom",
            "instance":"production","action":"secret-set","release_digest":format!("sha256:{}", "a".repeat(64)),
            "nonce":"b".repeat(32),"issued_at":1000,"expires_at":1120,"secret_updates":body["secret_updates"]
        }))
        .unwrap();
        let values = request
            .secret_updates
            .iter()
            .map(|u| u.value.clone())
            .collect::<Vec<_>>();
        assert!(
            redact_bounded(&format!("write {short} failed"), &values, 2048).unwrap()
                == "write [redacted] failed"
        );
    }

    fn entries(directory: &Path) -> Vec<(PathBuf, Value)> {
        std::fs::read_dir(directory)
            .unwrap()
            .map(|entry| {
                let path = entry.unwrap().path();
                let body = std::fs::read(&path).unwrap();
                assert!(body.len() <= MAX_REFUSAL_BYTES);
                let value = serde_json::from_slice(&body).unwrap();
                (path, value)
            })
            .collect()
    }

    #[test]
    fn refusal_rings_are_bounded_private_separate_and_redacted() {
        use std::os::unix::fs::PermissionsExt;
        let directory = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
        let state = directory.path().join("state");
        let private = private_strings(&json!({"proof":"PROOF_VALUE",
            "registry":{"token":"REGISTRY_TOKEN"},"secret_updates":[{"value":"SECRET_VALUE"}]}));
        let error = anyhow::anyhow!(
            "refused PROOF_VALUE REGISTRY_TOKEN SECRET_VALUE\u{0}{}",
            "z".repeat(64 << 10)
        );
        let authenticated = RefusalJournal::authenticated(&state);
        authenticated
            .record(&Refusal {
                peer_uid: 0,
                application: "mailroom",
                action: "deploy",
                operation_id: Some(&"c".repeat(32)),
                private: &private,
                error: &error,
            })
            .unwrap();
        let unauthenticated = RefusalJournal::unauthenticated(&state);
        for _ in 0..(REFUSAL_RING + 10) {
            unauthenticated
                .record_unauthenticated(1000, Step::Authority, Some("mailroom"), Some("../deploy"))
                .unwrap();
        }
        let flood = entries(&state.join("refusals/unauthenticated"));
        assert_eq!(flood.len() as u64, REFUSAL_RING);
        for (path, value) in &flood {
            assert_eq!(
                std::fs::metadata(path).unwrap().permissions().mode() & 0o777,
                0o600
            );
            let mut keys = value
                .as_object()
                .unwrap()
                .keys()
                .cloned()
                .collect::<Vec<_>>();
            keys.sort();
            assert_eq!(
                keys,
                [
                    "application",
                    "authenticated",
                    "kind",
                    "observed_at",
                    "peer_uid",
                    "sequence",
                    "step",
                    "version"
                ]
            );
            assert_eq!(value["step"], "authority");
        }
        // The flood did not evict the authenticated refusal.
        let kept = entries(&state.join("refusals/authenticated"));
        assert_eq!(kept.len(), 1);
        let text = kept[0].1.to_string();
        for secret in ["PROOF_VALUE", "REGISTRY_TOKEN", "SECRET_VALUE", "\\u0000"] {
            assert!(!text.contains(secret));
        }
        assert_eq!(kept[0].1["operation_id"], "c".repeat(32));
        for path in [
            "refusals",
            "refusals/authenticated",
            "refusals/unauthenticated",
        ] {
            assert_eq!(
                std::fs::metadata(state.join(path))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o077,
                0
            );
        }
        let latest = &entries(&state.join("refusals/unauthenticated"))
            .into_iter()
            .map(|(_, value)| value["sequence"].as_u64().unwrap())
            .max()
            .unwrap();
        assert_eq!(*latest, REFUSAL_RING + 9);
        // A restarted daemon continues the sequence instead of overwriting
        // the newest entry.
        assert_eq!(
            RefusalJournal::unauthenticated(&state).resume(),
            REFUSAL_RING + 10
        );
    }
}
