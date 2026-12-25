//! `journal/<operation>/return.json`: what a deployment does with the previous
//! release when it fails. An older Core ignores this file.
use super::{
    MAX_DOCUMENT_BYTES,
    capacity::Allocation,
    controller,
    model::{Limits, ResourceControls},
    store::{self, Installed, Operation, Store},
    validation::*,
};
use anyhow::{Result, anyhow, ensure};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    path::{Path, PathBuf},
};

const MAXIMUM: usize = 64 << 10;
/// How long a return may continue after the deadline of its deployment.
pub const GRACE: std::time::Duration = std::time::Duration::from_secs(300);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Goal {
    PreviousRelease,
    PreparedRelease,
    Nothing,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    /// Written before the first effect on the previous release.
    Planned,
    /// Core stopped after every job had passed. The new release is started
    /// again and checked, before anything returns.
    Checking,
    /// The deployment failed and its containers are being stopped.
    Stopping,
    /// Every proof held. The previous release is being started.
    Returning,
    Returned,
    Held,
}

/// The backup that was proven before the previous release stopped.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Backup {
    pub pointer_sha256: String,
    pub operation_id: String,
}

/// The kernel allocation of the previous release before any deployment effects.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct KernelAllocation {
    pub limits: Limits,
    pub controls: ResourceControls,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Return {
    pub kind: String,
    pub version: u32,
    pub application: String,
    pub instance: String,
    pub operation_id: String,
    pub release_digest: String,
    pub goal: Goal,
    pub state: State,
    /// The installed record before the deployment.
    pub previous_operation_id: Option<String>,
    pub previous_release_digest: Option<String>,
    pub backup: Option<Backup>,
    /// The capacity of the previous release, to put back.
    pub allocation: Option<Allocation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) kernel_allocation: Option<KernelAllocation>,
    /// Known before the stop: this deployment has no return, and why.
    pub impossible: Option<String>,
    /// Why the previous release does not run again.
    pub reason: Option<String>,
    /// The fact behind `reason` could not be observed.
    pub unproven: bool,
    pub attempts: u32,
    /// The operation that finishes this after a stop of Core or of the host.
    pub resumed_by: Option<String>,
    pub resumptions: u32,
    pub changed_at: i64,
}

fn path(store: &Store, operation_id: &str) -> Result<PathBuf> {
    ensure!(hex(operation_id, 32), "invalid return operation");
    Ok(store
        .root
        .join("journal")
        .join(operation_id)
        .join("return.json"))
}

impl Return {
    pub fn planned(operation: &Operation, goal: Goal, previous: Option<&Installed>) -> Self {
        Self {
            kind: "komizo.return".into(),
            version: 1,
            application: operation.application.clone(),
            instance: operation.instance.clone(),
            operation_id: operation.operation_id.clone(),
            release_digest: operation.release_digest.clone(),
            goal,
            state: State::Planned,
            previous_operation_id: previous.map(|r| r.operation_id.clone()),
            previous_release_digest: previous.map(|r| r.release_digest.clone()),
            backup: None,
            allocation: None,
            kernel_allocation: None,
            impossible: None,
            reason: None,
            unproven: false,
            attempts: 0,
            resumed_by: None,
            resumptions: 0,
            changed_at: 0,
        }
    }

    fn validate(&self) -> Result<()> {
        let code = |value: &Option<String>| {
            value.as_ref().is_none_or(|v| {
                v.len() <= 64 && v.bytes().all(|b| b == b'_' || b.is_ascii_lowercase())
            })
        };
        ensure!(
            self.kind == "komizo.return"
                && self.version == 1
                && name(&self.application)
                && name(&self.instance)
                && hex(&self.operation_id, 32)
                && digest(&self.release_digest)
                && self.previous_operation_id.is_some() == self.previous_release_digest.is_some()
                && self
                    .previous_operation_id
                    .as_ref()
                    .is_none_or(|id| hex(id, 32))
                && self.previous_release_digest.as_deref().is_none_or(digest)
                && (self.goal == Goal::Nothing || self.previous_operation_id.is_some())
                && self
                    .backup
                    .as_ref()
                    .is_none_or(|b| digest(&b.pointer_sha256) && hex(&b.operation_id, 32))
                && self.resumed_by.as_ref().is_none_or(|id| hex(id, 32))
                && code(&self.impossible)
                && code(&self.reason)
                && (self.state == State::Held) == self.reason.is_some(),
            "invalid return record"
        );
        if let Some(allocation) = &self.kernel_allocation {
            ensure!(
                self.goal == Goal::PreviousRelease,
                "unexpected return kernel allocation"
            );
            allocation.limits.validate()?;
            allocation.controls.validate(&allocation.limits)?;
        }
        Ok(())
    }

    /// Durable before the effects that the new state allows.
    pub fn enter(&mut self, store: &Store, state: State) -> Result<()> {
        self.state = state;
        if state != State::Held {
            self.reason = None;
            self.unproven = false;
        }
        self.changed_at = controller::now()?;
        self.validate()?;
        store::atomic(
            &path(store, &self.operation_id)?,
            &serde_json::to_vec(self)?,
            0o600,
        )
    }

    /// This installed release is being started for the return, or to check it.
    fn starts(&self, installed: &Installed) -> bool {
        self.application == installed.application
            && self.instance == installed.instance
            && match self.state {
                State::Returning => {
                    self.goal == Goal::PreviousRelease
                        && self.previous_operation_id.as_ref() == Some(&installed.operation_id)
                        && self.previous_release_digest.as_ref() == Some(&installed.release_digest)
                }
                State::Checking => {
                    self.operation_id == installed.operation_id
                        && self.release_digest == installed.release_digest
                }
                _ => false,
            }
    }

    pub fn held(&mut self, store: &Store, reason: &str, unproven: bool) -> Result<()> {
        self.reason = Some(reason.into());
        self.unproven = unproven;
        self.enter(store, State::Held)
    }
}

pub fn read(store: &Store, operation_id: &str) -> Result<Option<Return>> {
    let path = path(store, operation_id)?;
    if !path.try_exists()? {
        return Ok(None);
    }
    let record: Return = serde_json::from_value(crate::strict::value(
        &store::read_protected(&path, MAXIMUM)?,
        MAXIMUM,
    )?)?;
    record.validate()?;
    ensure!(
        record.operation_id == operation_id,
        "return record belongs to another operation"
    );
    Ok(Some(record))
}

/// `operation` failed, and exactly this installed release is being started: by
/// the operation itself, or by the one that finishes it after a restart. Only
/// then may a service start although an operation is not finished.
pub fn returning(store: &Store, operation: &Operation, installed: &Installed) -> Result<bool> {
    if operation.terminal() {
        let Some(record) = read(store, &operation.operation_id)? else {
            return Ok(false);
        };
        let Some(worker) = &record.resumed_by else {
            return Ok(false);
        };
        return Ok(operation.reconciliation_required
            && record.release_digest == operation.release_digest
            && record.starts(installed)
            && !store.operation(worker)?.terminal());
    }
    if let Some(target) = resumes(store, &operation.operation_id)? {
        return Ok(read(store, &target)?.is_some_and(|record| {
            record.resumed_by.as_ref() == Some(&operation.operation_id) && record.starts(installed)
        }));
    }
    Ok(operation.operation_id != installed.operation_id
        && read(store, &operation.operation_id)?.is_some_and(|record| {
            record.release_digest == operation.release_digest && record.starts(installed)
        }))
}

pub(super) fn admission(store: &Store, operation_id: &str) -> Result<serde_json::Value> {
    let path = path(store, operation_id)?.with_file_name("admission.json");
    let value = crate::strict::value(
        &store::read_protected(&path, MAX_DOCUMENT_BYTES)?,
        MAX_DOCUMENT_BYTES,
    )?;
    ensure!(
        value["kind"] == "komizo.admission"
            && value["version"] == 1
            && value["operation_id"] == operation_id,
        "admission belongs to another operation"
    );
    Ok(value)
}

/// The interrupted operation that this internal operation finishes.
pub fn resumes(store: &Store, operation_id: &str) -> Result<Option<String>> {
    if !path(store, operation_id)?
        .with_file_name("admission.json")
        .try_exists()?
    {
        return Ok(None);
    }
    let value = admission(store, operation_id)?;
    if value["internal"] != true {
        return Ok(None);
    }
    let target = value["target_operation"]
        .as_str()
        .filter(|id| value["action"] == "recover" && hex(id, 32))
        .ok_or_else(|| anyhow!("internal operation has no target"))?;
    Ok(Some(target.to_owned()))
}

/// How often a stop of Core may interrupt the same return.
const RESUMPTIONS: u32 = 5;
/// A return that failed is tried one more time, after the next start of Core.
const ATTEMPTS: u32 = 2;

/// After a start of Core: a deployment or start that it can still finish
/// without an owner, or a backup that it can prove to have left nothing.
pub fn resumable(store: &Store, operation: &Operation) -> Result<bool> {
    if !operation.reconciliation_required
        || store.reconciled(&operation.operation_id, operation)?
        || path(store, &operation.operation_id)?
            .with_file_name(CLOSED)
            .try_exists()?
        // Another interrupted operation changed the instance after this one.
        // The live operation that finishes this one does not count.
        || store
            .unresolved(&operation.application, &operation.instance)?
            .iter()
            .filter(|other| other.reconciliation_required)
            .count()
            != 1
    {
        return Ok(false);
    }
    let action = admission(store, &operation.operation_id)?["action"].clone();
    Ok(match read(store, &operation.operation_id)? {
        // It stopped before its first effect on the running release.
        None if action == "backup" => super::native::backup_resume::resumable(store, operation)?,
        None => action == "deploy",
        Some(record) => {
            (action == "deploy" || action == "start")
                && record.resumptions < RESUMPTIONS
                && match record.state {
                    State::Held => {
                        record.reason.as_deref() == Some("return_failed")
                            && record.attempts < ATTEMPTS
                    }
                    _ => true,
                }
        }
    })
}

/// Every operation that `resumable` accepts. An operation that cannot be read
/// waits for its owner and does not hold up the others.
pub fn unfinished(store: &Store) -> Vec<Operation> {
    let mut result = Vec::new();
    for id in store.operation_ids().unwrap_or_default() {
        if let Ok(operation) = store.operation(&id)
            && resumable(store, &operation).unwrap_or(false)
        {
            result.push(operation);
        }
    }
    result
}

const CLOSED: &str = "return-closed.json";

/// An owner stopped, recovered or removed the instance. From here on Komizo
/// starts nothing there without a command.
pub fn close(store: &Store, application: &str, instance: &str) -> Result<()> {
    for operation in store.unresolved(application, instance)? {
        if operation.reconciliation_required {
            store::atomic(
                &path(store, &operation.operation_id)?.with_file_name(CLOSED),
                &serde_json::to_vec(&serde_json::json!({"kind":"komizo.return-closed",
                    "version":1,"operation_id":operation.operation_id}))?,
                0o600,
            )?;
        }
    }
    Ok(())
}

const INTERRUPTED: &str = "interrupted.json";

/// Keep the phase in which Core stopped. The operation itself then says only
/// that it was interrupted.
pub fn interrupted(store: &Store, operation: &Operation) -> Result<()> {
    store::atomic(
        &path(store, &operation.operation_id)?.with_file_name(INTERRUPTED),
        &serde_json::to_vec(&serde_json::json!({"kind":"komizo.interrupted","version":1,
            "operation_id":operation.operation_id,"phase":operation.phase}))?,
        0o600,
    )
}

/// The phase in which Core stopped, if it is known.
pub fn interrupted_phase(store: &Store, operation_id: &str) -> Result<Option<String>> {
    let path = path(store, operation_id)?.with_file_name(INTERRUPTED);
    if !path.try_exists()? {
        return Ok(None);
    }
    let value = crate::strict::value(&store::read_protected(&path, 4096)?, 4096)?;
    ensure!(
        value["kind"] == "komizo.interrupted"
            && value["version"] == 1
            && value["operation_id"] == operation_id,
        "interrupted phase belongs to another operation"
    );
    Ok(value["phase"].as_str().map(str::to_owned))
}

/// The first release of this instance failed, and Komizo stopped it. Its
/// record says "not running", but no owner asked for that.
pub fn never_ran(store: &Store, installed: &Installed) -> Result<bool> {
    if installed.desired_running || installed.removed {
        return Ok(false);
    }
    let first = read(store, &installed.operation_id)?.is_some_and(|record| {
        record.goal == Goal::Nothing
            && record.state == State::Returned
            && record.release_digest == installed.release_digest
    });
    if !first {
        return Ok(false);
    }
    let operation = store.operation(&installed.operation_id)?;
    Ok(operation.phase == "failed"
        || operation.reconciliation_required
            && store.reconciled(&operation.operation_id, &operation)?)
}

/// Move the finished creation and removal intents of an operation out of the
/// way of a recovery. `reconcile_services` and `reconcile_objects` compare each
/// intent with the installed release, and refuse a record that names another.
///
/// The caller has recorded the object of each intent, or proven it absent, and
/// has not changed the release of the installed record yet. So a stop between
/// two moves leaves intents that a recovery still accepts.
pub fn archive_intents(store: &Store, operation_id: &str) -> Result<()> {
    archive(
        store,
        operation_id,
        &["service-creation-", "service-removal-", "object-"],
    )
}

/// Only the creations, when a decided return continues. The decision needed a
/// record or a proven absence for each of them, but a removal can be half done
/// and is completed from its intent.
pub fn archive_creations(store: &Store, operation_id: &str) -> Result<()> {
    archive(store, operation_id, &["service-creation-", "object-"])
}

fn archive(store: &Store, operation_id: &str, prefixes: &[&str]) -> Result<()> {
    let journal = path(store, operation_id)?
        .parent()
        .ok_or_else(|| anyhow!("return journal missing"))?
        .to_owned();
    let mut intents = Vec::new();
    for (count, entry) in fs::read_dir(&journal)?.enumerate() {
        ensure!(count < 16384, "return journal exceeds its bound");
        let name = entry?.file_name();
        let Some(name) = name.to_str() else { continue };
        if name.ends_with(".json") && prefixes.iter().any(|prefix| name.starts_with(prefix)) {
            intents.push(name.to_owned());
        }
    }
    intents.sort();
    for name in intents {
        move_intent(&journal, &name)?;
    }
    Ok(())
}

fn move_intent(journal: &Path, name: &str) -> Result<()> {
    let folder = journal.join("finished");
    store::protected_directory(&folder)?;
    // A return can remove the same service as the deployment did. Keep both.
    let target = (0..16384)
        .map(|number| folder.join(format!("{number:05}-{name}")))
        .find_map(|path| match path.try_exists() {
            Ok(true) => None,
            Ok(false) => Some(Ok(path)),
            Err(error) => Some(Err(error)),
        })
        .ok_or_else(|| anyhow!("finished intents exceed their bound"))??;
    fs::rename(journal.join(name), target)?;
    fs::File::open(&folder)?.sync_all()?;
    fs::File::open(journal)?.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn installed() -> Installed {
        Installed {
            kind: "komizo.installed".into(),
            version: 1,
            application: "example".into(),
            instance: "production".into(),
            release_digest: format!("sha256:{}", "a".repeat(64)),
            operation_id: "1".repeat(32),
            desired_running: true,
            removed: false,
            expires_at: None,
            resources: Default::default(),
            secret_snapshots: Default::default(),
        }
    }
    fn operation() -> Operation {
        Operation {
            kind: "komizo.operation".into(),
            version: 1,
            operation_id: "2".repeat(32),
            application: "example".into(),
            instance: "production".into(),
            release_digest: format!("sha256:{}", "b".repeat(64)),
            phase: "jobs".into(),
            ok: false,
            previous_release_digest: Some(installed().release_digest),
            reconciliation_required: false,
            backup: None,
        }
    }
    fn fixture() -> (tempfile::TempDir, Store) {
        let directory = tempfile::tempdir().unwrap();
        let store = Store::new(directory.path().canonicalize().unwrap().join("state")).unwrap();
        (directory, store)
    }

    #[test]
    fn only_the_exact_returning_operation_allows_a_start() {
        let (_directory, store) = fixture();
        let (installed, operation) = (installed(), operation());
        assert!(!returning(&store, &operation, &installed).unwrap());
        let mut record = Return::planned(&operation, Goal::PreviousRelease, Some(&installed));
        for state in [State::Planned, State::Stopping, State::Returned] {
            record.enter(&store, state).unwrap();
            assert!(!returning(&store, &operation, &installed).unwrap());
        }
        record.enter(&store, State::Returning).unwrap();
        assert!(returning(&store, &operation, &installed).unwrap());

        let mut other = installed.clone();
        other.operation_id = "3".repeat(32);
        assert!(!returning(&store, &operation, &other).unwrap());
        let mut other = installed.clone();
        other.release_digest = operation.release_digest.clone();
        assert!(!returning(&store, &operation, &other).unwrap());
        for phase in ["failed", "needs_reconciliation"] {
            let mut finished = operation.clone();
            finished.phase = phase.into();
            assert!(!returning(&store, &finished, &installed).unwrap());
        }
        record.held(&store, "return_failed", false).unwrap();
        assert!(!returning(&store, &operation, &installed).unwrap());
    }

    #[test]
    fn a_changed_or_unreadable_record_is_an_error() {
        let (_directory, store) = fixture();
        let (installed, operation) = (installed(), operation());
        let mut record = Return::planned(&operation, Goal::PreviousRelease, Some(&installed));
        record.enter(&store, State::Returning).unwrap();
        let path = path(&store, &operation.operation_id).unwrap();
        let valid = store::read_protected(&path, MAXIMUM).unwrap();
        let mut value: serde_json::Value = serde_json::from_slice(&valid).unwrap();
        value["extra"] = serde_json::json!(true);
        for body in [
            &b""[..],
            &valid[..valid.len() / 2],
            &serde_json::to_vec(&value).unwrap(),
        ] {
            store::atomic(&path, body, 0o600).unwrap();
            assert!(returning(&store, &operation, &installed).is_err());
        }
    }

    #[test]
    fn only_a_first_release_that_komizo_stopped_never_ran() {
        let (_directory, store) = fixture();
        let mut operation = operation();
        operation.phase = "failed".into();
        operation.previous_release_digest = None;
        store.create_operation(&operation).unwrap();
        let mut stopped = installed();
        stopped.operation_id = operation.operation_id.clone();
        stopped.release_digest = operation.release_digest.clone();
        stopped.desired_running = false;
        // The owner stopped it.
        assert!(!never_ran(&store, &stopped).unwrap());
        let mut record = Return::planned(&operation, Goal::Nothing, None);
        record.enter(&store, State::Returned).unwrap();
        assert!(never_ran(&store, &stopped).unwrap());
        let mut running = stopped.clone();
        running.desired_running = true;
        assert!(!never_ran(&store, &running).unwrap());
        record.held(&store, "job_failed", false).unwrap();
        assert!(!never_ran(&store, &stopped).unwrap());
    }

    fn admit(store: &Store, operation: &Operation, admission: serde_json::Value) {
        store::atomic(
            &path(store, &operation.operation_id)
                .unwrap()
                .with_file_name("admission.json"),
            &serde_json::to_vec(&admission).unwrap(),
            0o600,
        )
        .unwrap();
        store.create_operation(operation).unwrap();
    }
    /// A deployment that Core interrupted, and the internal operation for it.
    fn resumed() -> (tempfile::TempDir, Store, Operation, Operation) {
        let (directory, store) = fixture();
        let mut target = operation();
        target.phase = "needs_reconciliation".into();
        target.reconciliation_required = true;
        admit(
            &store,
            &target,
            serde_json::json!({"kind":"komizo.admission","version":1,"action":"deploy",
                "operation_id":target.operation_id}),
        );
        let mut internal = operation();
        internal.operation_id = "4".repeat(32);
        (directory, store, target, internal)
    }
    fn internal_admission(target: &Operation, internal: &Operation) -> serde_json::Value {
        serde_json::json!({"kind":"komizo.admission","version":1,"action":"recover",
            "internal":true,"operation_id":internal.operation_id,
            "target_operation":target.operation_id})
    }

    #[test]
    fn only_the_live_internal_operation_may_start_what_its_target_names() {
        let (_directory, store, target, mut internal) = resumed();
        let old = installed();
        let mut new = installed();
        new.operation_id = target.operation_id.clone();
        new.release_digest = target.release_digest.clone();
        let mut record = Return::planned(&target, Goal::PreviousRelease, Some(&old));
        record.enter(&store, State::Returning).unwrap();
        // Nobody finishes it now.
        assert!(!returning(&store, &target, &old).unwrap());
        admit(&store, &internal, internal_admission(&target, &internal));
        assert!(!returning(&store, &internal, &old).unwrap());
        // The internal operation asks this again when it runs.
        assert!(resumable(&store, &target).unwrap());
        assert!(!resumable(&store, &internal).unwrap());
        record.resumed_by = Some(internal.operation_id.clone());
        for (state, installed, other) in [
            (State::Returning, &old, &new),
            (State::Checking, &new, &old),
        ] {
            record.enter(&store, state).unwrap();
            for operation in [&target, &internal] {
                assert!(returning(&store, operation, installed).unwrap());
                assert!(!returning(&store, operation, other).unwrap());
            }
        }
        for state in [State::Planned, State::Stopping, State::Returned] {
            record.enter(&store, state).unwrap();
            for operation in [&target, &internal] {
                assert!(!returning(&store, operation, &old).unwrap());
                assert!(!returning(&store, operation, &new).unwrap());
            }
        }
        record.enter(&store, State::Returning).unwrap();
        internal.transition("failed").unwrap();
        store.save_operation(&internal).unwrap();
        for operation in [&target, &internal] {
            assert!(!returning(&store, operation, &old).unwrap());
        }
    }

    #[test]
    fn a_failed_return_gets_one_more_try_and_an_owner_command_ends_it() {
        let (_directory, store, target, _) = resumed();
        let resumable = || resumable(&store, &target).unwrap();
        // It stopped before the plan, so nothing has changed.
        assert!(resumable());
        let mut record = Return::planned(&target, Goal::PreviousRelease, Some(&installed()));
        for state in [State::Planned, State::Stopping, State::Returning] {
            record.enter(&store, state).unwrap();
            assert!(resumable());
        }
        for reason in ["job_failed", "job_uncertain", "data_may_have_changed"] {
            record.held(&store, reason, false).unwrap();
            assert!(!resumable());
        }
        for (attempts, expected) in [(1, true), (2, false)] {
            record.attempts = attempts;
            record.held(&store, "return_failed", false).unwrap();
            assert_eq!(resumable(), expected);
        }
        record.attempts = 0;
        record.resumptions = RESUMPTIONS;
        record.enter(&store, State::Returning).unwrap();
        assert!(!resumable());
        record.resumptions = 0;
        record.enter(&store, State::Returning).unwrap();
        assert_eq!(unfinished(&store).len(), 1);
        close(&store, "other", "production").unwrap();
        assert!(resumable());
        close(&store, "example", "production").unwrap();
        assert!(!resumable());
        assert!(unfinished(&store).is_empty());
    }

    #[test]
    fn a_second_unfinished_operation_waits_for_the_owner() {
        let (_directory, store, target, mut other) = resumed();
        other.phase = "needs_reconciliation".into();
        other.reconciliation_required = true;
        admit(
            &store,
            &other,
            serde_json::json!({"kind":"komizo.admission","version":1,"action":"stop",
                "operation_id":other.operation_id}),
        );
        assert!(!resumable(&store, &target).unwrap());
        assert!(!resumable(&store, &other).unwrap());
    }

    #[test]
    fn a_start_without_a_plan_waits_for_the_owner() {
        let (_directory, store, target, _) = resumed();
        store::atomic(
            &path(&store, &target.operation_id)
                .unwrap()
                .with_file_name("admission.json"),
            &serde_json::to_vec(&serde_json::json!({"kind":"komizo.admission","version":1,
                "action":"start","operation_id":target.operation_id}))
            .unwrap(),
            0o600,
        )
        .unwrap();
        assert!(!resumable(&store, &target).unwrap());
        Return::planned(&target, Goal::PreparedRelease, Some(&installed()))
            .enter(&store, State::Planned)
            .unwrap();
        assert!(resumable(&store, &target).unwrap());
    }

    #[test]
    fn the_phase_of_an_interruption_is_kept() {
        let (_directory, store) = fixture();
        let mut operation = operation();
        operation.phase = "readiness".into();
        let id = operation.operation_id.clone();
        assert_eq!(interrupted_phase(&store, &id).unwrap(), None);
        store.create_operation(&operation).unwrap();
        store.reconcile_interrupted().unwrap();
        assert_eq!(store.operation(&id).unwrap().phase, "needs_reconciliation");
        assert_eq!(
            interrupted_phase(&store, &id).unwrap().as_deref(),
            Some("readiness")
        );
    }

    #[test]
    fn a_half_done_removal_stays_when_the_creations_move() {
        let (_directory, store) = fixture();
        let id = "2".repeat(32);
        let journal = store.root.join("journal").join(&id);
        for name in [
            "object-network-backend.json",
            "service-creation-api.json",
            "service-removal-api.json",
        ] {
            store::atomic(&journal.join(name), b"{}", 0o600).unwrap();
        }
        archive_creations(&store, &id).unwrap();
        assert!(journal.join("service-removal-api.json").exists());
        assert!(!journal.join("service-creation-api.json").exists());
        assert!(!journal.join("object-network-backend.json").exists());
    }

    #[test]
    fn intents_move_one_by_one_and_a_repeated_move_keeps_every_file() {
        let (_directory, store) = fixture();
        let id = "2".repeat(32);
        let journal = store.root.join("journal").join(&id);
        let write = |name: &str, body: &str| {
            store::atomic(&journal.join(name), body.as_bytes(), 0o600).unwrap()
        };
        for name in ["object-network-backend.json", "service-creation-api.json"] {
            write(name, "creation");
        }
        write("service-removal-api.json", "first");
        write("previous.json", "kept");
        // A stop after the first move.
        move_intent(&journal, "object-network-backend.json").unwrap();
        archive_intents(&store, &id).unwrap();
        write("service-removal-api.json", "second");
        archive_intents(&store, &id).unwrap();
        archive_intents(&store, &id).unwrap();
        let mut finished = fs::read_dir(journal.join("finished"))
            .unwrap()
            .map(|entry| {
                let path = entry.unwrap().path();
                (
                    path.file_name().unwrap().to_str().unwrap().to_owned(),
                    fs::read_to_string(&path).unwrap(),
                )
            })
            .collect::<Vec<_>>();
        finished.sort();
        let expected = [
            ("00000-object-network-backend.json", "creation"),
            ("00000-service-creation-api.json", "creation"),
            ("00000-service-removal-api.json", "first"),
            ("00001-service-removal-api.json", "second"),
        ];
        assert_eq!(
            finished,
            expected.map(|(name, body)| (name.to_owned(), body.to_owned()))
        );
        assert!(journal.join("previous.json").exists());
        assert!(!journal.join("service-removal-api.json").exists());
    }
}
