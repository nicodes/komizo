//! `journal/<operation>/return.json`: what a deployment does with the previous
//! release when it fails. An older Core ignores this file.
use super::{
    capacity::Allocation,
    controller,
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
    /// Known before the stop: this deployment has no return, and why.
    pub impossible: Option<String>,
    /// Why the previous release does not run again.
    pub reason: Option<String>,
    /// The fact behind `reason` could not be observed.
    pub unproven: bool,
    pub attempts: u32,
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
            impossible: None,
            reason: None,
            unproven: false,
            attempts: 0,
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
                && code(&self.impossible)
                && code(&self.reason)
                && (self.state == State::Held) == self.reason.is_some(),
            "invalid return record"
        );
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

/// `operation` failed and is now starting exactly this installed release again.
/// Only then may a service start although an operation is not finished.
pub fn returning(store: &Store, operation: &Operation, installed: &Installed) -> Result<bool> {
    if operation.terminal() || operation.operation_id == installed.operation_id {
        return Ok(false);
    }
    Ok(read(store, &operation.operation_id)?.is_some_and(|record| {
        record.state == State::Returning
            && record.goal == Goal::PreviousRelease
            && record.application == installed.application
            && record.instance == installed.instance
            && record.release_digest == operation.release_digest
            && record.previous_operation_id.as_ref() == Some(&installed.operation_id)
            && record.previous_release_digest.as_ref() == Some(&installed.release_digest)
    }))
}

/// The first release of this instance failed, and Komizo stopped it. Its
/// record says "not running", but no owner asked for that.
pub fn never_ran(store: &Store, installed: &Installed) -> Result<bool> {
    if installed.desired_running || installed.removed {
        return Ok(false);
    }
    let operation = store.operation(&installed.operation_id)?;
    Ok(operation.phase == "failed"
        && read(store, &installed.operation_id)?.is_some_and(|record| {
            record.goal == Goal::Nothing
                && record.state == State::Returned
                && record.release_digest == installed.release_digest
        }))
}

/// Move the finished creation and removal intents of an operation out of the
/// way of a recovery. `reconcile_services` and `reconcile_objects` compare each
/// intent with the installed release, and refuse a record that names another.
///
/// The caller has recorded the object of each intent, or proven it absent, and
/// has not changed the release of the installed record yet. So a stop between
/// two moves leaves intents that a recovery still accepts.
pub fn archive_intents(store: &Store, operation_id: &str) -> Result<()> {
    let journal = path(store, operation_id)?
        .parent()
        .ok_or_else(|| anyhow!("return journal missing"))?
        .to_owned();
    let mut intents = Vec::new();
    for (count, entry) in fs::read_dir(&journal)?.enumerate() {
        ensure!(count < 16384, "return journal exceeds its bound");
        let name = entry?.file_name();
        let Some(name) = name.to_str() else { continue };
        if name.ends_with(".json")
            && ["service-creation-", "service-removal-", "object-"]
                .iter()
                .any(|prefix| name.starts_with(prefix))
        {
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
