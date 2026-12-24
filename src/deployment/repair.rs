//! What an operation without a proven end needs from its owner.
//!
//! This only reads. The host sends codes and names, and the client makes the
//! text from them, because only the client knows how its owner calls the host.
use super::{
    engine::Engine,
    jobs,
    model::{JobEnd, JobOutcome},
    return_record::{self, State},
    store::{Installed, Operation, Store},
    validation::*,
};
use anyhow::{Result, anyhow};
use serde::Serialize;
use serde_json::{Map, Value, json};
use std::time::Instant;

/// The first command that works now.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Step {
    /// Another operation, or a job, still runs on this instance.
    Wait,
    /// A container of the held instance may still run.
    Stop,
    /// `recover` needs the evidence of the owner for the jobs.
    Evidence,
    Recover,
}

/// What brings the application back after `recover`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Then {
    /// The old release is installed again. A start runs it.
    StartPrevious,
    /// All jobs of the installed release passed. A start runs it.
    StartInstalled,
    /// Only a deployment helps, because a start runs no job.
    Deploy,
    /// The operation did not change what runs.
    Nothing,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(super) struct Repair {
    /// The operation to recover. It can differ from the one that was asked for.
    pub operation_id: String,
    pub application: String,
    pub instance: String,
    pub action: String,
    /// The release that a request for this recovery names.
    pub release_digest: String,
    /// The end is Held, and why.
    pub held: Option<String>,
    /// The fact behind `held` could not be observed.
    pub unproven: bool,
    /// The operation that works on this instance now.
    pub working: Option<String>,
    pub step: Step,
    pub then: Then,
    pub jobs: Vec<JobEnd>,
    /// The jobs of `jobs` whose container still exists, so that its log does.
    pub logs: Vec<String>,
    /// The instance is meant to run. A deployment then activates its release.
    pub running: bool,
    /// A corrected deployment activates after recovery until the owner stops it.
    pub deployment_activates: bool,
}

impl Repair {
    /// For the error line: names, codes and numbers only.
    pub(super) fn facts(&self) -> Map<String, Value> {
        let mut facts = Map::new();
        if let Some(held) = &self.held {
            facts.insert("held".into(), json!(held));
        }
        facts.insert("recover".into(), json!(self.step));
        facts.insert("then".into(), json!(self.then));
        if let Some(job) = self.jobs.first() {
            facts.insert("job".into(), json!(job.job));
            facts.insert("job_end".into(), json!(job.end));
            if let Some(code) = job.exit_code {
                facts.insert("job_exit_code".into(), json!(code));
            }
        }
        facts
    }
}

pub(super) fn of(
    store: &Store,
    operation: &Operation,
    deadline: Instant,
) -> Result<Option<Repair>> {
    let engine = Engine { deadline };
    observe(store, operation, deadline, |id| {
        if !engine.exists("container", id)? {
            return Ok(None);
        }
        Ok(Some(
            engine.inspect("container", id)?["State"]["Running"] != false,
        ))
    })
}

fn observe(
    store: &Store,
    operation: &Operation,
    deadline: Instant,
    // Whether a container runs, or `None` if it is certainly gone.
    container: impl Fn(&str) -> Result<Option<bool>>,
) -> Result<Option<Repair>> {
    // Komizo's own operation finishes another one, and that one needs the owner.
    let operation = match return_record::resumes(store, &operation.operation_id)? {
        Some(target) => store.operation(&target)?,
        None => operation.clone(),
    };
    let id = &operation.operation_id;
    if !operation.reconciliation_required || store.reconciled(id, &operation)? {
        return Ok(None);
    }
    let (application, instance) = (&operation.application, &operation.instance);
    let admission = store.root.join("journal").join(id).join("admission.json");
    if !admission.try_exists()? {
        // A recovery reads it too, so no command would work.
        return Ok(None);
    }
    let admission = crate::strict::value(&super::store::read_protected(&admission, 16384)?, 16384)?;
    let action = admission["action"]
        .as_str()
        .filter(|action| name(action))
        .ok_or_else(|| anyhow!("the action of the operation is missing"))?
        .to_owned();
    let runs_release = ["deploy", "start", "restart"].contains(&action.as_str());
    let working = store
        .unresolved(application, instance)?
        .into_iter()
        .find(|other| !other.terminal())
        .map(|other| other.operation_id);
    let record = return_record::read(store, id)?.filter(|record| record.state == State::Held);
    let installed = store.installed(application, instance)?;
    let current = installed.as_ref().filter(|installed| !installed.removed);
    let mut jobs = Vec::new();
    let mut then = if runs_release {
        Then::Deploy
    } else {
        Then::Nothing
    };
    if let Some(current) = current.filter(|_| runs_release) {
        let document = store.release(&current.release_digest)?;
        if current.operation_id == *id {
            jobs = jobs::open(store, &document, current, deadline)?;
        }
        let mut passed = jobs.is_empty();
        for job in document.release.workload.jobs.keys() {
            passed &= jobs::completed(store, &document, job, current).unwrap_or(false);
        }
        if passed {
            then = if record.is_some() && current.operation_id != *id {
                Then::StartPrevious
            } else {
                Then::StartInstalled
            };
        }
    }
    let step = if working.is_some() || jobs.iter().any(|job| job.end == JobOutcome::Running) {
        Step::Wait
    } else if record.is_some() && may_run(current, &container) {
        Step::Stop
    } else if !jobs.is_empty() {
        Step::Evidence
    } else {
        Step::Recover
    };
    // An uncertain answer is an error: the text says that a container is gone.
    let mut logs = Vec::new();
    for job in &jobs {
        if container(&job.container_id)?.is_some() {
            logs.push(job.job.clone());
        }
    }
    let running = current.is_some_and(|installed| installed.desired_running);
    let deployment_activates = match current {
        Some(current) => super::held_deployment::held(store, current)?.is_some(),
        None => false,
    };
    Ok(Some(Repair {
        operation_id: id.clone(),
        application: application.clone(),
        instance: instance.clone(),
        action,
        release_digest: installed.map_or_else(
            || operation.release_digest.clone(),
            |installed| installed.release_digest,
        ),
        held: record.as_ref().and_then(|record| record.reason.clone()),
        unproven: record.is_some_and(|record| record.unproven),
        working,
        step,
        then,
        jobs,
        logs,
        running,
        deployment_activates,
    }))
}

/// A held instance is stopped. If that is not certain, a stop comes first.
fn may_run(
    installed: Option<&Installed>,
    container: impl Fn(&str) -> Result<Option<bool>>,
) -> bool {
    installed.is_some_and(|installed| {
        installed.desired_running
            || installed
                .resources
                .containers
                .values()
                .filter(|record| !record.id.is_empty())
                .any(|record| container(&record.id).map_or(true, |runs| runs == Some(true)))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::deployment::{
        return_record::{Goal, Return},
        store,
    };
    use std::time::Duration;

    struct Fixture {
        _directory: tempfile::TempDir,
        store: Store,
        operation: Operation,
        installed: Installed,
    }
    impl Fixture {
        /// A deployment that is held, with the new release installed.
        fn new(reason: &str) -> Self {
            let directory = tempfile::tempdir().unwrap();
            let root = directory.path().canonicalize().unwrap().join("state");
            let store = Store::new(root).unwrap();
            let document = read_release(include_bytes!(
                "../../tests/fixtures/deployment/release.json"
            ))
            .unwrap();
            store.save_release(&document).unwrap();
            let operation = Operation {
                kind: "komizo.operation".into(),
                version: 1,
                operation_id: "2".repeat(32),
                application: "mailroom".into(),
                instance: "production".into(),
                release_digest: document.digest.clone(),
                phase: "needs_reconciliation".into(),
                ok: false,
                previous_release_digest: Some(document.digest.clone()),
                reconciliation_required: true,
                backup: None,
            };
            let installed = Installed {
                kind: "komizo.installed".into(),
                version: 1,
                application: "mailroom".into(),
                instance: "production".into(),
                release_digest: document.digest.clone(),
                operation_id: operation.operation_id.clone(),
                desired_running: false,
                removed: false,
                expires_at: None,
                resources: Default::default(),
                secret_snapshots: Default::default(),
            };
            store.save_installed(&installed).unwrap();
            let fixture = Self {
                _directory: directory,
                store,
                operation,
                installed,
            };
            fixture.admit(&fixture.operation, json!({"action":"deploy"}));
            let mut previous = fixture.installed.clone();
            previous.operation_id = "1".repeat(32);
            Return::planned(&fixture.operation, Goal::PreviousRelease, Some(&previous))
                .held(&fixture.store, reason, false)
                .unwrap();
            fixture
        }
        fn admit(&self, operation: &Operation, mut admission: Value) {
            admission["kind"] = json!("komizo.admission");
            admission["version"] = json!(1);
            admission["operation_id"] = json!(operation.operation_id);
            let journal = self
                .store
                .root
                .join("journal")
                .join(&operation.operation_id);
            store::atomic(
                &journal.join("admission.json"),
                &serde_json::to_vec(&admission).unwrap(),
                0o600,
            )
            .unwrap();
            self.store.create_operation(operation).unwrap();
        }
        fn other(&self, id: &str, phase: &str) -> Operation {
            let mut other = self.operation.clone();
            other.operation_id = id.repeat(32);
            other.phase = phase.into();
            other.ok = phase == "ready";
            other.reconciliation_required = false;
            other
        }
        fn see(&self, operation: &Operation, runs: bool) -> Option<Repair> {
            let deadline = Instant::now() + Duration::from_secs(5);
            observe(&self.store, operation, deadline, |_| Ok(Some(runs))).unwrap()
        }
    }

    #[test]
    fn a_held_release_is_recovered_and_then_started() {
        let mut fixture = Fixture::new("data_may_have_changed");
        let found = fixture.see(&fixture.operation, false).unwrap();
        assert_eq!(
            (found.step, found.then),
            (Step::Recover, Then::StartInstalled)
        );
        assert_eq!(found.held.as_deref(), Some("data_may_have_changed"));
        assert!(found.deployment_activates);
        assert_eq!(
            Value::Object(found.facts()),
            json!({"held":"data_may_have_changed","recover":"recover","then":"start_installed"})
        );
        // The return failed after it had installed the old release again.
        fixture.installed.operation_id = "1".repeat(32);
        fixture.store.save_installed(&fixture.installed).unwrap();
        let found = fixture.see(&fixture.operation, false).unwrap();
        assert_eq!(
            (found.step, found.then),
            (Step::Recover, Then::StartPrevious)
        );
        assert!(found.deployment_activates);
        return_record::end_held(&fixture.store, &fixture.operation).unwrap();
        assert!(
            !fixture
                .see(&fixture.operation, false)
                .unwrap()
                .deployment_activates
        );
    }

    #[test]
    fn a_held_instance_that_may_run_is_stopped_first() {
        let mut fixture = Fixture::new("new_release_not_stopped");
        fixture.installed.desired_running = true;
        fixture.store.save_installed(&fixture.installed).unwrap();
        let found = fixture.see(&fixture.operation, false).unwrap();
        assert_eq!(found.step, Step::Stop);
    }

    #[test]
    fn a_recovered_operation_needs_nothing() {
        let fixture = Fixture::new("return_failed");
        let by = fixture.other("3", "ready");
        fixture.admit(&by, json!({"action":"recover"}));
        std::fs::create_dir_all(fixture.store.root.join("reconciliations")).unwrap();
        store::atomic(
            &fixture
                .store
                .root
                .join("reconciliations")
                .join(format!("{}.json", fixture.operation.operation_id)),
            &serde_json::to_vec(&json!({"resolved_by":by.operation_id})).unwrap(),
            0o600,
        )
        .unwrap();
        assert_eq!(fixture.see(&fixture.operation, false), None);
        assert_eq!(fixture.see(&by, false), None);
    }

    #[test]
    fn the_own_operation_of_komizo_leads_to_the_one_that_needs_its_owner() {
        let fixture = Fixture::new("return_failed");
        let target = json!({"action":"recover","internal":true,
            "target_operation":fixture.operation.operation_id});
        let failed = fixture.other("4", "failed");
        fixture.admit(&failed, target.clone());
        let found = fixture.see(&failed, false).unwrap();
        assert_eq!(found.operation_id, fixture.operation.operation_id);
        assert_eq!(found.step, Step::Recover);
        // While one works, the owner waits.
        let working = fixture.other("5", "jobs");
        fixture.admit(&working, target);
        let found = fixture.see(&fixture.operation, false).unwrap();
        assert_eq!(found.step, Step::Wait);
        assert_eq!(found.working, Some(working.operation_id));
    }

    #[test]
    fn a_removed_first_release_and_another_action_need_no_start() {
        let fixture = Fixture::new("job_failed");
        std::fs::remove_file(
            fixture
                .store
                .root
                .join("instances/mailroom--production.json"),
        )
        .unwrap();
        let found = fixture.see(&fixture.operation, false).unwrap();
        assert_eq!((found.step, found.then), (Step::Recover, Then::Deploy));
        let mut backup = fixture.other("6", "needs_reconciliation");
        backup.reconciliation_required = true;
        fixture.admit(&backup, json!({"action":"backup"}));
        let found = fixture.see(&backup, true).unwrap();
        assert_eq!((found.step, found.then), (Step::Recover, Then::Nothing));
        assert_eq!(found.held, None);
    }
}
