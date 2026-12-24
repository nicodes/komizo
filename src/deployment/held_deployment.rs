//! Whether a corrected deployment may repair an instance that is held.
//!
//! A deployment that failed and could not return leaves its instance held: all
//! containers are stopped and all data is kept. A later deployment repairs it
//! without an owner, if every fact below is proven, in order. A fact that does
//! not hold, or that cannot be observed, is a refusal, and the instance stays
//! held.
//!
//! Nothing in this file changes the host or starts a container.
use super::{
    MAX_DOCUMENT_BYTES, jobs,
    model::*,
    return_record::{self, State},
    store::{self, Installed, Operation, Store},
    validation::*,
};
use anyhow::{Result, anyhow, ensure};
use serde_json::json;

/// How many failed operations in a row are read.
const HISTORY: usize = 256;

/// How one job of the held operation ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum JobEnd {
    NeverStarted,
    Completed,
    /// Core itself saw the exit code.
    Failed,
    /// Anything else. The job can have changed the data, and nobody knows how
    /// far it came.
    Unproven,
}

/// What the corrected release does with the jobs that failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Correction {
    /// Each of them has another image or other settings, or no job failed.
    New,
    /// A failed job would run a second time without a change.
    Same,
    /// The corrected release has no job with the name of a failed job.
    Missing,
}

/// One service of the installed release that the backup policy names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct DataService {
    /// It started in the held operation, so the data has already seen it.
    pub(super) started: bool,
    /// The release before ran it with the same image, settings and secrets.
    pub(super) unchanged: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Refusal {
    InstalledChanged,
    AnotherOperation,
    NotStopped,
    HelperRemains,
    JobUncertain,
    JobMissing,
    JobUnchanged,
    MigrationsMissing,
    ContractMissing,
    PolicyRefuses,
    TopologyChanged,
    BackupProgramMissing,
    /// Its first start would change the data before the backup.
    DataServiceNeverRan,
    DeadlineExceeded,
}

impl Refusal {
    pub(super) fn code(self) -> &'static str {
        match self {
            Self::InstalledChanged => "installed_changed",
            Self::AnotherOperation => "another_operation",
            Self::NotStopped => "new_release_not_stopped",
            Self::HelperRemains => "helper_remains",
            Self::JobUncertain => "job_uncertain",
            Self::JobMissing => "job_missing",
            Self::JobUnchanged => "job_unchanged",
            Self::MigrationsMissing => "migrations_missing",
            Self::ContractMissing => "contract_missing",
            Self::PolicyRefuses => "policy_refuses",
            Self::TopologyChanged => "topology_changed",
            Self::BackupProgramMissing => "backup_program_missing",
            Self::DataServiceNeverRan => "data_service_never_ran",
            Self::DeadlineExceeded => "deadline_exceeded",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Verdict {
    /// The deployment may continue, after a new backup if there is data.
    Repair { backup: bool },
    /// `unproven` when the fact could not be observed, rather than observed
    /// as false.
    Refused { refusal: Refusal, unproven: bool },
}

/// The facts a repair relies on. Each method only observes. An error is never
/// a reason to skip a fact.
pub(super) trait Facts {
    fn expired(&self) -> bool;
    /// The installed record belongs to the held operation, or to the release
    /// that this operation could not bring back.
    fn installed_belongs(&mut self) -> Result<bool>;
    /// Each other unresolved operation is a deployment that changed nothing.
    fn others_changed_nothing(&mut self) -> Result<bool>;
    /// Every container of the installed release has exited, by its recorded
    /// identity, and its groups and those of the jobs are empty.
    fn stopped(&mut self) -> Result<bool>;
    /// No task and no helper of a backup remains, of any of these operations.
    fn helpers_gone(&mut self) -> Result<bool>;
    /// An owner looked at the data and recovered the held operation. The owner
    /// then decided what its jobs mean.
    fn owner_recovered(&mut self) -> Result<bool>;
    /// Every job receipt that names the held operation.
    fn jobs(&mut self) -> Result<Vec<JobEnd>>;
    fn correction(&mut self) -> Result<Correction>;
    /// The installed release has a data contract.
    fn contract(&mut self) -> Result<bool>;
    /// The corrected release names each migration of the installed release.
    fn names_migrations(&mut self) -> Result<bool>;
    fn policy_admits(&mut self) -> Result<bool>;
    fn topology_equal(&mut self) -> Result<bool>;
    /// This instance needs a backup, and its volumes are not still empty.
    fn production_data(&mut self) -> Result<bool>;
    fn backup_program(&mut self) -> Result<bool>;
    fn data_services(&mut self) -> Result<Vec<DataService>>;
}

pub(super) fn decide(facts: &mut impl Facts) -> Verdict {
    match prove(facts) {
        Ok(backup) => Verdict::Repair { backup },
        Err(refused) => refused,
    }
}

fn prove(facts: &mut impl Facts) -> Result<bool, Verdict> {
    let holds = observe(facts, Refusal::InstalledChanged, |f| f.installed_belongs())?;
    require(holds, Refusal::InstalledChanged)?;
    let holds = observe(facts, Refusal::AnotherOperation, |f| {
        f.others_changed_nothing()
    })?;
    require(holds, Refusal::AnotherOperation)?;
    let holds = observe(facts, Refusal::NotStopped, |f| f.stopped())?;
    require(holds, Refusal::NotStopped)?;
    let holds = observe(facts, Refusal::HelperRemains, |f| f.helpers_gone())?;
    require(holds, Refusal::HelperRemains)?;

    let data = observe(facts, Refusal::BackupProgramMissing, |f| {
        f.production_data()
    })?;
    if !observe(facts, Refusal::JobUncertain, |f| f.owner_recovered())? {
        let jobs = observe(facts, Refusal::JobUncertain, |f| f.jobs())?;
        require(!jobs.contains(&JobEnd::Unproven), Refusal::JobUncertain)?;
        // Also a job that failed in an earlier repair, so this does not depend
        // on the jobs of the held operation alone.
        match observe(facts, Refusal::JobUnchanged, |f| f.correction())? {
            Correction::New => {}
            Correction::Same => return Err(refused(Refusal::JobUnchanged)),
            Correction::Missing => return Err(refused(Refusal::JobMissing)),
        }
        // A deployment of the release before would run old code on data that a
        // migration has changed, completely or in part.
        if observe(facts, Refusal::ContractMissing, |f| f.contract())? {
            let named = observe(facts, Refusal::MigrationsMissing, |f| f.names_migrations())?;
            require(named, Refusal::MigrationsMissing)?;
        } else {
            // Nothing says what a job that ran, also with success, did to the
            // data, and whether the corrected release knows it.
            let ran = jobs.iter().any(|end| *end != JobEnd::NeverStarted);
            require(!(ran && data), Refusal::ContractMissing)?;
        }
    }

    let holds = observe(facts, Refusal::PolicyRefuses, |f| f.policy_admits())?;
    require(holds, Refusal::PolicyRefuses)?;
    let holds = observe(facts, Refusal::TopologyChanged, |f| f.topology_equal())?;
    require(holds, Refusal::TopologyChanged)?;
    if data {
        let program = observe(facts, Refusal::BackupProgramMissing, |f| f.backup_program())?;
        require(program, Refusal::BackupProgramMissing)?;
        let services = observe(facts, Refusal::DataServiceNeverRan, |f| f.data_services())?;
        require(
            services
                .iter()
                .all(|service| service.started || service.unchanged),
            Refusal::DataServiceNeverRan,
        )?;
    }
    // A fact that was observed after the deadline was not proven in time.
    require(!facts.expired(), Refusal::DeadlineExceeded)?;
    Ok(data)
}

fn refused(refusal: Refusal) -> Verdict {
    Verdict::Refused {
        refusal,
        unproven: false,
    }
}

fn require(holds: bool, refusal: Refusal) -> Result<(), Verdict> {
    if holds { Ok(()) } else { Err(refused(refusal)) }
}

fn observe<F: Facts, T>(
    facts: &mut F,
    refusal: Refusal,
    fact: impl FnOnce(&mut F) -> Result<T>,
) -> Result<T, Verdict> {
    require(!facts.expired(), Refusal::DeadlineExceeded)?;
    fact(facts).map_err(|_| Verdict::Refused {
        refusal,
        unproven: true,
    })
}

/// The operation that holds this instance, also after its recovery. Held ends
/// when another operation changes the installed record: a deployment or a
/// start that is ready. It also ends when an owner stops or removes the
/// instance.
pub(super) fn held(store: &Store, installed: &Installed) -> Result<Option<Operation>> {
    let holding = holding(store, installed)?;
    for (operation, _) in &holding {
        if return_record::owner_ended(store, &operation.operation_id)? {
            return Ok(None);
        }
    }
    let mut latest: Option<((bool, i64), Operation)> = None;
    for (operation, changed_at) in holding {
        let open = !store.reconciled(&operation.operation_id, &operation)?;
        let order = (open, changed_at);
        if latest.as_ref().is_none_or(|(other, _)| order > *other) {
            latest = Some((order, operation));
        }
    }
    Ok(latest.map(|(_, operation)| operation))
}

/// Every operation that ended as held and names this installed record. There
/// are several if a repair failed before it replaced the record.
fn holding(store: &Store, installed: &Installed) -> Result<Vec<(Operation, i64)>> {
    let mut found = Vec::new();
    if installed.removed {
        return Ok(found);
    }
    for id in store.operation_ids()? {
        let operation = store.operation(&id)?;
        if operation.application != installed.application
            || operation.instance != installed.instance
            || !operation.reconciliation_required
        {
            continue;
        }
        if let Some(record) = return_record::read(store, &id)?
            && record.state == State::Held
            && (names_new(&operation, installed) || names_previous(&record, installed))
        {
            found.push((operation, record.changed_at));
        }
    }
    Ok(found)
}

/// A deployment of this instance may try a repair. The proofs come later,
/// before its first effect.
pub(super) fn admits(store: &Store, installed: &Installed) -> Result<bool> {
    let Some(held) = held(store, installed)? else {
        return Ok(false);
    };
    Ok(waiting(store, installed, &held, &[])?.is_some())
}

/// The repairs of this operation that did not finish, oldest first.
pub(super) fn unfinished_repairs(store: &Store, held: &Operation) -> Result<Vec<Operation>> {
    let mut repairs = Vec::new();
    for id in store.operation_ids()? {
        let operation = store.operation(&id)?;
        if operation.application != held.application
            || operation.instance != held.instance
            || operation.ok
            || !operation.terminal()
            || return_record::resumes(store, &id)?.as_ref() != Some(&held.operation_id)
        {
            continue;
        }
        let at = return_record::admission(store, &id)?["evidence"]["admitted_at"]
            .as_i64()
            .ok_or_else(|| anyhow!("internal operation has no time"))?;
        repairs.push((at, operation));
    }
    repairs.sort_by_key(|(at, _)| *at);
    Ok(repairs
        .into_iter()
        .map(|(_, operation)| operation)
        .collect())
}

/// An owner stops or removes the instance, so no deployment starts it again.
pub(super) fn end(store: &Store, installed: &Installed) -> Result<()> {
    for (operation, _) in holding(store, installed)? {
        return_record::end_held(store, &operation)?;
    }
    Ok(())
}

pub(super) fn names_new(operation: &Operation, installed: &Installed) -> bool {
    operation.operation_id == installed.operation_id
        && operation.release_digest == installed.release_digest
}

fn names_previous(record: &return_record::Return, installed: &Installed) -> bool {
    record.previous_operation_id.as_ref() == Some(&installed.operation_id)
        && record.previous_release_digest.as_ref() == Some(&installed.release_digest)
}

/// The operations that waited for a repair when Core stopped, or `None` if
/// another unresolved operation can have changed the instance. `own` are the
/// deployment and the repair that ask.
pub(super) fn waiting(
    store: &Store,
    installed: &Installed,
    held: &Operation,
    own: &[&str],
) -> Result<Option<Vec<Operation>>> {
    let mut waiting = Vec::new();
    for operation in store.unresolved(&installed.application, &installed.instance)? {
        let id = operation.operation_id.as_str();
        if id == held.operation_id || own.contains(&id) {
            continue;
        }
        // The plan of a return comes before the first effect.
        if !operation.reconciliation_required
            || return_record::admission(store, id)?["action"] != "deploy"
            || return_record::read(store, id)?.is_some()
            || !previous(store, id)?.is_some_and(|before| {
                before.operation_id == installed.operation_id
                    && before.release_digest == installed.release_digest
            })
        {
            return Ok(None);
        }
        waiting.push(operation);
    }
    Ok(Some(waiting))
}

/// The installed record when this operation was admitted.
fn previous(store: &Store, operation_id: &str) -> Result<Option<Installed>> {
    ensure!(hex(operation_id, 32), "invalid operation");
    let path = store
        .root
        .join("journal")
        .join(operation_id)
        .join("previous.json");
    if !path.try_exists()? {
        return Ok(None);
    }
    let installed: Installed = serde_json::from_value(bounded_value(
        &store::read_protected(&path, MAX_DOCUMENT_BYTES)?,
        MAX_DOCUMENT_BYTES,
    )?)?;
    installed.validate()?;
    Ok(Some(installed))
}

/// An owner resolved this operation, not a repair and not Core itself.
pub(super) fn owner_recovered(store: &Store, operation: &Operation) -> Result<bool> {
    let id = &operation.operation_id;
    if !store.reconciled(id, operation)? {
        return Ok(false);
    }
    let path = store
        .root
        .join("reconciliations")
        .join(format!("{id}.json"));
    let value = bounded_value(&store::read_protected(&path, 4096)?, 4096)?;
    let by = value["resolved_by"]
        .as_str()
        .ok_or_else(|| anyhow!("invalid reconciliation record"))?;
    Ok(return_record::admission(store, by)?["internal"] != true)
}

/// Every job that failed since a release of this instance was ready, or since
/// an owner recovered it.
pub(super) fn failed_jobs(store: &Store, held: &Operation) -> Result<Vec<jobs::Receipt>> {
    let mut operations = Vec::new();
    let mut next = Some(held.operation_id.clone());
    while let Some(id) = next {
        ensure!(
            operations.len() < HISTORY && !operations.contains(&id),
            "the history of failed operations exceeds its bound"
        );
        let operation = store.operation(&id)?;
        ensure!(
            operation.application == held.application && operation.instance == held.instance,
            "the history leaves its instance"
        );
        if operation.ok || owner_recovered(store, &operation)? {
            break;
        }
        next = previous(store, &id)?.map(|installed| installed.operation_id);
        operations.push(id);
    }
    Ok(jobs::receipts(store, &held.application, &held.instance)?
        .into_iter()
        .filter(|receipt| receipt.phase == "failed" && operations.contains(&receipt.operation_id))
        .collect())
}

pub(super) fn correction(
    store: &Store,
    failed: &[jobs::Receipt],
    corrected: &ReleaseDocument,
) -> Result<Correction> {
    let jobs = &corrected.release.workload.jobs;
    let new = jobs
        .keys()
        .map(|name| work(corrected, name))
        .collect::<Result<Vec<_>>>()?;
    let mut missing = false;
    for receipt in failed {
        let document = store.release(&receipt.release_digest)?;
        // Under any name: a job that was only renamed does the same work.
        if new.contains(&work(&document, &receipt.job)?) {
            return Ok(Correction::Same);
        }
        missing |= !jobs.contains_key(&receipt.job);
    }
    Ok(if missing {
        Correction::Missing
    } else {
        Correction::New
    })
}

/// What a job does: its image, by the digest that Core computes, and its
/// settings. Names, the order of the start and the commit of the release are
/// not part of it. A secret with a new value is also no change, because the
/// same code would run again.
fn work(document: &ReleaseDocument, job: &str) -> Result<Vec<u8>> {
    let container = document
        .release
        .workload
        .jobs
        .get(job)
        .ok_or_else(|| anyhow!("job receipt selects an undeclared job"))?;
    let Artifact::Image { config_digest, .. } = &document.release.artifacts[&container.artifact]
    else {
        return Err(anyhow!("job artifact is not an image"));
    };
    let mut settings = container.clone();
    settings.artifact.clear();
    settings.needs.clear();
    let settings = serde_json::to_string(&settings)?;
    let settings = without_commit(&settings, &document.release.source.revision);
    canonical(&json!({"image":config_digest,"settings":settings}))
}

/// Many releases give their own commit to each container, also in a longer
/// text or in a short form. That alone does not make a job new. A text that
/// only looks like the commit makes two jobs equal, and that is the safe side.
fn without_commit(settings: &str, commit: &str) -> String {
    const SHORT: usize = 7;
    let Some(short) = commit.get(..SHORT) else {
        return settings.to_owned();
    };
    let mut parts = settings.split(short);
    let mut result = parts.next().unwrap_or_default().to_owned();
    for part in parts {
        let more = part
            .bytes()
            .zip(commit.bytes().skip(SHORT))
            .take_while(|(a, b)| a == b)
            .count();
        result.push_str("commit");
        result.push_str(&part[more..]);
    }
    result
}

/// The corrected release names each migration of the installed release. The
/// content of a migration may differ, because that can be the correction.
pub(super) fn names_migrations(installed: &ReleaseDocument, corrected: &ReleaseDocument) -> bool {
    let Some(before) = &installed.release.stateful_contract else {
        return true;
    };
    corrected
        .release
        .stateful_contract
        .as_ref()
        .is_some_and(|after| {
            before.migrations.iter().all(|migration| {
                after
                    .migrations
                    .iter()
                    .any(|other| other.identity == migration.identity)
            })
        })
}

#[cfg(test)]
#[path = "held_deployment_tests.rs"]
mod tests;
