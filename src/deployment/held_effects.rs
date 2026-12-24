//! The repair of a held instance, before the effects of a corrected
//! deployment. `held_deployment.rs` decides; this gathers the facts of the host
//! and makes the new backup.
//!
//! The repair starts only the data services of the installed release, and only
//! if the data knows them. It starts no job. Whatever happens, it ends with
//! every service stopped again.
use super::{
    super::{
        failure::{Failure, Name, Reason},
        held_deployment::{self, Correction, DataService, Facts, JobEnd, Refusal, Verdict},
    },
    return_effects::{self, Host},
    *,
};

/// How long Core tries at its start to stop what an interrupted repair ran.
const AFTER_RESTART: Duration = Duration::from_secs(60);

fn refused(target: &Operation, refusal: &'static str, unproven: bool) -> Failure {
    Failure::new(
        Reason::RepairRefused {
            operation_id: Name::operation(&target.operation_id),
            refusal,
            unproven,
        },
        "the held instance is not repaired and stays as it was",
    )
}

/// Repair the instance that `target` holds, so that `document` can replace the
/// installed release. An error leaves the instance held.
pub(super) fn repair(
    store: &Store,
    policy: &Policy,
    job: &Job,
    target: &Operation,
    document: &ReleaseDocument,
) -> Result<()> {
    let installed = store
        .installed(&target.application, &target.instance)?
        .ok_or_else(|| anyhow!("held instance has no installed release"))?;
    let (mut operation, _) =
        controller::internal(store, target, policy, &job.policy_digest, Some(&installed))?;
    let result = return_effects::contained(|| {
        run(
            store,
            policy,
            job,
            target,
            document,
            &mut operation,
            installed,
        )
    });
    if let Err(error) = &result {
        return_effects::note(store, &operation.operation_id, error);
        if !operation.terminal() {
            operation.transition("failed")?;
            store.save_operation(&operation)?;
        }
    }
    result
}

fn run(
    store: &Store,
    policy: &Policy,
    job: &Job,
    target: &Operation,
    document: &ReleaseDocument,
    operation: &mut Operation,
    mut installed: Installed,
) -> Result<()> {
    let current = store.release(&installed.release_digest)?;
    let host = Host::new(store, policy, target, None, job.deadline)?;
    let own = operation.operation_id.clone();
    let waiting = held_deployment::waiting(store, &installed, target, &[&job.operation_id, &own]);
    let earlier = held_deployment::unfinished_repairs(store, target)?;
    advance(store, operation, "staging")?;
    let stopped = stop(&host, &mut installed, &current, target, &earlier, &own);
    if let Err(error) = &stopped {
        return_effects::note(store, &own, error);
    }
    let mut facts = HostFacts {
        host: &host,
        policy,
        target,
        installed: &installed,
        current: &current,
        corrected: document,
        waiting: waiting.as_ref().ok().and_then(|waiting| waiting.as_deref()),
        unreadable: waiting.is_err(),
        earlier: &earlier,
        stopped: stopped.is_ok(),
        operation: &mut *operation,
        deadline: job.deadline,
    };
    let verdict = held_deployment::decide(&mut facts);
    let backup = match verdict {
        Verdict::Repair { backup } => backup,
        Verdict::Refused { refusal, unproven } => {
            return Err(refused(target, refusal.code(), unproven).into());
        }
    };
    super::super::fault::point("repair-decided")?;
    if backup {
        make_backup(
            &host,
            policy,
            job,
            target,
            &current,
            &mut installed,
            operation,
        )?;
    }
    super::super::fault::point("repair-backup-made")?;
    // The held operation comes last, because it holds the instance.
    for resolved in waiting?.unwrap_or_default().iter().chain([target]) {
        if !store.reconciled(&resolved.operation_id, resolved)? {
            store::atomic(
                &store
                    .root
                    .join("reconciliations")
                    .join(format!("{}.json", resolved.operation_id)),
                &canonical(&json!({"resolved_by":own}))?,
                0o600,
            )?;
        }
    }
    super::super::fault::point("repair-recorded")?;
    if operation.phase == "staging" {
        advance(store, operation, "jobs")?;
    }
    advance(store, operation, "ready")
}

/// Start the data services of the installed release, make the backup and stop
/// them again, also if the backup fails.
fn make_backup(
    host: &Host<'_>,
    policy: &Policy,
    job: &Job,
    target: &Operation,
    current: &ReleaseDocument,
    installed: &mut Installed,
    operation: &mut Operation,
) -> Result<()> {
    let store = host.store;
    let own = operation.operation_id.clone();
    // The new backup replaces the pointer. An owner can still find the backup
    // from before the failed deployment, because Komizo deletes no export.
    if let Some(body) = read_backup_pointer(store, installed)? {
        store::atomic(
            &store
                .root
                .join("journal")
                .join(&own)
                .join("backup-before.json"),
            &body,
            0o600,
        )?;
    }
    let before = capacity::allocation(store, &installed.application, &installed.instance)?;
    let result = return_effects::contained(|| {
        let capacity = capacity::read(Path::new("/etc/komizo/capacity.json"))?;
        capacity::reserve(store, &capacity, policy, current, job, true)?;
        if operation.phase == "staging" {
            advance(store, operation, "jobs")?;
        }
        start_data(host, policy, current, installed, &own)
            .map_err(|error| error.context(refused(target, "data_service_failed", false)))?;
        super::super::fault::point("repair-data-started")?;
        backup(
            store,
            policy,
            installed,
            operation,
            job.deadline,
            &mut BackupProgress::embedded(),
        )
        .map_err(|error| error.context(refused(target, "backup_failed", false)))
    });
    // Its own time: the deadline can be the reason of the failure.
    let deadline = host
        .system
        .deadline
        .max(Instant::now() + Duration::from_secs(60));
    let after = Host::new(store, policy, target, None, deadline)?;
    let stopped = stop(&after, installed, current, target, &[], &own);
    capacity::put_back(
        store,
        &installed.application,
        &installed.instance,
        before.as_ref(),
        None,
    )?;
    if let Err(error) = stopped {
        return Err(error.context(refused(target, Refusal::NotStopped.code(), false)));
    }
    result
}

fn start_data(
    host: &Host<'_>,
    policy: &Policy,
    current: &ReleaseDocument,
    installed: &mut Installed,
    own: &str,
) -> Result<()> {
    let store = host.store;
    system::instance_allocation(store, &host.system, policy, &installed.instance)?;
    installed.desired_running = true;
    store.save_installed(installed)?;
    install_missing(store, installed, current, true, &host.system, own)?;
    wanted(store, installed, true, &host.system, own)?;
    for name in order(current)? {
        if holds_data(policy, &name) && current.release.workload.services.contains_key(&name) {
            start_service(
                store,
                policy,
                installed,
                current,
                &name,
                &host.engine,
                &host.system,
            )?;
        }
    }
    Ok(())
}

fn holds_data(policy: &Policy, service: &str) -> bool {
    policy
        .backup
        .as_ref()
        .is_some_and(|task| task.services.iter().any(|name| name == service))
}

/// Stop every service of the installed release by its recorded identity, and
/// keep it. `earlier` are the repairs that did not finish: they can have left
/// a unit or a container that is not on record yet.
fn stop(
    host: &Host<'_>,
    installed: &mut Installed,
    current: &ReleaseDocument,
    target: &Operation,
    earlier: &[Operation],
    own: &str,
) -> Result<()> {
    let store = host.store;
    installed.desired_running = false;
    store.save_installed(installed)?;
    let mut writers = vec![target.operation_id.as_str()];
    writers.extend(earlier.iter().map(|repair| repair.operation_id.as_str()));
    if !writers.contains(&own) {
        writers.push(own);
    }
    for id in &writers {
        super::super::recovery::reconcile_units(
            store,
            &installed.application,
            &installed.instance,
            id,
            host.system.deadline,
        )?;
    }
    host.forget_absent(installed)?;
    // The unit of a service was written last by one of these operations, and
    // only the intents of that one explain its bytes.
    let mut found = Err(anyhow!("no operation explains the installed units"));
    for id in writers.iter().rev() {
        found = reconcile_container_ids(store, installed, current, &host.engine, id);
        if found.is_ok() {
            break;
        }
    }
    found?;
    let mut names = order(current)?;
    names.reverse();
    let mut results = Vec::new();
    for name in names {
        if let Some(record) = installed.resources.containers.get(&name) {
            results.push(stop_owned_service(
                store,
                own,
                installed,
                current,
                &name,
                record,
                &host.engine,
            ));
        }
    }
    results.push(wanted(store, installed, false, &host.system, own));
    results.into_iter().collect()
}

/// Core stopped during a repair. Stop its data services before a request is
/// accepted: a client that sees a running instance would ask for a backup, and
/// a held instance refuses that. A failure leaves the rest to the next repair.
pub(super) fn after_restart(store: &Store) {
    let Ok(instances) = proxy::instances(store) else {
        return;
    };
    let deadline = Instant::now() + AFTER_RESTART;
    for mut installed in instances {
        if installed.removed || !installed.desired_running {
            continue;
        }
        let Ok(Some(target)) = held_deployment::held(store, &installed) else {
            continue;
        };
        let Ok(earlier) = held_deployment::unfinished_repairs(store, &target) else {
            continue;
        };
        // A held instance runs only during a repair.
        let Some(last) = earlier.last().map(|repair| repair.operation_id.clone()) else {
            continue;
        };
        let result = return_effects::contained(|| {
            let (policy, _) =
                controller::policy(Path::new(observation::POLICIES), &installed.application)?;
            let current = store.release(&installed.release_digest)?;
            let host = Host::new(store, &policy, &target, None, deadline)?;
            stop(&host, &mut installed, &current, &target, &earlier, &last)?;
            // Without the memory for the start.
            let allocation =
                capacity::allocation(store, &installed.application, &installed.instance)?;
            capacity::put_back(
                store,
                &installed.application,
                &installed.instance,
                allocation.as_ref(),
                None,
            )
        });
        if let Err(error) = result {
            return_effects::note(store, &last, &error);
        }
    }
}

struct HostFacts<'a> {
    host: &'a Host<'a>,
    policy: &'a Policy,
    target: &'a Operation,
    installed: &'a Installed,
    current: &'a ReleaseDocument,
    corrected: &'a ReleaseDocument,
    waiting: Option<&'a [Operation]>,
    /// `waiting` could not be observed.
    unreadable: bool,
    earlier: &'a [Operation],
    stopped: bool,
    operation: &'a mut Operation,
    deadline: Instant,
}

impl HostFacts<'_> {
    /// The held operation replaced the installed release with its own.
    fn new_release(&self) -> bool {
        held_deployment::names_new(self.target, self.installed)
    }
}

impl Facts for HostFacts<'_> {
    fn expired(&self) -> bool {
        Instant::now() >= self.deadline
    }
    fn installed_belongs(&mut self) -> Result<bool> {
        Ok(held_deployment::held(self.host.store, self.installed)?
            .is_some_and(|held| held.operation_id == self.target.operation_id))
    }
    fn others_changed_nothing(&mut self) -> Result<bool> {
        ensure!(!self.unreadable, "another operation cannot be read");
        Ok(self.waiting.is_some())
    }
    fn stopped(&mut self) -> Result<bool> {
        Ok(self.stopped
            && super::super::cgroups::jobs_empty(
                &self.installed.application,
                &self.installed.instance,
            )?)
    }
    fn helpers_gone(&mut self) -> Result<bool> {
        let store = self.host.store;
        let operations = [self.target]
            .into_iter()
            .chain(self.earlier)
            .chain(self.waiting.unwrap_or_default());
        for operation in operations {
            reconcile_tasks(store, operation, &self.host.system)?;
            // The original program proves that no helper of its backup and no
            // plain copy of the data remains.
            if capture_residue(store, &operation.operation_id)? {
                let cleanup = capture_cleanup(store, operation, self.deadline)?;
                if self.operation.phase == "staging" {
                    advance(store, self.operation, "jobs")?;
                }
                run_capture_cleanup(store, operation, &self.operation.operation_id, &cleanup)?;
            }
        }
        Ok(true)
    }
    fn owner_recovered(&mut self) -> Result<bool> {
        held_deployment::owner_recovered(self.host.store, self.target)
    }
    fn jobs(&mut self) -> Result<Vec<JobEnd>> {
        if !self.new_release() {
            // Its release never replaced the installed one, or was removed
            // again after the proof that the data is unchanged.
            return Ok(Vec::new());
        }
        Ok(
            jobs::ends(self.host.store, self.current, self.installed, self.deadline)?
                .into_iter()
                .map(|end| match end {
                    jobs::End::NeverStarted => JobEnd::NeverStarted,
                    jobs::End::Completed => JobEnd::Completed,
                    jobs::End::Failed => JobEnd::Failed,
                    jobs::End::Uncertain => JobEnd::Unproven,
                })
                .collect(),
        )
    }
    fn correction(&mut self) -> Result<Correction> {
        let store = self.host.store;
        let failed = held_deployment::failed_jobs(store, self.target)?;
        held_deployment::correction(store, &failed, self.corrected)
    }
    fn contract(&mut self) -> Result<bool> {
        Ok(self.current.release.stateful_contract.is_some())
    }
    fn names_migrations(&mut self) -> Result<bool> {
        Ok(held_deployment::names_migrations(
            self.current,
            self.corrected,
        ))
    }
    fn policy_admits(&mut self) -> Result<bool> {
        Ok(self
            .policy
            .admit(&self.corrected.release, &self.installed.instance)
            .and_then(|()| proxy::check_routes(&self.corrected.release))
            .is_ok())
    }
    fn topology_equal(&mut self) -> Result<bool> {
        Ok(retained_topology(self.current, self.corrected).is_ok())
    }
    fn production_data(&mut self) -> Result<bool> {
        Ok(
            needs_backup(self.policy, &self.installed.instance, self.current)
                && !data::fresh_empty(self.host.store, self.installed, &self.host.engine)?,
        )
    }
    fn backup_program(&mut self) -> Result<bool> {
        Ok(self.policy.backup.is_some())
    }
    fn data_services(&mut self) -> Result<Vec<DataService>> {
        let store = self.host.store;
        let before = return_resume::journalled(store, self.target)?
            .map(|installed| {
                let document = store.release(&installed.release_digest)?;
                Ok::<_, anyhow::Error>((installed, document))
            })
            .transpose()?;
        let mut services = Vec::new();
        for name in self.current.release.workload.services.keys() {
            if !holds_data(self.policy, name) {
                continue;
            }
            let started = match self.installed.resources.containers.get(name) {
                Some(record) if !record.id.is_empty() => !return_effects::never_started(
                    &self
                        .host
                        .engine
                        .container_metadata(
                            record,
                            &self.installed.application,
                            &self.installed.instance,
                            name,
                        )?
                        .ok_or_else(|| anyhow!("recorded service container is missing"))?,
                ),
                _ => false,
            };
            services.push(DataService {
                started,
                // The release from before the held operation is still installed,
                // and it ran.
                unchanged: match &before {
                    Some((installed, document)) => return_effects::unchanged(
                        name,
                        (self.installed, self.current),
                        (installed, document),
                    )?,
                    None => false,
                },
            });
        }
        Ok(services)
    }
}
