//! Return to the release that ran before a failed deployment.
//!
//! The order protects the data: stop the new release, prove what it did,
//! record the decision, and only then change anything that the proof used.
//! Nothing here removes a volume or starts a job. A container is stopped or
//! removed only by its recorded identity. Every failure ends as held: the
//! containers are stopped and all data is kept.
use super::{
    super::return_record::{self, Goal, Return, State},
    return_decision::{self, Backup, JobEnd, Verdict},
    *,
};

/// The longest part of the remaining time that a deployment leaves for its
/// return, and the smallest share of the time that it keeps for itself.
const RESERVE: Duration = Duration::from_secs(180);

pub(super) struct Plan {
    pub(super) record: Return,
    pub(super) previous: Option<Installed>,
    /// The new release must be ready before this time.
    pub(super) work: Instant,
    /// The return must be complete before this time.
    pub(super) back: Instant,
}

/// The time that is left for the new release. With no return, all of it.
pub(super) fn work_deadline(now: Instant, deadline: Instant, returns: bool) -> Instant {
    if !returns {
        return deadline;
    }
    let remaining = deadline.saturating_duration_since(now);
    deadline - RESERVE.min(remaining / 3)
}

fn pointer(store: &Store, installed: &Installed) -> Result<(String, String)> {
    let (body, value) = pointer_value(store, installed)?;
    let operation = value["operation_id"]
        .as_str()
        .filter(|id| hex(id, 32))
        .ok_or_else(|| anyhow!("backup operation missing"))?
        .to_owned();
    Ok((document_digest(&body), operation))
}

fn pointer_value(store: &Store, installed: &Installed) -> Result<(Vec<u8>, serde_json::Value)> {
    let body = store::read_protected(
        &store.root.join("backups").join(format!(
            "{}.json",
            Store::instance_key(&installed.application, &installed.instance)?
        )),
        4096,
    )?;
    let value = bounded_value(&body, 4096)?;
    Ok((body, value))
}

/// The backup of the previous release from before its stop. A start makes one
/// itself, and that operation is not finished yet.
fn proven_backup(
    store: &Store,
    operation: &Operation,
    previous: &Installed,
) -> Result<(String, String)> {
    let (body, value) = pointer_value(store, previous)?;
    if value["operation_id"] == operation.operation_id.as_str() {
        ensure!(
            value["release_digest"] == previous.release_digest
                && value["installed_operation_id"] == previous.operation_id
                && export_complete(store, &operation.operation_id, &operation.operation_id)?,
            "the backup of this start is not complete"
        );
    } else {
        require_backup(store, previous)?;
        ensure!(
            pointer_value(store, previous)?.0 == body,
            "the backup changed while it was proven"
        );
    }
    pointer(store, previous)
}

/// The recorded export files still exist, with their recorded sizes. Only the
/// operation `own`, which made its backup itself, may be unfinished.
fn export_complete(store: &Store, operation_id: &str, own: &str) -> Result<bool> {
    let operation = store.operation(operation_id)?;
    let Some(backup) = operation
        .backup
        .as_ref()
        .filter(|backup| (operation.ok || operation_id == own) && backup.status == "ready")
    else {
        return Ok(false);
    };
    let directory = store.root.join("exports").join(operation_id);
    for file in &backup.files {
        let path = directory.join(&file.name);
        if !path.try_exists()?
            || store::open_protected(&path, file.size_bytes)?
                .metadata()?
                .len()
                != file.size_bytes
        {
            return Ok(false);
        }
    }
    Ok(true)
}

fn admits(policy: &Policy, document: &ReleaseDocument, installed: &Installed) -> bool {
    present_policy::admits(policy, document, installed).is_ok()
}

fn saved_prepared(store: &Store, operation_id: &str) -> PathBuf {
    store
        .root
        .join("journal")
        .join(operation_id)
        .join("prepared.json")
}

/// What the deployment replaces, and the capacity that it had before.
pub(super) struct Before<'a> {
    pub(super) goal: Goal,
    pub(super) previous: Option<&'a Installed>,
    pub(super) allocation: Option<capacity::Allocation>,
}

/// Prove and record what a return needs, before the first effect on the
/// previous release. An error here means that nothing has changed.
pub(super) fn plan(
    store: &Store,
    policy: &Policy,
    operation: &Operation,
    document: &ReleaseDocument,
    before: Before<'_>,
    deadline: Instant,
) -> Result<Plan> {
    let Before { goal, previous, .. } = before;
    let mut record = Return::planned(operation, goal, previous);
    let mut impossible = None;
    if let Some(previous) = previous
        && needs_backup(policy, &previous.instance, document)
    {
        match proven_backup(store, operation, previous) {
            Ok((pointer_sha256, operation_id)) => {
                if !export_complete(store, &operation_id, &operation.operation_id).unwrap_or(false)
                {
                    impossible = Some("backup_missing");
                }
                record.backup = Some(return_record::Backup {
                    pointer_sha256,
                    operation_id,
                });
            }
            // A start without a backup has accepted volumes that are still
            // empty. The decision proves this again.
            Err(error) if goal == Goal::PreviousRelease => return Err(error),
            Err(_) => {}
        }
    }
    if goal == Goal::PreviousRelease {
        let previous = previous.ok_or_else(|| anyhow!("return target missing"))?;
        if !admits(policy, &store.release(&previous.release_digest)?, previous) {
            impossible = Some("policy_refuses");
        }
        if impossible.is_none() {
            let allocation =
                system::protected_allocation(store, &previous.application, &previous.instance)?;
            record.kernel_allocation = Some(return_record::KernelAllocation {
                limits: allocation.limits,
                controls: allocation.controls,
            });
        }
    }
    if goal == Goal::PreparedRelease {
        let prepared = prepared_path(store, &operation.application, &operation.instance)?;
        store::atomic(
            &saved_prepared(store, &operation.operation_id),
            &store::read_protected(&prepared, MAX_DOCUMENT_BYTES)?,
            0o600,
        )?;
    }
    record.allocation = before.allocation;
    record.impossible = impossible.map(str::to_owned);
    record.enter(store, State::Planned)?;
    let returns = goal == Goal::PreviousRelease && impossible.is_none();
    Ok(Plan {
        record,
        previous: previous.cloned(),
        work: work_deadline(Instant::now(), deadline, returns),
        back: deadline + return_record::GRACE,
    })
}

/// The new release passed its checks, but its last record was not written.
/// Such a release is never returned.
#[derive(Clone, Copy, Debug)]
pub(super) struct Accepted;
impl std::fmt::Display for Accepted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the release passed its checks and keeps running")
    }
}

/// Run the effects that follow the plan. If they fail or panic, settle the
/// instance. The error then says whether the instance is as it was before.
pub(super) fn attempt(
    store: &Store,
    policy: &Policy,
    operation: &mut Operation,
    mut plan: Plan,
    effects: impl FnOnce(&mut Operation, Instant) -> Result<()>,
) -> Result<()> {
    let work = plan.work;
    let result = contained(|| effects(operation, work));
    let Err(error) = result else { return Ok(()) };
    if operation.terminal() || error.downcast_ref::<Accepted>().is_some() {
        return Err(error);
    }
    match contained(|| settle(store, policy, operation, &mut plan)) {
        Ok(true) => Err(error.context(super::super::failure::Returned)),
        Ok(false) => Err(error),
        Err(unsettled) => {
            // Nothing more is stopped or removed. The state on disk says how
            // far the return came.
            note(store, &operation.operation_id, &unsettled);
            Err(error)
        }
    }
}

pub(super) fn contained<T>(effect: impl FnOnce() -> Result<T>) -> Result<T> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(effect))
        .unwrap_or_else(|_| Err(anyhow!("native effects ended unexpectedly")))
}

/// Keep why the return itself failed. The text stays on the host, and it
/// contains no command output that could hold a private value.
pub(super) fn note(store: &Store, operation_id: &str, error: &anyhow::Error) {
    let text = error.downcast_ref::<StartupFailure>().map_or_else(
        || {
            error
                .root_cause()
                .to_string()
                .lines()
                .next()
                .unwrap_or("")
                .to_owned()
        },
        ToString::to_string,
    );
    let _ = store::atomic(
        &store
            .root
            .join("journal")
            .join(operation_id)
            .join("return-failure.json"),
        &serde_json::to_vec(&json!({"kind":"komizo.return-failure","version":1,
            "operation_id":operation_id,"context":text.chars().take(512).collect::<String>()}))
        .unwrap_or_default(),
        0o600,
    );
}

/// Whose record is installed. The new release is recorded only after the
/// previous one has stopped and lost its containers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Side {
    New,
    Previous,
}

pub(super) struct Host<'a> {
    pub(super) store: &'a Store,
    /// The policy that admitted the deployment.
    admitted: &'a Policy,
    pub(super) operation: &'a Operation,
    pub(super) engine: Engine,
    pub(super) system: System,
    pub(super) document: ReleaseDocument,
    pub(super) previous: Option<(Installed, ReleaseDocument)>,
}

/// `true` when the instance is as it was before the deployment.
pub(super) fn settle(
    store: &Store,
    policy: &Policy,
    operation: &Operation,
    plan: &mut Plan,
) -> Result<bool> {
    // If this cannot be written, no later step could be recorded either.
    plan.record.enter(store, State::Stopping)?;
    super::super::fault::point("return-stopping")?;
    let host = Host::new(store, policy, operation, plan.previous.as_ref(), plan.back)?;
    let record = &mut plan.record;
    let installed = store.installed(&operation.application, &operation.instance)?;
    let recorded = installed.filter(|installed| !installed.removed);
    let (mut current, side) = match recorded {
        Some(current) => match host.side(&current) {
            Some(side) => (current, side),
            None => {
                record.held(store, "installed_changed", false)?;
                return Ok(false);
            }
        },
        None if host.previous.is_none() => {
            host.engine.prove_absent(&units::namespace(
                &operation.application,
                &operation.instance,
            )?)?;
            host.put_back(record)?;
            record.enter(store, State::Returned)?;
            return Ok(true);
        }
        None => {
            record.held(store, "installed_changed", false)?;
            return Ok(false);
        }
    };
    // A start runs the data services of the installed release for its backup, so
    // an unchanged record does not mean that the instance is stopped again.
    if side == Side::Previous
        && record.goal != Goal::PreparedRelease
        && let Some((previous, _)) = &host.previous
        && serde_json::to_value(previous)? == serde_json::to_value(&current)?
    {
        // The deployment failed before its first effect on this release.
        host.put_back(record)?;
        record.enter(store, State::Returned)?;
        return Ok(true);
    }

    let stopped = match side {
        Side::New => host.stop(&mut current, side),
        Side::Previous => host.complete_removals(&mut current).and_then(|()| {
            if record.goal == Goal::PreparedRelease {
                host.stop(&mut current, side)
            } else {
                Ok(())
            }
        }),
    };
    if let Err(error) = &stopped {
        note(store, &operation.operation_id, error);
    }
    super::super::fault::point("return-stopped")?;
    let verdict = return_decision::decide(
        &mut HostFacts {
            host: &host,
            current: &current,
            side,
            stopped: stopped.is_ok(),
            backup: record.backup.as_ref(),
            deadline: plan.back,
        },
        match record.goal {
            Goal::PreviousRelease => return_decision::Goal::PreviousRelease,
            Goal::PreparedRelease => return_decision::Goal::PreparedRelease,
            Goal::Nothing => return_decision::Goal::Nothing,
        },
    );
    if let Verdict::Held { reason, unproven } = verdict {
        host.hold(&mut current, side, stopped.is_ok());
        record.held(store, reason.code(), unproven)?;
        return Ok(false);
    }
    record.enter(store, State::Returning)?;
    let result = contained(|| host.bring_back(record, current, side));
    host.finish(record, result)
}

impl<'a> Host<'a> {
    pub(super) fn new(
        store: &'a Store,
        admitted: &'a Policy,
        operation: &'a Operation,
        previous: Option<&Installed>,
        deadline: Instant,
    ) -> Result<Self> {
        Ok(Self {
            store,
            admitted,
            operation,
            engine: Engine { deadline },
            system: System { deadline },
            document: store.release(&operation.release_digest)?,
            previous: previous
                .map(|previous| {
                    Ok::<_, anyhow::Error>((
                        previous.clone(),
                        store.release(&previous.release_digest)?,
                    ))
                })
                .transpose()?,
        })
    }

    pub(super) fn id(&self) -> &str {
        &self.operation.operation_id
    }

    pub(super) fn side(&self, current: &Installed) -> Option<Side> {
        if current.operation_id == self.operation.operation_id {
            return Some(Side::New);
        }
        let (previous, _) = self.previous.as_ref()?;
        (current.operation_id == previous.operation_id
            && current.release_digest == previous.release_digest)
            .then_some(Side::Previous)
    }

    /// Record how the return ended. `true` when it is complete.
    pub(super) fn finish(&self, record: &mut Return, result: Result<()>) -> Result<bool> {
        if let Err(error) = result {
            note(self.store, self.id(), &error);
            record.attempts += 1;
            self.hold_failed_return();
            record.held(self.store, "return_failed", false)?;
            return Ok(false);
        }
        record.enter(self.store, State::Returned)?;
        Ok(true)
    }

    /// Continue a return after a stop of Core in any of its steps, or after it
    /// failed. The proofs held before its first step and are on record. They
    /// cannot be repeated, because their containers may be gone.
    pub(super) fn continue_return(&self, record: &mut Return) -> Result<bool> {
        record.enter(self.store, State::Returning)?;
        let result = contained(|| {
            let mut current = self
                .store
                .installed(&self.operation.application, &self.operation.instance)?
                .filter(|installed| !installed.removed)
                .ok_or_else(|| anyhow!("instance disappeared during its return"))?;
            let side = self
                .side(&current)
                .ok_or_else(|| anyhow!("another release was installed during the return"))?;
            return_record::archive_creations(self.store, self.id())?;
            self.complete_removals(&mut current)?;
            self.find_containers(&mut current)?;
            self.bring_back(record, current, side)
        });
        self.finish(record, result)
    }

    /// Complete the records of services whose creation was interrupted.
    pub(super) fn find_containers(&self, installed: &mut Installed) -> Result<()> {
        let document = self.store.release(&installed.release_digest)?;
        self.forget_absent(installed)?;
        reconcile_container_ids(self.store, installed, &document, &self.engine, self.id())
    }

    /// The capacity of the previous release, without memory for a start.
    fn put_back(&self, record: &Return) -> Result<()> {
        capacity::put_back(
            self.store,
            &self.operation.application,
            &self.operation.instance,
            record.allocation.as_ref(),
            None,
        )
    }

    /// Stop every container of the installed release by its recorded identity,
    /// and keep it. Each step runs, also if an earlier one failed.
    fn stop(&self, installed: &mut Installed, side: Side) -> Result<()> {
        let document = self.store.release(&installed.release_digest)?;
        let (application, instance) = (installed.application.clone(), installed.instance.clone());
        installed.desired_running = false;
        let mut results = vec![self.store.save_installed(installed)];
        let records = (|| {
            super::super::recovery::reconcile_units(
                self.store,
                &application,
                &instance,
                self.id(),
                self.system.deadline,
            )?;
            if side == Side::New {
                super::super::recovery::reconcile_objects(
                    self.store,
                    installed,
                    self.id(),
                    &self.engine,
                )?;
            }
            self.find_containers(installed)
        })();
        results.push(records);
        if side == Side::New {
            // Before the services that they use.
            results.push(jobs::stop(
                self.store,
                &document,
                installed,
                self.system.deadline,
            ));
        }
        let mut names = order(&document)?;
        names.reverse();
        for name in names {
            let Some(record) = installed.resources.containers.get(&name).cloned() else {
                continue;
            };
            results.push(stop_owned_service(
                self.store,
                self.id(),
                installed,
                &document,
                &name,
                &record,
                &self.engine,
            ));
        }
        // The unit says "not wanted", as after a stop. A recovery compares it
        // with the installed record.
        results.push(wanted(
            self.store,
            installed,
            false,
            &self.system,
            self.id(),
        ));
        results.into_iter().collect()
    }

    /// A service record is written before its unit. Forget a record whose unit
    /// was never written and that has no container.
    fn forget_absent(&self, installed: &mut Installed) -> Result<()> {
        for (name, record) in installed.resources.containers.clone() {
            if units::config_path(&record.name)?.try_exists()? || !record.id.is_empty() {
                continue;
            }
            ensure!(
                !self.engine.exists("container", &record.name)?
                    && super::super::cgroups::empty(&service_group(
                        installed,
                        &name,
                        &record.ownership
                    )?)?,
                "service without a unit has a container"
            );
            installed.resources.containers.remove(&name);
            self.store.save_installed(installed)?;
        }
        Ok(())
    }

    /// Finish the removals of the previous release that have begun. Its other
    /// containers still run and are not touched.
    fn complete_removals(&self, installed: &mut Installed) -> Result<()> {
        super::super::recovery::reconcile_units(
            self.store,
            &installed.application,
            &installed.instance,
            self.id(),
            self.system.deadline,
        )?;
        reconcile_services(
            self.store,
            self.operation,
            installed,
            &self.engine,
            &self.system,
        )
    }

    /// The end without a return. The containers are kept, so that an owner can
    /// look at them, recover the instance and start it.
    fn hold(&self, installed: &mut Installed, side: Side, stopped: bool) {
        // The new release was stopped before the decision.
        let stopped = match side {
            Side::New => stopped,
            Side::Previous => stopped & self.stop(installed, side).is_ok(),
        };
        // An intent whose object is not proven stays where a recovery reads it.
        if stopped {
            let _ = return_record::archive_intents(self.store, self.id());
        }
        // Routes to a stopped release answer with an error either way.
        let _ = proxy::refresh(self.store, self.system.deadline);
    }

    fn hold_failed_return(&self) {
        let deadline = self
            .system
            .deadline
            .max(Instant::now() + Duration::from_secs(30));
        let host = Host {
            engine: Engine { deadline },
            system: System { deadline },
            document: self.document.clone(),
            previous: self.previous.clone(),
            ..*self
        };
        let result = (|| {
            let mut installed = host
                .store
                .installed(&self.operation.application, &self.operation.instance)?
                .ok_or_else(|| anyhow!("instance disappeared during its return"))?;
            let side = if installed.operation_id == self.operation.operation_id {
                Side::New
            } else {
                Side::Previous
            };
            return_record::archive_creations(host.store, host.id())?;
            host.complete_removals(&mut installed)?;
            host.stop(&mut installed, side)?;
            return_record::archive_intents(host.store, host.id())
        })();
        if let Err(error) = result {
            note(self.store, self.id(), &error);
        }
        let _ = proxy::refresh(self.store, deadline);
    }

    fn bring_back(&self, record: &Return, mut current: Installed, side: Side) -> Result<()> {
        let store = self.store;
        super::super::fault::point("return-decided")?;
        // Every object of an intent is recorded or proven absent, and the
        // installed record still names the release of the intents.
        return_record::archive_intents(store, self.id())?;
        if side == Side::New {
            let mut names = order(&self.document)?;
            names.reverse();
            for name in names {
                remove_service(
                    store,
                    &mut current,
                    &self.document,
                    &name,
                    &self.engine,
                    &self.system,
                    self.id(),
                )?;
            }
            return_record::archive_intents(store, self.id())?;
        }
        super::super::fault::point("return-removed")?;
        if record.goal == Goal::Nothing {
            // The record of the first release stays, with its networks and
            // volumes. `return_record::never_ran` tells it from an owner stop.
            proxy::refresh(store, self.system.deadline)?;
            return self.put_back(record);
        }
        let (previous, document) = self
            .previous
            .as_ref()
            .ok_or_else(|| anyhow!("return target missing"))?;
        if side == Side::New {
            let mut old = previous.clone();
            old.desired_running = false;
            old.resources.containers.clear();
            // Networks that the new release created stay on record. Volumes
            // cannot differ: `retained_topology` proved it before the stop.
            for (name, network) in current.resources.networks {
                old.resources.networks.entry(name).or_insert(network);
            }
            store.save_installed(&old)?;
            current = old;
        }
        super::super::fault::point("return-recorded")?;
        if record.goal == Goal::PreparedRelease {
            self.install_missing(&mut current, document, false)?;
            wanted(store, &mut current, false, &self.system, self.id())?;
            store::atomic(
                &prepared_path(store, &current.application, &current.instance)?,
                &store::read_protected(&saved_prepared(store, self.id()), MAX_DOCUMENT_BYTES)?,
                0o600,
            )?;
            proxy::refresh(store, self.system.deadline)?;
            return self.put_back(record);
        }
        self.start(record, &mut current, document)
    }

    fn install_missing(
        &self,
        installed: &mut Installed,
        document: &ReleaseDocument,
        wanted: bool,
    ) -> Result<()> {
        install_missing(
            self.store,
            installed,
            document,
            wanted,
            &self.system,
            self.id(),
        )
    }

    /// Start the previous release as a start does, and never one of its jobs.
    fn start(
        &self,
        record: &Return,
        installed: &mut Installed,
        document: &ReleaseDocument,
    ) -> Result<()> {
        let store = self.store;
        let (policy, _) = controller::policy(
            Path::new(observation::POLICIES),
            &self.operation.application,
        )?;
        capacity::put_back(
            store,
            &installed.application,
            &installed.instance,
            record.allocation.as_ref(),
            Some((policy.startup_memory_bytes, self.id())),
        )?;
        if let Some(allocation) = &record.kernel_allocation {
            system::set_instance_allocation(
                store,
                &self.system,
                &installed.application,
                &installed.instance,
                &allocation.limits,
                &allocation.controls,
            )?;
        } else {
            // A return admitted by an older Core has no kernel snapshot.
            system::instance_allocation(store, &self.system, &policy, &installed.instance)?;
        }
        self.install_missing(installed, document, true)?;
        installed.desired_running = true;
        store.save_installed(installed)?;
        // A return that failed before left its units stopped.
        wanted(store, installed, true, &self.system, self.id())?;
        for name in order(document)? {
            if document.release.workload.jobs.contains_key(&name) {
                ensure!(
                    jobs::completed(store, document, &name, installed)?,
                    "return cannot replay a one-shot job"
                );
                continue;
            }
            start_service(
                store,
                installed,
                document,
                &name,
                &self.engine,
                &self.system,
            )?;
            super::super::fault::point("return-service-started")?;
        }
        proxy::refresh(store, self.system.deadline)?;
        readiness(document, &policy, &installed.instance, self.system.deadline)?;
        self.put_back(record)
    }
}

struct HostFacts<'a> {
    host: &'a Host<'a>,
    current: &'a Installed,
    side: Side,
    stopped: bool,
    backup: Option<&'a return_record::Backup>,
    deadline: Instant,
}

impl HostFacts<'_> {
    fn previous(&self) -> Result<&(Installed, ReleaseDocument)> {
        self.host
            .previous
            .as_ref()
            .ok_or_else(|| anyhow!("previous release missing"))
    }
}

fn never_started(value: &serde_json::Value) -> bool {
    unstarted_service(value).is_ok() && value["State"]["StartedAt"] == "0001-01-01T00:00:00Z"
}

/// The same declaration, the same image and the same secrets: the previous
/// release would do nothing else with this service.
fn unchanged(
    name: &str,
    current: (&Installed, &ReleaseDocument),
    previous: (&Installed, &ReleaseDocument),
) -> Result<bool> {
    let view = |(installed, document): (&Installed, &ReleaseDocument)| -> Result<Option<Vec<u8>>> {
        let Some(service) = document.release.workload.services.get(name) else {
            return Ok(None);
        };
        let secrets = service
            .environment_files
            .iter()
            .chain(service.secrets.iter().map(|secret| &secret.source))
            .map(|alias| {
                installed
                    .secret_snapshots
                    .get(alias)
                    .map(|snapshot| (alias, &snapshot.sha256))
                    .ok_or_else(|| anyhow!("service secret snapshot missing"))
            })
            .collect::<Result<BTreeMap<_, _>>>()?;
        Ok(Some(canonical(&json!({"service":service,
            "artifact":document.release.artifacts[&service.artifact],"secrets":secrets}))?))
    };
    let current = view(current)?;
    Ok(current.is_some() && current == view(previous)?)
}

/// The fields of the data contract that Komizo compares. Except for the list
/// of migrations they are only a promise of the application, and also the list
/// is only as complete as the application makes it. `source_revision` differs
/// in each release.
fn contracts_equal(new: Option<&StatefulContract>, old: Option<&StatefulContract>) -> Result<bool> {
    let view = |contract: &StatefulContract| {
        canonical(
            &json!({"migrations":contract.migrations,"schema":contract.schema,
            "data_revision":contract.data_revision,
            "credential_revision":contract.credential_revision}),
        )
    };
    Ok(match (new, old) {
        (Some(new), Some(old)) => view(new)? == view(old)?,
        _ => false,
    })
}

impl return_decision::Facts for HostFacts<'_> {
    fn expired(&self) -> bool {
        Instant::now() >= self.deadline
    }
    fn previous_was_running(&mut self) -> Result<bool> {
        let (previous, _) = self.previous()?;
        let journalled: Installed = serde_json::from_value(bounded_value(
            &store::read_protected(
                &self
                    .host
                    .store
                    .root
                    .join("journal")
                    .join(self.host.id())
                    .join("previous.json"),
                MAX_DOCUMENT_BYTES,
            )?,
            MAX_DOCUMENT_BYTES,
        )?)?;
        Ok(journalled.desired_running
            && !journalled.removed
            && journalled.operation_id == previous.operation_id
            && journalled.release_digest == previous.release_digest)
    }
    fn new_release_stopped(&mut self) -> Result<bool> {
        Ok(self.stopped
            && super::super::cgroups::jobs_empty(
                &self.current.application,
                &self.current.instance,
            )?)
    }
    fn jobs(&mut self) -> Result<Vec<JobEnd>> {
        if self.side == Side::Previous {
            return Ok(Vec::new());
        }
        Ok(jobs::ends(
            self.host.store,
            &self.host.document,
            self.current,
            self.deadline,
        )?
        .into_iter()
        .map(|end| match end {
            jobs::End::NeverStarted => JobEnd::NeverStarted,
            jobs::End::Completed => JobEnd::Completed,
            jobs::End::Failed => JobEnd::Failed,
            jobs::End::Uncertain => JobEnd::Uncertain,
        })
        .collect())
    }
    fn services(&mut self) -> Result<Vec<return_decision::Service>> {
        if self.side == Side::Previous {
            return Ok(Vec::new());
        }
        let document = &self.host.document;
        let mut services = Vec::new();
        for (name, service) in &document.release.workload.services {
            let started = match self.current.resources.containers.get(name) {
                Some(record) if !record.id.is_empty() => !never_started(
                    &self
                        .host
                        .engine
                        .container_metadata(
                            record,
                            &self.current.application,
                            &self.current.instance,
                            name,
                        )?
                        .ok_or_else(|| anyhow!("recorded service container is missing"))?,
                ),
                _ => false,
            };
            services.push(return_decision::Service {
                started,
                unchanged: match &self.host.previous {
                    Some((installed, old)) => {
                        unchanged(name, (self.current, document), (installed, old))?
                    }
                    None => false,
                },
                writes_volume: service.volumes.iter().any(|mount| !mount.read_only),
                holds_data: self
                    .host
                    .admitted
                    .backup
                    .as_ref()
                    .is_some_and(|task| task.services.contains(name)),
            });
        }
        Ok(services)
    }
    fn backup_policy(&mut self) -> Result<bool> {
        Ok(self.host.admitted.backup.is_some())
    }
    fn keeps_data(&mut self) -> Result<bool> {
        let keeps = |document: &ReleaseDocument| {
            !document.release.workload.volumes.is_empty()
                || document.release.stateful_contract.is_some()
        };
        Ok(keeps(&self.host.document)
            || self
                .host
                .previous
                .as_ref()
                .is_some_and(|(_, document)| keeps(document)))
    }
    fn contracts_equal(&mut self) -> Result<bool> {
        let (_, previous) = self.previous()?;
        contracts_equal(
            self.host.document.release.stateful_contract.as_ref(),
            previous.release.stateful_contract.as_ref(),
        )
    }
    fn backup(&mut self) -> Result<Backup> {
        let (previous, _) = self.previous()?;
        if !needs_backup(self.host.admitted, &previous.instance, &self.host.document) {
            return Ok(Backup::NotNeeded);
        }
        let Some(proven) = self.backup else {
            // Accepted volumes that are still empty have nothing to lose.
            return Ok(
                if data::fresh_empty(self.host.store, previous, &self.host.engine)? {
                    Backup::Valid
                } else {
                    Backup::Missing
                },
            );
        };
        let (pointer_sha256, operation_id) = pointer(self.host.store, previous)?;
        Ok(
            if pointer_sha256 == proven.pointer_sha256
                && operation_id == proven.operation_id
                && export_complete(self.host.store, &operation_id, self.host.id())?
            {
                Backup::Valid
            } else {
                Backup::Missing
            },
        )
    }
    fn policy_admits(&mut self) -> Result<bool> {
        let (previous, document) = self.previous()?;
        let (policy, _) =
            controller::policy(Path::new(observation::POLICIES), &previous.application)?;
        Ok(admits(&policy, document, previous))
    }
    fn previous_files_present(&mut self) -> Result<bool> {
        let (previous, document) = self.previous()?;
        for service in document.release.workload.services.values() {
            let Artifact::Image { config_digest, .. } =
                &document.release.artifacts[&service.artifact]
            else {
                return Err(anyhow!("service artifact is not an image"));
            };
            if !self.host.engine.exists("image", config_digest)? {
                return Ok(false);
            }
            self.host.engine.image(config_digest, config_digest)?;
        }
        proxy::verify_assets(self.host.store, document)?;
        for snapshot in previous.secret_snapshots.values() {
            let path = Path::new(&snapshot.path);
            if !path.try_exists()?
                || document_digest(&store::read_protected(path, 128 << 10)?) != snapshot.sha256
            {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_return_gets_a_third_of_the_time_and_at_most_three_minutes() {
        let now = Instant::now();
        for (total, work) in [(90, 60), (540, 360), (1200, 1020), (0, 0)] {
            let deadline = now + Duration::from_secs(total);
            assert_eq!(
                work_deadline(now, deadline, true) - now,
                Duration::from_secs(work)
            );
            assert_eq!(work_deadline(now, deadline, false), deadline);
        }
        // The deadline passed already.
        assert_eq!(work_deadline(now + Duration::from_secs(5), now, true), now);
    }

    #[test]
    fn contracts_compare_the_data_and_not_the_source() {
        let contract: StatefulContract = serde_json::from_value(json!({"version":1,
            "source_revision":"a".repeat(40),"schema":{"minimum":1,"maximum":2,"write":2},
            "data_revision":"data-1","credential_revision":"credential-1",
            "migrations":[{"identity":"one","sha256":format!("sha256:{}","1".repeat(64))}],
            "recovery_action":"image_rollback"}))
        .unwrap();
        let equal =
            |other: &StatefulContract| contracts_equal(Some(other), Some(&contract)).unwrap();
        let mut other = contract.clone();
        other.source_revision = "b".repeat(40);
        assert!(equal(&other));
        let changes: [fn(&mut StatefulContract); 6] = [
            |c| c.schema.minimum = 0,
            |c| c.schema.maximum = 3,
            |c| c.data_revision = "data-2".into(),
            |c| c.credential_revision = "credential-2".into(),
            |c| c.migrations.clear(),
            |c| c.migrations[0].sha256 = format!("sha256:{}", "2".repeat(64)),
        ];
        for change in changes {
            let mut other = contract.clone();
            change(&mut other);
            assert!(!equal(&other));
        }
        assert!(!contracts_equal(None, Some(&contract)).unwrap());
        assert!(!contracts_equal(Some(&contract), None).unwrap());
        assert!(!contracts_equal(None, None).unwrap());
    }

    #[test]
    fn a_start_accepts_only_its_own_unfinished_backup() {
        let directory = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
        let store = Store::new(directory.path().join("state")).unwrap();
        let (start, other) = ("1".repeat(32), "2".repeat(32));
        let release = format!("sha256:{}", "a".repeat(64));
        let previous: Installed = serde_json::from_value(json!({"kind":"komizo.installed",
            "version":1,"application":"mailroom","instance":"production","release_digest":release,
            "operation_id":"3".repeat(32),"desired_running":true,"removed":false,"expires_at":null,
            "resources":{"networks":{},"volumes":{},"containers":{}},
            "secret_snapshots":{}}))
        .unwrap();
        let files = ["snapshot.cms", "receipt.json"].map(|name| {
            json!({"name":name,"size_bytes":4,"sha256":format!("sha256:{}", "c".repeat(64))})
        });
        let operation = |id: &str, status: &str| -> Operation {
            serde_json::from_value(json!({"kind":"komizo.operation","version":1,
                "operation_id":id,"application":"mailroom","instance":"production",
                "release_digest":format!("sha256:{}", "b".repeat(64)),"phase":"jobs","ok":false,
                "previous_release_digest":release,"reconciliation_required":false,
                "backup":{"status":status,"release_digest":release,
                    "files":files}}))
            .unwrap()
        };
        let running = operation(&start, "ready");
        for id in [&start, &other] {
            store.create_operation(&operation(id, "ready")).unwrap();
        }
        let write = |by: &str, installed: &str| {
            let path = store.root.join("backups").join(format!(
                "{}.json",
                Store::instance_key("mailroom", "production").unwrap()
            ));
            let body = canonical(&json!({"operation_id":by,"release_digest":release,
                "installed_operation_id":installed,"created_at":controller::now().unwrap()}))
            .unwrap();
            store::atomic(&path, &body, 0o600).unwrap();
        };
        write(&start, &previous.operation_id);
        // The export is not there yet.
        proven_backup(&store, &running, &previous).unwrap_err();
        for id in [&start, &other] {
            for name in ["snapshot.cms", "receipt.json"] {
                let path = store.root.join("exports").join(id).join(name);
                store::atomic(&path, b"data", 0o600).unwrap();
            }
        }
        assert_eq!(proven_backup(&store, &running, &previous).unwrap().1, start);
        // Of another installed release.
        write(&start, &"4".repeat(32));
        proven_backup(&store, &running, &previous).unwrap_err();
        // Another operation that did not finish.
        write(&other, &previous.operation_id);
        proven_backup(&store, &running, &previous).unwrap_err();
        assert!(!export_complete(&store, &other, &start).unwrap());
    }

    #[test]
    fn a_panic_in_the_effects_is_a_failure_that_settles() {
        let error = contained::<()>(|| panic!("synthetic")).unwrap_err();
        assert!(error.to_string().contains("unexpectedly"));
    }
}
