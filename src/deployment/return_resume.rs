//! Finish a deployment that a stop of Core or of the host interrupted. A
//! backup has its own proofs, in `backup_resume.rs`.
//!
//! This runs as an internal operation in the normal queue, after a start of
//! Core. It reads how far the deployment came from the records on disk, and
//! ends with the same result as if Core had not stopped. The record of the
//! interrupted operation does not change: a reconciliation names the operation
//! that finished it.
use super::{
    super::return_record::{self, Return, State},
    return_effects::{self, Host, Plan, Side},
    *,
};

pub(super) fn resume(
    store: &Store,
    policy: &Policy,
    job: &Job,
    operation: &mut Operation,
) -> Result<()> {
    let id = job
        .request
        .operation
        .as_deref()
        .ok_or_else(|| anyhow!("internal operation has no target"))?;
    let target = store.operation(id)?;
    ensure!(
        target.application == operation.application
            && target.instance == operation.instance
            && return_record::resumable(store, &target)?,
        "the interrupted operation needs its owner"
    );
    if return_record::admission(store, id)?["action"] == "backup" {
        return backup_resume::resume(store, &target, operation);
    }
    advance(store, operation, "staging")?;
    let quick = || Instant::now() + Duration::from_secs(60);
    reconcile_tasks(store, &target, &System { deadline: quick() })?;
    ensure!(
        super::super::cgroups::empty(&super::super::cgroups::task_group("prepare", id)?)?,
        "a protected task of the interrupted operation needs its owner"
    );
    // The backup of a start leaves its helper records, also after its end. As
    // in an owner recovery, the original bundle proves that no helper remains.
    if capture_residue(store, id)? {
        let cleanup = capture_cleanup(store, &target, job.deadline)?;
        advance(store, operation, "jobs")?;
        run_capture_cleanup(store, &target, &operation.operation_id, &cleanup)?;
    } else {
        advance(store, operation, "jobs")?;
    }
    adopt(store, &target)?;
    let finished = match return_record::read(store, id)? {
        Some(record) => planned(store, policy, &target, record, operation)?,
        None => unplanned(store, &target, quick())?,
    };
    ensure!(finished, "the interrupted deployment is held");
    let deadline = Instant::now() + Duration::from_secs(5);
    capacity::release_startup(store, &target, true, deadline)?;
    super::super::fault::point("resume-finished")?;
    store::atomic(
        &store
            .root
            .join("reconciliations")
            .join(format!("{id}.json")),
        &canonical(&json!({"resolved_by":operation.operation_id}))?,
        0o600,
    )?;
    advance(store, operation, "ready")
}

fn installed(store: &Store, target: &Operation) -> Result<Option<Installed>> {
    Ok(store
        .installed(&target.application, &target.instance)?
        .filter(|installed| !installed.removed))
}

/// The installed record names the operation that made it ready. If Core stopped
/// before an earlier internal operation was ready, give the record back to the
/// interrupted operation.
fn adopt(store: &Store, target: &Operation) -> Result<()> {
    let Some(mut current) = installed(store, target)? else {
        return Ok(());
    };
    if return_record::resumes(store, &current.operation_id)?.as_ref() == Some(&target.operation_id)
        && !store.operation(&current.operation_id)?.ok
        && current.release_digest == target.release_digest
    {
        current.operation_id = target.operation_id.clone();
        store.save_installed(&current)?;
    }
    Ok(())
}

pub(super) fn journalled(store: &Store, target: &Operation) -> Result<Option<Installed>> {
    let path = store
        .root
        .join("journal")
        .join(&target.operation_id)
        .join("previous.json");
    if !path.try_exists()? {
        return Ok(None);
    }
    let previous: Installed = serde_json::from_value(bounded_value(
        &store::read_protected(&path, MAX_DOCUMENT_BYTES)?,
        MAX_DOCUMENT_BYTES,
    )?)?;
    previous.validate()?;
    ensure!(
        previous.application == target.application && previous.instance == target.instance,
        "journalled instance belongs to another scope"
    );
    Ok(Some(previous).filter(|previous| !previous.removed))
}

/// The deployment stopped before its first effect on the running release, or
/// it only prepared a release for an instance that its owner stopped.
fn unplanned(store: &Store, target: &Operation, deadline: Instant) -> Result<bool> {
    let previous = journalled(store, target)?;
    let mut current = installed(store, target)?;
    if let (Some(previous), Some(stopped)) = (&previous, &mut current)
        && !previous.desired_running
    {
        let path = prepared_path(store, &target.application, &target.instance)?;
        let ours = path.try_exists()?
            && bounded_value(
                &store::read_protected(&path, MAX_DOCUMENT_BYTES)?,
                MAX_DOCUMENT_BYTES,
            )?["operation_id"]
                == target.operation_id.as_str();
        if ours {
            // The instance record comes first. With the prepared release still
            // in place, a stop between the two is repaired here again.
            stopped.expires_at = previous.expires_at;
            store.save_installed(stopped)?;
            let before = replaced_preparation(store, target);
            if before.try_exists()? {
                let body = store::read_protected(&before, MAX_DOCUMENT_BYTES)?;
                store::atomic(&path, &body, 0o600)?;
            } else {
                fs::remove_file(&path)?;
            }
        }
    }
    ensure!(
        serde_json::to_value(&previous)? == serde_json::to_value(&current)?,
        "the interrupted deployment changed the instance without a plan"
    );
    if current.is_none() {
        Engine { deadline }
            .prove_absent(&units::namespace(&target.application, &target.instance)?)?;
    }
    Ok(true)
}

fn planned(
    store: &Store,
    policy: &Policy,
    target: &Operation,
    mut record: Return,
    operation: &Operation,
) -> Result<bool> {
    let previous = match &record.previous_operation_id {
        None => None,
        Some(id) => Some(
            journalled(store, target)?
                .filter(|previous| {
                    previous.operation_id == *id
                        && Some(&previous.release_digest) == record.previous_release_digest.as_ref()
                })
                .ok_or_else(|| anyhow!("journalled previous release differs from its return"))?,
        ),
    };
    let admitted: Policy = serde_json::from_value(bounded_value(
        &store::read_protected(
            &store
                .root
                .join("journal")
                .join(&target.operation_id)
                .join("policy.json"),
            MAX_DOCUMENT_BYTES,
        )?,
        MAX_DOCUMENT_BYTES,
    )?)?;
    admitted.validate()?;
    record.resumed_by = Some(operation.operation_id.clone());
    record.resumptions += 1;
    // Its own time: the deadline of the deployment has passed.
    let back = || Instant::now() + return_record::GRACE;
    match record.state {
        // Core stopped before it saved the end of the operation.
        State::Returned => return Ok(true),
        // The proofs held. A failed return is tried one more time.
        State::Returning | State::Held => {
            let host = Host::new(store, &admitted, target, previous.as_ref(), back())?;
            return host.continue_return(&mut record);
        }
        State::Planned | State::Checking => {
            let now = Instant::now();
            let deadline = return_effects::work_deadline(
                now,
                now + Duration::from_secs(u64::from(policy.operation_timeout_seconds)),
                true,
            );
            let host = Host::new(store, &admitted, target, previous.as_ref(), deadline)?;
            if let Some(current) = complete(&host)? {
                record.enter(store, State::Checking)?;
                let checked =
                    return_effects::contained(|| check(&host, policy, current, operation));
                match checked {
                    Ok(()) => return Ok(true),
                    Err(error) => return_effects::note(store, host.id(), &error),
                }
            }
        }
        State::Stopping => {}
    }
    let mut plan = Plan {
        record,
        previous,
        work: Instant::now(),
        back: back(),
    };
    return_effects::settle(store, &admitted, target, &mut plan)
}

/// The new release, if Core stopped after every job had passed. It can be
/// healthy, so it is checked before anything returns.
fn complete(host: &Host<'_>) -> Result<Option<Installed>> {
    let phase = return_record::interrupted_phase(host.store, host.id())?;
    if !phase
        .is_some_and(|phase| ["installing", "activating", "readiness"].contains(&phase.as_str()))
    {
        return Ok(None);
    }
    let Some(current) = installed(host.store, host.operation)? else {
        return Ok(None);
    };
    if host.side(&current) != Some(Side::New) {
        return Ok(None);
    }
    for job in host.document.release.workload.jobs.keys() {
        if !jobs::completed(host.store, &host.document, job, &current)? {
            return Ok(None);
        }
    }
    Ok(Some(current))
}

/// Start the new release as a start does, with its readiness checks.
fn check(
    host: &Host<'_>,
    policy: &Policy,
    mut current: Installed,
    operation: &Operation,
) -> Result<()> {
    let (store, document) = (host.store, &host.document);
    super::super::recovery::reconcile_units(
        store,
        &current.application,
        &current.instance,
        host.id(),
        host.system.deadline,
    )?;
    super::super::recovery::reconcile_objects(store, &mut current, host.id(), &host.engine)?;
    host.find_containers(&mut current)?;
    policy.admit(&document.release, &current.instance)?;
    proxy::check_routes(&document.release)?;
    udp::authorize(policy, &document.release, &current, None)?;
    data::require(store, &current, document, &host.engine)?;
    system::instance_allocation(store, &host.system, policy, &current.instance)?;
    current.desired_running = true;
    store.save_installed(&current)?;
    wanted(store, &mut current, true, &host.system, host.id())?;
    super::super::fault::point("resume-checking")?;
    for name in order(document)? {
        if document.release.workload.services.contains_key(&name) {
            start_service(
                store,
                policy,
                &mut current,
                document,
                &name,
                &host.engine,
                &host.system,
            )?;
        }
    }
    proxy::refresh(store, host.system.deadline)?;
    readiness(document, policy, &current.instance, host.system.deadline)?;
    // Maintenance looks after a release whose own operation is ready.
    current.operation_id = operation.operation_id.clone();
    store.save_installed(&current)
}
