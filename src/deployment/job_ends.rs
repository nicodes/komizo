//! Where the jobs of one failed operation ended.
//!
//! This reads every receipt that names the operation. It does not derive the
//! receipts from the release, because a failure can come before the networks
//! that a job identity needs. It never starts a job, and it never turns an
//! interrupted job into a successful one.
use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::deployment) enum End {
    /// Proven by the engine. The receipt is in the journal of the operation,
    /// so the next deployment of the same release can run the job.
    NeverStarted,
    Completed,
    Failed,
    Uncertain,
}

pub(in crate::deployment) fn ends(
    store: &Store,
    document: &ReleaseDocument,
    installed: &Installed,
    deadline: std::time::Instant,
) -> Result<Vec<End>> {
    ends_with(
        store,
        document,
        installed,
        &super::super::engine::Engine { deadline },
    )
}

fn ends_with(
    store: &Store,
    document: &ReleaseDocument,
    installed: &Installed,
    runtime: &impl Runtime,
) -> Result<Vec<End>> {
    receipts(store, document, installed)?
        .into_iter()
        .map(|receipt| end(store, document, installed, receipt, runtime))
        .collect()
}

/// End the jobs that still run after Core stopped. Nobody waits for their
/// result or limits their time any more. Their receipts stay as they are, so
/// each of them is an uncertain job.
pub(in crate::deployment) fn stop(
    store: &Store,
    document: &ReleaseDocument,
    installed: &Installed,
    deadline: std::time::Instant,
) -> Result<()> {
    stop_with(
        store,
        document,
        installed,
        &super::super::engine::Engine { deadline },
    )
}

fn stop_with(
    store: &Store,
    document: &ReleaseDocument,
    installed: &Installed,
    runtime: &impl Runtime,
) -> Result<()> {
    for receipt in receipts(store, document, installed)? {
        if !["starting", "running", "uncertain"].contains(&receipt.phase.as_str())
            || receipt.container_id.is_empty()
            || !runtime.exists("container", &receipt.container_name)?
        {
            continue;
        }
        let (value, config_digest) = declared(document, &receipt)?;
        let actual = owned(runtime, &receipt, value, installed, config_digest)?;
        if actual["State"]["Running"] == true {
            runtime.kill_owned(&actual, cleanup_deadline())?;
        }
        runtime.retire_group(&job_group(&receipt)?, cleanup_deadline())?;
    }
    Ok(())
}

fn declared<'a>(
    document: &'a ReleaseDocument,
    receipt: &Receipt,
) -> Result<(&'a Container, &'a str)> {
    let value = document
        .release
        .workload
        .jobs
        .get(&receipt.job)
        .ok_or_else(|| anyhow!("job receipt selects an undeclared job"))?;
    let Artifact::Image { config_digest, .. } = &document.release.artifacts[&value.artifact] else {
        return Err(anyhow!("job artifact is not an image"));
    };
    Ok((value, config_digest))
}

/// Every receipt that names the operation of the installed release.
fn receipts(
    store: &Store,
    document: &ReleaseDocument,
    installed: &Installed,
) -> Result<Vec<Receipt>> {
    ensure!(
        installed.release_digest == document.digest
            && installed.application == document.release.application,
        "job ends do not select the staged release"
    );
    // A receipt of an earlier operation is a job that did not run again.
    Ok(all(store, &installed.application, &installed.instance)?
        .into_iter()
        .filter(|receipt| receipt.operation_id == installed.operation_id)
        .collect())
}

/// Every receipt of this instance.
pub(super) fn all(store: &Store, application: &str, instance: &str) -> Result<Vec<Receipt>> {
    let directory = store
        .root
        .join("jobs")
        .join(super::super::units::namespace(application, instance)?);
    if !directory.try_exists()? {
        return Ok(Vec::new());
    }
    let mut receipts = Vec::new();
    for (count, entry) in std::fs::read_dir(directory)?.enumerate() {
        ensure!(count < 16384, "job receipts exceed their bounded inventory");
        let path = entry?.path();
        if store::pending(&path, 64 << 10)? {
            continue;
        }
        let id = path
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(|name| name.strip_suffix(".json"))
            .filter(|id| hex(id, 64))
            .ok_or_else(|| anyhow!("unexpected job receipt member"))?;
        receipts.push(
            read(store, application, instance, &format!("sha256:{id}"))?
                .ok_or_else(|| anyhow!("job receipt disappeared while it was read"))?,
        );
    }
    Ok(receipts)
}

fn end(
    store: &Store,
    document: &ReleaseDocument,
    installed: &Installed,
    mut receipt: Receipt,
    runtime: &impl Runtime,
) -> Result<End> {
    ensure!(
        receipt.release_digest == document.digest,
        "job receipt names another release"
    );
    match receipt.phase.as_str() {
        "completed" => return Ok(End::Completed),
        "failed" => return Ok(End::Failed),
        "abandoned_before_start" => {
            abandoned_evidence(store, &receipt)?;
            return archive(store, &receipt);
        }
        _ => {}
    }
    let (value, config_digest) = declared(document, &receipt)?;
    if receipt.container_id.is_empty() {
        // The ID is durable before the start, so no job started without one.
        if !runtime.exists("container", &receipt.container_name)? {
            runtime.retire_empty_group(&job_group(&receipt)?, cleanup_deadline())?;
            preserve_job_evidence(
                &journal(store, &receipt, "job-never-created"),
                &canonical(&json!({"kind":"komizo.job-never-created","version":1,
                    "receipt":receipt,"container_exists":false,"group_empty":true}))?,
            )?;
            return archive(store, &receipt);
        }
        // The engine created the container and its answer was lost.
        let actual = runtime.inspect("container", &receipt.container_name)?;
        receipt.container_id = actual["Id"]
            .as_str()
            .filter(|id| hex(id, 64))
            .ok_or_else(|| anyhow!("created job has no native ID"))?
            .into();
        owned(runtime, &receipt, value, installed, config_digest)?;
        receipt.phase = "uncertain".into();
        save(store, &receipt)?;
    }
    if abandonment_path(store, &receipt)
        .with_extension("removed.json")
        .try_exists()?
    {
        return archive(store, &finish_abandonment(store, runtime, &receipt)?);
    }
    if !runtime.exists("container", &receipt.container_name)? {
        return Ok(End::Uncertain);
    }
    let actual = owned(runtime, &receipt, value, installed, config_digest)?;
    if ["starting", "uncertain"].contains(&receipt.phase.as_str()) && never_started(&actual) {
        return archive(
            store,
            &abandon_never_started(store, runtime, receipt, &actual)?,
        );
    }
    // It started. An exit code that the job runner did not record belongs to a
    // job that was stopped, so it proves nothing about the data.
    Ok(End::Uncertain)
}

fn journal(store: &Store, receipt: &Receipt, kind: &str) -> std::path::PathBuf {
    store
        .root
        .join("journal")
        .join(&receipt.operation_id)
        .join(format!("{kind}-{}.json", &receipt.identity[7..]))
}

/// Move the receipt of a job that never started into the journal. A deployment
/// refuses a job with a receipt, and only the evidence of an owner recovery
/// would make it accept this one. A stop between the two steps leaves both
/// files, and the next call completes the move.
fn archive(store: &Store, receipt: &Receipt) -> Result<End> {
    preserve_job_evidence(
        &journal(store, receipt, "job-receipt"),
        &serde_json::to_vec(receipt)?,
    )?;
    let directory = store.root.join("jobs").join(super::super::units::namespace(
        &receipt.application,
        &receipt.instance,
    )?);
    std::fs::remove_file(directory.join(format!("{}.json", &receipt.identity[7..])))?;
    std::fs::File::open(&directory)?.sync_all()?;
    Ok(End::NeverStarted)
}

#[cfg(test)]
mod tests {
    use super::{
        super::tests::{Fake, Fixture},
        *,
    };

    fn run(fixture: &Fixture, runtime: &Fake<'_>) -> Result<Vec<End>> {
        ends_with(
            &fixture.store,
            &fixture.document,
            &fixture.installed,
            runtime,
        )
    }

    #[test]
    fn finished_jobs_keep_their_receipt_and_their_end() {
        for (exit, expected) in [(0, End::Completed), (3, End::Failed)] {
            let fixture = Fixture::new();
            let mut runtime = Fake::new(&fixture);
            assert_eq!(run(&fixture, &runtime).unwrap(), []);
            runtime.exit = exit;
            let _ = fixture.run(&runtime);
            assert_eq!(run(&fixture, &runtime).unwrap(), [expected]);
            assert!(fixture.receipt().is_some());
        }
    }

    #[test]
    fn a_job_of_an_earlier_operation_did_not_run_in_this_one() {
        let mut fixture = Fixture::new();
        fixture.run(&Fake::new(&fixture)).unwrap();
        fixture.installed.operation_id = "9".repeat(32);
        let runtime = Fake::new(&fixture);
        assert_eq!(run(&fixture, &runtime).unwrap(), []);
    }

    #[test]
    fn a_job_that_started_and_was_stopped_is_uncertain_also_with_exit_zero() {
        let fixture = Fixture::new();
        let mut runtime = Fake::new(&fixture);
        runtime.fail = Some("wait");
        fixture.run(&runtime).unwrap_err();
        let before = fixture.receipt().unwrap();
        for exit in [0, 137] {
            {
                let mut container = runtime.container.borrow_mut();
                let state = &mut container.as_mut().unwrap()["State"];
                state["ExitCode"] = json!(exit);
                state["FinishedAt"] = json!("2026-01-01T00:00:00Z");
            }
            assert_eq!(run(&fixture, &runtime).unwrap(), [End::Uncertain]);
        }
        // Its container is gone: absence proves nothing.
        *runtime.container.borrow_mut() = None;
        assert_eq!(run(&fixture, &runtime).unwrap(), [End::Uncertain]);
        assert_eq!(
            serde_json::to_value(before).unwrap(),
            serde_json::to_value(fixture.receipt().unwrap()).unwrap()
        );
    }

    #[test]
    fn a_job_that_still_runs_is_ended_and_stays_uncertain() {
        let fixture = Fixture::new();
        let mut runtime = Fake::new(&fixture);
        runtime.fail = Some("wait");
        fixture.run(&runtime).unwrap_err();
        let set = |state: serde_json::Value| {
            runtime.container.borrow_mut().as_mut().unwrap()["State"] = state;
        };
        let stop = || {
            stop_with(
                &fixture.store,
                &fixture.document,
                &fixture.installed,
                &runtime,
            )
        };
        let state = || runtime.container.borrow().as_ref().unwrap()["State"].clone();
        let receipt = serde_json::to_value(fixture.receipt().unwrap()).unwrap();
        set(
            json!({"Running":true,"Paused":false,"Pid":7,"Status":"running",
            "StartedAt":"2026-01-01T00:00:00Z"}),
        );
        stop().unwrap();
        assert_eq!(state()["Running"], false);
        assert_eq!(run(&fixture, &runtime).unwrap(), [End::Uncertain]);
        assert_eq!(
            receipt,
            serde_json::to_value(fixture.receipt().unwrap()).unwrap()
        );
        // Also a job that has ended by itself meanwhile is not a success.
        set(
            json!({"Running":false,"Paused":false,"Pid":0,"Status":"exited","ExitCode":0,
            "StartedAt":"2026-01-01T00:00:00Z","FinishedAt":"2026-01-01T00:00:09Z"}),
        );
        stop().unwrap();
        assert_eq!(run(&fixture, &runtime).unwrap(), [End::Uncertain]);
        // A container with another owner is never ended.
        set(
            json!({"Running":true,"Paused":false,"Pid":7,"Status":"running",
            "StartedAt":"2026-01-01T00:00:00Z"}),
        );
        runtime.container.borrow_mut().as_mut().unwrap()["Config"]["Labels"]["io.komizo.ownership"] =
            json!("f".repeat(32));
        stop().unwrap_err();
        assert_eq!(state()["Running"], true);
    }

    #[test]
    fn a_created_job_that_never_started_can_run_in_the_next_deployment() {
        let mut fixture = Fixture::new();
        {
            let mut runtime = Fake::new(&fixture);
            runtime.fail = Some("start");
            fixture.run(&runtime).unwrap_err();
            // The runner killed what it had tried to start. This engine shows
            // a container that never ran.
            {
                let mut container = runtime.container.borrow_mut();
                container.as_mut().unwrap()["State"]["Status"] = json!("created");
            }
            runtime.fail = None;
            assert_eq!(run(&fixture, &runtime).unwrap(), [End::NeverStarted]);
            assert!(runtime.container.borrow().is_none());
            assert!(fixture.receipt().is_none());
            assert_eq!(run(&fixture, &runtime).unwrap(), []);
        }
        fixture.installed.operation_id = "9".repeat(32);
        let runtime = Fake::new(&fixture);
        assert_eq!(fixture.run(&runtime).unwrap().phase, "completed");
    }

    #[test]
    fn a_job_without_a_container_needs_both_proofs() {
        for (fail_exists, fail_group, proven) in [
            (false, None, true),
            (true, None, false),
            (false, Some("empty"), false),
        ] {
            let fixture = Fixture::new();
            let mut runtime = Fake::new(&fixture);
            runtime.fail = Some("create");
            fixture.run(&runtime).unwrap_err();
            assert!(fixture.receipt().unwrap().container_id.is_empty());
            runtime.fail_exists = fail_exists;
            runtime.fail_group = fail_group;
            let result = run(&fixture, &runtime);
            let evidence = journal(
                &fixture.store,
                &fixture_receipt(&fixture),
                "job-never-created",
            );
            if proven {
                assert_eq!(result.unwrap(), [End::NeverStarted]);
                assert!(evidence.exists());
                assert!(fixture.receipt().is_none());
            } else {
                result.unwrap_err();
                assert!(!evidence.exists());
                assert!(fixture.receipt().is_some(), "an error is not a proof");
            }
        }
    }

    /// The receipt, from the job directory or from the journal.
    fn fixture_receipt(fixture: &Fixture) -> Receipt {
        fixture.receipt().unwrap_or_else(|| {
            let identity = identity(&fixture.document, "migrate", &fixture.installed).unwrap();
            let path = fixture
                .store
                .root
                .join("journal")
                .join(&fixture.installed.operation_id)
                .join(format!("job-receipt-{}.json", &identity[7..]));
            serde_json::from_slice(&store::read_protected(&path, 64 << 10).unwrap()).unwrap()
        })
    }

    #[test]
    fn a_stop_between_the_two_steps_of_the_move_is_completed() {
        let fixture = Fixture::new();
        let mut runtime = Fake::new(&fixture);
        runtime.fail = Some("create");
        fixture.run(&runtime).unwrap_err();
        let receipt = fixture.receipt().unwrap();
        // The copy is in the journal and the receipt is still in its place.
        preserve_job_evidence(
            &journal(&fixture.store, &receipt, "job-receipt"),
            &serde_json::to_vec(&receipt).unwrap(),
        )
        .unwrap();
        assert_eq!(run(&fixture, &runtime).unwrap(), [End::NeverStarted]);
        assert!(fixture.receipt().is_none());
    }

    #[test]
    fn a_foreign_container_with_the_name_of_the_job_is_an_error() {
        let fixture = Fixture::new();
        let mut runtime = Fake::new(&fixture);
        runtime.fail = Some("start");
        fixture.run(&runtime).unwrap_err();
        {
            let mut container = runtime.container.borrow_mut();
            container.as_mut().unwrap()["Config"]["Labels"]["io.komizo.ownership"] =
                json!("f".repeat(32));
        }
        run(&fixture, &runtime).unwrap_err();
        assert!(runtime.container.borrow().is_some());
        assert!(fixture.receipt().is_some());
    }
}
