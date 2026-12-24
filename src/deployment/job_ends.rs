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

/// The jobs of this operation that only the evidence of an owner can end. It
/// only reads. A recovery without evidence ends the others.
pub(in crate::deployment) fn open(
    store: &Store,
    document: &ReleaseDocument,
    installed: &Installed,
    deadline: std::time::Instant,
) -> Result<Vec<JobEnd>> {
    open_with(
        store,
        document,
        installed,
        &super::super::engine::Engine { deadline },
    )
}

pub(super) fn open_with(
    store: &Store,
    document: &ReleaseDocument,
    installed: &Installed,
    runtime: &impl Runtime,
) -> Result<Vec<JobEnd>> {
    let mut result = Vec::new();
    for receipt in receipts(store, document, installed)? {
        if let Some((end, exit_code)) = outcome(store, document, installed, &receipt, runtime)? {
            result.push(JobEnd {
                job: receipt.job,
                identity: receipt.identity,
                container_id: receipt.container_id,
                end,
                exit_code,
            });
        }
    }
    result.sort_by(|a, b| a.job.cmp(&b.job));
    Ok(result)
}

fn outcome(
    store: &Store,
    document: &ReleaseDocument,
    installed: &Installed,
    receipt: &Receipt,
    runtime: &impl Runtime,
) -> Result<Option<(JobOutcome, Option<i32>)>> {
    match receipt.phase.as_str() {
        "completed" | "abandoned_before_start" => return Ok(None),
        "failed" => {
            return Ok(Some(match exit_code(store, receipt)? {
                None => (JobOutcome::NoExitCode, None),
                code => (JobOutcome::Failed, code),
            }));
        }
        _ => {}
    }
    if abandonment_path(store, receipt)
        .with_extension("removed.json")
        .try_exists()?
    {
        return Ok(None);
    }
    if gone(runtime, receipt)? {
        // Without an ID the engine created no container, so nothing started.
        return Ok((!receipt.container_id.is_empty()).then_some((JobOutcome::NoExitCode, None)));
    }
    let (value, config_digest) = declared(document, receipt)?;
    let actual = owned(runtime, receipt, value, installed, config_digest)?;
    if never_started(&actual) {
        return Ok(None);
    }
    Ok(match native_exit(&actual) {
        Some(0) => None,
        Some(code) => Some((JobOutcome::Failed, Some(code))),
        None if stopped(&actual) => Some((JobOutcome::NoExitCode, None)),
        None => Some((JobOutcome::Running, None)),
    })
}

/// How each job of one operation ended, from its records alone.
pub(in crate::deployment) fn recorded(
    store: &Store,
    application: &str,
    instance: &str,
    operation_id: &str,
) -> Result<Vec<serde_json::Value>> {
    let mut result = Vec::new();
    for receipt in all(store, application, instance)? {
        if receipt.operation_id == operation_id {
            let code = exit_code(store, &receipt)?;
            let end = if receipt.phase == "failed" && code.is_none() {
                "no_exit_code"
            } else {
                receipt.phase.as_str()
            };
            result.push(
                json!({"job":receipt.job,"identity":receipt.identity,"end":end,
                "exit_code":code,"ended_by_owner_evidence":end == "no_exit_code"}),
            );
        }
    }
    result.sort_by_key(|value| value["job"].as_str().map(str::to_owned));
    Ok(result)
}

/// A release that contains a job which already ended without success. The same
/// job never runs again, so this release can never become ready.
pub(in crate::deployment) fn require_other_jobs(
    store: &Store,
    document: &ReleaseDocument,
    installed: &Installed,
) -> Result<()> {
    for job in document.release.workload.jobs.keys() {
        // A job with a new network or volume has no identity yet. It is new.
        let Ok(identity) = identity(document, job, installed) else {
            continue;
        };
        let receipt = read(
            store,
            &installed.application,
            &installed.instance,
            &identity,
        )?;
        ensure!(
            receipt.is_none_or(|r| ["completed", "abandoned_before_start"]
                .contains(&r.phase.as_str())),
            super::super::failure::Failure::new(
                super::super::failure::Reason::JobMustChange {
                    job: super::super::failure::Name::new(job),
                },
                "a job of this release already ended without success and never runs again"
            )
        );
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
        "failed" => {
            return Ok(if exit_code(store, &receipt)?.is_some() {
                End::Failed
            } else {
                End::Uncertain
            });
        }
        "abandoned_before_start" => {
            abandoned_evidence(store, &receipt)?;
            return archive(store, &receipt);
        }
        _ => {}
    }
    let (value, config_digest) = declared(document, &receipt)?;
    if receipt.container_id.is_empty() {
        // The ID is durable before the start, so no job started without one.
        if gone(runtime, &receipt)? {
            return never_created(store, &receipt, runtime);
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

/// The receipt has no container ID, and the engine has no such container.
pub(super) fn never_created(
    store: &Store,
    receipt: &Receipt,
    runtime: &impl Runtime,
) -> Result<End> {
    runtime.retire_empty_group(&job_group(receipt)?, cleanup_deadline())?;
    preserve_job_evidence(
        &journal(store, receipt, "job-never-created"),
        &canonical(&json!({"kind":"komizo.job-never-created","version":1,
            "receipt":receipt,"container_exists":false,"group_empty":true}))?,
    )?;
    archive(store, receipt)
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

    /// A job that started, and the state in which the engine shows it.
    fn stopped_job<'a>(fixture: &'a Fixture, state: serde_json::Value) -> Fake<'a> {
        let mut runtime = Fake::new(fixture);
        runtime.fail = Some("wait");
        fixture.run(&runtime).unwrap_err();
        runtime.container.borrow_mut().as_mut().unwrap()["State"] = state;
        runtime
    }
    fn no_exit_code() -> serde_json::Value {
        json!({"Running":false,"Paused":false,"Pid":0,"Status":"exited","ExitCode":-1,
            "FinishedAt":"2026-01-01T00:00:00Z"})
    }
    fn open(fixture: &Fixture, runtime: &Fake<'_>) -> Result<Vec<JobEnd>> {
        open_with(
            &fixture.store,
            &fixture.document,
            &fixture.installed,
            runtime,
        )
    }
    fn accept(fixture: &Fixture, runtime: &Fake<'_>, ended: &[JobEnd]) -> Result<()> {
        reconcile_accepting(
            &fixture.store,
            &fixture.document,
            &fixture.installed,
            &fixture.installed.operation_id,
            runtime,
            Accept::Jobs(ended),
        )
    }

    #[test]
    fn only_a_job_that_did_not_succeed_is_open() {
        let state = |running: bool, code: i32| {
            json!({"Running":running,"Paused":false,"Pid":if running {7} else {0},
                "Status":if running {"running"} else {"exited"},"ExitCode":code,
                "FinishedAt":if running {"0001-01-01T00:00:00Z"} else {"2026-01-01T00:00:00Z"}})
        };
        for (state, expected) in [
            (state(false, 0), None),
            (state(false, 7), Some((JobOutcome::Failed, Some(7)))),
            (no_exit_code(), Some((JobOutcome::NoExitCode, None))),
            (state(true, 0), Some((JobOutcome::Running, None))),
        ] {
            let fixture = Fixture::new();
            let runtime = stopped_job(&fixture, state);
            let before = serde_json::to_value(fixture.receipt().unwrap()).unwrap();
            let found = open(&fixture, &runtime).unwrap();
            assert_eq!(found.first().map(|end| (end.end, end.exit_code)), expected);
            // It only reads.
            assert_eq!(
                before,
                serde_json::to_value(fixture.receipt().unwrap()).unwrap()
            );
        }
        // Its container is gone.
        let fixture = Fixture::new();
        let mut runtime = stopped_job(&fixture, no_exit_code());
        *runtime.container.borrow_mut() = None;
        assert_eq!(
            open(&fixture, &runtime).unwrap()[0].end,
            JobOutcome::NoExitCode
        );
        // An uncertain answer of the engine is not "gone".
        runtime.fail_exists = true;
        assert!(open(&fixture, &runtime).is_err());
    }

    #[test]
    fn the_evidence_of_an_owner_ends_a_job_without_an_exit_code() {
        for gone in [false, true] {
            let fixture = Fixture::new();
            let runtime = stopped_job(&fixture, no_exit_code());
            if gone {
                *runtime.container.borrow_mut() = None;
            }
            let calls = runtime.calls.borrow().len();
            let ended = open(&fixture, &runtime).unwrap();
            // A recovery without evidence still refuses it.
            for accept in [Accept::Nothing, Accept::Contract] {
                reconcile_accepting(
                    &fixture.store,
                    &fixture.document,
                    &fixture.installed,
                    &fixture.installed.operation_id,
                    &runtime,
                    accept,
                )
                .unwrap_err();
            }
            accept(&fixture, &runtime, &ended).unwrap();
            let receipt = fixture.receipt().unwrap();
            // An older Core reads this receipt.
            assert_eq!(
                (receipt.phase.as_str(), receipt.exit_code),
                ("failed", Some(255))
            );
            // Each view for a person says the truth, also when it is asked again.
            assert_eq!(open(&fixture, &runtime).unwrap(), ended);
            let shown = recorded(
                &fixture.store,
                "mailroom",
                "production",
                &fixture.installed.operation_id,
            )
            .unwrap();
            assert_eq!(shown[0]["end"], "no_exit_code");
            assert_eq!(shown[0]["exit_code"], serde_json::Value::Null);
            assert_eq!(shown[0]["ended_by_owner_evidence"], true);
            assert_eq!(run(&fixture, &runtime).unwrap(), vec![End::Uncertain]);
            // A stop of Core after this step: the same evidence is accepted again.
            accept(&fixture, &runtime, &ended).unwrap();
            // The job never runs again.
            fixture.run(&runtime).unwrap_err();
            assert_eq!(runtime.calls.borrow().len(), calls);
        }
    }

    #[test]
    fn a_job_with_exit_code_255_keeps_it() {
        let fixture = Fixture::new();
        let mut runtime = Fake::new(&fixture);
        runtime.exit = 255;
        fixture.run(&runtime).unwrap_err();
        let ended = open(&fixture, &runtime).unwrap();
        assert_eq!(
            (ended[0].end, ended[0].exit_code),
            (JobOutcome::Failed, Some(255))
        );
        accept(&fixture, &runtime, &ended).unwrap();
        assert_eq!(open(&fixture, &runtime).unwrap(), ended);
        assert_eq!(run(&fixture, &runtime).unwrap(), vec![End::Failed]);
    }

    #[test]
    fn evidence_that_differs_from_the_host_ends_nothing() {
        for wrong in [
            "nothing",
            "exit",
            "container",
            "identity",
            "twice",
            "running",
            "group",
            "engine",
        ] {
            let fixture = Fixture::new();
            let mut runtime = stopped_job(&fixture, no_exit_code());
            let mut ended = open(&fixture, &runtime).unwrap();
            match wrong {
                "nothing" => ended.clear(),
                "exit" => (ended[0].end, ended[0].exit_code) = (JobOutcome::Failed, Some(1)),
                "container" => ended[0].container_id = "e".repeat(64),
                "identity" => ended[0].identity = format!("sha256:{}", "e".repeat(64)),
                "twice" => ended.push(ended[0].clone()),
                "running" => {
                    let mut container = runtime.container.borrow_mut();
                    let state = &mut container.as_mut().unwrap()["State"];
                    state["Running"] = json!(true);
                    state["Pid"] = json!(7);
                }
                "group" => runtime.fail_group = Some("empty"),
                "engine" => runtime.fail_exists = true,
                _ => unreachable!(),
            }
            let before = serde_json::to_value(fixture.receipt().unwrap()).unwrap();
            assert!(accept(&fixture, &runtime, &ended).is_err(), "{wrong}");
            assert_eq!(
                before,
                serde_json::to_value(fixture.receipt().unwrap()).unwrap(),
                "{wrong}"
            );
        }
    }

    #[test]
    fn a_release_with_the_same_failed_job_is_refused_and_a_changed_one_is_not() {
        let mut fixture = Fixture::new();
        let mut runtime = Fake::new(&fixture);
        require_other_jobs(&fixture.store, &fixture.document, &fixture.installed).unwrap();
        runtime.exit = 7;
        fixture.run(&runtime).unwrap_err();
        let error =
            require_other_jobs(&fixture.store, &fixture.document, &fixture.installed).unwrap_err();
        let reason = super::super::super::failure::reason(&error);
        assert_eq!(reason.code(), "job_must_change");
        assert_eq!(reason.facts()["job"], "migrate");
        drop(runtime);
        let job = fixture
            .document
            .release
            .workload
            .jobs
            .get_mut("migrate")
            .unwrap();
        job.command.push("corrected".into());
        require_other_jobs(&fixture.store, &fixture.document, &fixture.installed).unwrap();
    }

    #[test]
    fn the_evidence_file_contains_no_secret_and_no_command() {
        let fixture = Fixture::new();
        let runtime = stopped_job(&fixture, no_exit_code());
        let ended = open(&fixture, &runtime).unwrap();
        let shown = json!({"observed_at":1,"repair":{"step":"evidence","application":"mailroom",
            "instance":"production","operation_id":fixture.installed.operation_id,
            "release_digest":fixture.document.digest,"jobs":ended}});
        let statement = super::super::super::explain::evidence(&shown).unwrap();
        let file = serde_json::to_string(&statement).unwrap();
        let container = runtime.container.borrow().as_ref().unwrap().to_string();
        assert!(container.contains("do-not-log-this"));
        for private in [
            "do-not-log-this",
            "PRIVATE_TOKEN",
            "/app/server",
            "runtime.env",
        ] {
            assert!(!file.contains(private), "{private}");
        }
        // A new field must be judged here first.
        let value = serde_json::to_value(&statement).unwrap();
        let keys = |value: &serde_json::Value| {
            value
                .as_object()
                .unwrap()
                .keys()
                .cloned()
                .collect::<std::collections::BTreeSet<_>>()
        };
        let named = |names: &[&str]| names.iter().map(|name| (*name).to_owned()).collect();
        assert_eq!(
            keys(&value),
            named(&[
                "kind",
                "version",
                "application",
                "instance",
                "operation_id",
                "release_digest",
                "jobs",
                "found",
                "created_at"
            ])
        );
        assert_eq!(
            keys(&value["jobs"][0]),
            named(&["job", "identity", "container_id", "end", "exit_code"])
        );
    }
}
