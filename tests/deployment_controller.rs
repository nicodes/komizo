use anyhow::Result;
use komizo::deployment::{
    controller::{self, Backend, Coordinator, Job},
    failure,
    store::{self, Operation, Store},
    *,
};
use serde_json::{Value, json};
use std::{
    fs,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
        mpsc,
    },
    time::{Duration, Instant},
};

struct Worker {
    calls: Arc<AtomicUsize>,
    gate: Mutex<mpsc::Receiver<()>>,
    fail: bool,
}
impl Backend for Worker {
    fn execute(
        &self,
        store: &Store,
        _: &Policy,
        job: &Job,
        operation: &mut Operation,
    ) -> Result<()> {
        self.calls.fetch_add(1, Ordering::AcqRel);
        controller::advance(store, operation, "staging")?;
        controller::advance(store, operation, "jobs")?;
        self.gate
            .lock()
            .unwrap()
            .recv_timeout(Duration::from_secs(3))?;
        anyhow::ensure!(!self.fail, "simulated interrupted migration effect");
        for phase in ["installing", "activating", "readiness", "ready"] {
            controller::advance(store, operation, phase)?;
        }
        assert_eq!(
            operation.operation_id,
            komizo::deployment::store::operation_identity(&job.request)?
        );
        Ok(())
    }
}
fn setup(
    fail: bool,
) -> (
    tempfile::TempDir,
    Arc<Coordinator>,
    mpsc::SyncSender<()>,
    Arc<AtomicUsize>,
    Value,
) {
    let dir = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
    let policies = dir.path().join("policies");
    fs::create_dir(&policies).unwrap();
    let policy = json!({"kind":"komizo.policy","version":1,"application":"mailroom","authority":{"kind":"owner"},"artifact_prefixes":["ghcr.io/example/mailroom"],"hostnames":["mail.example","api.mail.example"],"limits":{"memory_bytes":268435456,"memory_swap_bytes":268435456,"milli_cpus":500,"pids":256},"readiness":[{"url":"https://mail.example/","status":200}],"secrets":{"runtime":{"path":"/etc/komizo/runtime.env","services":["api"],"environment_file":true,"generation":"11111111111111111111111111111111"}}});
    komizo::deployment::store::atomic(
        &policies.join("mailroom.json"),
        &serde_json::to_vec(&policy).unwrap(),
        0o600,
    )
    .unwrap();
    let (gate, receiver) = mpsc::sync_channel(1);
    let calls = Arc::new(AtomicUsize::new(0));
    let worker = Worker {
        calls: calls.clone(),
        gate: Mutex::new(receiver),
        fail,
    };
    let coordinator =
        Coordinator::new(dir.path().join("state"), policies, Arc::new(worker)).unwrap();
    let release: Value =
        serde_json::from_str(include_str!("fixtures/deployment/release.json")).unwrap();
    let digest = read_release(&serde_json::to_vec(&release).unwrap())
        .unwrap()
        .digest;
    let request = json!({"kind":"komizo.request","version":1,"authority":"owner","application":"mailroom","instance":"production","action":"deploy","release_digest":digest,"nonce":"b".repeat(32),"issued_at":1000,"expires_at":1120,"timeout_seconds":30,"release":release,"registry":{"server":"ghcr.io","username":"private","token":"PRIVATE_REGISTRY_TOKEN"}});
    (dir, coordinator, gate, calls, request)
}
fn wait(store: &Store, id: &str) -> Operation {
    let deadline = Instant::now() + Duration::from_secs(3);
    let target = store.operation(id).unwrap();
    loop {
        if let Some(_guard) = store
            .try_lock(&target.application, &target.instance)
            .unwrap()
        {
            let operation = store.operation(id).unwrap();
            if operation.terminal() {
                assert!(Instant::now() < deadline, "worker did not complete");
                return operation;
            }
        }
        assert!(Instant::now() < deadline, "worker did not complete");
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn disconnected_submitter_does_not_cancel_or_repeat_an_admitted_effect() {
    let (_dir, c, gate, calls, request) = setup(false);
    let parsed: Request = serde_json::from_value(request.clone()).unwrap();
    let id = komizo::deployment::store::operation_identity(&parsed).unwrap();
    assert_eq!(id, "3a136f1b4cdd49cd0c83b4231129a21f");
    let completion = c
        .admit(serde_json::to_vec(&request).unwrap(), 0, 1000, &mut |_| {
            panic!("owner request fetched remote keys")
        })
        .unwrap();
    drop(completion);
    gate.send(()).unwrap();
    let operation = wait(&c.store, &id);
    assert!(operation.ok);
    assert_eq!(calls.load(Ordering::Acquire), 1);
    assert!(
        c.admit(
            serde_json::to_vec(&request).unwrap(),
            0,
            1000,
            &mut |_| panic!()
        )
        .is_err()
    );
    let audit = fs::read_to_string(
        c.store
            .root
            .join("journal")
            .join(&id)
            .join("admission.json"),
    )
    .unwrap();
    assert!(!audit.contains("PRIVATE_REGISTRY_TOKEN"));
    assert!(!audit.contains("\"proof\""));
}

#[test]
fn independent_deployments_reach_effects_concurrently() {
    let (_dir, c, gate, calls, mut first) = setup(false);
    let policy = fs::read_to_string(c.policies.join("mailroom.json"))
        .unwrap()
        .replace("mailroom", "reports")
        .replace("mail.example", "reports.example");
    store::atomic(&c.policies.join("reports.json"), policy.as_bytes(), 0o600).unwrap();
    let mut second: Value = serde_json::from_str(
        &first
            .to_string()
            .replace("mailroom", "reports")
            .replace("mail.example", "reports.example"),
    )
    .unwrap();
    second["release_digest"] = json!(
        read_release(&serde_json::to_vec(&second["release"]).unwrap())
            .unwrap()
            .digest
    );
    let submit = |request: &Value| {
        c.admit(
            serde_json::to_vec(request).unwrap(),
            0,
            1000,
            &mut |_| panic!(),
        )
    };
    drop(submit(&first).unwrap());
    drop(submit(&second).unwrap());
    let id = |request: &Value| {
        store::operation_identity(&serde_json::from_value(request.clone()).unwrap()).unwrap()
    };
    let first_id = id(&first);
    let second_id = id(&second);
    let deadline = Instant::now() + Duration::from_secs(2);
    while calls.load(Ordering::Acquire) < 2 {
        assert!(
            Instant::now() < deadline,
            "independent deploys were serialized"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    first["nonce"] = json!("d".repeat(32));
    assert!(
        submit(&first).is_err(),
        "another operation leased the same instance"
    );
    gate.send(()).unwrap();
    gate.send(()).unwrap();
    assert!(wait(&c.store, &first_id).ok);
    assert!(wait(&c.store, &second_id).ok);
}

#[test]
fn uncertain_migration_blocks_a_new_deploy_until_explicit_owner_reconciliation() {
    let (_dir, c, gate, calls, mut request) = setup(true);
    let parsed: Request = serde_json::from_value(request.clone()).unwrap();
    let id = komizo::deployment::store::operation_identity(&parsed).unwrap();
    let completion = c
        .admit(
            serde_json::to_vec(&request).unwrap(),
            0,
            1000,
            &mut |_| panic!(),
        )
        .unwrap();
    drop(completion);
    gate.send(()).unwrap();
    let operation = wait(&c.store, &id);
    assert_eq!(operation.phase, "needs_reconciliation");
    assert!(!operation.ok);
    request["nonce"] = json!("c".repeat(32));
    assert!(
        c.admit(
            serde_json::to_vec(&request).unwrap(),
            0,
            1000,
            &mut |_| panic!()
        )
        .is_err()
    );
    assert_eq!(calls.load(Ordering::Acquire), 1);
}

#[test]
fn prepared_start_is_bound_to_the_selected_source_and_stale_installed_target_refuses() {
    use komizo::deployment::store::{Installed, Resources};
    let (_dir, c, gate, calls, request) = setup(false);
    let old = read_release(&serde_json::to_vec(&request["release"]).unwrap()).unwrap();
    let mut next = request["release"].clone();
    next["source"]["revision"] = json!("f".repeat(40));
    let next = read_release(&serde_json::to_vec(&next).unwrap()).unwrap();
    c.store.save_release(&old).unwrap();
    c.store.save_release(&next).unwrap();
    let installed = Installed {
        kind: "komizo.installed".into(),
        version: 1,
        application: "mailroom".into(),
        instance: "production".into(),
        release_digest: old.digest.clone(),
        operation_id: "1".repeat(32),
        desired_running: false,
        removed: false,
        expires_at: None,
        resources: Resources::default(),
        secret_snapshots: Default::default(),
    };
    c.store.save_installed(&installed).unwrap();
    let mut prepared = installed.clone();
    prepared.release_digest = next.digest.clone();
    prepared.operation_id = "2".repeat(32);
    komizo::deployment::store::atomic(
        &c.store.root.join("prepared/mailroom--production.json"),
        &serde_json::to_vec(&prepared).unwrap(),
        0o600,
    )
    .unwrap();
    let mut start = json!({"kind":"komizo.request","version":1,"authority":"owner","application":"mailroom","instance":"production","action":"start","release_digest":old.digest,"nonce":"c".repeat(32),"issued_at":1000,"expires_at":1120,"timeout_seconds":30});
    assert!(
        c.admit(
            serde_json::to_vec(&start).unwrap(),
            0,
            1000,
            &mut |_| panic!()
        )
        .is_err()
    );
    assert_eq!(calls.load(Ordering::Acquire), 0);
    start["release_digest"] = json!(next.digest);
    let id = komizo::deployment::store::operation_identity(
        &serde_json::from_value(start.clone()).unwrap(),
    )
    .unwrap();
    drop(
        c.admit(
            serde_json::to_vec(&start).unwrap(),
            0,
            1000,
            &mut |_| panic!(),
        )
        .unwrap(),
    );
    gate.send(()).unwrap();
    assert!(wait(&c.store, &id).ok);
}

#[test]
fn terminal_acknowledgment_releases_the_instance_before_unrelated_maintenance() {
    fn remaining(deadline: Instant) -> Duration {
        deadline
            .checked_duration_since(Instant::now())
            .expect("terminal acknowledgment and maintenance exceeded the original test deadline")
    }

    fn acknowledge(
        completion: komizo::deployment::transport::Completion,
        deadline: Instant,
    ) -> Operation {
        use std::{io::Read, os::unix::net::UnixStream};

        let (mut writer, mut reader) = UnixStream::pair().unwrap();
        writer.set_write_timeout(Some(remaining(deadline))).unwrap();
        let (finished_tx, finished_rx) = mpsc::sync_channel(1);
        let acknowledgment = std::thread::spawn(move || {
            let result = completion(&mut writer);
            drop(writer);
            let _ = finished_tx.send(result);
        });
        finished_rx
            .recv_timeout(remaining(deadline))
            .unwrap()
            .unwrap();
        acknowledgment.join().unwrap();
        let mut bytes = Vec::new();
        loop {
            let _ = remaining(deadline);
            let mut buffer = [0; 4096];
            let count = reader.read(&mut buffer).unwrap();
            if count == 0 {
                break;
            }
            bytes.extend_from_slice(&buffer[..count]);
            assert!(
                bytes.len() <= 16 << 10,
                "terminal acknowledgment exceeded its test bound"
            );
        }
        serde_json::from_slice(&bytes).unwrap()
    }

    struct BlockingMaintenance {
        entered: mpsc::SyncSender<()>,
        release: Mutex<mpsc::Receiver<()>>,
        calls: AtomicUsize,
    }
    impl Backend for BlockingMaintenance {
        fn execute(
            &self,
            store: &Store,
            _: &Policy,
            _: &Job,
            operation: &mut Operation,
        ) -> Result<()> {
            self.calls.fetch_add(1, Ordering::AcqRel);
            for phase in [
                "staging",
                "jobs",
                "installing",
                "activating",
                "readiness",
                "ready",
            ] {
                controller::advance(store, operation, phase)?;
            }
            Ok(())
        }
        fn maintenance(&self, _: &Store) -> Result<()> {
            if self.calls.load(Ordering::Acquire) == 1 {
                let _ = self.entered.send(());
                self.release
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(3))?;
            }
            Ok(())
        }
    }
    let (_dir, original, _gate, _calls, mut request) = setup(false);
    let state = original.store.root.clone();
    let policies = original.policies.clone();
    drop(original);
    let (entered_tx, entered_rx) = mpsc::sync_channel(1);
    let (release_tx, release_rx) = mpsc::sync_channel(1);
    let backend = Arc::new(BlockingMaintenance {
        entered: entered_tx,
        release: Mutex::new(release_rx),
        calls: AtomicUsize::new(0),
    });
    let c = Coordinator::new(state, policies, backend.clone()).unwrap();
    let first =
        store::operation_identity(&serde_json::from_value(request.clone()).unwrap()).unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    let completion = c
        .admit(
            serde_json::to_vec(&request).unwrap(),
            0,
            1000,
            &mut |_| panic!(),
        )
        .unwrap();
    let acknowledged = acknowledge(completion, deadline);
    assert_eq!(acknowledged.operation_id, first);
    assert_eq!(acknowledged.phase, "ready");
    assert!(acknowledged.ok);
    entered_rx.recv_timeout(remaining(deadline)).unwrap();
    assert!(c.store.operation(&first).unwrap().ok);
    request["nonce"] = json!("e".repeat(32));
    let second =
        store::operation_identity(&serde_json::from_value(request.clone()).unwrap()).unwrap();
    assert_ne!(first, second);
    let admitted = c.admit(
        serde_json::to_vec(&request).unwrap(),
        0,
        1000,
        &mut |_| panic!(),
    );
    release_tx.send(()).unwrap();
    let completed = acknowledge(
        admitted.expect("a completed operation must not retain the app lease during maintenance"),
        Instant::now() + Duration::from_secs(3),
    );
    assert_eq!(completed.operation_id, second);
    assert_eq!(completed.phase, "ready");
    assert!(completed.ok);
    assert!(c.store.operation(&second).unwrap().ok);
    assert_eq!(backend.calls.load(Ordering::Acquire), 2);
}

#[test]
fn long_effect_does_not_suspend_independent_maintenance() {
    struct WaitingEffect {
        started: mpsc::SyncSender<()>,
        release: Mutex<mpsc::Receiver<()>>,
        maintained: mpsc::SyncSender<()>,
    }
    impl Backend for WaitingEffect {
        fn execute(
            &self,
            store: &Store,
            _: &Policy,
            _: &Job,
            operation: &mut Operation,
        ) -> Result<()> {
            controller::advance(store, operation, "staging")?;
            self.started.send(())?;
            self.release
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(4))?;
            for phase in ["jobs", "installing", "activating", "readiness", "ready"] {
                controller::advance(store, operation, phase)?;
            }
            Ok(())
        }
        fn maintenance(&self, _: &Store) -> Result<()> {
            let _ = self.maintained.try_send(());
            Ok(())
        }
    }
    let (_dir, original, _gate, _calls, request) = setup(false);
    let state = original.store.root.clone();
    let policies = original.policies.clone();
    drop(original);
    let (started_tx, started_rx) = mpsc::sync_channel(1);
    let (release_tx, release_rx) = mpsc::sync_channel(1);
    let (maintained_tx, maintained_rx) = mpsc::sync_channel(1);
    let c = Coordinator::new(
        state,
        policies,
        Arc::new(WaitingEffect {
            started: started_tx,
            release: Mutex::new(release_rx),
            maintained: maintained_tx,
        }),
    )
    .unwrap();
    let id = store::operation_identity(&serde_json::from_value(request.clone()).unwrap()).unwrap();
    drop(
        c.admit(
            serde_json::to_vec(&request).unwrap(),
            0,
            1000,
            &mut |_| panic!(),
        )
        .unwrap(),
    );
    started_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    maintained_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("maintenance was blocked behind an effect");
    assert_eq!(c.store.operation(&id).unwrap().phase, "staging");
    release_tx.send(()).unwrap();
    assert!(wait(&c.store, &id).ok);
}

#[test]
fn a_conflicting_udp_grant_refuses_start_but_never_stop_and_inspection_shows_the_mapping() {
    use komizo::deployment::store::{Installed, Resources, UdpBinding};
    let (directory, c, gate, calls, request) = setup(false);
    let release = read_release(&serde_json::to_vec(&request["release"]).unwrap()).unwrap();
    c.store.save_release(&release).unwrap();
    let mut installed = Installed {
        kind: "komizo.installed".into(),
        version: 1,
        application: "mailroom".into(),
        instance: "production".into(),
        release_digest: release.digest.clone(),
        operation_id: "1".repeat(32),
        desired_running: true,
        removed: false,
        expires_at: None,
        resources: Resources::default(),
        secret_snapshots: Default::default(),
    };
    let submit = |action: &str, release: &str, nonce: &str| {
        c.admit(
            serde_json::to_vec(&json!({"kind":"komizo.request","version":1,"authority":"owner","application":"mailroom","instance":"production","action":action,"release_digest":release,"nonce":nonce.repeat(32),"issued_at":1000,"expires_at":1120,"timeout_seconds":30})).unwrap(),
            0,
            1000,
            &mut |_| panic!(),
        )
    };
    let inspect = |nonce: &str| -> Value {
        let completion = submit("inspect", "current", nonce).unwrap();
        let (mut stream, mut reader) = std::os::unix::net::UnixStream::pair().unwrap();
        completion(&mut stream).unwrap();
        drop(stream);
        let mut body = Vec::new();
        std::io::Read::read_to_end(&mut reader, &mut body).unwrap();
        serde_json::from_slice(&body).unwrap()
    };
    c.store.save_installed(&installed).unwrap();
    assert_eq!(
        inspect("2")["installed"],
        json!({"release_digest":release.digest,"desired_running":true,"operation_id":"1".repeat(32)})
    );
    installed.resources.udp.insert(
        "realtime".into(),
        UdpBinding {
            service: "api".into(),
            container_port: 7000,
            host_port: 24100,
            public_addresses: vec!["203.0.113.10".into()],
        },
    );
    c.store.save_installed(&installed).unwrap();
    assert_eq!(
        inspect("3")["installed"]["udp"],
        json!({"realtime":{"service":"api","container_port":7000,"public_port":24100,"public_addresses":["203.0.113.10"]}})
    );

    let policies = directory.path().join("policies");
    let own = policies.join("mailroom.json");
    let mut value: Value = serde_json::from_slice(&fs::read(&own).unwrap()).unwrap();
    value["udp"] = json!({"public_addresses":["203.0.113.10"],"ports":[24100]});
    store::atomic(&own, &serde_json::to_vec(&value).unwrap(), 0o600).unwrap();
    value["application"] = json!("archive");
    for (body, message, nonce) in [
        (
            serde_json::to_vec(&value).unwrap(),
            "production UDP port 24100 is granted to both",
            "4",
        ),
        (b"{".to_vec(), "every host policy to be readable", "5"),
    ] {
        store::atomic(&policies.join("archive.json"), &body, 0o600).unwrap();
        for action in ["start", "restart"] {
            let error = submit(action, &release.digest, nonce).err().unwrap();
            assert!(format!("{error:#}").contains(message), "{error:#}");
        }
    }
    // This application's own grant is wrong too: it still loads.
    value["application"] = json!("mailroom");
    value["udp"]["public_addresses"] = json!(["2001:db8::10"]);
    store::atomic(&own, &serde_json::to_vec(&value).unwrap(), 0o600).unwrap();
    for action in ["start", "restart"] {
        let error = submit(action, &release.digest, "7").err().unwrap();
        assert!(
            format!("{error:#}").contains("UDP grants support only IPv4 public addresses"),
            "{error:#}"
        );
    }
    assert_eq!(inspect("8")["installed"]["desired_running"], true);
    assert_eq!(calls.load(Ordering::Acquire), 0);
    // Both wrong policies are still in place: shutdown must work regardless.
    gate.send(()).unwrap();
    drop(submit("stop", &release.digest, "6").unwrap());
    let deadline = Instant::now() + Duration::from_secs(3);
    while calls.load(Ordering::Acquire) == 0 {
        assert!(Instant::now() < deadline, "stop was not admitted");
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn diagnostic(error: &anyhow::Error) -> Option<Value> {
    error
        .downcast_ref::<failure::Diagnostic>()
        .map(|d| serde_json::from_slice(d.line()).unwrap())
}

fn respond(completion: komizo::deployment::transport::Completion) -> (Result<()>, Vec<u8>) {
    use std::{io::Read, os::unix::net::UnixStream};
    let (mut writer, mut reader) = UnixStream::pair().unwrap();
    reader
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let result = std::thread::spawn(move || completion(&mut writer));
    let mut bytes = Vec::new();
    reader.read_to_end(&mut bytes).unwrap();
    (result.join().unwrap(), bytes)
}

fn refusals(c: &Coordinator, ring: &str) -> Vec<Value> {
    let mut entries = fs::read_dir(c.store.root.join("refusals").join(ring))
        .unwrap()
        .map(|entry| {
            serde_json::from_slice::<Value>(&fs::read(entry.unwrap().path()).unwrap()).unwrap()
        })
        .collect::<Vec<_>>();
    entries.sort_by_key(|entry| entry["sequence"].as_u64());
    entries
}

#[test]
fn refusals_before_authentication_stay_generic_and_keep_no_text() {
    let (_dir, c, gate, _calls, request) = setup(false);
    let submit = |value: &Value, uid: u32| {
        c.admit(serde_json::to_vec(value).unwrap(), uid, 1000, &mut |_| {
            panic!("refusal fetched remote keys")
        })
    };
    let mut unknown = request.clone();
    unknown["application"] = json!("unknown");
    let mut unscoped = request.clone();
    unscoped["application"] = json!("../mailroom");
    let mut expired = request.clone();
    expired["expires_at"] = json!(900);
    // Release policy is checked inside authority admission, before the
    // request is authenticated, so its refusal stays generic too.
    let mut route = request.clone();
    route["release"]["workload"]["routes"][0]["host"] = json!("unapproved.example");
    route["release_digest"] = json!(
        read_release(&serde_json::to_vec(&route["release"]).unwrap())
            .unwrap()
            .digest
    );
    let mut errors = vec![
        ("policy", submit(&unknown, 0).err().unwrap()),
        ("policy", submit(&unscoped, 0).err().unwrap()),
        ("authority", submit(&expired, 0).err().unwrap()),
        ("authority", submit(&request, 1000).err().unwrap()),
        ("authority", submit(&route, 0).err().unwrap()),
        (
            "document",
            c.admit(b"{not json".to_vec(), 0, 1000, &mut |_| panic!())
                .err()
                .unwrap(),
        ),
    ];
    drop(submit(&request, 0).unwrap());
    gate.send(()).unwrap();
    let id = store::operation_identity(&serde_json::from_value(request.clone()).unwrap()).unwrap();
    assert!(wait(&c.store, &id).ok);
    // A replayed request is refused before any instance state is read.
    errors.push(("replay", submit(&request, 0).err().unwrap()));
    for (_, error) in &errors {
        assert!(diagnostic(error).is_none(), "{error:#}");
    }
    let journal = refusals(&c, "unauthenticated");
    assert_eq!(journal.len(), errors.len());
    for (entry, (step, _)) in journal.iter().zip(&errors) {
        assert_eq!(entry["authenticated"], false);
        assert_eq!(entry["step"], *step);
        assert!(entry.get("context").is_none() && entry.get("reason").is_none());
        assert!(!entry.to_string().contains("unapproved"));
    }
    assert_eq!(journal[0]["application"], "unknown");
    assert!(journal[1].get("application").is_none());
    assert_eq!(journal[3]["peer_uid"], 1000);
    assert!(!c.store.root.join("refusals/authenticated").exists());
}

#[test]
fn concurrent_copies_of_one_request_never_hide_its_operation() {
    let (_dir, c, gate, _calls, mut request) = setup(false);
    let c = &c;
    for attempt in 0..40u32 {
        request["nonce"] = json!(format!("{:032x}", 0xabc000 + attempt));
        let id =
            store::operation_identity(&serde_json::from_value(request.clone()).unwrap()).unwrap();
        let body = serde_json::to_vec(&request).unwrap();
        let barrier = std::sync::Barrier::new(2);
        let results = std::thread::scope(|scope| {
            let copies = (0..2)
                .map(|_| {
                    let (body, barrier) = (body.clone(), &barrier);
                    scope.spawn(move || {
                        barrier.wait();
                        c.admit(body, 0, 1000, &mut |_| panic!())
                    })
                })
                .collect::<Vec<_>>();
            copies
                .into_iter()
                .map(|copy| copy.join().unwrap())
                .collect::<Vec<_>>()
        });
        let mut admitted = 0;
        let mut plain = 0;
        for result in results {
            match result {
                Ok(completion) => {
                    admitted += 1;
                    drop(completion);
                }
                Err(error) => {
                    if let Some(line) = diagnostic(&error) {
                        match line.get("operation_id") {
                            Some(named) => {
                                assert_eq!(named, &json!(id));
                                assert_eq!(line["reason"], "acknowledgment_uncertain");
                            }
                            None => plain += 1,
                        }
                    }
                }
            }
        }
        assert!(admitted <= 1);
        if admitted == 1 {
            gate.send(()).unwrap();
            assert!(wait(&c.store, &id).ok);
        }
        // A line without an operation is a promise that none was recorded.
        assert!(
            plain == 0 || c.store.operation(&id).is_err(),
            "attempt {attempt}"
        );
    }
}

#[test]
fn authenticated_refusal_names_its_reason_without_an_operation() {
    let (_dir, c, gate, _calls, mut request) = setup(false);
    let submit = |value: &Value| {
        c.admit(
            serde_json::to_vec(value).unwrap(),
            0,
            1000,
            &mut |_| panic!(),
        )
    };
    let first =
        store::operation_identity(&serde_json::from_value(request.clone()).unwrap()).unwrap();
    let pending = submit(&request).unwrap();
    request["nonce"] = json!("d".repeat(32));
    let second =
        store::operation_identity(&serde_json::from_value(request.clone()).unwrap()).unwrap();
    let error = submit(&request).err().unwrap();
    let line = diagnostic(&error).unwrap();
    assert_eq!(
        line,
        json!({"kind":"komizo.diagnostic","version":1,"code":"request_refused",
            "reason":"active_operation","facts":{}})
    );
    assert!(!line.to_string().contains("instance already has"));
    // No top-level operation identity means no operation was recorded.
    assert!(c.store.operation(&second).is_err());
    gate.send(()).unwrap();
    let (result, bytes) = respond(pending);
    result.unwrap();
    let receipt: Operation = serde_json::from_slice(&bytes).unwrap();
    assert!(receipt.ok && receipt.operation_id == first);
    let entry = refusals(&c, "authenticated").pop().unwrap();
    assert_eq!(entry["authenticated"], true);
    assert_eq!(entry["reason"], "active_operation");
    assert_eq!(entry["operation_id"], second.as_str());
    assert_eq!(entry["application"], "mailroom");
}

#[test]
fn failed_operation_sends_one_typed_line_before_its_unchanged_receipt() {
    let (_dir, c, gate, _calls, mut request) = setup(true);
    let id = store::operation_identity(&serde_json::from_value(request.clone()).unwrap()).unwrap();
    let completion = c
        .admit(
            serde_json::to_vec(&request).unwrap(),
            0,
            1000,
            &mut |_| panic!(),
        )
        .unwrap();
    gate.send(()).unwrap();
    let (result, bytes) = respond(completion);
    result.unwrap();
    let text = String::from_utf8(bytes).unwrap();
    let lines = text.lines().collect::<Vec<_>>();
    assert_eq!(lines.len(), 2);
    assert!(lines[0].len() <= failure::MAX_DIAGNOSTIC_BYTES);
    assert!(!lines[0].contains("simulated"));
    assert_eq!(
        serde_json::from_str::<Value>(lines[0]).unwrap(),
        json!({"kind":"komizo.diagnostic","version":1,"operation_id":id,"phase":"jobs",
            "code":"jobs_failed","reason":"unclassified","facts":{"recover":"recover","then":"deploy"}})
    );
    let receipt = c.store.operation(&id).unwrap();
    assert_eq!(lines[1], serde_json::to_string(&receipt).unwrap());
    assert_eq!(receipt.phase, "needs_reconciliation");
    let journal: Value = serde_json::from_slice(
        &fs::read(c.store.root.join("journal").join(&id).join("failure.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(journal["code"], "jobs_failed");
    assert_eq!(journal["reason"], "unclassified");
    assert_eq!(journal["facts"], json!({}));
    assert!(journal["context"].as_str().unwrap().contains("simulated"));

    request["nonce"] = json!("c".repeat(32));
    let error = c
        .admit(
            serde_json::to_vec(&request).unwrap(),
            0,
            1000,
            &mut |_| panic!(),
        )
        .err()
        .unwrap();
    assert_eq!(
        diagnostic(&error).unwrap(),
        json!({"kind":"komizo.diagnostic","version":1,"code":"request_refused",
            "reason":"instance_needs_reconciliation","facts":{"operation_id":id}})
    );
}

#[test]
fn refusal_after_an_operation_was_recorded_names_it_as_uncertain() {
    struct Unrecordable;
    impl Backend for Unrecordable {
        fn execute(
            &self,
            store: &Store,
            _: &Policy,
            _: &Job,
            operation: &mut Operation,
        ) -> Result<()> {
            controller::advance(store, operation, "staging")?;
            // The failure journal cannot be written, so the worker drops
            // its acknowledgment.
            fs::create_dir_all(
                store
                    .root
                    .join("journal")
                    .join(&operation.operation_id)
                    .join("failure.json"),
            )?;
            anyhow::bail!("simulated effect failure")
        }
    }
    let (_dir, original, _gate, _calls, request) = setup(false);
    let (state, policies) = (original.store.root.clone(), original.policies.clone());
    drop(original);
    let c = Coordinator::new(state, policies, Arc::new(Unrecordable)).unwrap();
    let id = store::operation_identity(&serde_json::from_value(request.clone()).unwrap()).unwrap();
    let completion = c
        .admit(
            serde_json::to_vec(&request).unwrap(),
            0,
            1000,
            &mut |_| panic!(),
        )
        .unwrap();
    let (result, bytes) = respond(completion);
    assert!(bytes.is_empty());
    let error = result.err().unwrap();
    assert_eq!(
        diagnostic(&error).unwrap(),
        json!({"kind":"komizo.diagnostic","version":1,"operation_id":id,"phase":"staging",
            "code":"request_refused","reason":"acknowledgment_uncertain","facts":{}})
    );
}

/// Ends in `jobs` with a task failure, settled or not, as a native backend
/// does after its proofs.
struct Settling {
    settled: bool,
    /// The phase the failure happens in; the native backup fails in `jobs`.
    phase: &'static str,
}
impl Backend for Settling {
    fn execute(
        &self,
        store: &Store,
        _: &Policy,
        job: &Job,
        operation: &mut Operation,
    ) -> Result<()> {
        if job.request.action == "recover" {
            // What a successful owner recovery leaves: a resolution record
            // naming it, then its own ready phase.
            let target = job.request.operation.as_deref().unwrap();
            store::atomic(
                &store
                    .root
                    .join("reconciliations")
                    .join(format!("{target}.json")),
                &serde_json::to_vec(&json!({"resolved_by":operation.operation_id}))?,
                0o600,
            )?;
            return controller::advance(store, operation, "ready");
        }
        controller::advance(store, operation, "staging")?;
        controller::advance(store, operation, "jobs")?;
        if self.phase != "jobs" {
            controller::advance(store, operation, self.phase)?;
        }
        let error = anyhow::Error::new(failure::Failure::new(
            failure::Reason::task_failed("backup", Some(3), None),
            "protected task did not complete successfully",
        ));
        Err(if self.settled {
            error.context(failure::Settled)
        } else {
            error
        })
    }
}

fn settling_in(settled: bool, phase: &'static str) -> (tempfile::TempDir, Arc<Coordinator>, Value) {
    let (dir, original, _gate, _calls, request) = setup(false);
    let (state, policies) = (original.store.root.clone(), original.policies.clone());
    drop(original);
    let c = Coordinator::new(state, policies, Arc::new(Settling { settled, phase })).unwrap();
    (dir, c, request)
}

fn settling(settled: bool) -> (tempfile::TempDir, Arc<Coordinator>, Value) {
    settling_in(settled, "jobs")
}

fn backup_request(nonce: char) -> Value {
    json!({"kind":"komizo.request","version":1,"authority":"owner","application":"mailroom","instance":"production","action":"backup","release_digest":"absent","nonce":nonce.to_string().repeat(32),"issued_at":1000,"expires_at":1120,"timeout_seconds":30})
}

fn settle(c: &Coordinator, request: &Value) -> (Operation, Value, Value) {
    let id = store::operation_identity(&serde_json::from_value(request.clone()).unwrap()).unwrap();
    let completion = c
        .admit(
            serde_json::to_vec(request).unwrap(),
            0,
            1000,
            &mut |_| panic!(),
        )
        .unwrap();
    let (result, bytes) = respond(completion);
    result.unwrap();
    let text = String::from_utf8(bytes).unwrap();
    let line: Value = serde_json::from_str(text.lines().next().unwrap()).unwrap();
    let record: Value = serde_json::from_slice(
        &fs::read(c.store.root.join("journal").join(&id).join("failure.json")).unwrap(),
    )
    .unwrap();
    (c.store.operation(&id).unwrap(), line, record)
}

#[test]
fn a_settled_standalone_backup_fails_without_blocking_the_instance() {
    let (_dir, c, _) = settling(true);
    let (operation, line, record) = settle(&c, &backup_request('e'));
    assert_eq!(operation.phase, "failed");
    assert!(!operation.ok && !operation.reconciliation_required);
    // The record and the line name the phase the task failed in and the
    // program's own status, as for a failure that blocks.
    let facts = json!({"task":"backup","exit_code":3});
    assert_eq!(
        line,
        json!({"kind":"komizo.diagnostic","version":1,"operation_id":operation.operation_id,
            "phase":"jobs","code":"jobs_failed","reason":"task_failed","facts":facts})
    );
    assert_eq!(record["code"], "jobs_failed");
    assert_eq!(record["reason"], "task_failed");
    assert_eq!(record["facts"], facts);
    assert!(
        record["context"]
            .as_str()
            .unwrap()
            .contains("left nothing behind")
    );
    // The next backup is admitted without an owner recovery.
    let (next, _, _) = settle(&c, &backup_request('f'));
    assert_eq!(next.phase, "failed");
}

#[test]
fn an_unsettled_backup_or_a_settled_marker_outside_a_backup_still_blocks() {
    let (_dir, c, _) = settling(false);
    let (operation, line, _) = settle(&c, &backup_request('e'));
    assert_eq!(operation.phase, "needs_reconciliation");
    assert_eq!(line["reason"], "task_failed");
    let error = c
        .admit(
            serde_json::to_vec(&backup_request('f')).unwrap(),
            0,
            1000,
            &mut |_| panic!(),
        )
        .err()
        .unwrap();
    assert_eq!(
        diagnostic(&error).unwrap()["reason"],
        "instance_needs_reconciliation"
    );
    // The worker honours the marker only for a standalone backup: a deploy,
    // whose backup runs inside it, keeps blocking.
    let (_dir, c, request) = settling(true);
    let (operation, _, _) = settle(&c, &request);
    assert_eq!(operation.phase, "needs_reconciliation");
    assert!(operation.reconciliation_required);
}

/// Fails in `phase` after its first effects, and has proven or not proven that
/// the previous release runs again.
struct Returning {
    returned: bool,
    phase: &'static str,
}
impl Backend for Returning {
    fn execute(&self, store: &Store, _: &Policy, _: &Job, operation: &mut Operation) -> Result<()> {
        for phase in ["staging", "jobs", "installing", "activating", "readiness"] {
            controller::advance(store, operation, phase)?;
            if phase == self.phase {
                break;
            }
        }
        let error = anyhow::anyhow!("synthetic service did not start");
        Err(if self.returned {
            error.context(failure::Returned)
        } else {
            error
        })
    }
}

#[test]
fn a_returned_deployment_fails_in_every_phase_without_blocking_the_next_one() {
    for phase in ["jobs", "installing", "activating", "readiness"] {
        for returned in [true, false] {
            let (_dir, original, _gate, _calls, mut request) = setup(false);
            let (state, policies) = (original.store.root.clone(), original.policies.clone());
            drop(original);
            let backend = Arc::new(Returning { returned, phase });
            let c = Coordinator::new(state, policies, backend).unwrap();
            let (operation, line, record) = settle(&c, &request);
            assert_eq!(line["phase"], phase);
            assert_eq!(record["code"], format!("{phase}_failed"));
            assert!(!operation.ok);
            request["nonce"] = json!("c".repeat(32));
            if returned {
                assert_eq!(operation.phase, "failed");
                assert!(!operation.reconciliation_required);
                assert_eq!(settle(&c, &request).0.phase, "failed");
                continue;
            }
            assert_eq!(operation.phase, "needs_reconciliation");
            let error = c
                .admit(
                    serde_json::to_vec(&request).unwrap(),
                    0,
                    1000,
                    &mut |_| panic!(),
                )
                .err()
                .unwrap();
            assert_eq!(
                diagnostic(&error).unwrap()["reason"],
                "instance_needs_reconciliation"
            );
        }
    }
}

#[test]
fn a_held_instance_admits_a_deployment_until_its_owner_stops_it() {
    let (_dir, original, _gate, _calls, mut request) = setup(false);
    let (state, policies) = (original.store.root.clone(), original.policies.clone());
    drop(original);
    let backend = Arc::new(Returning {
        returned: false,
        phase: "jobs",
    });
    let c = Coordinator::new(state, policies, backend).unwrap();
    let (held, _, _) = settle(&c, &request);
    assert_eq!(held.phase, "needs_reconciliation");
    let refused = |request: &Value| {
        let error = c
            .admit(
                serde_json::to_vec(request).unwrap(),
                0,
                1000,
                &mut |_| panic!(),
            )
            .err()
            .expect("the request was admitted");
        assert_eq!(
            diagnostic(&error).unwrap()["reason"],
            "instance_needs_reconciliation"
        );
    };
    // The effects of the deployment are not proven to have ended.
    request["nonce"] = json!("c".repeat(32));
    refused(&request);

    let installed = json!({"kind":"komizo.installed","version":1,"application":"mailroom",
        "instance":"production","release_digest":held.release_digest,"operation_id":held.operation_id,
        "desired_running":false,"removed":false,"expires_at":null,
        "resources":{"networks":{},"volumes":{},"containers":{}},"secret_snapshots":{}});
    c.store
        .save_installed(&serde_json::from_value(installed).unwrap())
        .unwrap();
    let record = json!({"kind":"komizo.return","version":1,"application":"mailroom","instance":"production",
        "operation_id":held.operation_id,"release_digest":held.release_digest,"goal":"nothing","state":"held",
        "previous_operation_id":null,"previous_release_digest":null,"backup":null,"allocation":null,
        "impossible":null,"reason":"job_failed","unproven":false,"attempts":0,"resumed_by":null,
        "resumptions":0,"changed_at":1000});
    let journal = c.store.root.join("journal").join(&held.operation_id);
    store::atomic(
        &journal.join("return.json"),
        &serde_json::to_vec(&record).unwrap(),
        0o600,
    )
    .unwrap();

    // Only a deployment. Each other request still needs the owner first.
    let deployment = request.clone();
    let without_release = |action: &str, nonce: char| {
        let mut other = deployment.clone();
        let fields = other.as_object_mut().unwrap();
        fields.remove("release");
        fields.remove("registry");
        other["action"] = json!(action);
        other["nonce"] = json!(nonce.to_string().repeat(32));
        other
    };
    for action in ["start", "restart", "backup"] {
        refused(&without_release(action, 'd'));
    }
    let (second, _, _) = settle(&c, &request);
    assert_ne!(second.operation_id, held.operation_id);

    // The deployment above changed nothing, and it still waits for a repair.
    request["nonce"] = json!("e".repeat(32));
    settle(&c, &request);

    // The owner stops the instance. No deployment repairs it any more.
    assert!(!journal.join("held-ended.json").exists());
    settle(&c, &without_release("stop", 'f'));
    assert!(journal.join("held-ended.json").exists());
    request["nonce"] = json!("9".repeat(32));
    refused(&request);
}

#[test]
fn a_returned_marker_outside_a_deployment_or_start_still_blocks() {
    let (_dir, original, _gate, _calls, _) = setup(false);
    let (state, policies) = (original.store.root.clone(), original.policies.clone());
    drop(original);
    let backend = Arc::new(Returning {
        returned: true,
        phase: "jobs",
    });
    let c = Coordinator::new(state, policies, backend).unwrap();
    let (operation, _, _) = settle(&c, &backup_request('e'));
    assert_eq!(operation.phase, "needs_reconciliation");
}

#[test]
fn a_settled_marker_outside_the_jobs_phase_still_blocks() {
    let (_dir, c, _) = settling_in(true, "installing");
    let (operation, line, _) = settle(&c, &backup_request('e'));
    assert_eq!(line["phase"], "installing");
    assert_eq!(operation.phase, "needs_reconciliation");
    assert!(operation.reconciliation_required);
}

#[test]
fn a_crash_after_the_proofs_but_before_the_failed_phase_still_blocks() {
    let (_dir, c, _) = settling(true);
    // The worker's state between writing a settled backup's failure record
    // and saving `failed`: the record is durable, the phase is still `jobs`.
    let request = backup_request('e');
    let id = store::operation_identity(&serde_json::from_value(request.clone()).unwrap()).unwrap();
    let mut operation = Operation {
        kind: "komizo.operation".into(),
        version: 1,
        operation_id: id.clone(),
        application: "mailroom".into(),
        instance: "production".into(),
        release_digest: "absent".into(),
        phase: "admitted".into(),
        ok: false,
        previous_release_digest: None,
        reconciliation_required: false,
        backup: None,
    };
    let journal = c.store.root.join("journal").join(&id);
    store::atomic(
        &journal.join("admission.json"),
        &serde_json::to_vec(&json!({"kind":"komizo.admission","version":1,"operation_id":id,
            "action":"backup","policy_digest":"","target_operation":null,"evidence":null,"remove_volumes":null}))
        .unwrap(),
        0o600,
    )
    .unwrap();
    c.store.create_operation(&operation).unwrap();
    controller::advance(&c.store, &mut operation, "staging").unwrap();
    controller::advance(&c.store, &mut operation, "jobs").unwrap();
    let record = serde_json::to_vec(&json!({"kind":"komizo.failure","version":1,"operation_id":id,
        "phase":"jobs","code":"jobs_failed","reason":"task_failed","facts":{"task":"backup","exit_code":3},
        "context":"failed backup left nothing behind: protected task did not complete successfully",
        "observed_at":1000}))
    .unwrap();
    store::atomic(&journal.join("failure.json"), &record, 0o600).unwrap();

    // Startup after the crash.
    assert_eq!(c.store.reconcile_interrupted().unwrap(), 1);
    let restarted = c.store.operation(&id).unwrap();
    assert_eq!(restarted.phase, "needs_reconciliation");
    assert!(restarted.reconciliation_required);
    let submit = |value: &Value| {
        c.admit(
            serde_json::to_vec(value).unwrap(),
            0,
            1000,
            &mut |_| panic!(),
        )
    };
    let error = submit(&backup_request('f')).err().unwrap();
    assert_eq!(
        diagnostic(&error).unwrap(),
        json!({"kind":"komizo.diagnostic","version":1,"code":"request_refused",
            "reason":"instance_needs_reconciliation","facts":{"operation_id":id}})
    );

    // Owner recovery resolves it and keeps the record.
    let recover = json!({"kind":"komizo.request","version":1,"authority":"owner","application":"mailroom",
        "instance":"production","action":"recover","release_digest":format!("sha256:{}", "e".repeat(64)),"operation":id,
        "nonce":"7".repeat(32),"issued_at":1000,"expires_at":1120,"timeout_seconds":30});
    let (result, _) = respond(submit(&recover).unwrap());
    result.unwrap();
    assert_eq!(fs::read(journal.join("failure.json")).unwrap(), record);
    let (next, _, _) = settle(&c, &backup_request('c'));
    assert_eq!(next.phase, "failed");
}

/// Finishes interrupted operations, or fails to.
struct Resuming {
    fail: bool,
    done: mpsc::SyncSender<(String, String)>,
}
impl Backend for Resuming {
    fn unfinished(&self, store: &Store) -> Vec<Operation> {
        store.unresolved_all().unwrap()
    }
    fn execute(
        &self,
        store: &Store,
        _: &Policy,
        job: &Job,
        operation: &mut Operation,
    ) -> Result<()> {
        assert!(job.internal && job.request.action == "recover");
        controller::advance(store, operation, "staging")?;
        controller::advance(store, operation, "jobs")?;
        let target = job.request.operation.clone().unwrap();
        self.done
            .send((operation.operation_id.clone(), target.clone()))?;
        anyhow::ensure!(!self.fail, "synthetic return did not finish");
        store::atomic(
            &store
                .root
                .join("reconciliations")
                .join(format!("{target}.json")),
            &serde_json::to_vec(&json!({"resolved_by":operation.operation_id}))?,
            0o600,
        )?;
        controller::advance(store, operation, "ready")
    }
}

/// An operation that Core interrupted in the phase `jobs`.
fn interrupted(store: &Store, application: &str, digit: &str) -> Operation {
    let operation: Operation =
        serde_json::from_value(json!({"kind":"komizo.operation","version":1,
        "operation_id":digit.repeat(32),"application":application,"instance":"production",
        "release_digest":format!("sha256:{}","a".repeat(64)),"phase":"jobs","ok":false,
        "previous_release_digest":null,"reconciliation_required":false,"backup":null}))
        .unwrap();
    store::atomic(
        &store
            .root
            .join("journal")
            .join(&operation.operation_id)
            .join("admission.json"),
        &serde_json::to_vec(&json!({"kind":"komizo.admission","version":1,
            "operation_id":operation.operation_id,"action":"deploy","target_operation":null}))
        .unwrap(),
        0o600,
    )
    .unwrap();
    store.create_operation(&operation).unwrap();
    operation
}

#[test]
fn an_interrupted_operation_is_finished_in_the_queue_after_a_start() {
    for fail in [false, true] {
        let (_dir, original, _gate, _calls, mut request) = setup(false);
        let (store, policies) = (original.store.clone(), original.policies.clone());
        drop(original);
        // This application has no policy on the host. It waits for its owner,
        // and it does not hold up the other one.
        let broken = interrupted(&store, "absent", "0");
        let target = interrupted(&store, "mailroom", "1");
        assert_eq!(store.reconcile_interrupted().unwrap(), 2);
        let (done, finished) = mpsc::sync_channel(4);
        let c = Coordinator::new(
            store.root.clone(),
            policies,
            Arc::new(Resuming { fail, done }),
        )
        .unwrap();
        let (id, resumed) = finished.recv_timeout(Duration::from_secs(3)).unwrap();
        assert_eq!(resumed, target.operation_id);
        let operation = wait(&c.store, &id);
        assert_eq!(operation.phase, if fail { "failed" } else { "ready" });
        assert!(!operation.reconciliation_required);
        assert_eq!(
            store.operation(&target.operation_id).unwrap().phase,
            "needs_reconciliation"
        );
        let unresolved = |application: &str| {
            store
                .unresolved(application, "production")
                .unwrap()
                .into_iter()
                .map(|operation| operation.operation_id)
                .collect::<Vec<_>>()
        };
        assert_eq!(unresolved("absent"), [broken.operation_id]);
        assert_eq!(
            unresolved("mailroom"),
            if fail {
                vec![target.operation_id.clone()]
            } else {
                vec![]
            }
        );
        let admission: Value = serde_json::from_slice(
            &fs::read(store.root.join("journal").join(&id).join("admission.json")).unwrap(),
        )
        .unwrap();
        // An older Core refuses an action that it does not know.
        assert_eq!(admission["action"], "recover");
        assert_eq!(admission["target_operation"], target.operation_id.as_str());
        request["nonce"] = json!("c".repeat(32));
        let next = c.admit(
            serde_json::to_vec(&request).unwrap(),
            0,
            1000,
            &mut |_| panic!(),
        );
        assert_eq!(next.is_err(), fail);
    }
}

#[test]
fn an_interrupted_internal_operation_leaves_only_its_target_unresolved() {
    let (_dir, c, _gate, _calls, _) = setup(false);
    let target = interrupted(&c.store, "mailroom", "1");
    c.store.reconcile_interrupted().unwrap();
    let internal = interrupted(&c.store, "mailroom", "2");
    store::atomic(
        &c.store
            .root
            .join("journal")
            .join(&internal.operation_id)
            .join("admission.json"),
        &serde_json::to_vec(&json!({"kind":"komizo.admission","version":1,
            "operation_id":internal.operation_id,"action":"recover","internal":true,
            "target_operation":target.operation_id}))
        .unwrap(),
        0o600,
    )
    .unwrap();
    assert_eq!(c.store.reconcile_interrupted().unwrap(), 1);
    assert_eq!(
        c.store.operation(&internal.operation_id).unwrap().phase,
        "failed"
    );
    let unresolved = c.store.unresolved("mailroom", "production").unwrap();
    assert_eq!(unresolved.len(), 1);
    assert_eq!(unresolved[0].operation_id, target.operation_id);
}
