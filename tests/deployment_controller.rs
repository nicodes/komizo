use anyhow::Result;
use komizo::deployment::{
    controller::{self, Backend, Coordinator, Job},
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
