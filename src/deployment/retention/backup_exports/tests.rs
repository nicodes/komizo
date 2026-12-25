use super::*;
use std::{cell::Cell, sync::Barrier, time::Duration};
use store::{Installed, Resources};

const APP: &str = "mailroom";
const INSTANCE: &str = "production";

fn id(index: u8) -> String {
    format!("{index:032x}")
}

fn release() -> String {
    format!("sha256:{}", "a".repeat(64))
}

fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(10)
}

struct Fixture {
    _temp: tempfile::TempDir,
    store: Store,
    now: i64,
}

impl Fixture {
    fn new() -> Self {
        let temp = tempfile::tempdir().unwrap();
        let store = Store::new(temp.path().canonicalize().unwrap().join("state")).unwrap();
        let fixture = Self {
            _temp: temp,
            store,
            now: controller::now().unwrap(),
        };
        fixture.install(false);
        for index in 1..=5 {
            fixture.backup(index, fixture.now - 100 + i64::from(index));
        }
        fixture.pointer(5);
        fixture
    }

    fn install(&self, removed: bool) {
        self.store
            .save_installed(&Installed {
                kind: "komizo.installed".into(),
                version: 1,
                application: APP.into(),
                instance: INSTANCE.into(),
                release_digest: release(),
                operation_id: id(10),
                desired_running: !removed,
                removed,
                expires_at: None,
                resources: Resources::default(),
                secret_snapshots: Default::default(),
            })
            .unwrap();
    }

    fn operation(&self, index: u8) -> Operation {
        Operation {
            kind: "komizo.operation".into(),
            version: 1,
            operation_id: id(index),
            application: APP.into(),
            instance: INSTANCE.into(),
            release_digest: release(),
            phase: "admitted".into(),
            ok: false,
            previous_release_digest: None,
            reconciliation_required: false,
            backup: None,
        }
    }

    fn file(&self, index: u8, name: &str) -> PathBuf {
        self.store.root.join("exports").join(id(index)).join(name)
    }

    fn backup(&self, index: u8, at: i64) {
        self.backup_in(index, at, INSTANCE);
    }

    fn backup_in(&self, index: u8, at: i64, instance: &str) {
        let snapshot = format!("synthetic sealed bytes {index}");
        let checksum = document_digest(snapshot.as_bytes());
        let receipt = canonical(&json!({
            "format":2,"deployment":{"application":APP,"release_digest":release()},
            "verified_at":DateTime::from_timestamp(at, 0).unwrap().to_rfc3339(),
            "ciphertext_sha256":checksum.strip_prefix("sha256:").unwrap()
        }))
        .unwrap();
        let files = [
            ("snapshot.cms", snapshot.as_bytes()),
            ("receipt.json", &receipt),
        ]
        .map(|(name, body)| {
            store::atomic(&self.file(index, name), body, 0o600).unwrap();
            Export {
                name: name.into(),
                size_bytes: body.len() as u64,
                sha256: document_digest(body),
            }
        });
        let mut operation = self.operation(index);
        operation.instance = instance.into();
        operation.backup = Some(Backup {
            status: "ready".into(),
            release_digest: Some(release()),
            files: files.into(),
        });
        operation.transition("ready").unwrap();
        self.store.create_operation(&operation).unwrap();
        store::atomic(
            &self
                .store
                .root
                .join("journal")
                .join(id(index))
                .join("admission.json"),
            &canonical(
                &json!({"kind":"komizo.admission","version":1,"operation_id":id(index),
                "action":"backup","backup_confirmation":1}),
            )
            .unwrap(),
            0o600,
        )
        .unwrap();
    }

    fn pointer(&self, index: u8) {
        let path = self
            .store
            .root
            .join("backups")
            .join(format!("{APP}--{INSTANCE}.json"));
        store::atomic(
            &path,
            &canonical(&json!({
                "operation_id":id(index),"release_digest":release(),
                "installed_operation_id":id(10),"created_at":self.now
            }))
            .unwrap(),
            0o600,
        )
        .unwrap();
    }

    fn copy(&self, index: u8) -> CopyConfirmation {
        CopyConfirmation {
            location: format!("https://copies.example/{index}"),
            expires_at: self.now + 60,
            files: self
                .store
                .operation(&id(index))
                .unwrap()
                .backup
                .unwrap()
                .files
                .try_into()
                .unwrap(),
        }
    }

    fn record_copy(&self, index: u8, copy: &CopyConfirmation) {
        store::atomic(
            &confirmation_path(&self.store, &id(index)),
            &canonical(&json!({"operation_id":id(index),"copy":copy})).unwrap(),
            0o600,
        )
        .unwrap();
    }

    fn request(&self, index: u8) -> Request {
        serde_json::from_value(json!({
            "kind":"komizo.request","version":1,"authority":"owner","action":"backup-confirm",
            "application":APP,"instance":INSTANCE,"operation":id(index),"release_digest":release(),
            "issued_at":self.now,"expires_at":self.now+60,"nonce":id(index+100),
            "backup_copy":self.copy(index)
        }))
        .unwrap()
    }

    fn local(&self, index: u8) -> bool {
        self.file(index, "snapshot.cms").exists()
    }
}

#[test]
fn removes_only_older_confirmed_snapshots_and_keeps_the_records() {
    let f = Fixture::new();
    let size = totals(&f.store, f.now).unwrap()[APP].size_bytes;
    assert_eq!(totals(&f.store, f.now).unwrap()[APP].unconfirmed, 5);
    for index in [5, 4, 3, 2, 1] {
        confirm(&f.store, &f.request(index), deadline()).unwrap();
    }
    let totals = &totals(&f.store, f.now).unwrap()[APP];
    assert_eq!((totals.count, totals.unconfirmed), (3, 0));
    assert!(totals.size_bytes < size);
    assert!([3, 4, 5].into_iter().all(|index| f.local(index)));
    for index in [1, 2] {
        assert!(!f.local(index));
        assert!(f.file(index, "receipt.json").is_file());
        assert_eq!(f.store.operation(&id(index)).unwrap().phase, "ready");
    }
    assert!(
        confirm(&f.store, &f.request(1), deadline())
            .unwrap()
            .is_empty()
    );
}

#[test]
fn newer_backups_of_another_instance_do_not_count_toward_three() {
    let f = Fixture::new();
    for index in 6..=8 {
        f.backup_in(index, f.now - 50 + i64::from(index), "preview");
    }
    for index in 1..=5 {
        confirm(&f.store, &f.request(index), deadline()).unwrap();
    }
    assert!((3..=8).all(|index| f.local(index)));
    assert!(!f.local(1) && !f.local(2));
}

#[test]
fn keeps_a_snapshot_with_absent_invalid_or_expired_copy_evidence() {
    let f = Fixture::new();
    assert!(
        confirm(&f.store, &f.request(5), deadline())
            .unwrap()
            .is_empty()
    );
    let mut copy = f.copy(1);
    copy.expires_at = f.now;
    f.record_copy(1, &copy);
    assert!(
        confirm(&f.store, &f.request(5), deadline())
            .unwrap()
            .is_empty()
    );
    copy = f.copy(1);
    copy.files[0].size_bytes += 1;
    f.record_copy(1, &copy);
    assert!(
        confirm(&f.store, &f.request(5), deadline())
            .unwrap()
            .is_empty()
    );
    assert!(f.local(1));
    fs::write(
        confirmation_path(&f.store, &id(1)),
        b"interrupted or unreadable",
    )
    .unwrap();
    assert!(
        confirm(&f.store, &f.request(5), deadline())
            .unwrap()
            .is_empty()
    );
    assert!(f.local(1));
    let mut request = f.request(2);
    request.backup_copy.as_mut().unwrap().files[1].sha256 = release();
    assert!(confirm(&f.store, &request, deadline()).is_err());
    assert!(!confirmation_path(&f.store, &id(2)).exists());
}

#[test]
fn keeps_the_pointer_removed_instances_and_unresolved_operations() {
    let f = Fixture::new();
    f.pointer(1);
    f.record_copy(2, &f.copy(2));
    f.install(true);
    assert!(
        confirm(&f.store, &f.request(1), deadline())
            .unwrap()
            .is_empty()
    );
    f.install(false);
    let unresolved = f.operation(7);
    f.store.create_operation(&unresolved).unwrap();
    assert!(
        confirm(&f.store, &f.request(1), deadline())
            .unwrap()
            .is_empty()
    );
    let mut settled = unresolved;
    settled.transition("failed").unwrap();
    f.store.save_operation(&settled).unwrap();
    assert_eq!(
        confirm(&f.store, &f.request(1), deadline()).unwrap(),
        [id(2)]
    );
    assert!(f.local(1));
}

#[test]
fn an_incomplete_newer_pair_does_not_count_toward_three() {
    let f = Fixture::new();
    fs::remove_file(f.file(3, "snapshot.cms")).unwrap();
    fs::write(f.file(4, "receipt.json"), b"corrupt").unwrap();
    assert!(
        confirm(&f.store, &f.request(2), deadline())
            .unwrap()
            .is_empty()
    );
    assert!(f.local(2));
}

#[test]
fn a_backup_from_before_confirmation_support_cannot_be_confirmed() {
    let f = Fixture::new();
    fs::remove_file(
        f.store
            .root
            .join("journal")
            .join(id(1))
            .join("admission.json"),
    )
    .unwrap();
    assert!(confirm(&f.store, &f.request(1), deadline()).is_err());
    assert!(
        confirm(&f.store, &f.request(5), deadline())
            .unwrap()
            .is_empty()
    );
    assert!(f.local(1));
}

#[test]
fn a_stop_between_journaling_and_unlink_leaves_the_backup_and_rechecks_expiry() {
    let f = Fixture::new();
    let operation = f.store.operation(&id(1)).unwrap();
    let candidate = capture(&f.store, &operation, f.now).unwrap().unwrap();
    f.record_copy(1, &f.copy(1));
    let called = Cell::new(false);
    let stopped = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        remove_if_safe(&f.store, &candidate, deadline(), || {
            assert!(!called.replace(true), "stop after durable write");
            Ok(f.now)
        })
    }));
    assert!(stopped.is_err());
    assert!(f.local(1));
    assert!(!remove_if_safe(&f.store, &candidate, deadline(), || Ok(f.now + 60)).unwrap());
    assert!(remove_if_safe(&f.store, &candidate, deadline(), || Ok(f.now)).unwrap());
    assert!(!f.local(1));
    assert!(f.file(1, "receipt.json").is_file());
}

#[test]
fn simultaneous_backup_and_confirmation_preserve_three_complete_pairs() {
    let f = Fixture::new();
    f.record_copy(1, &f.copy(1));
    f.record_copy(2, &f.copy(2));
    let barrier = Barrier::new(2);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            let _lease = f.store.lock(APP, INSTANCE).unwrap();
            barrier.wait();
            f.backup(6, f.now - 90);
            f.pointer(6);
        });
        scope.spawn(|| {
            barrier.wait();
            confirm(&f.store, &f.request(4), deadline()).unwrap();
        });
    });
    assert!([4, 5, 6].into_iter().all(|index| f.local(index)));
    assert!(!f.local(1) && !f.local(2));
    assert!(f.local(3)); // No confirmation.
}
