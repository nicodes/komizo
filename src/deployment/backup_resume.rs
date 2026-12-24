//! Prove after a start of Core that an interrupted backup left nothing behind.
//!
//! Core or its host stopped during a standalone backup. The next start makes
//! the same proofs as a backup that fails while Core runs. If all of them
//! hold, a reconciliation names the internal operation that made them, and the
//! instance admits new operations. The interrupted operation keeps its record.
use super::{
    backup_settlement::{self, Stopped},
    *,
};

/// What the proofs compare with: the state at the admission of the backup.
const BEFORE: &str = "backup-before.json";
/// The time for all proofs, as for a cleanup in an owner recovery.
const PROOF: Duration = Duration::from_secs(300);

/// Note the backup pointer when a backup is admitted. The lease of the
/// instance keeps it unchanged until the backup itself replaces it. Without
/// this record an interrupted backup waits for its owner.
pub(in super::super) fn note(
    store: &Store,
    operation_id: &str,
    installed: &Installed,
) -> Result<()> {
    let Ok(pointer) = backup_pointer_digest(store, installed) else {
        return Ok(());
    };
    store::atomic(
        &store.root.join("journal").join(operation_id).join(BEFORE),
        &canonical(&json!({"kind":"komizo.backup-before","version":1,
            "operation_id":operation_id,"pointer_sha256":pointer}))?,
        0o600,
    )
}

fn noted(store: &Store, operation_id: &str) -> Result<Option<String>> {
    let value = bounded_value(
        &store::read_protected(
            &store.root.join("journal").join(operation_id).join(BEFORE),
            4096,
        )?,
        4096,
    )?;
    ensure!(
        value["kind"] == "komizo.backup-before"
            && value["version"] == 1
            && value["operation_id"] == operation_id
            && (value["pointer_sha256"].is_null()
                || value["pointer_sha256"].as_str().is_some_and(digest)),
        "the state before the interrupted backup is unknown"
    );
    Ok(value["pointer_sha256"].as_str().map(str::to_owned))
}

/// A standalone backup without a saved result, whose state before it is known.
pub(in super::super) fn resumable(store: &Store, operation: &Operation) -> Result<bool> {
    Ok(operation.backup.is_none()
        && store
            .root
            .join("journal")
            .join(&operation.operation_id)
            .join(BEFORE)
            .try_exists()?)
}

/// The program finished, or its export is complete. Core never removes such
/// an export: its owner decides. Call it only when the program is stopped.
fn finished(store: &Store, operation_id: &str, deadline: Instant) -> Result<bool> {
    let journal = store.root.join("journal").join(operation_id);
    if journal.join("backup-completed.json").try_exists()? {
        return Ok(true);
    }
    let directory = store.root.join("exports").join(operation_id);
    let (receipt, snapshot) = (
        directory.join("receipt.json"),
        directory.join("snapshot.cms"),
    );
    if !receipt.try_exists()? || !snapshot.try_exists()? {
        return Ok(false);
    }
    let receipt = store::read_protected(&receipt, 1 << 20)?;
    // A receipt that ends in the middle belongs to an unfinished export.
    let Ok(receipt) = bounded_value(&receipt, 1 << 20) else {
        return Ok(false);
    };
    let Some(expected) = receipt["ciphertext_sha256"].as_str() else {
        return Ok(false);
    };
    let mut snapshot = store::open_protected(&snapshot, u64::MAX)?;
    Ok(hash_file(&mut snapshot, Some(deadline))? == format!("sha256:{expected}"))
}

pub(super) fn resume(store: &Store, target: &Operation, operation: &mut Operation) -> Result<()> {
    let deadline = Instant::now() + PROOF;
    let id = &target.operation_id;
    let pointer = noted(store, id);
    let previous: Installed = serde_json::from_value(bounded_value(
        &store::read_protected(
            &store.root.join("journal").join(id).join("previous.json"),
            MAX_DOCUMENT_BYTES,
        )?,
        MAX_DOCUMENT_BYTES,
    )?)?;
    previous.validate()?;
    ensure!(
        previous.application == target.application && previous.instance == target.instance,
        "journalled instance belongs to another scope"
    );
    advance(store, operation, "staging")?;
    super::super::recovery::reconcile_units(
        store,
        &target.application,
        &target.instance,
        id,
        deadline,
    )?;
    // The program can outlive Core until its watchdog ends it. So stop it
    // first: it must not finish its export after the check.
    reconcile_tasks(store, target, &System { deadline })?;
    ensure!(
        !finished(store, id, deadline)?,
        "the interrupted backup finished its export, so its owner decides"
    );
    super::super::fault::point("backup-resume-checked")?;
    advance(store, operation, "jobs")?;
    let mut facts = BackupFacts {
        store,
        operation: target,
        installed: &previous,
        pointer,
        // The proof before it: the task group of the watchdog is removed.
        watchdog_exited: true,
        runner: &operation.operation_id,
        deadline,
        refused: None,
    };
    let verdict =
        backup_settlement::decide(&mut facts, Stopped::Interrupted, target.backup.is_some());
    if verdict != backup_settlement::Verdict::Settled {
        return Err(settlement_error(
            anyhow!("Core stopped during the backup"),
            verdict,
            facts.refused.as_deref(),
        ));
    }
    super::super::fault::point("backup-resume-settled")?;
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

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "cccccccccccccccccccccccccccccccc";

    fn fixture() -> (tempfile::TempDir, Store) {
        let directory = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
        let store = Store::new(directory.path().to_owned()).unwrap();
        for folder in ["journal", "exports"] {
            store::protected_directory(&store.root.join(folder).join(ID)).unwrap();
        }
        (directory, store)
    }
    fn soon() -> Instant {
        Instant::now() + Duration::from_secs(30)
    }

    #[test]
    fn a_complete_export_is_never_taken_for_an_unfinished_one() {
        let (_directory, store) = fixture();
        let export = |name: &str, body: &[u8]| {
            store::atomic(&store.root.join("exports").join(ID).join(name), body, 0o600).unwrap();
        };
        let finished = || finished(&store, ID, soon()).unwrap();
        assert!(!finished());
        export("snapshot.cms", b"ciphertext");
        assert!(!finished(), "a snapshot without its receipt");
        export("receipt.json", b"{\"ciphertext_sha256\":\"ab");
        assert!(!finished(), "half a receipt");
        let hash = document_digest(b"ciphertext");
        let hash = &hash["sha256:".len()..];
        let receipt = canonical(&json!({"ciphertext_sha256":hash})).unwrap();
        export("receipt.json", &receipt);
        assert!(finished(), "a receipt that fits its snapshot");
        export("snapshot.cms", b"cipher");
        assert!(!finished(), "another snapshot");
        store::atomic(
            &store
                .root
                .join("journal")
                .join(ID)
                .join("backup-completed.json"),
            b"{}",
            0o600,
        )
        .unwrap();
        assert!(finished(), "a program that ended successfully");
    }

    #[test]
    fn an_export_that_cannot_be_read_is_an_error() {
        let (_directory, store) = fixture();
        let directory = store.root.join("exports").join(ID);
        fs::write(directory.join("snapshot.cms"), b"x").unwrap();
        std::os::unix::fs::symlink("snapshot.cms", directory.join("receipt.json")).unwrap();
        assert!(finished(&store, ID, soon()).is_err());
    }

    #[test]
    fn a_changed_note_is_no_proof() {
        let (_directory, store) = fixture();
        let path = store.root.join("journal").join(ID).join(BEFORE);
        assert!(noted(&store, ID).is_err());
        let write = |value: serde_json::Value| {
            store::atomic(&path, &canonical(&value).unwrap(), 0o600).unwrap();
        };
        let hash = document_digest(b"pointer");
        write(
            json!({"kind":"komizo.backup-before","version":1,"operation_id":ID,"pointer_sha256":null}),
        );
        assert_eq!(noted(&store, ID).unwrap(), None);
        write(
            json!({"kind":"komizo.backup-before","version":1,"operation_id":ID,"pointer_sha256":hash}),
        );
        assert_eq!(noted(&store, ID).unwrap(), Some(hash));
        for bad in [
            json!({"kind":"komizo.backup-before","version":1,"operation_id":ID,"pointer_sha256":"x"}),
            json!({"kind":"komizo.backup-before","version":1,"operation_id":"d","pointer_sha256":null}),
            json!({"kind":"komizo.backup-before","version":2,"operation_id":ID,"pointer_sha256":null}),
        ] {
            write(bad);
            assert!(noted(&store, ID).is_err());
        }
    }
}
