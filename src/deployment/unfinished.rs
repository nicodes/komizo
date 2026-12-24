//! Which unfinished operation leaves the services of its instance alone.
//!
//! Core normally keeps its hands off an instance with an unresolved operation:
//! it does not know what the operation changed. A requested backup is the one
//! operation that never touches the installed release or a service. If the
//! journal proves that, and the program of the backup has ended, Core still
//! checks the services and starts a stopped one again. Every request that
//! needs an owner decision stays blocked.
use super::{
    cgroups, proxy,
    store::{Installed, Operation, Store},
};
use anyhow::Result;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Effect {
    /// A backup that changed nothing, and whose program has ended.
    None,
    /// The same backup, but its program can still read the data or hold a
    /// service paused.
    ProgramCanRun,
    /// Anything else, also an operation that has not ended.
    Unknown,
}

pub(super) fn effect(store: &Store, operation: &Operation, installed: &Installed) -> Effect {
    effect_with(store, operation, installed, || program_ended(operation))
}

fn effect_with(
    store: &Store,
    operation: &Operation,
    installed: &Installed,
    program_ended: impl FnOnce() -> Result<bool>,
) -> Effect {
    if operation.phase != "needs_reconciliation"
        || !operation.reconciliation_required
        || !proxy::backup_preserved_installation(store, operation, installed).unwrap_or(false)
    {
        return Effect::Unknown;
    }
    if program_ended().unwrap_or(false) {
        Effect::None
    } else {
        Effect::ProgramCanRun
    }
}

/// The kernel has no process of the backup or of its own cleanup.
fn program_ended(operation: &Operation) -> Result<bool> {
    for kind in ["backup", "reconcile"] {
        if !cgroups::empty(&cgroups::task_group(kind, &operation.operation_id)?)? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Whether one of these unresolved operations stops the maintenance.
pub(super) fn block(store: &Store, unresolved: &[Operation], installed: &Installed) -> bool {
    unresolved
        .iter()
        .any(|operation| effect(store, operation, installed) != Effect::None)
}

#[cfg(test)]
mod tests {
    use super::super::store::{self, Resources};
    use super::*;
    use anyhow::anyhow;
    use serde_json::json;

    /// An instance, and a backup of it that waits for its owner.
    fn fixture() -> (tempfile::TempDir, Store, Installed, Operation) {
        let directory = tempfile::tempdir().unwrap();
        let store = Store::new(directory.path().canonicalize().unwrap().join("state")).unwrap();
        let release = format!("sha256:{}", "1".repeat(64));
        let installed = Installed {
            kind: "komizo.installed".into(),
            version: 1,
            application: "mailroom".into(),
            instance: "production".into(),
            release_digest: release.clone(),
            operation_id: "a".repeat(32),
            desired_running: true,
            removed: false,
            expires_at: None,
            resources: Resources::default(),
            secret_snapshots: Default::default(),
        };
        let operation = Operation {
            kind: "komizo.operation".into(),
            version: 1,
            operation_id: "b".repeat(32),
            application: "mailroom".into(),
            instance: "production".into(),
            release_digest: release.clone(),
            phase: "needs_reconciliation".into(),
            ok: false,
            previous_release_digest: Some(release),
            reconciliation_required: true,
            backup: None,
        };
        admitted(&store, &operation, "backup");
        write(
            &store,
            &operation,
            "previous.json",
            &serde_json::to_value(&installed).unwrap(),
        );
        (directory, store, installed, operation)
    }
    fn write(store: &Store, operation: &Operation, name: &str, value: &serde_json::Value) {
        store::atomic(
            &store
                .root
                .join("journal")
                .join(&operation.operation_id)
                .join(name),
            &serde_json::to_vec(value).unwrap(),
            0o600,
        )
        .unwrap();
    }
    fn admitted(store: &Store, operation: &Operation, action: &str) {
        write(
            store,
            operation,
            "admission.json",
            &json!({"kind":"komizo.admission","version":1,
                "operation_id":operation.operation_id,"action":action}),
        );
    }

    #[test]
    fn only_an_ended_backup_leaves_the_services_alone() {
        let (_directory, store, mut installed, mut operation) = fixture();
        let effect = |operation: &Operation, installed: &Installed| {
            effect_with(&store, operation, installed, || Ok(true))
        };
        assert_eq!(effect(&operation, &installed), Effect::None);
        for action in ["deploy", "start", "restart", "stop", "remove", "recover"] {
            admitted(&store, &operation, action);
            assert_eq!(effect(&operation, &installed), Effect::Unknown, "{action}");
        }
        admitted(&store, &operation, "backup");
        // Core stopped, and has not looked at the operation yet.
        operation.phase = "jobs".into();
        operation.reconciliation_required = false;
        assert_eq!(effect(&operation, &installed), Effect::Unknown);
        operation.phase = "needs_reconciliation".into();
        operation.reconciliation_required = true;
        assert_eq!(effect(&operation, &installed), Effect::None);
        // The installed record is not the one from before the backup.
        installed.operation_id = "c".repeat(32);
        assert_eq!(effect(&operation, &installed), Effect::Unknown);
    }

    #[test]
    fn a_program_that_can_still_run_blocks() {
        let (_directory, store, installed, operation) = fixture();
        for ended in [Ok(false), Err(anyhow!("the kernel gives no answer"))] {
            assert_eq!(
                effect_with(&store, &operation, &installed, || ended),
                Effect::ProgramCanRun
            );
        }
    }

    #[test]
    fn one_blocking_operation_is_enough() {
        let (_directory, store, installed, operation) = fixture();
        let mut other = operation.clone();
        other.operation_id = "d".repeat(32);
        assert!(!block(&store, &[], &installed));
        // No journal of the other operation exists.
        assert!(block(&store, &[operation, other], &installed));
    }
}
