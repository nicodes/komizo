//! Confirm external copies and reclaim only superseded encrypted snapshots.
use super::{staging_lease, store};
use crate::deployment::{controller, model::Request, native, validation::*};
use anyhow::{Context, Result, ensure};
use chrono::{DateTime, FixedOffset};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{collections::BTreeMap, fs, io, path::PathBuf, time::Instant};
use store::{Backup, Export, Operation, Store};

const KEEP: usize = 3;
const RECORD_LIMIT: usize = 8192;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CopyConfirmation {
    pub location: String,
    pub expires_at: i64,
    pub files: [Export; 2],
}

impl CopyConfirmation {
    pub fn validate(&self, now: i64) -> Result<()> {
        let url = reqwest::Url::parse(&self.location)?;
        ensure!(
            url.scheme() == "https"
                && url.host().is_some()
                && url.username().is_empty()
                && url.password().is_none()
                && url.query().is_none()
                && url.fragment().is_none()
                && safe_text(&self.location, 2048)
                && !self.location.chars().any(char::is_whitespace)
                && DateTime::from_timestamp(self.expires_at, 0).is_some()
                && now < self.expires_at,
            "invalid backup copy location or expiry"
        );
        Ok(())
    }

    fn matches(&self, backup: &Backup, now: i64) -> bool {
        self.validate(now).is_ok() && backup.files.iter().all(|file| self.files.contains(file))
    }
}

#[cfg(test)]
mod tests;

fn confirmation_path(store: &Store, id: &str) -> PathBuf {
    store.root.join("journal").join(id).join("backup-copy.json")
}

fn confirmation(store: &Store, operation: &Operation) -> Result<Option<CopyConfirmation>> {
    let path = confirmation_path(store, &operation.operation_id);
    match fs::symlink_metadata(&path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        entry => {
            entry?;
            store::protected_directory(path.parent().unwrap())?;
            let value = bounded_value(&store::read_protected(&path, RECORD_LIMIT)?, RECORD_LIMIT)?;
            ensure!(
                value["operation_id"] == operation.operation_id,
                "backup confirmation belongs to another operation"
            );
            Ok(Some(serde_json::from_value(value["copy"].clone())?))
        }
    }
}

fn ready_backup(operation: &Operation) -> Option<&Backup> {
    operation
        .backup
        .as_ref()
        .filter(|backup| operation.phase == "ready" && backup.status == "ready")
}

fn export_dir(store: &Store, operation: &Operation) -> PathBuf {
    store.root.join("exports").join(&operation.operation_id)
}

struct Capture<'a> {
    operation: &'a Operation,
    backup: &'a Backup,
    directory: PathBuf,
    at: DateTime<FixedOffset>,
}

impl Capture<'_> {
    fn snapshot(&self) -> &Export {
        self.backup
            .files
            .iter()
            .find(|f| f.name == "snapshot.cms")
            .unwrap()
    }

    fn verify_snapshot(&self, deadline: Instant) -> Result<()> {
        let snapshot = self.snapshot();
        let mut file =
            store::open_protected(&self.directory.join(&snapshot.name), snapshot.size_bytes)?;
        ensure!(
            file.metadata()?.len() == snapshot.size_bytes
                && native::hash_file(&mut file, Some(deadline))? == snapshot.sha256,
            "backup snapshot differs from its recorded export"
        );
        Ok(())
    }
}

fn capture<'a>(store: &Store, operation: &'a Operation, now: i64) -> Result<Option<Capture<'a>>> {
    let Some(backup) = ready_backup(operation) else {
        return Ok(None);
    };
    let directory = export_dir(store, operation);
    fs::symlink_metadata(&directory)?;
    store::protected_directory(&directory)?;
    let receipt = backup
        .files
        .iter()
        .find(|f| f.name == "receipt.json")
        .unwrap();
    let snapshot = backup
        .files
        .iter()
        .find(|f| f.name == "snapshot.cms")
        .unwrap();
    let file = store::open_protected(&directory.join(&snapshot.name), snapshot.size_bytes)?;
    ensure!(
        file.metadata()?.len() == snapshot.size_bytes,
        "backup snapshot size differs from its recorded export"
    );
    let body = store::read_protected(&directory.join(&receipt.name), 1 << 20)?;
    ensure!(
        body.len() as u64 == receipt.size_bytes && document_digest(&body) == receipt.sha256,
        "backup receipt differs from its recorded export"
    );
    let value = bounded_value(&body, 1 << 20)?;
    ensure!(
        value["format"] == 2
            && value["deployment"]["application"] == operation.application
            && value["deployment"]["release_digest"].as_str() == backup.release_digest.as_deref()
            && value["ciphertext_sha256"].as_str() == snapshot.sha256.strip_prefix("sha256:"),
        "backup receipt does not select the captured release and snapshot"
    );
    let at = DateTime::parse_from_rfc3339(
        value["verified_at"]
            .as_str()
            .context("backup capture time is missing")?,
    )?;
    ensure!(
        at.timestamp() > 0 && at.timestamp() <= now,
        "invalid backup capture time"
    );
    Ok(Some(Capture {
        operation,
        backup,
        directory,
        at,
    }))
}

fn current_pointer(store: &Store, operation: &Operation, now: i64) -> Result<String> {
    let key = Store::instance_key(&operation.application, &operation.instance)?;
    let directory = store.root.join("backups");
    store::protected_directory(&directory)?;
    let value = bounded_value(
        &store::read_protected(&directory.join(format!("{key}.json")), 4096)?,
        4096,
    )?;
    let id = value["operation_id"]
        .as_str()
        .context("backup pointer has no operation")?;
    let referenced = store.operation(id)?;
    ensure!(
        referenced.application == operation.application
            && referenced.instance == operation.instance
            && value["installed_operation_id"]
                .as_str()
                .is_some_and(|id| hex(id, 32))
            && value["created_at"]
                .as_i64()
                .is_some_and(|at| at > 0 && at <= now)
            && ready_backup(&referenced).is_some_and(|backup| {
                backup.release_digest.as_deref() == value["release_digest"].as_str()
            }),
        "backup pointer differs from its protected operation"
    );
    Ok(referenced.operation_id)
}

fn remove_if_safe(
    store: &Store,
    capture: &Capture<'_>,
    deadline: Instant,
    clock: impl Fn() -> Result<i64>,
) -> Result<bool> {
    let op = capture.operation;
    let Some(_instance) = store.try_lock(&op.application, &op.instance)? else {
        return Ok(false);
    };
    let now = clock()?;
    let Some(copy) = confirmation(store, op)?.filter(|copy| copy.matches(capture.backup, now))
    else {
        return Ok(false);
    };
    if store
        .installed(&op.application, &op.instance)?
        .is_none_or(|installed| installed.removed)
        || !store.unresolved(&op.application, &op.instance)?.is_empty()
        || current_pointer(store, op, now)? == op.operation_id
    {
        return Ok(false);
    }
    capture.verify_snapshot(deadline)?;
    // A stop before unlink leaves the whole backup. A stop after unlink leaves
    // the receipt, operation, and this durable record of the removal decision.
    store::atomic(
        &store
            .root
            .join("journal")
            .join(&op.operation_id)
            .join("backup-removal.json"),
        &canonical(&json!({"operation_id":op.operation_id,"authorized_at":now,"copy":copy}))?,
        0o600,
    )?;
    if Instant::now() >= deadline || clock()? >= copy.expires_at {
        return Ok(false);
    }
    fs::remove_file(capture.directory.join("snapshot.cms"))?;
    fs::File::open(&capture.directory)?.sync_all()?;
    Ok(true)
}

fn inventory(store: &Store) -> Result<Vec<Operation>> {
    store
        .operation_ids()?
        .iter()
        .map(|id| store.operation(id))
        .collect()
}

/// The newest three count for one instance, so that backups of another instance
/// of the application cannot push them out.
fn collect(
    store: &Store,
    application: &str,
    instance: &str,
    deadline: Instant,
) -> Result<Vec<String>> {
    let now = controller::now()?;
    let operations = inventory(store)?;
    let mut captures: Vec<_> = operations
        .iter()
        .filter(|op| op.application == application && op.instance == instance)
        .filter_map(|op| capture(store, op, now).ok().flatten())
        .collect();
    captures.sort_unstable_by_key(|c| std::cmp::Reverse(c.at));
    let mut removed = Vec::new();
    let mut newest = captures
        .iter()
        .filter(|c| c.verify_snapshot(deadline).is_ok());
    if let Some(third) = newest.nth(KEEP - 1) {
        for candidate in captures.iter().filter(|c| c.at < third.at) {
            if Instant::now() >= deadline {
                break;
            }
            if remove_if_safe(store, candidate, deadline, controller::now).unwrap_or(false) {
                removed.push(candidate.operation.operation_id.clone());
            }
        }
    }
    Ok(removed)
}

pub(in crate::deployment) fn confirm(
    store: &Store,
    request: &Request,
    deadline: Instant,
) -> Result<Vec<String>> {
    let id = request
        .operation
        .as_deref()
        .context("backup operation is missing")?;
    let copy = request
        .backup_copy
        .as_ref()
        .context("backup copy is missing")?;
    {
        let _instance =
            controller::resource_lease(store, &request.application, &request.instance, deadline)?;
        let operation = store.operation(id)?;
        let backup = ready_backup(&operation).context("operation has no completed backup")?;
        let now = controller::now()?;
        let admission = crate::deployment::return_record::admission(store, id)?;
        ensure!(
            operation.application == request.application
                && operation.instance == request.instance
                && admission["action"] == "backup"
                && admission["backup_confirmation"] == 1
                && backup.release_digest.as_deref() == Some(&request.release_digest)
                && copy.matches(backup, now),
            "confirmation differs from the completed backup"
        );
        let existing = confirmation(store, &operation)?;
        if !existing
            .is_some_and(|old| old.matches(backup, now) && old.expires_at >= copy.expires_at)
        {
            store::atomic(
                &confirmation_path(store, id),
                &canonical(&json!({"operation_id":id,"copy":copy}))?,
                0o600,
            )?;
        }
    }
    let _collection = staging_lease(store, deadline)?;
    collect(store, &request.application, &request.instance, deadline)
}

#[derive(Default, Serialize)]
pub(in crate::deployment) struct Totals {
    count: u64,
    size_bytes: u64,
    unconfirmed: u64,
}

pub(in crate::deployment) fn totals(store: &Store, now: i64) -> Result<BTreeMap<String, Totals>> {
    let mut applications = BTreeMap::<String, Totals>::new();
    for operation in inventory(store)? {
        let totals = applications
            .entry(operation.application.clone())
            .or_default();
        let Some(backup) = ready_backup(&operation) else {
            continue;
        };
        let directory = export_dir(store, &operation);
        if fs::symlink_metadata(&directory).is_err()
            || store::protected_directory(&directory).is_err()
        {
            continue;
        }
        let snapshot = directory.join("snapshot.cms");
        let Ok(file) = store::open_protected(&snapshot, u64::MAX) else {
            continue;
        };
        totals.count += 1;
        totals.size_bytes += file.metadata()?.len();
        if let Ok(receipt) = store::open_protected(&directory.join("receipt.json"), u64::MAX) {
            totals.size_bytes += receipt.metadata()?.len();
        }
        if !confirmation(store, &operation)
            .is_ok_and(|copy| copy.is_some_and(|copy| copy.matches(backup, now)))
        {
            totals.unconfirmed += 1;
        }
    }
    Ok(applications)
}
