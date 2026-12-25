use super::{model::*, validation::*};
use anyhow::{Result, anyhow, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    },
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

#[derive(Clone, Debug)]
pub struct Store {
    pub root: PathBuf,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Operation {
    pub kind: String,
    pub version: u32,
    pub operation_id: String,
    pub application: String,
    pub instance: String,
    pub release_digest: String,
    pub phase: String,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous_release_digest: Option<String>,
    pub reconciliation_required: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backup: Option<Backup>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Backup {
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub release_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<Export>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Export {
    pub name: String,
    pub size_bytes: u64,
    pub sha256: String,
}

impl Operation {
    pub fn validate(&self) -> Result<()> {
        if let Some(backup) = &self.backup {
            ensure!(
                (backup.status == "absent"
                    && backup.release_digest.is_none()
                    && backup.files.is_empty())
                    || (backup.status == "ready"
                        && backup.release_digest.as_deref().is_some_and(digest)
                        && backup.files.len() == 2
                        && backup
                            .files
                            .iter()
                            .map(|f| f.name.as_str())
                            .collect::<std::collections::BTreeSet<_>>()
                            == ["snapshot.cms", "receipt.json"].into_iter().collect()
                        && backup.files.iter().all(|f| f.size_bytes > 0
                            && f.size_bytes <= 64u64 << 30
                            && digest(&f.sha256))),
                "invalid captured backup identity or export inventory"
            );
        }
        ensure!(
            self.kind == "komizo.operation"
                && self.version == 1
                && hex(&self.operation_id, 32)
                && name(&self.application)
                && name(&self.instance)
                && (digest(&self.release_digest) || self.release_digest == "absent")
                && [
                    "admitted",
                    "staging",
                    "jobs",
                    "installing",
                    "activating",
                    "readiness",
                    "ready",
                    "prepared_stopped",
                    "failed",
                    "needs_reconciliation"
                ]
                .contains(&self.phase.as_str())
                && self.ok == ["ready", "prepared_stopped"].contains(&self.phase.as_str())
                && self.reconciliation_required == (self.phase == "needs_reconciliation")
                && self.previous_release_digest.as_deref().is_none_or(digest),
            "invalid durable operation state"
        );
        Ok(())
    }
    pub fn terminal(&self) -> bool {
        [
            "ready",
            "prepared_stopped",
            "failed",
            "needs_reconciliation",
        ]
        .contains(&self.phase.as_str())
    }
    pub fn transition(&mut self, phase: &str) -> Result<()> {
        let valid = match self.phase.as_str() {
            "admitted" => [
                "staging",
                "ready",
                "prepared_stopped",
                "failed",
                "needs_reconciliation",
            ]
            .contains(&phase),
            "staging" => ["jobs", "installing", "failed", "needs_reconciliation"].contains(&phase),
            "jobs" => ["installing", "ready", "failed", "needs_reconciliation"].contains(&phase),
            "installing" => [
                "activating",
                "prepared_stopped",
                "failed",
                "needs_reconciliation",
            ]
            .contains(&phase),
            "activating" => ["readiness", "failed", "needs_reconciliation"].contains(&phase),
            "readiness" => ["ready", "failed", "needs_reconciliation"].contains(&phase),
            _ => false,
        };
        ensure!(valid, "invalid durable operation transition");
        self.phase = phase.to_owned();
        self.ok = ["ready", "prepared_stopped"].contains(&phase);
        self.reconciliation_required = phase == "needs_reconciliation";
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Installed {
    pub kind: String,
    pub version: u32,
    pub application: String,
    pub instance: String,
    pub release_digest: String,
    pub operation_id: String,
    pub desired_running: bool,
    pub removed: bool,
    pub expires_at: Option<i64>,
    pub resources: Resources,
    pub secret_snapshots: BTreeMap<String, super::secrets::Snapshot>,
}

impl Installed {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.kind == "komizo.installed"
                && self.version == 1
                && name(&self.application)
                && name(&self.instance)
                && digest(&self.release_digest)
                && hex(&self.operation_id, 32)
                && (!self.removed
                    || (!self.desired_running
                        && self.expires_at.is_none()
                        && self.resources.containers.is_empty()
                        && self.resources.networks.is_empty()
                        && self.resources.volumes.is_empty()
                        && self.resources.udp.is_empty())),
            "invalid installed or removed instance state"
        );
        super::udp::validate_bindings(&self.resources.udp)
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Resources {
    pub containers: BTreeMap<String, ContainerRecord>,
    pub networks: BTreeMap<String, ObjectRecord>,
    pub volumes: BTreeMap<String, ObjectRecord>,
    /// Published UDP ports by logical entry name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub udp: BTreeMap<String, UdpBinding>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UdpBinding {
    pub service: String,
    pub container_port: u16,
    pub host_port: u16,
    pub public_addresses: Vec<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObjectRecord {
    pub name: String,
    pub id: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContainerRecord {
    pub name: String,
    pub id: String,
    pub image: String,
    pub config_digest: String,
    pub release_digest: String,
    pub ownership: String,
    pub unit_sha256: String,
    pub volumes: BTreeMap<String, String>,
}

/// A non-terminal operation record this long unchanged is abandoned work.
const ABANDONED: std::time::Duration = std::time::Duration::from_secs(2 * 60 * 60);

pub fn identity() -> Result<String> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes)
        .map_err(|_| anyhow!("operating system random source is unavailable"))?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

pub fn operation_identity(request: &Request) -> Result<String> {
    ensure!(
        name(&request.application) && name(&request.instance) && hex(&request.nonce, 32),
        "invalid proposed operation scope"
    );
    let hash = document_digest(
        format!(
            "komizo-operation-v1\0{}\0{}\0{}",
            request.application, request.instance, request.nonce
        )
        .as_bytes(),
    );
    Ok(hash[7..39].to_owned())
}

impl Store {
    pub fn prepared(&self, application: &str, instance: &str) -> Result<Option<Installed>> {
        let path = self.root.join("prepared").join(format!(
            "{}.json",
            Self::instance_key(application, instance)?
        ));
        if !path.try_exists()? {
            return Ok(None);
        }
        let record: Installed =
            serde_json::from_slice(&read_protected(&path, MAX_DOCUMENT_BYTES)?)?;
        record.validate()?;
        ensure!(
            record.kind == "komizo.installed"
                && record.version == 1
                && record.application == application
                && record.instance == instance
                && !record.desired_running
                && !record.removed
                && digest(&record.release_digest)
                && hex(&record.operation_id, 32),
            "prepared release has invalid instance ownership"
        );
        self.release(&record.release_digest)?;
        Ok(Some(record))
    }

    pub fn view(
        &self,
        application: &str,
        instance: &str,
    ) -> Result<(Option<Installed>, Option<Installed>)> {
        for _ in 0..4 {
            let installed = self.installed(application, instance)?;
            let prepared = if installed
                .as_ref()
                .is_some_and(|r| !r.desired_running && !r.removed)
            {
                self.prepared(application, instance)?
            } else {
                None
            };
            let again = self.installed(application, instance)?;
            if serde_json::to_value(&installed)? == serde_json::to_value(&again)? {
                return Ok((installed, prepared));
            }
        }
        Err(anyhow!(
            "instance observation changed during capture; inspect its operation"
        ))
    }

    pub fn unresolved(&self, application: &str, instance: &str) -> Result<Vec<Operation>> {
        Self::instance_key(application, instance)?;
        let mut result = Vec::new();
        for id in self.operation_ids()? {
            let operation = self.operation(&id)?;
            if operation.application != application
                || operation.instance != instance
                || (!operation.reconciliation_required && operation.terminal())
            {
                continue;
            }
            if self.resolved_in_scope(&operation)? {
                continue;
            }
            result.push(operation);
        }
        Ok(result)
    }
    /// A successful operation of the same instance resolved this one.
    pub(super) fn resolved_in_scope(&self, operation: &Operation) -> Result<bool> {
        let path = self
            .root
            .join("reconciliations")
            .join(format!("{}.json", operation.operation_id));
        if !path.try_exists()? {
            return Ok(false);
        }
        let value = super::validation::bounded_value(&read_protected(&path, 4096)?, 4096)?;
        let resolved = self.operation(
            value["resolved_by"]
                .as_str()
                .ok_or_else(|| anyhow!("invalid reconciliation record"))?,
        )?;
        Ok(resolved.application == operation.application
            && resolved.instance == operation.instance
            && resolved.ok)
    }
    pub fn create_operation(&self, operation: &Operation) -> Result<()> {
        operation.validate()?;
        ensure!(
            hex(&operation.operation_id, 32),
            "invalid operation identity"
        );
        let parent = self.root.join("operations");
        let _identity = self.lock("operation", &format!("o-{}", operation.operation_id))?;
        let destination = parent.join(format!("{}.json", operation.operation_id));
        ensure!(
            !destination.try_exists()?,
            "operation identity already exists"
        );
        // Exclusive identity admission plus atomic rename avoids a hard-link
        // acknowledgment gap that could leave a two-link receipt after death.
        atomic(&destination, &serde_json::to_vec(operation)?, 0o600)?;
        let path = self.root.join("history").join(format!(
            "{}.json",
            Self::instance_key(&operation.application, &operation.instance)?
        ));
        let mut history = self.history(&operation.application, &operation.instance)?;
        history.push(operation.operation_id.clone());
        if history.len() > 64 {
            history.drain(..history.len() - 64);
        }
        atomic(&path, &serde_json::to_vec(&history)?, 0o600)?;
        Ok(())
    }

    /// Whether any deploy, start, restart or backup on the host is still in a
    /// non-terminal phase; the host is then expected to be under load.
    pub fn host_busy(&self) -> Result<bool> {
        self.host_busy_at(std::time::SystemTime::now())
    }
    /// Startup finalises interrupted operations, so a non-terminal record is
    /// normally live work. A record an owner reconciliation has resolved, or
    /// one that has not changed phase for `ABANDONED`, is not load.
    pub fn host_busy_at(&self, now: std::time::SystemTime) -> Result<bool> {
        Ok(!self.live_operations_at(now)?.is_empty())
    }
    /// The non-terminal operations that `host_busy_at` counts as live work.
    pub fn live_operations_at(&self, now: std::time::SystemTime) -> Result<Vec<Operation>> {
        let mut live = Vec::new();
        for id in self.operation_ids()? {
            let operation = self.operation(&id)?;
            if operation.terminal() {
                continue;
            }
            let record = self.root.join("operations").join(format!("{id}.json"));
            let idle = now
                .duration_since(fs::metadata(&record)?.modified()?)
                .is_ok_and(|age| age > ABANDONED);
            if idle || self.reconciled(&id, &operation)? {
                continue;
            }
            live.push(operation);
        }
        Ok(live)
    }
    /// Every operation on the host that is non-terminal or awaits owner
    /// reconciliation, whatever its instance. `unresolved` for one instance
    /// is the same selection restricted to that scope.
    pub fn unresolved_all(&self) -> Result<Vec<Operation>> {
        let mut result = Vec::new();
        for id in self.operation_ids()? {
            let operation = self.operation(&id)?;
            if !operation.reconciliation_required && operation.terminal() {
                continue;
            }
            if self.reconciled(&id, &operation)? {
                continue;
            }
            result.push(operation);
        }
        Ok(result)
    }
    /// Digests of every release document the host has stored.
    pub fn release_digests(&self) -> Result<Vec<String>> {
        let mut digests = Vec::new();
        for entry in fs::read_dir(self.root.join("releases"))? {
            let path = entry?.path();
            if pending(&path, MAX_DOCUMENT_BYTES as u64)? {
                continue;
            }
            let Some(id) = path
                .file_name()
                .and_then(|n| n.to_str())
                .and_then(|n| n.strip_suffix(".json"))
                .filter(|id| hex(id, 64))
            else {
                continue;
            };
            digests.push(format!("sha256:{id}"));
        }
        digests.sort();
        Ok(digests)
    }
    pub(crate) fn reconciled(&self, id: &str, operation: &Operation) -> Result<bool> {
        let path = self.root.join("reconciliations").join(format!("{id}.json"));
        if !path.try_exists()? {
            return Ok(false);
        }
        let value = super::validation::bounded_value(&read_protected(&path, 4096)?, 4096)?;
        let resolved = self.operation(
            value["resolved_by"]
                .as_str()
                .ok_or_else(|| anyhow!("invalid reconciliation record"))?,
        )?;
        Ok(resolved.application == operation.application
            && resolved.instance == operation.instance
            && resolved.ok)
    }
    pub fn history(&self, application: &str, instance: &str) -> Result<Vec<String>> {
        let path = self.root.join("history").join(format!(
            "{}.json",
            Self::instance_key(application, instance)?
        ));
        if !path.try_exists()? {
            return Ok(Vec::new());
        }
        let ids: Vec<String> = serde_json::from_slice(&read_protected(&path, 8192)?)?;
        ensure!(
            ids.len() <= 64
                && ids.iter().all(|id| hex(id, 32))
                && ids.iter().collect::<std::collections::BTreeSet<_>>().len() == ids.len(),
            "invalid bounded operation history"
        );
        Ok(ids)
    }
}

pub fn protected_directory(path: &Path) -> Result<()> {
    ensure!(path.is_absolute(), "protected directory must be absolute");
    let mut current = PathBuf::from("/");
    for part in path.components().skip(1) {
        current.push(part);
        match fs::symlink_metadata(&current) {
            Ok(metadata) => {
                ensure!(
                    metadata.is_dir() && !metadata.file_type().is_symlink(),
                    "protected path crosses a non-directory"
                );
                // Shared system ancestors such as /tmp are permitted; Komizo's
                // own directory and all opened files carry independent checks.
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir(&current)?;
                fs::set_permissions(&current, fs::Permissions::from_mode(0o700))?;
            }
            Err(e) => return Err(e.into()),
        }
    }
    let metadata = fs::symlink_metadata(path)?;
    ensure!(
        metadata.uid() == unsafe { libc::geteuid() } && metadata.mode() & 0o022 == 0,
        "protected directory is writable by another identity"
    );
    Ok(())
}

pub fn atomic(path: &Path, body: &[u8], mode: u32) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| anyhow!("missing protected parent"))?;
    protected_directory(parent)?;
    if let Ok(metadata) = fs::symlink_metadata(path) {
        ensure!(
            metadata.is_file()
                && metadata.uid() == unsafe { libc::geteuid() }
                && metadata.mode() & 0o022 == 0,
            "refusing unsafe protected replacement"
        );
    }
    let mut file = tempfile::Builder::new()
        .prefix(".komizo-pending-")
        .tempfile_in(parent)?;
    file.as_file()
        .set_permissions(fs::Permissions::from_mode(mode))?;
    file.write_all(body)?;
    file.as_file().sync_all()?;
    file.persist(path).map_err(|e| e.error)?;
    File::open(parent)?.sync_all()?;
    Ok(())
}

/// How long a reader waits for an atomic replacement of the record it opened
/// to finish. A rename that replaces a file drops the old inode's link count
/// a moment before the name reaches the new file, so an open in that moment
/// finds an unlinked inode. The moment is normally microseconds, but a
/// preempted writer can stretch it to a scheduler time slice or more on a
/// loaded host; one second covers that with a wide margin and stays far
/// below every operation and request deadline that reads records.
const REPLACEMENT_BUDGET: Duration = Duration::from_secs(1);
const FIRST_REPLACEMENT_PAUSE: Duration = Duration::from_micros(50);
const LONGEST_REPLACEMENT_PAUSE: Duration = Duration::from_millis(4);

pub fn open_protected(path: &Path, maximum: u64) -> Result<File> {
    open_protected_within(path, maximum, REPLACEMENT_BUDGET, |path| {
        // O_NONBLOCK keeps a FIFO or device at a protected path from blocking
        // the open; anything that is not a regular file is refused below.
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
            .open(path)
    })
}

fn open_protected_within(
    path: &Path,
    maximum: u64,
    budget: Duration,
    mut open: impl FnMut(&Path) -> io::Result<File>,
) -> Result<File> {
    let started = Instant::now();
    let mut pause = None;
    loop {
        let file = open(path)?;
        let metadata = file.metadata()?;
        ensure!(
            metadata.is_file()
                && metadata.uid() == unsafe { libc::geteuid() }
                && metadata.mode() & 0o022 == 0
                && metadata.nlink() <= 1
                && metadata.len() <= maximum,
            "unsafe or oversized protected file"
        );
        if metadata.nlink() == 1 {
            // Regular files ignore the flag; clear it so callers see an
            // ordinary descriptor.
            let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
            ensure!(
                flags >= 0
                    && unsafe {
                        libc::fcntl(file.as_raw_fd(), libc::F_SETFL, flags & !libc::O_NONBLOCK)
                    } == 0,
                "cannot restore blocking reads on a protected file"
            );
            return Ok(file);
        }
        // An atomic replacement can unlink the opened old inode before fstat.
        // Reopen the named successor and apply every check again; never accept
        // an unlinked descriptor or a multiply linked protected file. Wait for
        // the rename to switch the name: yield first, then back off, bounded
        // by a monotonic budget so a name that stays unlinked still fails.
        drop(file);
        let elapsed = started.elapsed();
        if elapsed >= budget {
            return Err(anyhow!(
                "protected file was repeatedly replaced while opening"
            ));
        }
        match pause {
            None => {
                std::thread::yield_now();
                pause = Some(FIRST_REPLACEMENT_PAUSE);
            }
            Some(current) => {
                std::thread::sleep(current.min(budget - elapsed));
                pause = Some((current * 2).min(LONGEST_REPLACEMENT_PAUSE));
            }
        }
    }
}

pub fn read_protected(path: &Path, maximum: usize) -> Result<Vec<u8>> {
    let file = open_protected(path, maximum as u64)?;
    let mut body = Vec::new();
    file.take(maximum as u64 + 1).read_to_end(&mut body)?;
    ensure!(body.len() <= maximum, "protected file exceeds bounds");
    Ok(body)
}

pub fn pending(path: &Path, maximum: u64) -> Result<bool> {
    let filename = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| anyhow!("invalid private pending filename"))?;
    let Some(tail) = filename.strip_prefix(".komizo-pending-") else {
        return Ok(false);
    };
    ensure!(
        tail.len() == 6 && tail.bytes().all(|b| b.is_ascii_alphanumeric()),
        "unexpected private pending filename"
    );
    let file = match open_protected(path, maximum) {
        Ok(file) => file,
        // The atomic writer can publish this entry after it was listed.
        Err(error)
            if error
                .downcast_ref::<io::Error>()
                .is_some_and(|cause| cause.kind() == io::ErrorKind::NotFound) =>
        {
            return Ok(true);
        }
        Err(error) => return Err(error),
    };
    ensure!(
        file.metadata()?.mode() & 0o077 == 0,
        "pending bytes are not privately owned"
    );
    Ok(true)
}

/// The operation that a file of the operation ledger belongs to.
pub(super) fn operation_name(path: &Path) -> Result<String> {
    path.file_name()
        .and_then(|name| name.to_str())
        .and_then(|name| name.strip_suffix(".json"))
        .filter(|id| hex(id, 32))
        .map(str::to_owned)
        .ok_or_else(|| anyhow!("unexpected operation ledger member"))
}

pub struct Guard(File);
impl Drop for Guard {
    fn drop(&mut self) {
        unsafe {
            libc::flock(self.0.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

impl Store {
    pub fn operation_ids(&self) -> Result<Vec<String>> {
        let mut ids = Vec::new();
        for entry in fs::read_dir(self.root.join("operations"))? {
            let entry = entry?;
            let filename = entry.file_name();
            let filename = filename
                .to_str()
                .ok_or_else(|| anyhow!("invalid operation ledger member"))?;
            if pending(&entry.path(), MAX_DOCUMENT_BYTES as u64)? {
                continue;
            }
            ids.push(operation_name(Path::new(filename))?);
        }
        ids.sort();
        Ok(ids)
    }
    pub fn new(root: PathBuf) -> Result<Self> {
        protected_directory(&root)?;
        for name in [
            "operations",
            "releases",
            "instances",
            "nonces",
            "locks",
            "jobs",
            "exports",
            "history",
        ] {
            protected_directory(&root.join(name))?;
        }
        Ok(Self { root })
    }
    pub fn instance_key(application: &str, instance: &str) -> Result<String> {
        ensure!(name(application) && name(instance), "invalid instance key");
        Ok(format!("{application}--{instance}"))
    }
    pub fn lock(&self, application: &str, instance: &str) -> Result<Guard> {
        self.try_lock(application, instance)?
            .ok_or_else(|| anyhow!("instance already has an active operation"))
    }
    pub fn try_lock(&self, application: &str, instance: &str) -> Result<Option<Guard>> {
        let key = Self::instance_key(application, instance)?;
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(self.root.join("locks").join(key))?;
        ensure!(
            file.metadata()?.uid() == unsafe { libc::geteuid() }
                && file.metadata()?.mode() & 0o077 == 0,
            "unsafe instance lock"
        );
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::WouldBlock {
                return Ok(None);
            }
            return Err(error.into());
        }
        Ok(Some(Guard(file)))
    }
    /// Whether a request's nonce is already reserved. Read only.
    pub fn nonce_used(&self, request: &Request) -> Result<bool> {
        ensure!(hex(&request.nonce, 32), "invalid admission record");
        let key = Self::instance_key(&request.application, &request.instance)?;
        match fs::symlink_metadata(self.root.join("nonces").join(key).join(&request.nonce)) {
            Ok(_) => Ok(true),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error.into()),
        }
    }
    pub fn reserve(
        &self,
        request: &Request,
        request_digest: &str,
        operation_id: &str,
    ) -> Result<()> {
        ensure!(
            hex(operation_id, 32) && hex(&request.nonce, 32) && digest(request_digest),
            "invalid admission record"
        );
        let key = Self::instance_key(&request.application, &request.instance)?;
        let parent = self.root.join("nonces").join(key);
        protected_directory(&parent)?;
        let body = serde_json::to_vec(
            &serde_json::json!({"request_digest":request_digest,"operation_id":operation_id,"expires_at":request.expires_at}),
        )?;
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(parent.join(&request.nonce))
            .map_err(|_| anyhow!("request nonce has already been used or cannot be reserved"))?;
        file.write_all(&body)?;
        file.sync_all()?;
        File::open(parent)?.sync_all()?;
        Ok(())
    }
    pub fn save_operation(&self, operation: &Operation) -> Result<()> {
        operation.validate()?;
        ensure!(
            hex(&operation.operation_id, 32),
            "invalid operation identity"
        );
        super::ledger::forget_operation(self, &operation.operation_id);
        atomic(
            &self
                .root
                .join("operations")
                .join(format!("{}.json", operation.operation_id)),
            &serde_json::to_vec(operation)?,
            0o600,
        )
    }
    pub fn operation(&self, id: &str) -> Result<Operation> {
        ensure!(hex(id, 32), "invalid operation identity");
        let operation: Operation = serde_json::from_value(crate::strict::value(
            &read_protected(
                &self.root.join("operations").join(format!("{id}.json")),
                MAX_DOCUMENT_BYTES,
            )?,
            MAX_DOCUMENT_BYTES,
        )?)?;
        operation.validate()?;
        ensure!(
            operation.operation_id == id,
            "operation record identity differs from its protected path"
        );
        Ok(operation)
    }
    pub fn save_release(&self, document: &ReleaseDocument) -> Result<()> {
        let path = self
            .root
            .join("releases")
            .join(format!("{}.json", &document.digest[7..]));
        if path.exists() {
            ensure!(
                read_protected(&path, MAX_DOCUMENT_BYTES)? == document.canonical,
                "immutable release bytes changed"
            );
            return Ok(());
        }
        atomic(&path, &document.canonical, 0o600)
    }
    pub(super) fn release_path(&self, digest_value: &str) -> Result<PathBuf> {
        ensure!(digest(digest_value), "invalid release identity");
        Ok(self
            .root
            .join("releases")
            .join(format!("{}.json", &digest_value[7..])))
    }
    pub fn release(&self, digest_value: &str) -> Result<ReleaseDocument> {
        let doc = read_release(&read_protected(
            &self.release_path(digest_value)?,
            MAX_DOCUMENT_BYTES,
        )?)?;
        ensure!(
            doc.digest == digest_value,
            "stored release identity mismatch"
        );
        Ok(doc)
    }
    pub fn installed(&self, application: &str, instance: &str) -> Result<Option<Installed>> {
        let key = Self::instance_key(application, instance)?;
        let path = self.root.join("instances").join(format!("{key}.json"));
        if !path.try_exists()? {
            return Ok(None);
        }
        let record: Installed = serde_json::from_value(crate::strict::value(
            &read_protected(&path, MAX_DOCUMENT_BYTES)?,
            MAX_DOCUMENT_BYTES,
        )?)?;
        record.validate()?;
        ensure!(
            record.kind == "komizo.installed"
                && record.version == 1
                && record.application == application
                && record.instance == instance
                && digest(&record.release_digest)
                && hex(&record.operation_id, 32),
            "invalid installed instance identity"
        );
        Ok(Some(record))
    }
    pub fn save_installed(&self, record: &Installed) -> Result<()> {
        record.validate()?;
        let key = Self::instance_key(&record.application, &record.instance)?;
        atomic(
            &self.root.join("instances").join(format!("{key}.json")),
            &serde_json::to_vec(record)?,
            0o600,
        )
    }
    pub fn reconcile_interrupted(&self) -> Result<usize> {
        let mut count = 0;
        for id in self.operation_ids()? {
            let mut operation = self.operation(&id)?;
            if !operation.terminal() {
                // Best effort: without the phase the decision is stricter.
                let _ = super::return_record::interrupted(self, &operation);
                // An internal operation only finishes another one, and that one
                // still says what the instance needs.
                let internal =
                    super::return_record::resumes(self, &id).is_ok_and(|target| target.is_some());
                operation.transition(if internal {
                    "failed"
                } else {
                    "needs_reconciliation"
                })?;
                self.save_operation(&operation)?;
                count += 1;
            }
        }
        Ok(count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        Arc, Barrier,
        atomic::{AtomicBool, Ordering},
    };

    fn operation(phase: &str) -> Operation {
        Operation {
            kind: "komizo.operation".into(),
            version: 1,
            operation_id: "c".repeat(32),
            application: "example".into(),
            instance: "production".into(),
            release_digest: format!("sha256:{}", "a".repeat(64)),
            phase: phase.into(),
            ok: false,
            previous_release_digest: None,
            reconciliation_required: false,
            backup: None,
        }
    }

    /// Creates `path` holding `body`, opens it as the store does and, when
    /// `unlink` is set, removes the name so the descriptor reaches an inode
    /// with no link left: what a reader sees in the middle of a replacement.
    fn named(path: &Path, body: &[u8], unlink: bool) -> io::Result<File> {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?
            .write_all(body)?;
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
            .open(path)?;
        if unlink {
            fs::remove_file(path)?;
        }
        Ok(file)
    }

    #[test]
    fn reads_never_fail_while_their_record_is_replaced() {
        let dir = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
        let store = Store::new(dir.path().join("state")).unwrap();
        let versions = [operation("admitted"), operation("staging")];
        let bodies: Vec<Vec<u8>> = versions
            .iter()
            .map(|version| serde_json::to_vec(version).unwrap())
            .collect();
        store.save_operation(&versions[0]).unwrap();
        let done = Arc::new(AtomicBool::new(false));
        let barrier = Arc::new(Barrier::new(2));
        let writer = {
            let (store, done, barrier) = (store.clone(), done.clone(), barrier.clone());
            std::thread::spawn(move || {
                struct Finished(Arc<AtomicBool>);
                impl Drop for Finished {
                    fn drop(&mut self) {
                        self.0.store(true, Ordering::SeqCst);
                    }
                }
                let _finished = Finished(done);
                barrier.wait();
                let started = Instant::now();
                let mut replacements = 0;
                // At least one replacement however long the thread waited to
                // run; the time limit only ends the loop early.
                loop {
                    store
                        .save_operation(&versions[(replacements + 1) % 2])
                        .unwrap();
                    replacements += 1;
                    if replacements == 3000 || started.elapsed() >= Duration::from_secs(2) {
                        break replacements;
                    }
                }
            })
        };
        barrier.wait();
        let id = "c".repeat(32);
        let (mut reads, mut failures) = (0usize, Vec::new());
        // At least one read however the threads were scheduled: the test
        // asserts that no read fails, not how many overlapped the writer.
        loop {
            let finished = done.load(Ordering::SeqCst);
            match store.operation(&id) {
                Ok(read) => {
                    assert!(bodies.contains(&serde_json::to_vec(&read).unwrap()));
                    reads += 1;
                }
                Err(error) => failures.push(error.to_string()),
            }
            if finished {
                break;
            }
        }
        let replacements = writer.join().unwrap();
        assert!(
            failures.is_empty(),
            "{} of {} reads failed during {replacements} replacements: {:?}",
            failures.len(),
            reads + failures.len(),
            failures.first()
        );
    }

    #[test]
    fn a_name_that_stays_unlinked_fails_after_the_replacement_budget() {
        let dir = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
        let path = dir.path().join("record.json");
        let budget = Duration::from_millis(50);
        let mut opens = 0;
        let started = Instant::now();
        // Every open finds an inode whose name was removed and never replaced.
        let error = open_protected_within(&path, 4096, budget, |path| {
            opens += 1;
            named(path, b"{}", true)
        })
        .unwrap_err();
        let elapsed = started.elapsed();
        // An unlinked descriptor is still refused, with the unchanged text.
        assert_eq!(
            error.to_string(),
            "protected file was repeatedly replaced while opening"
        );
        // The budget is honoured: no refusal before it is spent. A stall can
        // only lengthen the wait, so this holds however threads are scheduled.
        assert!(elapsed >= budget, "failed early after {elapsed:?}");
        // The wait ends: only a hang, never a scheduler stall, trips this.
        assert!(elapsed < Duration::from_secs(60), "hung for {elapsed:?}");
        // Backoff, not a spin: about twenty opens fit the budget without
        // stalls and a stall only makes fewer, while a spin makes thousands.
        assert!((1..=100).contains(&opens), "{opens} opens");
    }

    #[test]
    fn an_open_retries_past_unlinked_inodes_and_returns_the_named_file() {
        let dir = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
        let path = dir.path().join("record.json");
        const UNLINKED: usize = 3;
        let (mut opens, mut earlier) = (0, Vec::new());
        // The budget is never reached; nothing here depends on timing.
        let mut file = open_protected_within(&path, 4096, Duration::from_secs(30), |path| {
            opens += 1;
            if earlier.len() == UNLINKED {
                return named(path, b"linked", false);
            }
            let file = named(path, b"unlinked", true)?;
            let mut stat: libc::stat = unsafe { std::mem::zeroed() };
            assert_eq!(unsafe { libc::fstat(file.as_raw_fd(), &mut stat) }, 0);
            earlier.push((file.as_raw_fd(), stat.st_dev, stat.st_ino));
            Ok(file)
        })
        .unwrap();
        assert_eq!(opens, UNLINKED + 1, "one reopen per unlinked inode");
        let mut body = Vec::new();
        file.read_to_end(&mut body).unwrap();
        assert_eq!(body, b"linked");
        // Every unlinked descriptor was closed: its inode has no name, so only
        // a descriptor still open could reach it again.
        for (descriptor, device, inode) in earlier {
            let mut stat: libc::stat = unsafe { std::mem::zeroed() };
            let open = unsafe { libc::fstat(descriptor, &mut stat) } == 0;
            assert!(
                !(open && stat.st_dev == device && stat.st_ino == inode && stat.st_nlink == 0),
                "descriptor {descriptor} of an unlinked inode was left open"
            );
        }
    }
}
