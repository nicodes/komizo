//! Serialized native effects. Every retained object has protected ownership.
use super::return_record::Goal;
use super::{
    capacity,
    controller::{self, Backend, Job, advance},
    data,
    engine::{Engine, volume_identity},
    inspections, jobs, maintenance_state,
    model::*,
    observation, present_policy, proxy,
    registry::Registry,
    retention, secrets,
    store::{self, Installed, ObjectRecord, Operation, Resources, Store},
    system::{self, System},
    udp, units,
    validation::*,
};
use anyhow::{Context, Result, anyhow, ensure};
use serde_json::json;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Read,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

pub struct Native;

#[path = "service_maintenance.rs"]
mod service_maintenance;
pub(super) use service_maintenance::beside_operation;

#[path = "backup_resume.rs"]
pub(super) mod backup_resume;
#[path = "backup_settlement.rs"]
mod backup_settlement;
#[path = "return_decision.rs"]
mod return_decision;
#[path = "return_effects.rs"]
mod return_effects;
#[path = "return_resume.rs"]
mod return_resume;
#[path = "task_lifetime.rs"]
mod task_lifetime;
#[path = "task_process.rs"]
mod task_process;
#[path = "task_watchdog.rs"]
mod task_watchdog;

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct TaskIntent {
    kind: String,
    version: u32,
    application: String,
    instance: String,
    operation_id: String,
    task: String,
    unit: String,
    unit_sha256: String,
    program: String,
    program_sha256: String,
    request_sha256: String,
    request_operation_id: String,
    environment: BTreeMap<String, String>,
    boot_id: String,
    deadline_monotonic_ns: u64,
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ServiceIntent {
    kind: String,
    version: u32,
    application: String,
    instance: String,
    operation_id: String,
    release_digest: String,
    service: String,
    record: store::ContainerRecord,
    #[serde(skip_serializing_if = "Option::is_none")]
    unit_body: Option<String>,
}

fn service_intent_path(
    store: &Store,
    operation_id: &str,
    kind: &str,
    service: &str,
) -> Result<PathBuf> {
    ensure!(
        hex(operation_id, 32) && name(service) && ["creation", "removal"].contains(&kind),
        "invalid service intent scope"
    );
    Ok(store
        .root
        .join("journal")
        .join(operation_id)
        .join(format!("service-{kind}-{service}.json")))
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObjectIntent {
    pub kind: String,
    pub version: u32,
    pub application: String,
    pub instance: String,
    pub operation_id: String,
    pub release_digest: String,
    pub object_kind: String,
    pub logical: String,
    pub name: String,
    pub ownership: String,
    pub internal: Option<bool>,
    pub identity: Option<String>,
}

pub fn object_evidence(intent: &ObjectIntent, value: &serde_json::Value) -> Result<ObjectRecord> {
    ensure!(
        intent.kind == "komizo.object-intent"
            && intent.version == 1
            && name(&intent.application)
            && name(&intent.instance)
            && name(&intent.logical)
            && hex(&intent.operation_id, 32)
            && digest(&intent.release_digest)
            && hex(&intent.ownership, 32),
        "invalid protected object creation intent"
    );
    ensure!(
        intent.name
            == units::object_name(
                &intent.application,
                &intent.instance,
                &intent.object_kind,
                &intent.logical
            )?,
        "object creation intent escaped its namespace"
    );
    let labels = value
        .get("labels")
        .or_else(|| value.get("Labels"))
        .ok_or_else(|| anyhow!("native object ownership labels unavailable"))?;
    ensure!(
        labels["io.komizo.application"] == intent.application
            && labels["io.komizo.instance"] == intent.instance
            && labels["io.komizo.object"] == format!("{}:{}", intent.object_kind, intent.logical)
            && labels["io.komizo.ownership"] == intent.ownership,
        "native object has no matching pre-effect ownership token"
    );
    let id = if intent.object_kind == "network" {
        ensure!(
            value["name"] == intent.name
                && value["driver"] == "bridge"
                && ["1", "true"]
                    .iter()
                    .any(|expected| value["options"]["isolate"] == *expected)
                && intent
                    .internal
                    .is_some_and(|internal| value["internal"] == internal),
            "native network differs from its declared topology"
        );
        let id = value["id"]
            .as_str()
            .ok_or_else(|| anyhow!("network ID missing"))?;
        ensure!(hex(id, 64), "invalid native network ID");
        id.to_owned()
    } else {
        ensure!(
            value["Name"] == intent.name && intent.internal.is_none(),
            "native volume differs from its creation intent"
        );
        volume_identity(value)?
    };
    ensure!(
        intent
            .identity
            .as_ref()
            .is_none_or(|expected| *expected == id),
        "native object was replaced after creation"
    );
    Ok(ObjectRecord {
        name: intent.name.clone(),
        id,
    })
}

fn create_object(
    store: &Store,
    installed: &Installed,
    document: &ReleaseDocument,
    engine: &Engine,
    kind: &str,
    logical: &str,
    internal: Option<bool>,
) -> Result<ObjectRecord> {
    let physical = units::object_name(&installed.application, &installed.instance, kind, logical)?;
    ensure!(
        !engine.exists(kind, &physical)?,
        "unrecorded native object cannot be adopted"
    );
    let mut intent = ObjectIntent {
        kind: "komizo.object-intent".into(),
        version: 1,
        application: installed.application.clone(),
        instance: installed.instance.clone(),
        operation_id: installed.operation_id.clone(),
        release_digest: document.digest.clone(),
        object_kind: kind.into(),
        logical: logical.into(),
        name: physical.clone(),
        ownership: store::identity()?,
        internal,
        identity: None,
    };
    let path = store
        .root
        .join("journal")
        .join(&installed.operation_id)
        .join(format!("object-{kind}-{logical}.json"));
    ensure!(
        !path.try_exists()?,
        "object creation intent already exists; explicit reconciliation is required"
    );
    store::atomic(&path, &serde_json::to_vec(&intent)?, 0o600)?;
    let mut args = vec![
        kind.to_owned(),
        "create".into(),
        format!(
            "--driver={}",
            if kind == "network" { "bridge" } else { "local" }
        ),
    ];
    if kind == "network" {
        args.extend(["--opt".into(), "isolate=1".into()]);
    }
    for (key, value) in [
        ("application", installed.application.as_str()),
        ("instance", installed.instance.as_str()),
        ("ownership", intent.ownership.as_str()),
    ] {
        args.extend(["--label".into(), format!("io.komizo.{key}={value}")]);
    }
    args.extend([
        "--label".into(),
        format!("io.komizo.object={kind}:{logical}"),
    ]);
    if internal == Some(true) {
        args.push("--internal".into());
    }
    args.push(physical);
    engine.run(&args.iter().map(String::as_str).collect::<Vec<_>>())?;
    engine.persist()?;
    let record = object_evidence(&intent, &engine.inspect(kind, &intent.name)?)?;
    intent.identity = Some(record.id.clone());
    store::atomic(&path, &serde_json::to_vec(&intent)?, 0o600)?;
    Ok(record)
}

fn remove_object(
    store: &Store,
    installed: &Installed,
    engine: &Engine,
    operation_id: &str,
    kind: &str,
    logical: &str,
    record: &ObjectRecord,
) -> Result<()> {
    ensure!(
        hex(operation_id, 32)
            && record.name
                == units::object_name(&installed.application, &installed.instance, kind, logical)?,
        "invalid retained object removal scope"
    );
    engine.owned_object(kind, record)?;
    store::atomic(
        &store
            .root
            .join("journal")
            .join(operation_id)
            .join(format!("object-removal-{kind}-{logical}.json")),
        &canonical(
            &json!({"kind":"komizo.object-removal","version":1,"application":installed.application,"instance":installed.instance,"operation_id":operation_id,"release_digest":installed.release_digest,"object_kind":kind,"logical":logical,"name":record.name,"identity":record.id}),
        )?,
        0o600,
    )?;
    engine.run(&[kind, "rm", &record.name])?;
    ensure!(
        !engine.exists(kind, &record.name)?,
        "owned object removal remains uncertain"
    );
    Ok(())
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryEvidence {
    pub kind: String,
    pub version: u32,
    pub application: String,
    pub instance: String,
    pub operation_id: String,
    pub release_digest: String,
    pub action: String,
    pub schema_version: u64,
    pub data_revision: String,
    pub credential_revision: String,
    pub created_at: i64,
}

pub fn verify_forward_evidence(
    evidence: &RecoveryEvidence,
    installed: &Installed,
    document: &ReleaseDocument,
    operation_id: &str,
    now: i64,
) -> Result<()> {
    let contract = document
        .release
        .stateful_contract
        .as_ref()
        .ok_or_else(|| anyhow!("forward recovery requires an installed data contract"))?;
    ensure!(
        evidence.kind == "komizo.recovery-evidence"
            && evidence.version == 1
            && evidence.application == installed.application
            && evidence.instance == installed.instance
            && evidence.operation_id == operation_id
            && evidence.release_digest == document.digest
            && evidence.action == "forward"
            && contract.recovery_action == RecoveryAction::ForwardOnly
            && evidence.schema_version >= contract.schema.minimum
            && evidence.schema_version <= contract.schema.maximum
            && evidence.data_revision == contract.data_revision
            && evidence.credential_revision == contract.credential_revision
            && now
                .checked_sub(evidence.created_at)
                .is_some_and(|age| (0..=86400).contains(&age)),
        "owner recovery evidence differs from the installed data and credential authority"
    );
    Ok(())
}
fn verify_startup_assets(
    store: &Store,
    mut verify_physical: impl FnMut(&ReleaseDocument) -> Result<()>,
) -> Result<()> {
    for installed in proxy::instances(store)? {
        let document = store.release(&installed.release_digest)?;
        ensure!(
            document.release.application == installed.application,
            "installed release belongs to another application"
        );
        proxy::verify_asset_inventory(store, &document)?;
        // A removed instance is a validated tombstone, not an installed graph.
        // Its immutable metadata outlives its unreachable materialized cache.
        if !installed.removed {
            verify_physical(&document)?;
        }
    }
    Ok(())
}

impl Native {
    pub fn new() -> Result<Self> {
        Ok(Self)
    }
    pub fn startup(&self, store: &Store) -> Result<()> {
        let deadline = Instant::now() + Duration::from_secs(90);
        super::bootstrap::proxy_guard()?;
        Engine { deadline }.preflight()?;
        super::bootstrap::dns_guard()?;
        super::bootstrap::dns_configuration_guard()?;
        super::bootstrap::apparmor_guard()?;
        let capacity = capacity::read(Path::new("/etc/komizo/capacity.json"))?;
        system::reconcile_framework_units(store, "platform", "capacity", deadline)?;
        system::host_pools(store, &System { deadline }, &capacity)?;
        store.reconcile_interrupted()?;
        proxy::policy()?;
        verify_startup_assets(store, |document| proxy::verify_assets(store, document))
    }
}

fn prepared_path(store: &Store, application: &str, instance: &str) -> Result<PathBuf> {
    Ok(store.root.join("prepared").join(format!(
        "{}.json",
        Store::instance_key(application, instance)?
    )))
}

struct TaskFence {
    kill: std::fs::File,
    group: super::cgroups::Group,
    channel: Option<std::os::unix::net::UnixStream>,
}
impl Drop for TaskFence {
    fn drop(&mut self) {
        use std::io::Write;
        let _ = self.kill.write_all(b"1");
        if matches!(super::cgroups::empty(&self.group), Ok(true))
            && let Some(channel) = self.channel.as_mut()
        {
            let timeout = Some(Duration::from_millis(50));
            let _ = channel.set_read_timeout(timeout);
            let _ = channel.set_write_timeout(timeout);
            let _ = channel.write_all(b"D");
            let mut acknowledgement = [0_u8];
            let _ = channel.read_exact(&mut acknowledgement);
        }
    }
}

#[cfg(target_os = "linux")]
fn spawn_task_entry(
    operation_id: &str,
    kind: &str,
    mode: &str,
    group: &super::cgroups::Group,
    channel: Option<std::os::unix::net::UnixStream>,
    output: Option<std::fs::File>,
    report: Option<std::io::PipeWriter>,
) -> Result<task_process::Process> {
    use std::os::{fd::AsRawFd, unix::process::CommandExt};
    ensure!(
        hex(operation_id, 32)
            && ["backup", "prepare", "reconcile"].contains(&kind)
            && ["task-run", "task-watch"].contains(&mode)
            && (report.is_none() || (mode == "task-run" && channel.is_none())),
        "invalid protected child scope"
    );
    let entry = super::cgroups::process_entry(group)?;
    let mut command = std::process::Command::new("/usr/local/bin/komizo-box");
    command
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("HOME", "/root")
        .env("LANG", "C.UTF-8")
        .args([mode, "--operation", operation_id, "--task", kind])
        .stdin(std::process::Stdio::null())
        .stdout(
            output
                .map(std::process::Stdio::from)
                .unwrap_or_else(std::process::Stdio::null),
        )
        .stderr(std::process::Stdio::null());
    // Only async-signal-safe syscalls run between fork and exec. The already
    // verified kernel descriptor attaches the child before any task code runs.
    let bound_output = mode == "task-run" && kind == "reconcile";
    unsafe {
        command.pre_exec(move || {
            if libc::setsid() < 0
                || libc::write(entry.as_raw_fd(), b"0".as_ptr().cast(), 1) != 1
                || libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
            {
                return Err(std::io::Error::last_os_error());
            }
            task_process::child_limits(bound_output)?;
            if let Some(channel) = &channel
                && (libc::dup2(channel.as_raw_fd(), 3) != 3
                    || libc::fcntl(3, libc::F_SETFD, 0) != 0)
            {
                return Err(std::io::Error::last_os_error());
            }
            // The runner's failure report pipe also arrives as descriptor three.
            if let Some(report) = &report
                && (libc::dup2(report.as_raw_fd(), 3) != 3 || libc::fcntl(3, libc::F_SETFD, 0) != 0)
            {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    task_process::Process::spawn(&mut command, mode == "task-run")
}

#[cfg(not(target_os = "linux"))]
fn spawn_task_entry(
    _operation_id: &str,
    _kind: &str,
    _mode: &str,
    _group: &super::cgroups::Group,
    _channel: Option<std::os::unix::net::UnixStream>,
    _output: Option<std::fs::File>,
    _report: Option<std::io::PipeWriter>,
) -> Result<task_process::Process> {
    Err(anyhow!("protected native task execution requires Linux"))
}

/// What a caller that may settle a failed task learns about how it ended.
#[derive(Debug, Default)]
struct TaskEnd {
    /// When the caller wants the program stopped, before the deadline of its
    /// watchdog. Without it only the deadline ends a program.
    stop_at: Option<Instant>,
    /// The program still ran at `stop_at`, and the host killed it.
    stopped: bool,
    /// The runner reported an unsuccessful program and the task error below
    /// is the program's own failure.
    program_failed: bool,
    /// The independent watchdog verified an empty task group and exited
    /// successfully.
    watchdog_exited: bool,
}

#[allow(clippy::too_many_arguments)]
fn run_task(
    store: &Store,
    operation_id: &str,
    kind: &str,
    program: &ProtectedTask,
    input: &[u8],
    environment: &BTreeMap<String, String>,
    deadline: Instant,
    mut end: Option<&mut TaskEnd>,
) -> Result<()> {
    use std::io::Write;
    ensure!(
        hex(operation_id, 32) && ["backup", "prepare", "reconcile"].contains(&kind),
        "invalid protected task scope"
    );
    let (boot_id, deadline_monotonic_ns) =
        task_lifetime::deadline(deadline, task_seconds(program, end.as_deref()))?;
    ensure!(
        document_digest(&store::read_protected(
            Path::new(&program.program),
            32 << 20
        )?) == program.sha256,
        "protected executable bundle bytes changed"
    );
    let scope = bounded_value(input, MAX_DOCUMENT_BYTES)?;
    let application = scope["application"]
        .as_str()
        .ok_or_else(|| anyhow!("protected task application missing"))?;
    let instance = scope["instance"]
        .as_str()
        .ok_or_else(|| anyhow!("protected task instance missing"))?;
    ensure!(
        name(application) && name(instance),
        "invalid protected task identity"
    );
    let unit = format!("komizo-{kind}-{operation_id}.service");
    let mut environment = environment.clone();
    ensure!(
        !environment.contains_key("KOMIZO_TASK_OPERATION_ID"),
        "task identity cannot be supplied by a protected program"
    );
    environment.insert("KOMIZO_TASK_OPERATION_ID".into(), operation_id.into());
    for key in environment.keys() {
        ensure!(
            key.starts_with("KOMIZO_") || ["PATH", "HOME", "LANG"].contains(&key.as_str()),
            "unsupported protected task environment"
        );
    }
    let capacity = capacity::read(Path::new("/etc/komizo/capacity.json"))?;
    let body = canonical(&json!({"kind":"komizo.task-config","version":1,
        "application":application,"instance":instance,"operation_id":operation_id,
        "task":kind,"program":program.program,"program_sha256":program.sha256,
        "request_sha256":document_digest(input),"environment":environment,
        "boot_id":boot_id,"deadline_monotonic_ns":deadline_monotonic_ns,"limits":capacity.control.limits}))?;
    let hash = document_digest(&body);
    let journal = store.root.join("journal").join(operation_id);
    store::atomic(&journal.join(format!("{kind}-request.json")), input, 0o600)?;
    store::atomic(
        &journal.join(format!("{kind}-task.json")),
        &serde_json::to_vec(&TaskIntent {
            kind: "komizo.task".into(),
            version: 1,
            application: application.into(),
            instance: instance.into(),
            operation_id: operation_id.into(),
            task: kind.into(),
            unit: unit.clone(),
            unit_sha256: hash.clone(),
            program: program.program.clone(),
            program_sha256: program.sha256.clone(),
            request_sha256: document_digest(input),
            request_operation_id: scope["operation_id"]
                .as_str()
                .filter(|id| hex(id, 32))
                .ok_or_else(|| anyhow!("protected task operation scope missing"))?
                .into(),
            environment,
            boot_id,
            deadline_monotonic_ns,
        })?,
        0o600,
    )?;
    ensure!(
        system::install_for_operation(
            store,
            &units::config_path(&unit)?,
            application,
            instance,
            &body,
            operation_id,
            deadline,
        )? == hash,
        "protected task configuration changed"
    );
    let system = System { deadline };
    let group = super::cgroups::task_group(kind, operation_id)?;
    let runner = super::cgroups::task_runner(kind, operation_id)?;
    let watchers = super::cgroups::control_leaf(super::cgroups::ControlLeaf::Watchdogs);
    for selected in [&group, &runner] {
        system.prepare_group(selected, &capacity.control.limits, &Default::default())?;
    }
    system.prepare_group(
        &watchers,
        &capacity.control.limits,
        &capacity.control.controls,
    )?;
    ensure!(
        system.group_empty(&group)?,
        "fresh protected task already owns processes"
    );
    let mut _fence = TaskFence {
        kill: system.kill_entry(&group)?,
        group: group.clone(),
        channel: None,
    };
    if kind != "reconcile" {
        super::bootstrap::apparmor_guard()?;
    }
    let (mut owner, watcher) = std::os::unix::net::UnixStream::pair()?;
    _fence.channel = Some(owner.try_clone()?);
    let remaining = deadline
        .checked_duration_since(Instant::now())
        .ok_or_else(|| anyhow!("protected task setup expired"))?;
    owner.set_read_timeout(Some(remaining))?;
    owner.set_write_timeout(Some(remaining))?;
    let mut watchdog = spawn_task_entry(
        operation_id,
        kind,
        "task-watch",
        &watchers,
        Some(watcher),
        None,
        None,
    )?;
    let mut acknowledgement = [0_u8];
    owner.read_exact(&mut acknowledgement)?;
    ensure!(
        acknowledgement == *b"A"
            && watchdog.try_wait()?.is_none()
            && task_lifetime::monotonic_ns()? < deadline_monotonic_ns,
        "independent task watchdog did not arm before execution"
    );
    let output = if kind == "reconcile" {
        use std::os::unix::fs::OpenOptionsExt;
        Some(
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(journal.join("reconcile-output.json"))?,
        )
    } else {
        None
    };
    // The writer moves into the runner's command and closes here after spawn.
    let (receiver, report) = super::evidence::channel().unzip();
    let began = Instant::now();
    let mut child = spawn_task_entry(
        operation_id,
        kind,
        "task-run",
        &runner,
        None,
        output,
        report,
    )?;
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        ensure!(
            watchdog.try_wait()?.is_none(),
            "independent task watchdog exited before completion"
        );
        if let Some(end) = end.as_deref_mut()
            && end.stop_at.is_some_and(|at| Instant::now() >= at)
        {
            // The host ends the program itself, while the watchdog still has
            // time. So the watchdog can prove the empty task group and exit
            // successfully, which it cannot do at its own deadline.
            end.stopped = true;
            end.watchdog_exited =
                finish_watchdog(&system, &group, &mut owner, &mut watchdog, deadline).is_ok();
            if end.watchdog_exited {
                _fence.channel = None;
            }
            return Err(anyhow::Error::from(super::failure::Failure::new(
                super::failure::Reason::DeadlineExceeded,
                "the host stopped the program to leave time for its cleanup",
            ))
            .context(format!(
                "{kind} program still ran at its time limit of {} seconds",
                began.elapsed().as_secs()
            )));
        }
        ensure!(
            Instant::now() < deadline && task_lifetime::monotonic_ns()? < deadline_monotonic_ns,
            "protected task absolute deadline expired"
        );
        std::thread::sleep(Duration::from_millis(10));
    };
    if !status.success() {
        // The runner has exited and killed its cgroup; redaction and the
        // journal write happen here, outside the task's lifetime. The
        // runner's own status only says that it failed; the reason carries
        // the program's status from its report when there is one.
        let (exit_code, signal) = receiver
            .and_then(|receiver| super::evidence::keep(store, operation_id, kind, input, receiver))
            .unwrap_or_else(|| {
                use std::os::unix::process::ExitStatusExt;
                (status.code(), status.signal())
            });
        if let Some(end) = end.as_deref_mut() {
            // Finish the watchdog the way a completed task does, so a caller
            // can prove it gone. Any anomaly leaves it to its own deadline.
            end.program_failed = true;
            end.watchdog_exited =
                finish_watchdog(&system, &group, &mut owner, &mut watchdog, deadline).is_ok();
            if end.watchdog_exited {
                _fence.channel = None;
            }
        }
        return Err(super::failure::Failure::new(
            super::failure::Reason::task_failed(kind, exit_code, signal),
            "protected task did not complete successfully",
        )
        .into());
    }
    system.kill_group(&group)?;
    task_quiescent(kind, operation_id)?;
    owner.write_all(b"D")?;
    owner.read_exact(&mut acknowledgement)?;
    ensure!(
        acknowledgement == *b"D",
        "task watchdog did not verify empty completion"
    );
    loop {
        if let Some(status) = watchdog.try_wait()? {
            ensure!(status.success(), "task watchdog completion failed");
            break;
        }
        ensure!(
            Instant::now() < deadline,
            "task watchdog completion exceeded its deadline"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    system.remove_group(&group)?;
    store::atomic(
        &journal.join(format!("{kind}-completed.json")),
        &canonical(&json!({"unit_sha256":hash,"exit_code":0}))?,
        0o600,
    )?;
    if let Some(end) = end {
        end.watchdog_exited = true;
    }
    Ok(())
}

/// The longest lifetime of the task: the limit of its program, and the time
/// of the watchdog after it if the host stops the program itself.
fn task_seconds(program: &ProtectedTask, end: Option<&TaskEnd>) -> u32 {
    let margin = end
        .and_then(|end| end.stop_at)
        .map_or(0, |_| WATCHDOG_MARGIN.as_secs() as u32);
    program.timeout_seconds.saturating_add(margin)
}

/// After a failed or stopped program: kill the task group, wait for it to
/// empty, ask the watchdog to verify that, and wait a bounded time for it to
/// exit successfully.
fn finish_watchdog(
    system: &System,
    group: &super::cgroups::Group,
    owner: &mut std::os::unix::net::UnixStream,
    watchdog: &mut task_process::Process,
    deadline: Instant,
) -> Result<()> {
    use std::io::Write;
    let deadline = deadline.min(Instant::now() + WATCHDOG_MARGIN);
    System { deadline }.kill_group(group)?;
    ensure!(
        system.group_empty(group)?,
        "failed protected task still has live descendants"
    );
    let remaining = deadline
        .checked_duration_since(Instant::now())
        .ok_or_else(|| anyhow!("failed task watchdog completion expired"))?;
    owner.set_read_timeout(Some(remaining))?;
    owner.set_write_timeout(Some(remaining))?;
    owner.write_all(b"D")?;
    let mut acknowledgement = [0_u8];
    owner.read_exact(&mut acknowledgement)?;
    ensure!(
        acknowledgement == *b"D",
        "task watchdog did not verify the failed task empty"
    );
    loop {
        if let Some(status) = watchdog.try_wait()? {
            ensure!(
                status.success(),
                "failed task watchdog exited unsuccessfully"
            );
            return Ok(());
        }
        ensure!(
            Instant::now() < deadline,
            "failed task watchdog did not exit in time"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn task_intent(store: &Store, operation_id: &str, kind: &str) -> Result<TaskIntent> {
    ensure!(
        unsafe { libc::geteuid() } == 0
            && hex(operation_id, 32)
            && ["backup", "prepare", "reconcile"].contains(&kind),
        "invalid protected task execution scope"
    );
    let journal = store.root.join("journal").join(operation_id);
    let intent: TaskIntent = serde_json::from_value(bounded_value(
        &store::read_protected(&journal.join(format!("{kind}-task.json")), 16384)?,
        16384,
    )?)?;
    ensure!(
        intent.kind == "komizo.task"
            && intent.version == 1
            && intent.operation_id == operation_id
            && intent.task == kind
            && name(&intent.application)
            && name(&intent.instance)
            && intent.unit == format!("komizo-{kind}-{operation_id}.service")
            && absolute(&intent.program)
            && digest(&intent.program_sha256)
            && digest(&intent.request_sha256)
            && digest(&intent.unit_sha256)
            && hex(&intent.request_operation_id, 32),
        "protected task intent is invalid"
    );
    Ok(intent)
}

/// This independent process owns the same absolute deadline when its caller
/// or task runner dies. Its anonymous socket is fixed to descriptor three.
pub fn task_watch(operation_id: &str, kind: &str) -> Result<()> {
    use std::os::fd::FromRawFd;
    let store = Store::new(Path::new(observation::STATE).into())?;
    let intent = task_intent(&store, operation_id, kind)?;
    let operation = store.operation(operation_id)?;
    ensure!(
        operation.application == intent.application
            && operation.instance == intent.instance
            && operation.phase == "jobs"
            && !operation.ok
            && !operation.reconciliation_required,
        "task watchdog no longer belongs to its admitted operation"
    );
    system::verify_unit(
        &store,
        &units::config_path(&intent.unit)?,
        &intent.application,
        &intent.instance,
        &intent.unit_sha256,
    )?;
    let group = super::cgroups::task_group(kind, operation_id)?;
    let mut socket: libc::stat = unsafe { std::mem::zeroed() };
    ensure!(
        unsafe { libc::fstat(3, &mut socket) } == 0
            && socket.st_mode & libc::S_IFMT == libc::S_IFSOCK,
        "task watchdog owner channel is unavailable"
    );
    let channel = unsafe { std::os::unix::net::UnixStream::from_raw_fd(3) };
    task_watchdog::serve(
        &group.path(),
        &intent.boot_id,
        intent.deadline_monotonic_ns,
        channel,
    )
}

/// No caller-selected executable, environment or path crosses this boundary;
/// all are frozen in the protected effect intent.
pub fn task_run(operation_id: &str, kind: &str) -> Result<()> {
    // Claim the report pipe before anything else can occupy descriptor three.
    let reporter = super::evidence::Reporter::inherited();
    let store = Store::new(Path::new(observation::STATE).into())?;
    let journal = store.root.join("journal").join(operation_id);
    let intent = task_intent(&store, operation_id, kind)?;
    let lifetime =
        task_lifetime::Lifetime::arm(&intent.unit, &intent.boot_id, intent.deadline_monotonic_ns)?;
    ensure!(
        intent
            .environment
            .get("KOMIZO_TASK_OPERATION_ID")
            .map(String::as_str)
            == Some(operation_id),
        "protected task environment changed its supervising operation"
    );
    let capacity = capacity::read(Path::new("/etc/komizo/capacity.json"))?;
    lifetime.verify_limits(&capacity.control.limits)?;
    let operation = store.operation(operation_id)?;
    ensure!(
        operation.application == intent.application
            && operation.instance == intent.instance
            && operation.phase == "jobs"
            && !operation.ok
            && !operation.reconciliation_required,
        "protected task no longer belongs to its admitted effect phase"
    );
    system::verify_unit(
        &store,
        &units::config_path(&intent.unit)?,
        &intent.application,
        &intent.instance,
        &intent.unit_sha256,
    )?;
    ensure!(
        document_digest(&store::read_protected(
            Path::new(&intent.program),
            32 << 20
        )?) == intent.program_sha256,
        "protected task executable changed before execution"
    );
    let request = store::read_protected(
        &journal.join(format!("{kind}-request.json")),
        MAX_DOCUMENT_BYTES,
    )?;
    let scope = bounded_value(&request, MAX_DOCUMENT_BYTES)?;
    ensure!(
        document_digest(&request) == intent.request_sha256
            && scope["application"] == intent.application
            && scope["instance"] == intent.instance
            && scope["operation_id"] == intent.request_operation_id,
        "protected task input escaped its frozen operation scope"
    );
    for key in intent.environment.keys() {
        ensure!(
            key.starts_with("KOMIZO_") || ["PATH", "HOME", "LANG"].contains(&key.as_str()),
            "protected task environment is not admitted"
        );
    }
    // O_EXCL prevents even an early repeated service start from replaying an
    // uncertain program. Recovery uses a separately admitted task and intent.
    use std::os::unix::fs::OpenOptionsExt;
    let mut started = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(journal.join(format!("{kind}-started.json")))?;
    use std::io::Write;
    started.write_all(&canonical(&json!({"unit_sha256":intent.unit_sha256,"deadline_monotonic_ns":intent.deadline_monotonic_ns}))?)?;
    started.sync_all()?;
    use std::io::{Seek, SeekFrom};
    let mut input = tempfile::tempfile()?;
    input.write_all(&request)?;
    input.seek(SeekFrom::Start(0))?;
    let mut command = std::process::Command::new(&intent.program);
    command
        .env_clear()
        .envs(&intent.environment)
        .stdin(std::process::Stdio::from(input));
    let (mut child, stderr) = super::evidence::spawn(&mut command)?;
    drop(command);
    let status = child.wait()?;
    // A failure hands its bounded tail to the controller and returns at once,
    // so the lifetime guard kills the cgroup after at most the short end of
    // file wait. The armed kernel deadline stays decisive throughout.
    let left = Duration::from_nanos(
        intent
            .deadline_monotonic_ns
            .saturating_sub(task_lifetime::monotonic_ns().unwrap_or(u64::MAX)),
    );
    if let Some(frame) = super::evidence::report(status, stderr.as_ref(), left)
        && let Some(reporter) = reporter
    {
        reporter.send(&frame);
    }
    ensure!(
        status.success(),
        "protected task program did not complete successfully"
    );
    lifetime.finish()
}

fn task_quiescent(kind: &str, operation_id: &str) -> Result<()> {
    let group = super::cgroups::task_group(kind, operation_id)?;
    ensure!(
        super::cgroups::empty(&group)?,
        "protected task still has live descendants"
    );
    Ok(())
}

fn startup_quiescent(store: &Store, operation: &Operation) -> Result<bool> {
    let journal = store.root.join("journal").join(&operation.operation_id);
    if journal.join("prepare-task.json").try_exists()?
        || journal.join("capture-helpers").try_exists()?
        || store
            .root
            .join("exports")
            .join(&operation.operation_id)
            .join(".capture-staging.json")
            .try_exists()?
    {
        return Ok(false);
    }
    for kind in ["backup", "prepare", "reconcile"] {
        task_quiescent(kind, &operation.operation_id)?;
    }
    super::cgroups::jobs_empty(&operation.application, &operation.instance)
}

fn reconcile_tasks(store: &Store, operation: &Operation, system: &System) -> Result<()> {
    release_cleanup_space(store, &operation.operation_id)?;
    let journal = store.root.join("journal").join(&operation.operation_id);
    for kind in ["backup", "prepare", "reconcile"] {
        let path = journal.join(format!("{kind}-task.json"));
        if !path.try_exists()? {
            continue;
        }
        let intent: TaskIntent =
            serde_json::from_value(bounded_value(&store::read_protected(&path, 16384)?, 16384)?)?;
        ensure!(
            intent.kind == "komizo.task"
                && intent.version == 1
                && intent.application == operation.application
                && intent.instance == operation.instance
                && intent.operation_id == operation.operation_id
                && intent.task == kind
                && intent.unit == format!("komizo-{kind}-{}.service", operation.operation_id)
                && digest(&intent.unit_sha256)
                && digest(&intent.program_sha256)
                && absolute(&intent.program)
                && digest(&intent.request_sha256)
                && hex(&intent.request_operation_id, 32),
            "protected task intent differs from the interrupted operation"
        );
        let request = store::read_protected(
            &journal.join(format!("{kind}-request.json")),
            MAX_DOCUMENT_BYTES,
        )?;
        ensure!(
            document_digest(&request) == intent.request_sha256,
            "protected task input identity changed"
        );
        let scope = bounded_value(&request, MAX_DOCUMENT_BYTES)?;
        ensure!(
            scope["application"] == operation.application
                && scope["instance"] == operation.instance
                && scope["operation_id"] == intent.request_operation_id,
            "protected task input escaped the interrupted scope"
        );
        if kind == "reconcile" {
            let admission = bounded_value(
                &store::read_protected(&journal.join("admission.json"), MAX_DOCUMENT_BYTES)?,
                MAX_DOCUMENT_BYTES,
            )?;
            // An owner recovery cleans another operation; a failed backup
            // cleans its own capture effects before it may end as failed.
            ensure!(
                (admission["action"] == "recover"
                    && admission["target_operation"] == intent.request_operation_id)
                    || (admission["action"] == "backup"
                        && intent.request_operation_id == operation.operation_id),
                "cleanup task does not select its admitted interrupted operation"
            );
        } else {
            ensure!(
                intent.request_operation_id == operation.operation_id,
                "protected task changed its operation identity"
            );
        }
        let path = units::config_path(&intent.unit)?;
        let group = super::cgroups::task_group(kind, &operation.operation_id)?;
        if path.try_exists()? {
            system::verify_unit(
                store,
                &path,
                &operation.application,
                &operation.instance,
                &intent.unit_sha256,
            )?;
            system.kill_group(&group)?;
        } else {
            ensure!(
                system.group_empty(&group)?,
                "missing task configuration still owns live descendants and requires explicit repair"
            );
        }
        task_quiescent(kind, &operation.operation_id)?;
        system.remove_group(&group)?;
        store::atomic(
            &journal.join(format!("{kind}-reconciled.json")),
            &canonical(
                &json!({"unit_sha256":intent.unit_sha256,"request_sha256":intent.request_sha256,"inactive":true}),
            )?,
            0o600,
        )?;
    }
    Ok(())
}

/// Capture helper leases or a plaintext staging marker of this operation exist.
fn capture_residue(store: &Store, operation_id: &str) -> Result<bool> {
    Ok(store
        .root
        .join("journal")
        .join(operation_id)
        .join("capture-helpers")
        .try_exists()?
        || store
            .root
            .join("exports")
            .join(operation_id)
            .join(".capture-staging.json")
            .try_exists()?)
}

/// The original bundle's reconcile task for one operation's capture effects.
struct CaptureCleanup {
    task: ProtectedTask,
    input: Vec<u8>,
    environment: BTreeMap<String, String>,
    deadline: Instant,
}

fn capture_cleanup(store: &Store, target: &Operation, deadline: Instant) -> Result<CaptureCleanup> {
    let journal = store.root.join("journal").join(&target.operation_id);
    let original: Policy = serde_json::from_value(bounded_value(
        &store::read_protected(&journal.join("policy.json"), MAX_DOCUMENT_BYTES)?,
        MAX_DOCUMENT_BYTES,
    )?)?;
    ensure!(
        original.application == target.application,
        "capture recovery policy belongs to another application"
    );
    let task = original
        .backup
        .ok_or_else(|| anyhow!("interrupted capture has no original protected cleanup bundle"))?;
    let deadline = deadline.min(Instant::now() + Duration::from_secs(300));
    let unix =
        controller::now()? + deadline.saturating_duration_since(Instant::now()).as_secs() as i64;
    let input = canonical(
        &json!({"kind":"komizo.capture-reconcile","version":1,"application":target.application,"instance":target.instance,"operation_id":target.operation_id,"deadline_unix":unix}),
    )?;
    let environment = BTreeMap::from([
        ("PATH".into(), "/usr/local/bin:/usr/bin:/bin".into()),
        ("HOME".into(), "/root".into()),
        ("LANG".into(), "C.UTF-8".into()),
        ("KOMIZO_APPLICATION".into(), target.application.clone()),
        ("KOMIZO_INSTANCE".into(), target.instance.clone()),
        ("KOMIZO_OPERATION_ID".into(), target.operation_id.clone()),
        ("KOMIZO_DEADLINE_UNIX".into(), unix.to_string()),
    ]);
    Ok(CaptureCleanup {
        task,
        input,
        environment,
        deadline,
    })
}

/// Run the cleanup as a `reconcile` task of `runner`, which is either an
/// owner recovery or the failed backup itself, already in its `jobs` phase.
fn run_capture_cleanup(
    store: &Store,
    target: &Operation,
    runner: &str,
    cleanup: &CaptureCleanup,
) -> Result<()> {
    run_task(
        store,
        runner,
        "reconcile",
        &cleanup.task,
        &cleanup.input,
        &cleanup.environment,
        cleanup.deadline,
        None,
    )?;
    let receipt = bounded_value(
        &store::read_protected(
            &store
                .root
                .join("journal")
                .join(runner)
                .join("reconcile-output.json"),
            16384,
        )?,
        16384,
    )?;
    let fields = [
        "kind",
        "version",
        "application",
        "instance",
        "operation_id",
        "helpers",
        "helpers_absent",
        "orphan_plaintext_removed",
    ];
    ensure!(
        receipt
            .as_object()
            .is_some_and(|value| value.len() == fields.len()
                && fields.iter().all(|field| value.contains_key(*field)))
            && receipt["kind"] == "komizo.capture-reconciled"
            && receipt["version"] == 1
            && receipt["application"] == target.application
            && receipt["instance"] == target.instance
            && receipt["operation_id"] == target.operation_id
            && receipt["helpers_absent"] == true
            && receipt["helpers"].as_u64().is_some_and(|count| count <= 64)
            && receipt["orphan_plaintext_removed"].is_boolean(),
        "protected capture cleanup did not confirm exact owned absence"
    );
    store::atomic(
        &store
            .root
            .join("journal")
            .join(&target.operation_id)
            .join("capture-reconciled.json"),
        &canonical(&receipt)?,
        0o600,
    )
}

fn cleanup_captures(
    store: &Store,
    interrupted: &Operation,
    job: &Job,
    operation: &mut Operation,
) -> Result<()> {
    if !capture_residue(store, &interrupted.operation_id)? {
        return Ok(());
    }
    let cleanup = capture_cleanup(store, interrupted, job.deadline)?;
    advance(store, operation, "staging")?;
    advance(store, operation, "jobs")?;
    run_capture_cleanup(store, interrupted, &operation.operation_id, &cleanup)
}

fn validate_service_intent(
    store: &Store,
    intent: &ServiceIntent,
    operation: &Operation,
    installed: &Installed,
    document: &ReleaseDocument,
) -> Result<()> {
    ensure!(
        intent.version == 1
            && ["komizo.service-creation", "komizo.service-removal"]
                .contains(&intent.kind.as_str())
            && intent.application == installed.application
            && intent.instance == installed.instance
            && intent.operation_id == operation.operation_id
            && intent.release_digest == document.digest
            && document.release.application == installed.application
            && name(&intent.service)
            && intent.record.name
                == format!(
                    "{}-{}",
                    units::namespace(&installed.application, &installed.instance)?,
                    intent.service
                )
            && intent.record.release_digest == document.digest
            && hex(&intent.record.ownership, 32)
            && (intent.record.id.is_empty() || hex(&intent.record.id, 64))
            && digest(&intent.record.unit_sha256),
        "service intent differs from its admitted source and instance"
    );
    let service = document
        .release
        .workload
        .services
        .get(&intent.service)
        .ok_or_else(|| anyhow!("service intent selects an undeclared service"))?;
    let Artifact::Image {
        reference,
        config_digest,
        ..
    } = &document.release.artifacts[&service.artifact]
    else {
        return Err(anyhow!("service intent has no image authority"));
    };
    let volumes = service
        .volumes
        .iter()
        .map(|mount| {
            let expected = units::object_name(
                &installed.application,
                &installed.instance,
                "volume",
                &mount.name,
            )?;
            if let Some(record) = installed.resources.volumes.get(&mount.name) {
                ensure!(
                    record.name == expected,
                    "service intent retained volume changed physical scope"
                );
            }
            Ok((mount.name.clone(), expected))
        })
        .collect::<Result<BTreeMap<_, _>>>()?;
    ensure!(
        intent.record.image == *reference
            && intent.record.config_digest == *config_digest
            && intent.record.volumes == volumes,
        "service creation token does not bind its complete image and volume closure"
    );
    if intent.kind == "komizo.service-creation" {
        let body = intent
            .unit_body
            .as_ref()
            .ok_or_else(|| anyhow!("service creation config missing"))?;
        ensure!(
            intent.record.id.is_empty()
                && body.len() <= 1 << 20
                && document_digest(body.as_bytes()) == intent.record.unit_sha256,
            "service configuration intent bytes are incomplete or changed"
        );
        let actual = units::ServiceConfig::parse(body.as_bytes())?;
        let expected = service_configuration(
            store,
            installed,
            document,
            &intent.service,
            &intent.record.ownership,
            true,
        )?;
        ensure!(
            actual.bytes()? == expected.bytes()?,
            "service creation escaped its complete admitted configuration"
        );
    } else {
        ensure!(
            intent.unit_body.is_none(),
            "service removal cannot add service configuration"
        );
    }
    Ok(())
}

fn accepted_service_creation_record(
    store: &Store,
    intent: &ServiceIntent,
    installed: &Installed,
    document: &ReleaseDocument,
) -> Result<store::ContainerRecord> {
    let record = installed
        .resources
        .containers
        .get(&intent.service)
        .unwrap_or(&intent.record);
    ensure!(
        record.ownership == intent.record.ownership
            && record.name == intent.record.name
            && record.image == intent.record.image
            && record.config_digest == intent.record.config_digest
            && record.release_digest == intent.record.release_digest
            && record.volumes == intent.record.volumes,
        "service creation encountered a foreign protected record"
    );
    // A later accepted Stop changes wanted and its protected unit hash without
    // changing the original creation intent. Bind the current accepted record
    // to the complete canonical configuration and current desired state.
    let expected = service_configuration(
        store,
        installed,
        document,
        &intent.service,
        &record.ownership,
        installed.desired_running,
    )?
    .bytes()?;
    ensure!(
        document_digest(&expected) == record.unit_sha256,
        "accepted service creation differs from its full current configuration"
    );
    Ok(record.clone())
}

fn reconcile_services(
    store: &Store,
    interrupted: &Operation,
    installed: &mut Installed,
    engine: &Engine,
    system: &System,
) -> Result<()> {
    let journal = store.root.join("journal").join(&interrupted.operation_id);
    // Complete only accepted metadata and removals. Never start containers,
    // run migrations, or infer an outcome for an interrupted service start.
    for kind in ["removal", "creation"] {
        let mut count = 0;
        for entry in fs::read_dir(&journal)? {
            count += 1;
            ensure!(count <= 16384, "service recovery journal exceeds bound");
            let entry = entry?;
            let filename = entry.file_name();
            let Some(filename) = filename.to_str() else {
                continue;
            };
            if !filename.starts_with(&format!("service-{kind}-")) {
                continue;
            }
            let intent: ServiceIntent = serde_json::from_value(bounded_value(
                &store::read_protected(&entry.path(), 2 << 20)?,
                2 << 20,
            )?)?;
            ensure!(
                entry.path()
                    == service_intent_path(
                        store,
                        &interrupted.operation_id,
                        kind,
                        &intent.service
                    )?,
                "service intent path changed"
            );
            let document = store.release(&intent.release_digest)?;
            validate_service_intent(store, &intent, interrupted, installed, &document)?;
            let path = units::config_path(&intent.record.name)?;
            if kind == "removal" {
                let Some(record) = installed.resources.containers.get(&intent.service).cloned()
                else {
                    continue;
                };
                if record.ownership != intent.record.ownership {
                    ensure!(
                        installed.operation_id == interrupted.operation_id
                            && installed.release_digest == interrupted.release_digest
                            && record.release_digest == installed.release_digest,
                        "service removal encountered an unaccepted replacement"
                    );
                    continue;
                }
                ensure!(
                    record.name == intent.record.name
                        && record.config_digest == intent.record.config_digest
                        && record.volumes == intent.record.volumes,
                    "service removal binding changed"
                );
                let mut candidate = record.clone();
                if path.try_exists()? {
                    candidate.unit_sha256 = system::reconciled_unit_hash(
                        store,
                        &path,
                        &installed.application,
                        &installed.instance,
                        &interrupted.operation_id,
                        &candidate.unit_sha256,
                        system.deadline,
                    )?;
                }
                if candidate.id.is_empty() && engine.exists("container", &candidate.name)? {
                    candidate.id = engine.inspect("container", &candidate.name)?["Id"]
                        .as_str()
                        .filter(|id| hex(id, 64))
                        .ok_or_else(|| anyhow!("owned service ID unavailable"))?
                        .into();
                    let value = engine
                        .container_metadata(
                            &candidate,
                            &installed.application,
                            &installed.instance,
                            &intent.service,
                        )?
                        .ok_or_else(|| anyhow!("recorded service disappeared during recovery"))?;
                    super::engine::service_mounts(
                        &value,
                        &candidate,
                        &document.release.workload.services[&intent.service],
                    )?;
                    installed
                        .resources
                        .containers
                        .insert(intent.service.clone(), candidate.clone());
                    store.save_installed(installed)?;
                }
                stop_owned_service(
                    store,
                    &interrupted.operation_id,
                    installed,
                    &document,
                    &intent.service,
                    &candidate,
                    engine,
                )?;
                if engine.exists("container", &candidate.name)? {
                    engine.remove_container(&candidate.id)?;
                }
                if path.try_exists()? {
                    system::remove_for_operation(
                        store,
                        &path,
                        &installed.application,
                        &installed.instance,
                        &interrupted.operation_id,
                        system.deadline,
                    )?;
                }
                installed.resources.containers.remove(&intent.service);
                store.save_installed(installed)?;
            } else {
                ensure!(
                    installed.operation_id == interrupted.operation_id
                        && installed.release_digest == intent.release_digest,
                    "service creation no longer selects the interrupted installed source"
                );
                let accepted =
                    accepted_service_creation_record(store, &intent, installed, &document)?;
                if !installed.resources.containers.contains_key(&intent.service) {
                    installed
                        .resources
                        .containers
                        .insert(intent.service.clone(), accepted.clone());
                    store.save_installed(installed)?;
                }
                if !path.try_exists()? {
                    ensure!(
                        accepted.unit_sha256 == intent.record.unit_sha256,
                        "missing accepted stopped configuration cannot restore the original running intent"
                    );
                    system::install_for_operation(
                        store,
                        &path,
                        &installed.application,
                        &installed.instance,
                        intent.unit_body.as_ref().unwrap().as_bytes(),
                        &interrupted.operation_id,
                        system.deadline,
                    )?;
                } else {
                    system::verify_unit(
                        store,
                        &path,
                        &installed.application,
                        &installed.instance,
                        &accepted.unit_sha256,
                    )?;
                }
                verified_service_configuration(store, installed, &document, &intent.service)?;
            }
        }
    }
    Ok(())
}

fn reconcile_container_ids(
    store: &Store,
    installed: &mut Installed,
    document: &ReleaseDocument,
    engine: &Engine,
    operation_id: &str,
) -> Result<()> {
    let namespace = units::namespace(&installed.application, &installed.instance)?;
    let names = installed
        .resources
        .containers
        .keys()
        .cloned()
        .collect::<Vec<_>>();
    for name in names {
        let mut record = installed.resources.containers[&name].clone();
        ensure!(
            document.release.workload.services.contains_key(&name)
                && record.name == format!("{namespace}-{name}"),
            "container recovery escaped its installed service"
        );
        let path = units::config_path(&record.name)?;
        record.unit_sha256 = system::reconciled_unit_hash(
            store,
            &path,
            &installed.application,
            &installed.instance,
            operation_id,
            &record.unit_sha256,
            engine.deadline,
        )?;
        installed
            .resources
            .containers
            .insert(name.clone(), record.clone());
        verified_service_configuration(store, installed, document, &name)?;
        if record.id.is_empty() && engine.exists("container", &record.name)? {
            record.id = engine.inspect("container", &record.name)?["Id"]
                .as_str()
                .filter(|id| hex(id, 64))
                .ok_or_else(|| anyhow!("created service has no native ID"))?
                .into();
        }
        if let Some(value) = engine.container_metadata(
            &record,
            &installed.application,
            &installed.instance,
            &name,
        )? {
            super::engine::service_mounts(
                &value,
                &record,
                &document.release.workload.services[&name],
            )?;
        }
        installed.resources.containers.insert(name, record);
    }
    store.save_installed(installed)
}

/// Ordinary releases cannot silently rename a database mount or bind an empty
/// replacement volume. Data topology changes require an explicit owner transfer.
pub fn retained_topology(previous: &ReleaseDocument, next: &ReleaseDocument) -> Result<()> {
    if let Some(old) = &previous.release.stateful_contract {
        let new = next
            .release
            .stateful_contract
            .as_ref()
            .ok_or_else(|| anyhow!("retained data cannot discard its stateful authority"))?;
        ensure!(
            new.schema.write >= old.schema.write,
            "ordinary deployment cannot downgrade the retained schema; owner data recovery is required"
        );
    }
    let topology = |document: &ReleaseDocument| -> Result<Vec<u8>> {
        let mounts = document
            .release
            .workload
            .services
            .iter()
            .chain(document.release.workload.jobs.iter())
            .map(|(name, c)| {
                let values = c
                    .volumes
                    .iter()
                    .map(|m| (&m.target, &m.name))
                    .collect::<BTreeMap<_, _>>();
                (name, values)
            })
            .filter(|(_, m)| !m.is_empty())
            .collect::<BTreeMap<_, _>>();
        canonical(&json!({"volumes":document.release.workload.volumes,"mounts":mounts}))
    };
    ensure!(
        topology(previous)? == topology(next)?,
        "retained data topology changed; owner transfer is required"
    );
    Ok(())
}

/// The capacity gate. When the disk check refuses staging, release collection
/// runs once, under the staging lock `stage()` already holds, and the disk is
/// measured again before the refusal stands. A collection that cannot run or
/// fails is journalled as a non-fatal finding; the deploy then fails or
/// continues on the second measurement alone.
struct DiskGate<'a> {
    store: &'a Store,
    job: &'a Job,
    lease: &'a retention::Lease,
    reserve: u64,
    reclaimed: std::cell::Cell<bool>,
}

impl DiskGate<'_> {
    fn check(&self, staging: u64) -> Result<()> {
        reclaim_once(
            &self.reclaimed,
            || capacity::disk(&self.store.root, self.reserve, staging),
            || {
                if let Ok(operation) = self.store.operation(&self.job.operation_id) {
                    let result = retention::collect(
                        &retention::Context {
                            store: self.store,
                            assets: Path::new(system::ASSETS),
                            own_operation: Some(&self.job.operation_id),
                            dry_run: false,
                        },
                        self.lease,
                        &retention::NativeRuntime {
                            engine: Engine {
                                deadline: self.job.deadline,
                            },
                        },
                    );
                    let _ = retention::record(self.store, &operation, "staging", &result);
                }
            },
        )
    }
}

/// Measure; on a disk refusal run `collect`, unless any earlier check of the
/// same staging already did, and measure once more.
fn reclaim_once(
    reclaimed: &std::cell::Cell<bool>,
    measure: impl Fn() -> Result<()>,
    collect: impl FnOnce(),
) -> Result<()> {
    let refusal = match measure() {
        Err(error) if error.to_string() == capacity::DISK_REFUSAL => error,
        other => return other,
    };
    if reclaimed.replace(true) {
        return Err(refusal);
    }
    collect();
    measure()
}

/// Bytes required above the reserve at one staging measurement.
fn staging_required(staging: capacity::Staging, policy: &Policy) -> Result<u64> {
    capacity::staging_requirement(staging, policy.max_image_bytes, policy.max_asset_bytes)
        .ok_or_else(|| anyhow!("staging bound overflow"))
}

/// Stage one static archive: measure before the download, download, verify,
/// count, measure again before extracting into every target not yet present.
/// Once `fetch` has been called, the download is removed on every path.
#[allow(clippy::too_many_arguments)]
fn stage_archive(
    file: &Path,
    digest: &str,
    size: u64,
    targets: &[PathBuf],
    policy: &Policy,
    deadline: Instant,
    gate: &dyn Fn(u64) -> Result<()>,
    fetch: impl FnOnce(&Path) -> Result<()>,
) -> Result<()> {
    gate(staging_required(
        capacity::Staging::ArchiveFetch { size },
        policy,
    )?)?;
    let staged = (|| -> Result<()> {
        fetch(file)?;
        super::assets::verify_file(file, digest, size)?;
        let mut pending = Vec::new();
        for target in targets {
            if !target.try_exists()? {
                pending.push(target);
            }
        }
        if pending.is_empty() {
            return Ok(());
        }
        // The archive is on disk; measure again before extraction.
        let footprint = super::assets::footprint(file, policy, deadline)?;
        gate(staging_required(
            capacity::Staging::ArchiveExtract {
                footprint: footprint.unwrap_or(u64::MAX),
                assets: pending.len() as u64,
            },
            policy,
        )?)?;
        for target in pending {
            super::assets::extract(file, target, policy)?;
        }
        Ok(())
    })();
    let cleaned = match fs::remove_file(file) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        other => other,
    };
    staged?;
    cleaned?;
    Ok(())
}

fn stage(store: &Store, policy: &Policy, document: &ReleaseDocument, job: &Job) -> Result<()> {
    let engine = Engine {
        deadline: job.deadline,
    };
    let capacity = capacity::read(Path::new("/etc/komizo/capacity.json"))?;
    // Excludes the owner collection command for the whole of staging.
    let lease = retention::staging_lease(store, job.deadline)?;
    let gate = DiskGate {
        store,
        job,
        lease: &lease,
        reserve: capacity.disk_reserve_bytes,
        reclaimed: std::cell::Cell::new(false),
    };
    let root = store.root.join("staging").join(&job.operation_id);
    store::protected_directory(&root)?;
    let public = proxy::asset_root(document);
    if !document.release.workload.assets.is_empty() {
        store::protected_directory(&public)?;
        fs::set_permissions(&public, fs::Permissions::from_mode(0o755))?;
    }
    for (key, artifact) in &document.release.artifacts {
        ensure!(Instant::now() < job.deadline, "staging deadline exceeded");
        if let Artifact::Image {
            config_digest,
            platform,
            ..
        } = artifact
        {
            ensure!(
                *platform == engine.platform()?,
                "image targets a different native platform"
            );
            if engine.exists("image", config_digest)? {
                engine.image(config_digest, config_digest)?;
                continue;
            }
        }
        if matches!(artifact, Artifact::Archive { .. }) {
            let targets = document
                .release
                .workload
                .assets
                .iter()
                .filter(|(_, asset)| asset.artifact == *key)
                .map(|(name, _)| public.join(name))
                .collect::<Vec<_>>();
            if targets.iter().any(|p| p.exists()) {
                proxy::verify_assets(store, document)?;
                ensure!(
                    targets.iter().all(|p| p.is_dir()),
                    "immutable asset cache is incomplete"
                );
                continue;
            }
        }
        // Each measurement is sized from the artifact; see
        // `capacity::staging_requirement` for what is live on disk after it.
        let required = |staging| staging_required(staging, policy);
        // A disk refusal names the artifact it was measured for.
        let check = |bytes| {
            gate.check(bytes)
                .map_err(|error| super::failure::artifact(error, key))
        };
        let (mut registry, manifest) = Registry::new(
            artifact.reference(),
            job.request.registry.as_ref(),
            job.deadline.saturating_duration_since(Instant::now()),
        )?;
        let file = root.join(format!("{key}.oci"));
        match artifact {
            Artifact::Image { config_digest, .. } => {
                // Only the bounded manifest is fetched, into memory.
                let image = registry.image_manifest(&manifest, artifact, policy)?;
                check(required(capacity::Staging::ImageFetch {
                    raw: image.raw_bytes(),
                    layers: image.layers(),
                })?)?;
                let sizes = registry.image_archive(&image, artifact, &file, policy)?;
                // Registry scratch is gone. The archive is still on disk, so
                // measure available space again before Podman extracts layers.
                let imported = required(capacity::Staging::ImageImport {
                    raw: sizes.raw,
                    expanded: sizes.expanded,
                    unpacked: sizes.unpacked,
                    layers: image.layers(),
                })
                .and_then(check)
                .and_then(|()| engine.import(&file, config_digest));
                let cleaned = fs::remove_file(&file);
                imported?;
                cleaned?;
                continue;
            }
            Artifact::Archive {
                digest, size_bytes, ..
            } => {
                let targets = document
                    .release
                    .workload
                    .assets
                    .iter()
                    .filter(|(_, asset)| asset.artifact == *key)
                    .map(|(name, _)| public.join(name))
                    .collect::<Vec<_>>();
                stage_archive(
                    &file,
                    digest,
                    *size_bytes,
                    &targets,
                    policy,
                    job.deadline,
                    &check,
                    |file| registry.static_archive(&manifest, artifact, file, policy),
                )?;
            }
        }
    }
    proxy::seal_assets(store, document)
}

fn preview_capacity(store: &Store, policy: &Policy, instance: &str) -> Result<()> {
    if instance == "production" {
        return Ok(());
    }
    let preview = policy
        .previews
        .as_ref()
        .ok_or_else(|| anyhow!("preview authority missing"))?;
    let active = proxy::instances(store)?
        .into_iter()
        .filter(|i| {
            i.application == policy.application
                && i.instance != "production"
                && i.instance != instance
                && (i.desired_running || i.expires_at.is_some())
        })
        .count();
    ensure!(
        active < preview.max_instances as usize,
        super::failure::Failure::new(
            super::failure::Reason::PreviewCapacity,
            "application preview capacity refuses another full instance"
        )
    );
    Ok(())
}

/// A preview deployment failed after its preparation program could run, and
/// before anything of the running preview changed. It ends as failed only if
/// the program is proven gone.
fn settle_preparation(
    store: &Store,
    operation: &Operation,
    previous: Option<&Installed>,
    preparation: &TaskEnd,
    error: anyhow::Error,
) -> anyhow::Error {
    if operation.phase != "jobs" {
        return error;
    }
    let settled = (|| -> Result<bool> {
        let deadline = Instant::now() + Duration::from_secs(10);
        let installed = store
            .installed(&operation.application, &operation.instance)?
            .filter(|installed| !installed.removed);
        reconcile_tasks(store, operation, &System { deadline })?;
        Ok(preparation.watchdog_exited
            && serde_json::to_value(installed)? == serde_json::to_value(previous)?
            && super::cgroups::empty(&super::cgroups::task_group(
                "prepare",
                &operation.operation_id,
            )?)?)
    })();
    if settled.unwrap_or(false) {
        error.context(super::failure::Returned)
    } else {
        error
    }
}

/// The release that was prepared before this operation prepared another one.
fn replaced_preparation(store: &Store, operation: &Operation) -> PathBuf {
    store
        .root
        .join("journal")
        .join(&operation.operation_id)
        .join("prepared-before.json")
}

/// Keep a new release for the next start of a stopped instance. If this fails,
/// the instance is as it was: stopped, with the release that was prepared
/// before.
fn prepare_stopped(
    store: &Store,
    previous: &Installed,
    prepared: &Installed,
    operation: &mut Operation,
) -> Result<()> {
    let path = prepared_path(store, &previous.application, &previous.instance)?;
    let before = if path.try_exists()? {
        Some(store::read_protected(&path, MAX_DOCUMENT_BYTES)?)
    } else {
        None
    };
    if let Some(body) = &before {
        store::atomic(&replaced_preparation(store, operation), body, 0o600)?;
    }
    let effect = (|| {
        store::atomic(&path, &serde_json::to_vec(prepared)?, 0o600)?;
        super::fault::point("release-prepared")?;
        let mut stopped = previous.clone();
        stopped.expires_at = prepared.expires_at;
        store.save_installed(&stopped)?;
        advance(store, operation, "installing")?;
        super::fault::point("release-prepared-recorded")?;
        advance(store, operation, "prepared_stopped")
    })();
    effect.map_err(|error| {
        if operation.terminal() {
            return error;
        }
        let restored = store.save_installed(previous).and_then(|()| match &before {
            Some(body) => store::atomic(&path, body, 0o600),
            None if path.try_exists()? => Ok(fs::remove_file(&path)?),
            None => Ok(()),
        });
        match restored {
            Ok(()) => error.context(super::failure::Returned),
            Err(_) => error,
        }
    })
}

fn prepare_preview(
    store: &Store,
    policy: &Policy,
    job: &Job,
    operation: &mut Operation,
    end: &mut TaskEnd,
) -> Result<()> {
    preview_capacity(store, policy, &job.request.instance)?;
    if job.request.instance == "production" {
        return Ok(());
    }
    let preview = policy
        .previews
        .as_ref()
        .ok_or_else(|| anyhow!("preview authority missing"))?;
    let Some(task) = &preview.prepare else {
        return Ok(());
    };
    let marker = store.root.join("preview-prepared").join(format!(
        "{}.json",
        Store::instance_key(&policy.application, &job.request.instance)?
    ));
    let expected = canonical(
        &json!({"program":task.sha256,"secrets":preview.secrets.iter().map(|(k,v)|(k,&v.generation)).collect::<BTreeMap<_,_>>()}),
    )?;
    if marker.try_exists()? {
        ensure!(
            store::read_protected(&marker, 16384)? == expected,
            "preview credential preparation changed; owner rotation is required"
        );
        return Ok(());
    }
    let program = store::read_protected(Path::new(&task.program), 32 << 20)?;
    ensure!(
        document_digest(&program) == task.sha256,
        "preview preparation bundle bytes changed"
    );
    let deadline = job
        .deadline
        .min(Instant::now() + Duration::from_secs(u64::from(task.timeout_seconds)));
    let input = canonical(
        &json!({"kind":"komizo.preview-request","version":1,"application":policy.application,"instance":job.request.instance,"operation_id":job.operation_id,"app_origin":format!("https://{}.{}",job.request.instance,preview.hostname_suffix),"secrets":preview.secrets,"deadline_unix":controller::now()?+deadline.saturating_duration_since(Instant::now()).as_secs() as i64}),
    )?;
    advance(store, operation, "jobs")?;
    run_task(
        store,
        &job.operation_id,
        "prepare",
        task,
        &input,
        &BTreeMap::from([
            ("PATH".into(), "/usr/local/bin:/usr/bin:/bin".into()),
            ("HOME".into(), "/root".into()),
            ("LANG".into(), "C.UTF-8".into()),
        ]),
        deadline,
        Some(end),
    )?;
    store::atomic(&marker, &expected, 0o600)
}

fn retained(
    store: &Store,
    installed: &mut Installed,
    document: &ReleaseDocument,
    engine: &Engine,
) -> Result<()> {
    for (name, network) in &document.release.workload.networks {
        if let Some(record) = installed.resources.networks.get(name) {
            let value = engine.owned_object("network", record)?;
            ensure!(
                value["driver"] == "bridge"
                    && value["internal"] == network.internal
                    && ["1", "true"]
                        .iter()
                        .any(|expected| value["options"]["isolate"] == *expected),
                "retained network topology changed; owner transfer is required"
            );
        } else {
            let record = create_object(
                store,
                installed,
                document,
                engine,
                "network",
                name,
                Some(network.internal),
            )?;
            installed.resources.networks.insert(name.clone(), record);
            store.save_installed(installed)?;
        }
    }
    for name in document.release.workload.volumes.keys() {
        if let Some(record) = installed.resources.volumes.get(name) {
            engine.owned_object("volume", record)?;
        } else {
            let record = create_object(store, installed, document, engine, "volume", name, None)?;
            installed.resources.volumes.insert(name.clone(), record);
            store.save_installed(installed)?;
        }
    }
    Ok(())
}

fn cleanup_service(
    before: Option<&serde_json::Value>,
    group: &super::cgroups::Group,
) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(5);
    let native = if let Some(before) = before {
        Engine { deadline }.kill_owned(before)
    } else {
        Ok(())
    };
    // Always attempt the exact kernel kill even if native cleanup failed.
    let kernel = super::cgroups::kill(group, deadline)
        .and_then(|()| super::cgroups::remove(group, deadline));
    native?;
    kernel
}

/// `cleanup_service` for a service that may publish a UDP port. The kernel kill
/// can take the container's monitor before the engine dropped the mapping, which
/// would then outlive the container. So the engine finishes first, while the
/// monitor lives, and once more after the kill if that was not possible.
fn cleanup_published(
    store: &Store,
    operation_id: &str,
    installed: &Installed,
    name: &str,
    id: Option<&str>,
    before: Option<&serde_json::Value>,
    group: &super::cgroups::Group,
) -> Result<()> {
    if !udp::publishes(installed, name) {
        return cleanup_service(before, group);
    }
    let bounded = |seconds| Engine {
        deadline: Instant::now() + Duration::from_secs(seconds),
    };
    // No ID means no container that could hold a mapping.
    let release = || id.map_or(Ok(()), |id| bounded(10).release_network(id));
    let native = before.map_or(Ok(()), |before| bounded(5).kill_owned(before));
    let mut mapping = if native.is_ok() {
        release()
    } else {
        Err(anyhow!("container was not proven to have ended"))
    };
    let kernel = cleanup_service(None, group);
    if mapping.is_err() && kernel.is_ok() {
        mapping = release();
    }
    udp::forget_stopped_flows(
        store,
        installed,
        name,
        operation_id,
        mapping,
        bounded(10).deadline,
    );
    native?;
    kernel
}

fn stop_owned_service(
    store: &Store,
    operation_id: &str,
    installed: &Installed,
    document: &ReleaseDocument,
    name: &str,
    record: &store::ContainerRecord,
    engine: &Engine,
) -> Result<()> {
    let group = super::cgroups::workload_group(
        &installed.application,
        &installed.instance,
        super::cgroups::WorkloadKind::Service,
        name,
        &record.ownership,
    )?;
    let mut published = None;
    if let Some(before) =
        engine.container_metadata(record, &installed.application, &installed.instance, name)?
    {
        published = Some(record.id.as_str());
        super::engine::service_mounts(&before, record, &document.release.workload.services[name])?;
        if before["State"]["Running"] == true || before["State"]["Paused"] == true {
            let stopped = (|| -> Result<()> {
                // A kernel kill also ends the monitor, so the engine can still
                // report an ended service as running. Its stop corrects this.
                let ended = match super::engine::workload_group(&before, &group) {
                    Ok(()) => false,
                    Err(error) if super::workload_guard::process_ended(&error) => true,
                    Err(error) => return Err(error),
                };
                let timeout = document.release.workload.services[name]
                    .stop_timeout_seconds
                    .to_string();
                let command = engine.run(&["stop", "--time", &timeout, "--", &record.id]);
                // With its monitor gone the engine reports an error for a stop
                // that did end the service; the state below decides.
                if !ended && !udp::publishes(installed, name) {
                    command?;
                }
                let after = engine
                    .container_metadata(record, &installed.application, &installed.instance, name)?
                    .ok_or_else(|| anyhow!("owned service disappeared during stop"))?;
                ensure!(
                    after["State"]["Running"] == false
                        && after["State"]["Paused"] == false
                        && after["State"]["Pid"] == 0,
                    "owned service remained live after stop"
                );
                Ok(())
            })();
            if let Err(error) = stopped {
                let cleanup = cleanup_published(
                    store,
                    operation_id,
                    installed,
                    name,
                    published,
                    Some(&before),
                    &group,
                );
                if cleanup.is_err() {
                    return Err(
                        error.context("owned service stop failed and termination remains unproven")
                    );
                }
                return Err(error);
            }
        } else {
            ensure!(
                before["State"]["Paused"] == false && before["State"]["Pid"] == 0,
                "non-running service retains unexplained execution state"
            );
        }
    }
    cleanup_published(
        store,
        operation_id,
        installed,
        name,
        published,
        None,
        &group,
    )
}

fn stop_services(
    store: &Store,
    installed: &mut Installed,
    engine: &Engine,
    system: &System,
    remove: bool,
    operation_id: &str,
) -> Result<()> {
    installed.desired_running = false;
    store.save_installed(installed)?;
    proxy::refresh(store, system.deadline)?;
    let document = store.release(&installed.release_digest)?;
    let mut ordered = order(&document)?;
    ordered.reverse();
    for name in ordered {
        if remove {
            remove_service(
                store,
                installed,
                &document,
                &name,
                engine,
                system,
                operation_id,
            )?;
            super::fault::point("service-removed")?;
            continue;
        }
        let Some(record) = installed.resources.containers.get(&name).cloned() else {
            continue;
        };
        verified_service_configuration(store, installed, &document, &name)?;
        stop_owned_service(
            store,
            operation_id,
            installed,
            &document,
            &name,
            &record,
            engine,
        )?;
    }
    if !remove {
        wanted(store, installed, false, system, operation_id)?;
    }
    Ok(())
}

/// Stop one recorded service and remove its container, unit and record.
fn remove_service(
    store: &Store,
    installed: &mut Installed,
    document: &ReleaseDocument,
    name: &str,
    engine: &Engine,
    system: &System,
    operation_id: &str,
) -> Result<()> {
    let Some(record) = installed.resources.containers.get(name).cloned() else {
        return Ok(());
    };
    verified_service_configuration(store, installed, document, name)?;
    let intent = ServiceIntent {
        kind: "komizo.service-removal".into(),
        version: 1,
        application: installed.application.clone(),
        instance: installed.instance.clone(),
        operation_id: operation_id.into(),
        release_digest: installed.release_digest.clone(),
        service: name.into(),
        record: record.clone(),
        unit_body: None,
    };
    store::atomic(
        &service_intent_path(store, operation_id, "removal", name)?,
        &serde_json::to_vec(&intent)?,
        0o600,
    )?;
    stop_owned_service(
        store,
        operation_id,
        installed,
        document,
        name,
        &record,
        engine,
    )?;
    if engine.exists("container", &record.name)? {
        engine.remove_container(&record.id)?;
    }
    system::remove_for_operation(
        store,
        &units::config_path(&record.name)?,
        &installed.application,
        &installed.instance,
        operation_id,
        system.deadline,
    )?;
    installed.resources.containers.remove(name);
    store.save_installed(installed)
}

fn wanted(
    store: &Store,
    installed: &mut Installed,
    value: bool,
    system: &System,
    operation_id: &str,
) -> Result<()> {
    let document = store.release(&installed.release_digest)?;
    let names = installed
        .resources
        .containers
        .keys()
        .cloned()
        .collect::<Vec<_>>();
    for name in names {
        let mut config = verified_service_configuration(store, installed, &document, &name)?;
        config.wanted = value;
        let bytes = config.bytes()?;
        let record = installed.resources.containers.get_mut(&name).unwrap();
        record.unit_sha256 = system::install_for_operation(
            store,
            &units::config_path(&record.name)?,
            &installed.application,
            &installed.instance,
            &bytes,
            operation_id,
            system.deadline,
        )?;
    }
    store.save_installed(installed)?;
    Ok(())
}

pub fn order(document: &ReleaseDocument) -> Result<Vec<String>> {
    fn visit(
        name: &str,
        all: &BTreeMap<&str, &Container>,
        seen: &mut BTreeSet<String>,
        active: &mut BTreeSet<String>,
        result: &mut Vec<String>,
    ) -> Result<()> {
        if seen.contains(name) {
            return Ok(());
        }
        ensure!(active.insert(name.to_owned()), "workload dependency cycle");
        for dependency in all
            .get(name)
            .ok_or_else(|| anyhow!("missing workload dependency"))?
            .needs
            .keys()
        {
            visit(dependency, all, seen, active, result)?;
        }
        active.remove(name);
        seen.insert(name.into());
        result.push(name.into());
        Ok(())
    }
    let all = document
        .release
        .workload
        .services
        .iter()
        .chain(document.release.workload.jobs.iter())
        .map(|(n, c)| (n.as_str(), c))
        .collect::<BTreeMap<_, _>>();
    let mut result = Vec::new();
    let mut seen = BTreeSet::new();
    let mut active = BTreeSet::new();
    for name in all.keys() {
        visit(name, &all, &mut seen, &mut active, &mut result)?;
    }
    Ok(result)
}

fn service_configuration(
    store: &Store,
    installed: &Installed,
    document: &ReleaseDocument,
    name: &str,
    ownership: &str,
    wanted: bool,
) -> Result<units::ServiceConfig> {
    let container = document
        .release
        .workload
        .services
        .get(name)
        .ok_or_else(|| anyhow!("service configuration selects an undeclared service"))?;
    let env = container
        .environment_files
        .iter()
        .map(|alias| {
            let snapshot = installed
                .secret_snapshots
                .get(alias)
                .ok_or_else(|| anyhow!("service environment snapshot missing"))?;
            let body = store::read_protected(Path::new(&snapshot.path), 128 << 10)?;
            ensure!(
                document_digest(&body) == snapshot.sha256,
                "service environment snapshot changed"
            );
            secrets::environment_file(&body)?;
            Ok((alias.clone(), snapshot.path.clone()))
        })
        .collect::<Result<BTreeMap<_, _>>>()?;
    let mounts = container
        .secrets
        .iter()
        .map(|secret| {
            let snapshot = installed
                .secret_snapshots
                .get(&secret.source)
                .ok_or_else(|| anyhow!("service secret snapshot is missing"))?;
            Ok((
                secret.source.clone(),
                secrets::mount_snapshot(&store.root, name, secret, snapshot)?,
            ))
        })
        .collect::<Result<BTreeMap<_, _>>>()?;
    units::service_config(
        document,
        name,
        &units::Bindings {
            application: &installed.application,
            instance: &installed.instance,
            release_digest: &document.digest,
            ownership,
            networks: &installed.resources.networks,
            volumes: &installed.resources.volumes,
            environment_files: &env,
            secrets: &mounts,
            ingress: None,
            udp: &installed.resources.udp,
        },
        wanted,
    )
}

fn verified_service_configuration(
    store: &Store,
    installed: &Installed,
    document: &ReleaseDocument,
    name: &str,
) -> Result<units::ServiceConfig> {
    let record = installed
        .resources
        .containers
        .get(name)
        .ok_or_else(|| anyhow!("protected service record missing"))?;
    let path = units::config_path(&record.name)?;
    system::verify_unit(
        store,
        &path,
        &installed.application,
        &installed.instance,
        &record.unit_sha256,
    )?;
    let bytes = store::read_protected(&path, 1 << 20)?;
    let actual = units::ServiceConfig::parse(&bytes)?;
    let expected = service_configuration(
        store,
        installed,
        document,
        name,
        &record.ownership,
        actual.wanted,
    )?;
    let declared = &document.release.workload.services[name];
    let Artifact::Image {
        reference,
        config_digest,
        ..
    } = &document.release.artifacts[&declared.artifact]
    else {
        return Err(anyhow!(
            "service configuration lacks immutable image authority"
        ));
    };
    let volumes = declared
        .volumes
        .iter()
        .map(|mount| {
            let binding = installed
                .resources
                .volumes
                .get(&mount.name)
                .ok_or_else(|| anyhow!("service volume authority missing"))?;
            Ok((mount.name.clone(), binding.name.clone()))
        })
        .collect::<Result<BTreeMap<_, _>>>()?;
    ensure!(
        actual.bytes()? == expected.bytes()?
            && record.name == expected.container_name
            && record.release_digest == document.digest
            && record.image == *reference
            && record.config_digest == *config_digest
            && record.volumes == volumes,
        "service configuration escaped its admitted release and bindings"
    );
    Ok(actual)
}

fn install_units(
    store: &Store,
    installed: &mut Installed,
    document: &ReleaseDocument,
    system: &System,
) -> Result<()> {
    let operation_id = installed.operation_id.clone();
    for name in document.release.workload.services.keys() {
        install_unit(
            store,
            installed,
            document,
            name,
            true,
            system,
            &operation_id,
            true,
        )?;
        super::fault::point("unit-installed")?;
    }
    Ok(())
}

/// Record one service of the installed release and write its unit, under the
/// operation that needs it. With `journalled`, a recovery of that operation
/// can complete the unit.
#[allow(clippy::too_many_arguments)]
fn install_unit(
    store: &Store,
    installed: &mut Installed,
    document: &ReleaseDocument,
    name: &str,
    wanted: bool,
    system: &System,
    operation_id: &str,
    journalled: bool,
) -> Result<()> {
    let container = document
        .release
        .workload
        .services
        .get(name)
        .ok_or_else(|| anyhow!("service is not declared"))?;
    let ownership = store::identity()?;
    let config = service_configuration(store, installed, document, name, &ownership, wanted)?;
    let body = String::from_utf8(config.bytes()?)?;
    let Artifact::Image {
        reference,
        config_digest,
        ..
    } = &document.release.artifacts[&container.artifact]
    else {
        return Err(anyhow!("service image missing"));
    };
    let record = store::ContainerRecord {
        name: config.container_name.clone(),
        id: String::new(),
        image: reference.clone(),
        config_digest: config_digest.clone(),
        release_digest: document.digest.clone(),
        ownership,
        unit_sha256: document_digest(body.as_bytes()),
        volumes: container
            .volumes
            .iter()
            .map(|mount| {
                (
                    mount.name.clone(),
                    installed.resources.volumes[&mount.name].name.clone(),
                )
            })
            .collect(),
    };
    if journalled {
        let intent = ServiceIntent {
            kind: "komizo.service-creation".into(),
            version: 1,
            application: installed.application.clone(),
            instance: installed.instance.clone(),
            operation_id: operation_id.into(),
            release_digest: document.digest.clone(),
            service: name.into(),
            record: record.clone(),
            unit_body: Some(body.clone()),
        };
        store::atomic(
            &service_intent_path(store, operation_id, "creation", name)?,
            &serde_json::to_vec(&intent)?,
            0o600,
        )?;
    }
    installed.resources.containers.insert(name.into(), record);
    store.save_installed(installed)?;
    system::install_for_operation(
        store,
        &units::config_path(&config.container_name)?,
        &installed.application,
        &installed.instance,
        body.as_bytes(),
        operation_id,
        system.deadline,
    )?;
    Ok(())
}

/// Write the units that an installed release lacks. A return that failed after
/// it wrote the record of the previous release leaves such an instance.
fn install_missing(
    store: &Store,
    installed: &mut Installed,
    document: &ReleaseDocument,
    wanted: bool,
    system: &System,
    operation_id: &str,
) -> Result<()> {
    for name in document.release.workload.services.keys() {
        if !installed.resources.containers.contains_key(name) {
            // Without a creation intent: a recovery would compare it with the
            // release of the operation, and that can be another one.
            install_unit(
                store,
                installed,
                document,
                name,
                wanted,
                system,
                operation_id,
                false,
            )?;
        }
    }
    Ok(())
}

fn service_group(
    installed: &Installed,
    name: &str,
    ownership: &str,
) -> Result<super::cgroups::Group> {
    super::cgroups::workload_group(
        &installed.application,
        &installed.instance,
        super::cgroups::WorkloadKind::Service,
        name,
        ownership,
    )
}

fn health_interval(health: &Health, started: &str, now: i64) -> Result<u32> {
    let started = chrono::DateTime::parse_from_rfc3339(started)?.timestamp();
    ensure!(started > 0, "service health start time missing");
    Ok(
        if now.saturating_sub(started) < i64::from(health.start_period_seconds) {
            health
                .start_interval_seconds
                .unwrap_or(health.interval_seconds)
        } else {
            health.interval_seconds
        },
    )
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ProbeRecord {
    kind: String,
    version: u32,
    container_id: String,
    started_at: String,
    checked_at: i64,
}

fn valid_probe_start(value: &str) -> bool {
    value.len() <= 64
        && chrono::DateTime::parse_from_rfc3339(value).is_ok_and(|at| at.timestamp() > 0)
}

pub(super) fn probe_due(
    previous: Option<&serde_json::Value>,
    id: &str,
    started_at: &str,
    now: i64,
    interval: u32,
) -> Result<bool> {
    ensure!(
        hex(id, 64) && valid_probe_start(started_at),
        "service probe generation is invalid"
    );
    let Some(previous) = previous else {
        return Ok(true);
    };
    let previous: ProbeRecord = serde_json::from_value(previous.clone())?;
    ensure!(
        previous.kind == "komizo.probe"
            && previous.version == 1
            && hex(&previous.container_id, 64)
            && valid_probe_start(&previous.started_at)
            && previous.checked_at > 0,
        "service probe metadata is invalid"
    );
    Ok(!(previous.container_id == id
        && previous.started_at == started_at
        && now >= previous.checked_at
        && now - previous.checked_at < i64::from(interval)))
}

fn service_probe(
    store: &Store,
    policy: &Policy,
    installed: &Installed,
    name: &str,
    value: &serde_json::Value,
    health: &Health,
    engine: &Engine,
) -> Result<()> {
    let record = installed
        .resources
        .containers
        .get(name)
        .ok_or_else(|| anyhow!("service probe has no protected record"))?;
    let (application, instance) = probe_lock_scope(installed, name)?;
    // A background probe never owns the application mutation lease. It drops
    // this separate probe lease when admission wins, so the lock order cannot
    // deadlock and readiness need not fail merely because a probe was running.
    let _guard = loop {
        if let Some(guard) = store.try_lock(&application, &instance)? {
            break guard;
        }
        ensure!(
            Instant::now() < engine.deadline,
            "service probe lease exceeded original readiness deadline"
        );
        std::thread::sleep(Duration::from_millis(10));
    };
    let now = controller::now()?;
    let interval = health_interval(
        health,
        value["State"]["StartedAt"]
            .as_str()
            .ok_or_else(|| anyhow!("service health start identity missing"))?,
        now,
    )?;
    let previous = probe_record(store, installed, name)?;
    let started_at = value["State"]["StartedAt"]
        .as_str()
        .ok_or_else(|| anyhow!("service probe start identity missing"))?;
    if !probe_due(previous.as_ref(), &record.id, started_at, now, interval)? {
        return Ok(());
    }
    let group = super::cgroups::service_probe_group(
        &installed.application,
        &installed.instance,
        name,
        &record.ownership,
    )?;
    super::cgroups::prepare(
        &group,
        instance_limits(policy, &installed.instance)?,
        &Default::default(),
        engine.deadline,
    )?;
    engine.health_in_group(&record.id, &group)?;
    commit_probe(store, installed, name, &record.id, started_at, now)
}

fn stopped_service(value: &serde_json::Value) -> Result<()> {
    ensure!(
        value["State"]["Running"] == false
            && value["State"]["Paused"] == false
            && value["State"]["Pid"] == 0
            && ["configured", "created", "exited", "stopped"]
                .contains(&value["State"]["Status"].as_str().unwrap_or("")),
        "service start refuses an unexplained native execution state"
    );
    Ok(())
}

fn unstarted_service(value: &serde_json::Value) -> Result<()> {
    stopped_service(value)?;
    ensure!(
        ["configured", "created"].contains(&value["State"]["Status"].as_str().unwrap_or("")),
        "new service already executed before durable CID registration"
    );
    Ok(())
}

#[derive(Clone, Copy, Debug)]
enum StartupStage {
    Configure,
    Prepare,
    Create,
    Register,
    Inspect,
    Guard,
    PrepareMonitor,
    Start,
    UdpTracking,
    Readiness,
    HealthProbe,
}
impl StartupStage {
    fn key(self) -> &'static str {
        match self {
            Self::Configure => "configure",
            Self::Prepare => "prepare",
            Self::Create => "create",
            Self::Register => "register",
            Self::Inspect => "inspect",
            Self::Guard => "guard",
            Self::PrepareMonitor => "prepare-monitor",
            Self::Start => "start",
            Self::UdpTracking => "udp-tracking",
            Self::Readiness => "readiness",
            Self::HealthProbe => "health-probe",
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum StartupCondition {
    Deadline,
    MissingContainer,
    NotRunning,
    Unhealthy,
}
impl StartupCondition {
    fn category(self) -> &'static str {
        match self {
            Self::Deadline => "deadline-exceeded",
            Self::MissingContainer => "container-missing",
            Self::NotRunning => "container-not-running",
            Self::Unhealthy => "unhealthy",
        }
    }
}
impl std::fmt::Display for StartupCondition {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.category())
    }
}
impl std::error::Error for StartupCondition {}

/// Safe context for the protected operation journal. Never retain the source
/// error, which may contain native output, credentials or sensitive paths.
#[derive(Debug)]
pub(super) struct StartupFailure {
    service: String,
    stage: StartupStage,
    category: &'static str,
    cleanup_unproven: bool,
}
impl StartupFailure {
    fn new(
        service: &str,
        stage: StartupStage,
        error: &anyhow::Error,
        cleanup_unproven: bool,
    ) -> Self {
        let category = error
            .downcast_ref::<StartupCondition>()
            .map(|condition| condition.category())
            .or_else(|| super::engine::failure_category(error))
            .or_else(|| {
                use std::io::ErrorKind;
                match error.downcast_ref::<std::io::Error>()?.kind() {
                    ErrorKind::NotFound => Some("missing-file"),
                    ErrorKind::PermissionDenied => Some("permission-denied"),
                    ErrorKind::TimedOut => Some("deadline-exceeded"),
                    _ => None,
                }
            })
            .unwrap_or("check-failed");
        Self {
            service: if name(service) { service } else { "<invalid>" }.into(),
            stage,
            category,
            cleanup_unproven,
        }
    }
}
impl std::fmt::Display for StartupFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "service={} stage={} category={}",
            self.service,
            self.stage.key(),
            self.category
        )?;
        if self.cleanup_unproven {
            formatter.write_str(" cleanup=unproven")?;
        }
        Ok(())
    }
}
impl std::error::Error for StartupFailure {}
impl StartupFailure {
    pub(super) fn reason(&self) -> super::failure::Reason {
        super::failure::Reason::Startup {
            service: super::failure::Name::new(&self.service),
            stage: self.stage.key(),
            category: self.category,
        }
    }
}

fn start_service(
    store: &Store,
    policy: &Policy,
    installed: &mut Installed,
    document: &ReleaseDocument,
    name: &str,
    engine: &Engine,
    system: &System,
) -> Result<()> {
    let mut stage = StartupStage::Configure;
    let mut cleanup_unproven = false;
    let result = (|| -> Result<()> {
        let config = verified_service_configuration(store, installed, document, name)?;
        ensure!(
            config.wanted && installed.desired_running,
            "service start is not desired by its protected state"
        );
        let limits = if installed.instance == "production" {
            &policy.limits
        } else {
            &policy
                .previews
                .as_ref()
                .ok_or_else(|| anyhow!("preview allocation missing"))?
                .limits
        };
        stage = StartupStage::Prepare;
        let group = service_group(installed, name, &config.ownership)?;
        system.prepare_group(&group, limits, &Default::default())?;
        let mut record = installed.resources.containers[name].clone();
        if record.id.is_empty() {
            stage = StartupStage::Create;
            ensure!(
                !engine.exists("container", &record.name)?,
                "unrecorded service requires explicit metadata reconciliation"
            );
            ensure!(
                system.group_empty(&group)?,
                "missing service retains live owned processes"
            );
            let mut arguments = vec![
                "create".to_owned(),
                "--name".into(),
                config.container_name.clone(),
            ];
            arguments.extend(config.options.clone());
            arguments.push(config.image_id.clone());
            arguments.extend(config.command.clone());
            let raw = engine.run(&arguments.iter().map(String::as_str).collect::<Vec<_>>())?;
            let created = std::str::from_utf8(&raw)?.trim();
            ensure!(
                hex(created, 64),
                "native service create did not return its exact container identity"
            );
            engine.persist()?;
            record.id = created.into();
            stage = StartupStage::Register;
            let before = engine
                .container_metadata(&record, &installed.application, &installed.instance, name)?
                .ok_or(StartupCondition::MissingContainer)?;
            unstarted_service(&before)?;
            super::engine::service_mounts(
                &before,
                &record,
                &document.release.workload.services[name],
            )?;
            installed
                .resources
                .containers
                .insert(name.to_owned(), record.clone());
            store.save_installed(installed)?;
        }
        // A missing recorded CID is not authority to replace it or adopt its name.
        stage = StartupStage::Inspect;
        let before = engine
            .container_metadata(&record, &installed.application, &installed.instance, name)?
            .ok_or(StartupCondition::MissingContainer)?;
        super::engine::service_mounts(&before, &record, &document.release.workload.services[name])?;
        let mut start_attempted = before["State"]["Running"] == true;
        let effect = (|| -> Result<()> {
            if before["State"]["Running"] != true {
                stopped_service(&before)?;
                // Preserve the former pre-start authority, retained data, exact
                // image/snapshot and completed/healthy dependency fences.
                stage = StartupStage::Guard;
                observation::guard(&installed.application, &installed.instance, name)?;
                stage = StartupStage::PrepareMonitor;
                let monitor = super::cgroups::workload_monitor_group(
                    &installed.application,
                    &installed.instance,
                    super::cgroups::WorkloadKind::Service,
                    name,
                    &record.ownership,
                )?;
                system.prepare_group(&monitor, limits, &Default::default())?;
                start_attempted = true;
                stage = StartupStage::Start;
                engine.start_in_group(&record.id, &monitor)?;
            }
            // Also when it already runs: whoever started it may have been
            // interrupted before clearing the connections.
            stage = StartupStage::UdpTracking;
            udp::forget_flows(installed, name, engine.deadline)?;
            loop {
                stage = StartupStage::Readiness;
                ensure!(Instant::now() < engine.deadline, StartupCondition::Deadline);
                let value = engine
                    .owned_container(&record, &installed.application, &installed.instance, name)?
                    .ok_or(StartupCondition::MissingContainer)?;
                super::engine::service_mounts(
                    &value,
                    &record,
                    &document.release.workload.services[name],
                )?;
                system.verify_group(&group, limits, &Default::default())?;
                super::engine::workload_limits(
                    &value,
                    &group,
                    &document.release.workload.services[name].limits,
                )?;
                ensure!(
                    value["State"]["Running"] == true && value["State"]["Paused"] == false,
                    StartupCondition::NotRunning
                );
                let Some(health) = &config.health else {
                    break;
                };
                if value["State"]["Health"]["Status"] == "healthy" {
                    break;
                }
                ensure!(
                    value["State"]["Health"]["Status"] != "unhealthy",
                    StartupCondition::Unhealthy
                );
                stage = StartupStage::HealthProbe;
                service_probe(store, policy, installed, name, &value, health, engine)?;
                std::thread::sleep(Duration::from_millis(100));
            }
            Ok(())
        })();
        if effect.is_err() {
            let started = start_attempted.then_some(&before);
            cleanup_unproven = cleanup_published(
                store,
                &installed.operation_id,
                installed,
                name,
                started.map(|_| record.id.as_str()),
                started,
                &group,
            )
            .is_err();
        }
        effect
    })();
    result.map_err(|error| StartupFailure::new(name, stage, &error, cleanup_unproven).into())
}

fn restart_due(
    previous: Option<&serde_json::Value>,
    record: &store::ContainerRecord,
    now: i64,
) -> Result<bool> {
    let Some(previous) = previous else {
        return Ok(true);
    };
    ensure!(
        previous["kind"] == "komizo.service-backoff"
            && previous["version"] == 1
            && previous["container_id"]
                .as_str()
                .is_some_and(|id| hex(id, 64))
            && previous["unit_sha256"].as_str().is_some_and(digest)
            && previous["attempted_at"]
                .as_i64()
                .is_some_and(|time| time > 0),
        "service restart backoff is invalid"
    );
    Ok(previous["container_id"] != record.id
        || previous["unit_sha256"] != record.unit_sha256
        || previous["attempted_at"]
            .as_i64()
            .is_some_and(|attempt| now >= attempt && now - attempt >= 3))
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ServiceEpoch {
    kind: String,
    version: u32,
    application: String,
    instance: String,
    token: String,
}
fn service_epoch_path(store: &Store, installed: &Installed) -> Result<PathBuf> {
    Ok(store.root.join("service-epochs").join(format!(
        "{}.json",
        Store::instance_key(&installed.application, &installed.instance)?
    )))
}
fn service_epoch(store: &Store, installed: &Installed) -> Result<Option<String>> {
    let path = service_epoch_path(store, installed)?;
    if !path.try_exists()? {
        return Ok(None);
    }
    let epoch: ServiceEpoch = serde_json::from_value(crate::strict::value(
        &store::read_protected(&path, 4096)?,
        4096,
    )?)?;
    ensure!(
        epoch.kind == "komizo.service-epoch"
            && epoch.version == 1
            && epoch.application == installed.application
            && epoch.instance == installed.instance
            && hex(&epoch.token, 32),
        "service runtime epoch escaped its instance"
    );
    Ok(Some(epoch.token))
}
fn advance_service_epoch(store: &Store, installed: &Installed) -> Result<()> {
    let epoch = ServiceEpoch {
        kind: "komizo.service-epoch".into(),
        version: 1,
        application: installed.application.clone(),
        instance: installed.instance.clone(),
        token: store::identity()?,
    };
    store::atomic(
        &service_epoch_path(store, installed)?,
        &canonical(&serde_json::to_value(epoch)?)?,
        0o600,
    )
}

#[derive(Clone)]
struct ServiceSnapshot {
    installed: Installed,
    document: ReleaseDocument,
    policy: Policy,
    /// The limits that the resource groups of the instance have.
    limits: Limits,
    config: units::ServiceConfig,
    record: store::ContainerRecord,
    binding: String,
}

fn instance_limits<'a>(policy: &'a Policy, instance: &str) -> Result<&'a Limits> {
    if instance == "production" {
        Ok(&policy.limits)
    } else {
        Ok(&policy
            .previews
            .as_ref()
            .ok_or_else(|| anyhow!("preview allocation missing"))?
            .limits)
    }
}

// Caller holds the short, priority-aware maintenance lease. This reads and
// freezes the entire authority closure; it never invokes a native CLI.
fn service_snapshot(
    store: &Store,
    scope: &service_maintenance::Scope,
    prepare: bool,
) -> Result<Option<ServiceSnapshot>> {
    Ok(snapshot_or_reason(store, scope, prepare)?.ok())
}

// The same closure, but a missing authority names which fact was missing and
// every failing read names its step, so a silent early return can be found.
fn snapshot_or_reason(
    store: &Store,
    scope: &service_maintenance::Scope,
    prepare: bool,
) -> Result<std::result::Result<ServiceSnapshot, &'static str>> {
    let Some(installed) = store
        .installed(&scope.application, &scope.instance)
        .context("snapshot: read installed instance")?
    else {
        return Ok(Err("no-instance"));
    };
    let operation = store
        .operation(&installed.operation_id)
        .context("snapshot: read operation")?;
    if !maintenance_eligible(
        &installed,
        &operation,
        super::unfinished::block(
            store,
            &super::ledger::unresolved(store, &scope.application, &scope.instance)
                .context("snapshot: read unresolved operations")?,
            &installed,
        ),
        controller::now()?,
    ) {
        return Ok(Err("not-eligible"));
    }
    let document = store
        .release(&installed.release_digest)
        .context("snapshot: read release")?;
    let Some(record) = installed.resources.containers.get(&scope.service).cloned() else {
        return Ok(Err("no-service-record"));
    };
    ensure!(
        hex(&record.id, 64),
        "automatic restart cannot adopt an unrecorded native identity"
    );
    let (policy, policy_digest) =
        present_policy::read(Path::new(observation::POLICIES), &scope.application)?;
    let (admission, admitted) =
        present_policy::admission(store, &installed).context("snapshot: read admission")?;
    present_policy::require(&policy, &policy_digest, &admitted, &document, &installed)?;
    // The policy can have other limits now. They arrive with a deployment.
    let allocation = system::recorded_allocation(&scope.application, &scope.instance)
        .context("snapshot: read instance allocation")?;
    let config = verified_service_configuration(store, &installed, &document, &scope.service)
        .context("snapshot: verify service configuration")?;
    ensure!(config.wanted, "desired service configuration is disabled");
    let data =
        if installed.instance == "production" && !document.release.workload.volumes.is_empty() {
            Some(document_digest(&store::read_protected(
                &store.root.join("data-admissions").join(format!(
                    "{}.json",
                    Store::instance_key(&scope.application, &scope.instance)?
                )),
                1 << 20,
            )?))
        } else {
            None
        };
    let mut completed = BTreeMap::new();
    for (dependency, condition) in &document.release.workload.services[&scope.service].needs {
        if *condition == Condition::Completed {
            let identity = jobs::identity(&document, dependency, &installed)
                .context("snapshot: job identity")?;
            let receipt = jobs::read(store, &scope.application, &scope.instance, &identity)
                .context("snapshot: job receipt")?;
            completed.insert(
                dependency.clone(),
                document_digest(&canonical(&serde_json::to_value(receipt)?)?),
            );
        }
    }
    let binding = document_digest(&canonical(
        &json!({"installed":installed,"operation":operation,
        "policy_digest":policy_digest,"admission":document_digest(&admission),
        "allocation":allocation.sha256,"configuration":document_digest(&config.bytes()?),"data_admission":data,"completed":completed,
        "runtime_epoch":service_epoch(store,&installed).context("snapshot: read service epoch")?}),
    )?);
    if prepare {
        let system = System {
            deadline: Instant::now() + Duration::from_secs(5),
        };
        system::restore_instance_allocation(
            store,
            &system,
            &scope.application,
            &scope.instance,
            &allocation,
        )
        .context("snapshot: restore instance allocation")?;
        let group = service_group(&installed, &scope.service, &record.ownership)?;
        system
            .prepare_group(&group, &allocation.limits, &Default::default())
            .context("snapshot: prepare service group")?;
        let probe = super::cgroups::service_probe_group(
            &scope.application,
            &scope.instance,
            &scope.service,
            &record.ownership,
        )?;
        system
            .prepare_group(&probe, &allocation.limits, &Default::default())
            .context("snapshot: prepare probe group")?;
    }
    Ok(Ok(ServiceSnapshot {
        installed,
        document,
        policy,
        limits: allocation.limits,
        config,
        record,
        binding,
    }))
}

fn same_service_generation(observed: &serde_json::Value, current: &serde_json::Value) -> bool {
    observed["Id"] == current["Id"]
        && observed["State"]["StartedAt"].as_str().is_some()
        && observed["State"]["StartedAt"] == current["State"]["StartedAt"]
        && (current["State"]["Running"] != true
            || (observed["State"]["Running"] == true
                && observed["State"]["Pid"] == current["State"]["Pid"]))
}

fn probe_lock_scope(installed: &Installed, service: &str) -> Result<(String, String)> {
    let namespace = units::namespace(&installed.application, &installed.instance)?;
    let key = document_digest(service.as_bytes());
    Ok((
        format!("probe-{}", &namespace[4..]),
        format!("service-{}", &key[7..27]),
    ))
}

fn probe_path(store: &Store, installed: &Installed, service: &str) -> Result<PathBuf> {
    Ok(store
        .root
        .join("probes")
        .join(units::namespace(
            &installed.application,
            &installed.instance,
        )?)
        .join(format!("{service}.json")))
}

fn probe_record(
    store: &Store,
    installed: &Installed,
    service: &str,
) -> Result<Option<serde_json::Value>> {
    let path = probe_path(store, installed, service)?;
    if path.try_exists()? {
        Ok(Some(crate::strict::value(
            &store::read_protected(&path, 4096)?,
            4096,
        )?))
    } else {
        Ok(None)
    }
}

fn commit_probe(
    store: &Store,
    installed: &Installed,
    service: &str,
    id: &str,
    started_at: &str,
    checked_at: i64,
) -> Result<()> {
    store::atomic(
        &probe_path(store, installed, service)?,
        &canonical(&json!({"kind":"komizo.probe",
        "version":1,"container_id":id,"started_at":started_at,"checked_at":checked_at}))?,
        0o600,
    )
}

fn backoff_path(store: &Store, installed: &Installed, service: &str) -> Result<PathBuf> {
    Ok(store
        .root
        .join("service-backoff")
        .join(units::namespace(
            &installed.application,
            &installed.instance,
        )?)
        .join(format!("{service}.json")))
}

fn service_backoff(store: &Store, snapshot: &ServiceSnapshot, service: &str) -> Result<bool> {
    let path = backoff_path(store, &snapshot.installed, service)?;
    let previous = if path.try_exists()? {
        Some(crate::strict::value(
            &store::read_protected(&path, 4096)?,
            4096,
        )?)
    } else {
        None
    };
    restart_due(previous.as_ref(), &snapshot.record, controller::now()?)
}

fn commit_backoff(store: &Store, snapshot: &ServiceSnapshot, service: &str) -> Result<()> {
    store::atomic(
        &backoff_path(store, &snapshot.installed, service)?,
        &canonical(&json!({
        "kind":"komizo.service-backoff","version":1,"container_id":snapshot.record.id,
        "unit_sha256":snapshot.record.unit_sha256,"attempted_at":controller::now()?}))?,
        0o600,
    )
}

fn health_observation(status: &str, unavailable: bool) -> Result<Option<bool>> {
    ensure!(
        ["healthy", "starting", "unhealthy"].contains(&status),
        "service health state missing"
    );
    // An actual unhealthy result remains actionable even if this particular
    // command was unavailable. Never promote a stale healthy result to success.
    Ok(if status == "unhealthy" {
        Some(false)
    } else if unavailable {
        None
    } else {
        Some(true)
    })
}

// Only a fully verified healthy read can end without entering the effect
// boundary again. A probe attempt (including unavailable125), record write,
// unhealthy result or verification error still needs fresh effect authority.
fn maintenance_commit_required(
    observed: &Result<Option<bool>>,
    probe_attempted: bool,
    checked_at: Option<i64>,
) -> bool {
    probe_attempted || checked_at.is_some() || !matches!(observed, Ok(Some(true)))
}

/// What one maintenance pass did, so that no early return is silent.
#[derive(Default)]
struct Trace {
    /// The step in progress; names the failing step of an `Err`.
    stage: &'static str,
    skipped: Option<String>,
    no_reading: Option<String>,
    running: Option<bool>,
    ineligible: bool,
    steady: bool,
    /// How long until the next health probe is due.
    quiet: Option<Duration>,
    restarted: bool,
    healthy: bool,
    force_stuck: Option<&'static str>,
    fingerprint: Option<String>,
}

/// Only a failure to read is benign, and only while reading. A command that
/// times out during a stop or start has changed or may have changed state.
fn reading_stage(stage: &str) -> bool {
    matches!(stage, "inspect-container" | "observe-health")
}

/// Turn a pass result into the recorded outcome, stage and error text.
fn classify(
    result: &Result<()>,
    stage: &str,
    skipped: Option<&str>,
    no_reading: Option<&str>,
) -> (String, Option<String>, Option<String>) {
    match result {
        Ok(()) => (
            skipped.map_or_else(|| "ok".to_owned(), |reason| format!("skipped:{reason}")),
            None,
            no_reading.map(str::to_owned),
        ),
        Err(error) if super::engine::no_reading(error) && reading_stage(stage) => (
            "skipped:engine-unavailable".to_owned(),
            None,
            Some(format!("{error:#}")),
        ),
        Err(error) => (
            "error".to_owned(),
            Some(stage.to_owned()),
            Some(format!("{error:#}")),
        ),
    }
}

impl Trace {
    fn skip(&mut self, reason: &str) -> Result<()> {
        self.skipped = Some(reason.to_owned());
        Ok(())
    }
    fn absent(&mut self, reason: &'static str) -> Result<()> {
        self.ineligible = matches!(reason, "no-instance" | "not-eligible");
        self.skip(reason)
    }
    fn absent_at(&mut self, reason: &'static str, site: &str) -> Result<()> {
        self.ineligible = matches!(reason, "no-instance" | "not-eligible");
        self.skip(&format!("{reason}-{site}"))
    }
    /// The record of this pass; a started container counts even when a later
    /// step failed.
    fn pass(&self, result: &Result<()>) -> maintenance_state::Pass {
        let stage = match result {
            Err(error) if error.downcast_ref::<present_policy::Refused>().is_some() => "policy",
            _ => self.stage,
        };
        let (outcome, stage, error) = classify(
            result,
            stage,
            self.skipped.as_deref(),
            self.no_reading.as_deref(),
        );
        maintenance_state::Pass {
            outcome,
            stage,
            error,
            running: self.running,
            eligible: !self.ineligible,
            epoch: self.fingerprint.clone(),
            restarted: self.restarted,
            healthy: self.healthy,
            force_stuck: self.force_stuck,
        }
    }
    fn conclude(&self, scope: &service_maintenance::Scope, result: &Result<()>) {
        if self.steady && result.is_ok() && self.skipped.is_none() {
            if let Some(fingerprint) = &self.fingerprint {
                service_maintenance::steady_mark(scope, fingerprint.clone(), self.quiet);
            }
        } else {
            service_maintenance::steady_clear(scope);
        }
        maintenance_state::record(
            &scope.root,
            &scope.application,
            &scope.instance,
            &scope.service,
            &self.pass(result),
            |raw| redacted_diagnostic(scope, raw),
        );
    }
}

fn redacted_diagnostic(scope: &service_maintenance::Scope, raw: &str) -> String {
    Store::new(scope.root.clone())
        .and_then(|store| {
            let installed = store
                .installed(&scope.application, &scope.instance)?
                .ok_or_else(|| anyhow!("instance missing"))?;
            let document = store.release(&installed.release_digest)?;
            observation::redact(&installed, &document, raw)
        })
        .unwrap_or_else(|_| "protected diagnostic unavailable".into())
}

/// Cheap identity of what a healthy observation covered; any change to the
/// instance, its release or the service's container record forces a new look.
fn service_fingerprint(installed: &Installed, service: &str) -> String {
    format!(
        "{}|{}|{}|{}",
        installed.operation_id,
        installed.release_digest,
        installed.desired_running,
        installed
            .resources
            .containers
            .get(service)
            .map_or("", |record| record.id.as_str())
    )
}

/// Whether a probe runs this pass: an unhealthy sighting old enough to
/// confirm needs fresh evidence now, not after a whole health interval.
fn probe_wanted(unhealthy_due: bool, interval_due: impl FnOnce() -> Result<bool>) -> Result<bool> {
    if unhealthy_due {
        return Ok(true);
    }
    interval_due()
}

/// What one health observation concluded for the pass.
struct Decision {
    observed: Result<Option<bool>>,
    skipped: Option<&'static str>,
    no_reading: Option<String>,
    healthy: bool,
    steady: bool,
    force_stuck: Option<&'static str>,
}

/// Turn the observation closure's result into the pass's action. A native
/// command that failed or hit its own deadline is no reading: neither an
/// unhealthy verdict nor a kill. Only the judge decides when readings have
/// failed for long enough to act, and then only gracefully.
fn decide(
    result: Result<Option<bool>>,
    unhealthy_running: bool,
    probe_attempted: bool,
    steady: bool,
    judge: impl FnOnce(service_maintenance::Observed) -> service_maintenance::Verdict,
) -> Decision {
    use service_maintenance::{Observed, Verdict};
    let mut no_reading = None;
    let (kind, failure) = match result {
        Ok(Some(true)) => (Observed::Healthy, None),
        Ok(Some(false)) if unhealthy_running => (
            Observed::Unhealthy {
                probed: probe_attempted,
            },
            None,
        ),
        Ok(Some(false)) => (Observed::NotRunning, None),
        Ok(None) => (Observed::Unreadable, None),
        Err(error) if super::engine::no_reading(&error) => {
            no_reading = Some(format!("{error:#}"));
            (Observed::NoReading, Some(error))
        }
        Err(error) => (Observed::Failed, Some(error)),
    };
    let verdict = judge(kind);
    let healthy = kind == Observed::Healthy;
    let mut decision = Decision {
        observed: Ok(None),
        skipped: None,
        no_reading,
        healthy,
        steady: steady && healthy && verdict == Verdict::Keep,
        force_stuck: None,
    };
    decision.observed = match verdict {
        Verdict::Keep => Ok(healthy.then_some(true)),
        Verdict::Wait(reason) => {
            decision.skipped = Some(reason);
            Ok(None)
        }
        Verdict::Suppressed { long } => {
            decision.skipped = Some("probe-unavailable-suppressed");
            // Visibility only: nothing is done about a long suppression.
            decision.force_stuck = long.then_some("probe-unavailable-suppressed");
            Ok(None)
        }
        Verdict::Restart => Ok(Some(false)),
        Verdict::GiveUp => {
            decision.force_stuck = Some("probe-unavailable");
            Ok(Some(false))
        }
        Verdict::Kill => Err(failure.unwrap_or_else(|| anyhow!("service observation failed"))),
    };
    decision
}

// Each queued scope owns its dedupe slot until every observation/commit ends.
// Probe and authority CLIs run outside the application mutation lease.
fn maintain_service(scope: &service_maintenance::Scope) -> Result<()> {
    let mut trace = Trace::default();
    let result = maintain_service_traced(scope, &mut trace);
    trace.conclude(scope, &result);
    result
}

fn maintain_service_traced(scope: &service_maintenance::Scope, trace: &mut Trace) -> Result<()> {
    trace.stage = "open-store";
    let store = Store::new(scope.root.clone())?;
    let frozen = {
        trace.stage = "instance-lease";
        let Some(_lease) = controller::service_lease(&store, &scope.application, &scope.instance)?
        else {
            return trace.skip("instance-lease-busy");
        };
        trace.stage = "snapshot";
        match snapshot_or_reason(&store, scope, true)? {
            Ok(snapshot) => snapshot,
            Err(reason) => return trace.absent(reason),
        }
    };
    trace.fingerprint = Some(service_fingerprint(&frozen.installed, &scope.service));
    trace.stage = "probe-lock";
    let (probe_application, probe_instance) = probe_lock_scope(&frozen.installed, &scope.service)?;
    let Some(probe_lock) = store.try_lock(&probe_application, &probe_instance)? else {
        return trace.skip("probe-lock-busy");
    };
    // If admission acquired the instance while we were taking the probe lock,
    // discard immediately instead of starting a long stale health command.
    {
        trace.stage = "recheck-after-probe-lock";
        let Some(_lease) = controller::service_lease(&store, &scope.application, &scope.instance)?
        else {
            return trace.skip("instance-lease-busy-after-probe-lock");
        };
        let current = match snapshot_or_reason(&store, scope, false)? {
            Ok(current) => current,
            Err(reason) => return trace.absent_at(reason, "after-probe-lock"),
        };
        if current.binding != frozen.binding {
            return trace.skip("binding-changed-after-probe-lock");
        }
    }
    let deadline =
        Instant::now() + Duration::from_secs(u64::from(frozen.policy.operation_timeout_seconds));
    let engine = Engine {
        deadline: deadline.min(Instant::now() + Duration::from_secs(20)),
    };
    let group = service_group(&frozen.installed, &scope.service, &frozen.record.ownership)?;
    trace.stage = "inspect-container";
    // The kernel can prove that a healthy container still runs as inspected.
    // Without this proof, and for each other state, Podman answers.
    let service = (
        scope.application.as_str(),
        scope.instance.as_str(),
        scope.service.as_str(),
    );
    let limits = &frozen.document.release.workload.services[&scope.service].limits;
    let recall = || inspections::recall(&frozen.record, service, limits);
    let mut inspected = Instant::now();
    let kept = recall();
    let mut unchanged = kept.is_some();
    let before = match kept {
        Some(value) => Some((*value).clone()),
        None => engine.container_metadata(
            &frozen.record,
            &scope.application,
            &scope.instance,
            &scope.service,
        )?,
    };
    let Some(before) = before else {
        // The service is not running, and nothing here can start it.
        trace.running = Some(false);
        return Err(anyhow!(
            "desired native CID missing; explicit owner reconciliation required"
        ));
    };
    trace.stage = "verify-mounts";
    super::engine::service_mounts(
        &before,
        &frozen.record,
        &frozen.document.release.workload.services[&scope.service],
    )?;
    trace.running = Some(before["State"]["Running"] == true);
    trace.stage = "observe-health";
    // When the answer is unknown, assume the host is busy.
    let host_busy = || store.host_busy().unwrap_or(true);
    let generation = format!(
        "{}/{}",
        frozen.record.id,
        before["State"]["StartedAt"].as_str().unwrap_or("")
    );
    let mut checked_at = None;
    let mut probe_attempted = false;
    let mut unhealthy_running = false;
    let mut steady = false;
    let mut quiet = None;
    // The newest full inspection of this pass, if it says healthy.
    let mut healthy = None;
    let observed = (|| -> Result<Option<bool>> {
        super::engine::workload_limits(
            &before,
            &group,
            &frozen.document.release.workload.services[&scope.service].limits,
        )?;
        if before["State"]["Running"] != true {
            stopped_service(&before)?;
            return Ok(Some(false));
        }
        super::cgroups::verify(&group, &frozen.limits, &Default::default())?;
        if let Some(health) = &frozen.config.health {
            let mut unavailable = false;
            let now = controller::now()?;
            let interval = health_interval(
                health,
                before["State"]["StartedAt"]
                    .as_str()
                    .ok_or_else(|| anyhow!("service health lacks start identity"))?,
                now,
            )?;
            let previous = probe_record(&store, &frozen.installed, &scope.service)?;
            let started_at = before["State"]["StartedAt"]
                .as_str()
                .ok_or_else(|| anyhow!("service probe generation missing"))?;
            // An unhealthy sighting old enough to confirm needs fresh evidence
            // now, not after a whole health interval.
            if probe_wanted(
                service_maintenance::unhealthy_due(scope, &generation, &host_busy),
                || {
                    probe_due(
                        previous.as_ref(),
                        &frozen.record.id,
                        started_at,
                        now,
                        interval,
                    )
                },
            )? {
                probe_attempted = true;
                let probe = super::cgroups::service_probe_group(
                    &scope.application,
                    &scope.instance,
                    &scope.service,
                    &frozen.record.ownership,
                )?;
                let command = Engine {
                    deadline: deadline.min(
                        Instant::now()
                            + Duration::from_secs(u64::from(health.timeout_seconds) + 15),
                    ),
                };
                match command.health_probe_in_group(&frozen.record.id, &probe)? {
                    super::engine::HealthProbe::Passed => {
                        checked_at = Some(now);
                        // Podman reports a passed probe as healthy. The kernel
                        // proves that it was this same container.
                        unchanged = unchanged && recall().is_some();
                        if unchanged {
                            return Ok(Some(true));
                        }
                    }
                    super::engine::HealthProbe::Failed => checked_at = Some(now),
                    super::engine::HealthProbe::Unavailable125 => unavailable = true,
                }
                unchanged = false;
                inspections::drop_service(service);
                inspected = Instant::now();
            }
            if !probe_attempted {
                // workload_limits above already verified the live payload,
                // monitor, AppArmor, exact cgroups and kernel hard limits.
                let status = before["State"]["Health"]["Status"].as_str().unwrap_or("");
                steady = status == "healthy";
                quiet = previous
                    .as_ref()
                    .and_then(|record| record["checked_at"].as_i64())
                    .and_then(|at| u64::try_from(at + i64::from(interval) - now).ok())
                    .map(Duration::from_secs);
                if steady && !unchanged {
                    healthy = Some(before.clone());
                }
                let reading = health_observation(status, false)?;
                unhealthy_running = reading == Some(false);
                return Ok(reading);
            }
            let after = Engine {
                deadline: deadline.min(Instant::now() + Duration::from_secs(20)),
            }
            .owned_container(
                &frozen.record,
                &scope.application,
                &scope.instance,
                &scope.service,
            )?
            .ok_or_else(|| anyhow!("service disappeared during health observation"))?;
            if after["State"]["Running"] != true {
                stopped_service(&after)?;
                return Ok(Some(false));
            }
            if unavailable {
                // Resource pressure can prevent a probe from starting. Only a
                // fresh proof of this same live generation permits retaining
                // it without an observation; failed confinement still cleans up.
                ensure!(
                    same_service_generation(&before, &after),
                    "service generation changed during unavailable health probe"
                );
                super::engine::service_mounts(
                    &after,
                    &frozen.record,
                    &frozen.document.release.workload.services[&scope.service],
                )?;
                super::engine::workload_limits(
                    &after,
                    &group,
                    &frozen.document.release.workload.services[&scope.service].limits,
                )?;
                super::cgroups::verify(&group, &frozen.limits, &Default::default())?;
            }
            let status = after["State"]["Health"]["Status"].as_str().unwrap_or("");
            let reading = health_observation(status, unavailable)?;
            unhealthy_running = reading == Some(false);
            if status == "healthy" && !unavailable {
                healthy = Some(after);
            }
            Ok(reading)
        } else {
            steady = true;
            if !unchanged {
                healthy = Some(before.clone());
            }
            Ok(Some(true))
        }
    })();
    let decision = decide(
        observed,
        unhealthy_running,
        probe_attempted,
        steady,
        |kind| {
            service_maintenance::judge(
                scope,
                kind,
                &generation,
                frozen
                    .config
                    .health
                    .as_ref()
                    .map_or(0, |h| h.timeout_seconds),
                &host_busy,
            )
        },
    );
    trace.no_reading = decision.no_reading;
    trace.skipped = decision.skipped.map(str::to_owned).or(trace.skipped.take());
    trace.steady = decision.steady;
    trace.quiet = quiet;
    trace.healthy = decision.healthy;
    trace.force_stuck = decision.force_stuck;
    let observed = decision.observed;
    if let (Ok(Some(true)), Some(value)) = (&observed, healthy) {
        inspections::remember(&frozen.record, service, limits, value, inspected);
    }
    if matches!(observed, Ok(None)) && !probe_attempted && checked_at.is_none() {
        return Ok(());
    }
    if !maintenance_commit_required(&observed, probe_attempted, checked_at) {
        return Ok(());
    }
    let restart = matches!(observed, Ok(Some(false)));
    if restart || observed.is_err() {
        service_maintenance::end_turn();
    }
    let stopped = {
        trace.stage = "commit-lease";
        let Some(_lease) = controller::service_lease(&store, &scope.application, &scope.instance)?
        else {
            return trace.skip("instance-lease-busy-before-commit");
        };
        let current = match snapshot_or_reason(&store, scope, false)? {
            Ok(current) => current,
            Err(reason) => return trace.absent_at(reason, "before-commit"),
        };
        if current.binding != frozen.binding {
            return trace.skip("binding-changed-before-commit");
        }
        trace.stage = "commit-inspect";
        // Only a healthy result can rest on the proof of the kernel. A stop or
        // a restart needs a new inspection.
        let live = match recall().filter(|_| matches!(observed, Ok(Some(true)))) {
            Some(value) => (*value).clone(),
            None => Engine {
                deadline: deadline.min(Instant::now() + Duration::from_secs(5)),
            }
            .container_metadata(
                &frozen.record,
                &scope.application,
                &scope.instance,
                &scope.service,
            )?
            .ok_or_else(|| anyhow!("service disappeared before observation commit"))?,
        };
        if !same_service_generation(&before, &live) {
            return trace.skip("generation-changed-before-commit");
        }
        trace.stage = "commit-probe";
        if let Some(checked) = checked_at {
            commit_probe(
                &store,
                &current.installed,
                &scope.service,
                &current.record.id,
                before["State"]["StartedAt"]
                    .as_str()
                    .ok_or_else(|| anyhow!("service probe generation missing"))?,
                checked,
            )?;
        }
        match observed {
            Ok(Some(true) | None) => return Ok(()),
            Err(error) => {
                trace.stage = "observation-failure-cleanup";
                commit_backoff(&store, &current, &scope.service)?;
                advance_service_epoch(&store, &current.installed)?;
                if cleanup_published(
                    &store,
                    &current.installed.operation_id,
                    &current.installed,
                    &scope.service,
                    Some(&current.record.id),
                    Some(&before),
                    &group,
                )
                .is_err()
                {
                    return Err(error.context(
                        "service observation failed and exact owned termination remains unproven",
                    ));
                }
                return Err(error);
            }
            Ok(Some(false)) => {
                trace.stage = "restart-backoff";
                if !service_backoff(&store, &current, &scope.service)? {
                    return trace.skip("restart-backoff-wait");
                }
                commit_backoff(&store, &current, &scope.service)?;
                let was_running = live["State"]["Running"] == true;
                trace.stage = "stop-service";
                if was_running {
                    advance_service_epoch(&store, &current.installed)?;
                }
                let stop = Engine {
                    deadline: deadline.min(
                        Instant::now()
                            + Duration::from_secs(
                                u64::from(
                                    current.document.release.workload.services[&scope.service]
                                        .stop_timeout_seconds,
                                ) + 5,
                            ),
                    ),
                };
                stop_owned_service(
                    &store,
                    &current.installed.operation_id,
                    &current.installed,
                    &current.document,
                    &scope.service,
                    &current.record,
                    &stop,
                )?;
                let stopped = stop
                    .container_metadata(
                        &current.record,
                        &scope.application,
                        &scope.instance,
                        &scope.service,
                    )?
                    .ok_or_else(|| anyhow!("stopped service disappeared"))?;
                stopped_service(&stopped)?;
                // A new source/dependency proof follows the three-second backoff.
                if was_running {
                    return Ok(());
                }
                stopped
            }
        }
    };
    drop(probe_lock);
    if !restart {
        return Ok(());
    }
    // The full pre-start source/data/job/dependency guard observes outside the
    // mutation lease. Its entire frozen authority closure is rechecked below.
    trace.stage = "start-guard";
    observation::guard(&scope.application, &scope.instance, &scope.service)?;
    let (after_start_binding, restarted) = {
        trace.stage = "restart-lease";
        let Some(_lease) = controller::service_lease(&store, &scope.application, &scope.instance)?
        else {
            return trace.skip("instance-lease-busy-before-restart");
        };
        let current = match snapshot_or_reason(&store, scope, false)? {
            Ok(current) => current,
            Err(reason) => return trace.absent_at(reason, "before-restart"),
        };
        if current.binding != frozen.binding {
            return trace.skip("binding-changed-before-restart");
        }
        trace.stage = "restart-inspect";
        let command = Engine {
            deadline: deadline.min(Instant::now() + Duration::from_secs(5)),
        };
        let live = command
            .container_metadata(
                &current.record,
                &scope.application,
                &scope.instance,
                &scope.service,
            )?
            .ok_or_else(|| anyhow!("service disappeared before restart"))?;
        if !same_service_generation(&stopped, &live) {
            return trace.skip("generation-changed-before-restart");
        }
        trace.stage = "restart-start";
        stopped_service(&live)?;
        let system = System {
            deadline: command.deadline,
        };
        system.prepare_group(&group, &current.limits, &Default::default())?;
        let probe = super::cgroups::service_probe_group(
            &scope.application,
            &scope.instance,
            &scope.service,
            &current.record.ownership,
        )?;
        system.prepare_group(&probe, &current.limits, &Default::default())?;
        advance_service_epoch(&store, &current.installed)?;
        let started = (|| -> Result<_> {
            let monitor = super::cgroups::workload_monitor_group(
                &scope.application,
                &scope.instance,
                super::cgroups::WorkloadKind::Service,
                &scope.service,
                &current.record.ownership,
            )?;
            system.prepare_group(&monitor, &current.limits, &Default::default())?;
            command.start_in_group(&current.record.id, &monitor)?;
            // A container was started, whatever follows.
            trace.restarted = true;
            trace.stage = "restart-udp-tracking";
            // Many connections must not use up the start's own short budget.
            let clearing = Instant::now();
            udp::forget_flows(&current.installed, &scope.service, deadline)?;
            trace.stage = "restart-start";
            let after = Engine {
                deadline: deadline.min(command.deadline + clearing.elapsed()),
            }
            .owned_container(
                &current.record,
                &scope.application,
                &scope.instance,
                &scope.service,
            )?
            .ok_or_else(|| anyhow!("restarted service disappeared"))?;
            let lifetimes = super::workload_guard::verified_lifetimes(
                &after,
                &group,
                &current.document.release.workload.services[&scope.service].limits,
            )?;
            ensure!(
                after["State"]["Running"] == true,
                "service exited during restart"
            );
            Ok(lifetimes)
        })();
        let restarted = match started {
            Ok(lifetimes) => lifetimes,
            Err(error) => {
                advance_service_epoch(&store, &current.installed)?;
                if cleanup_published(
                    &store,
                    &current.installed.operation_id,
                    &current.installed,
                    &scope.service,
                    Some(&current.record.id),
                    Some(&live),
                    &group,
                )
                .is_err()
                {
                    return Err(error.context(
                        "service restart failed and exact owned termination remains unproven",
                    ));
                }
                return Err(error);
            }
        };
        let binding = service_snapshot(&store, scope, false)?
            .ok_or_else(|| anyhow!("restarted service authority disappeared"))?
            .binding;
        (binding, restarted)
    };
    trace.stage = "restart-readiness";
    // Route generation reads current protected state itself. HTTP readiness is
    // pure observation and must not hold the application mutation lease.
    proxy::refresh(
        &store,
        deadline.min(Instant::now() + Duration::from_secs(20)),
    )?;
    #[cfg(feature = "fault-injection")]
    let repeat_crash_fixture =
        scope.application == "pgbox" && scope.instance == "production" && scope.service == "api";
    #[cfg(feature = "fault-injection")]
    let record_wait = |event: &str| {
        use std::io::Write;

        if repeat_crash_fixture
            && let Some(payload) = &restarted
            && let Ok(mut log) = fs::OpenOptions::new()
                .append(true)
                .open("/root/native-host/restart-readiness.log")
            && let Ok(now) = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
        {
            let _ = writeln!(log, "{} {} {event}", now.as_millis(), payload.payload_pid());
        }
    };
    let checks = readiness_checks(
        &frozen.document,
        &frozen.policy,
        &scope.instance,
        deadline.min(Instant::now() + Duration::from_secs(15)),
    );
    #[cfg(feature = "fault-injection")]
    let checks = {
        let hold = repeat_crash_fixture && Path::new("/root/native-host/hold-readiness").is_file();
        async move {
            if hold {
                tokio::time::sleep(Duration::from_secs(15)).await;
            }
            checks.await
        }
    };
    #[cfg(feature = "fault-injection")]
    record_wait("waiting");
    let ready = readiness_runtime()?.block_on(wait_after_restart(checks, || {
        restarted
            .as_ref()
            .is_some_and(|payload| payload.payload_exited())
    }));
    #[cfg(feature = "fault-injection")]
    record_wait(match &ready {
        Ok(true) => "ready",
        Ok(false) => "exited",
        Err(_) => "error",
    });
    if !ready? {
        return trace.skip("restarted-container-exited");
    }
    // No operational metadata or source acceptance is inferred from this old
    // observation if admission changed the instance while readiness ran.
    trace.stage = "restart-final-check";
    let Some(_lease) = controller::service_lease(&store, &scope.application, &scope.instance)?
    else {
        return trace.skip("instance-lease-busy-after-restart");
    };
    let current = match snapshot_or_reason(&store, scope, false)? {
        Ok(current) => current,
        Err(reason) => return trace.absent_at(reason, "after-restart"),
    };
    if current.binding != after_start_binding {
        return trace.skip("binding-changed-after-restart");
    }
    Ok(())
}

pub(super) fn maintenance_eligible(
    installed: &Installed,
    operation: &Operation,
    unresolved: bool,
    now: i64,
) -> bool {
    !installed.removed
        && installed.desired_running
        && !unresolved
        && installed.expires_at.is_none_or(|expires| expires > now)
        && operation.application == installed.application
        && operation.instance == installed.instance
        && operation.operation_id == installed.operation_id
        && operation.phase == "ready"
        && operation.ok
        && !operation.reconciliation_required
        && operation.release_digest == installed.release_digest
}

fn maintain_services(store: &Store) -> Result<()> {
    let mut live = BTreeSet::new();
    let mut checked = 0;
    for installed in super::ledger::instances(store)? {
        if installed.removed || !installed.desired_running {
            continue;
        }
        let document = super::ledger::release(store, &installed.release_digest)?;
        for service in order(&document)? {
            if !document.release.workload.services.contains_key(&service) {
                continue;
            }
            let scope = service_maintenance::Scope {
                root: store.root.clone(),
                application: installed.application.clone(),
                instance: installed.instance.clone(),
                service,
            };
            live.insert(scope.clone());
            checked += usize::from(
                document.release.workload.services[&scope.service]
                    .health
                    .is_some(),
            );
            // A healthy, unchanged service gets a pass when its next health
            // probe is due. In between, the kernel proves each second that it
            // still runs.
            // Anything else keeps the one-second reaction.
            if service_maintenance::steady_skip(
                &scope,
                &service_fingerprint(&installed, &scope.service),
            ) && installed
                .resources
                .containers
                .get(&scope.service)
                .is_some_and(|record| {
                    inspections::glance(
                        record,
                        (&scope.application, &scope.instance, &scope.service),
                        &document.release.workload.services[&scope.service].limits,
                    )
                    .is_some()
                })
            {
                continue;
            }
            if !service_maintenance::enqueue(scope.clone())?
                && service_maintenance::in_flight(&scope)
                    .is_some_and(|age| age >= service_maintenance::STALLED)
            {
                // The observation owns its slot and no new one can start, so
                // the pass itself can never report why.
                maintenance_state::record(
                    &scope.root,
                    &scope.application,
                    &scope.instance,
                    &scope.service,
                    &maintenance_state::Pass {
                        outcome: "error".into(),
                        stage: Some("worker-stalled".into()),
                        error: Some("a maintenance observation has not finished".into()),
                        running: None,
                        eligible: true,
                        epoch: None,
                        restarted: false,
                        healthy: false,
                        force_stuck: None,
                    },
                    str::to_owned,
                );
            }
        }
    }
    service_maintenance::steady_retain(&live, checked);
    Ok(())
}

fn activate(
    store: &Store,
    policy: &Policy,
    installed: &mut Installed,
    document: &ReleaseDocument,
    job: &Job,
    operation: &mut Operation,
    deadline: Instant,
) -> Result<()> {
    let system = System { deadline };
    let engine = Engine { deadline };
    if operation.phase == "staging" {
        advance(store, operation, "jobs")?;
    }
    system::instance_allocation(store, &system, policy, &installed.instance)?;
    retained(store, installed, document, &engine)?;
    super::fault::point("objects-created")?;
    data::require(store, installed, document, &engine)?;
    install_units(store, installed, document, &system)?;
    installed.desired_running = true;
    store.save_installed(installed)?;
    for name in order(document)? {
        if document.release.workload.jobs.contains_key(&name) {
            jobs::run(
                store,
                policy,
                document,
                installed,
                &name,
                &job.operation_id,
                deadline,
            )?;
            super::fault::point("job-completed")?;
        } else {
            start_service(store, policy, installed, document, &name, &engine, &system)?;
            super::fault::point("service-started")?;
        }
    }
    advance(store, operation, "installing")?;
    advance(store, operation, "activating")?;
    super::fault::point("proxy-refresh")?;
    proxy::refresh(store, deadline)?;
    advance(store, operation, "readiness")?;
    readiness(document, policy, &installed.instance, deadline)?;
    accept(store, policy, document, job, operation)
}

/// The release passed its checks. From here on it keeps running: a failure to
/// record that is repeated for a short time, and never answered with a return.
fn accept(
    store: &Store,
    policy: &Policy,
    document: &ReleaseDocument,
    job: &Job,
    operation: &mut Operation,
) -> Result<()> {
    let settled = super::fault::point("capacity-settle").and_then(|()| {
        let capacity = capacity::read(Path::new("/etc/komizo/capacity.json"))?;
        capacity::reserve(store, &capacity, policy, document, job, false)
    });
    if settled.is_err() {
        // The host limits were lowered during the deployment, or its deadline
        // passed. The release only gives back the memory of its start.
        let deadline = Instant::now() + Duration::from_secs(5);
        let _ = capacity::release_startup(store, operation, false, deadline);
    }
    let until = Instant::now() + Duration::from_secs(5);
    loop {
        let recorded = super::fault::point("ready-record").and_then(|()| {
            if operation.phase == "ready" {
                store.save_operation(operation)
            } else {
                advance(store, operation, "ready")
            }
        });
        match recorded {
            Ok(()) => return Ok(()),
            Err(error) if Instant::now() >= until => {
                return Err(error.context(return_effects::Accepted));
            }
            Err(_) => std::thread::sleep(Duration::from_millis(250)),
        }
    }
}

fn readiness(
    document: &ReleaseDocument,
    policy: &Policy,
    instance: &str,
    deadline: Instant,
) -> Result<()> {
    readiness_runtime()?.block_on(readiness_checks(document, policy, instance, deadline))
}

fn readiness_runtime() -> std::io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
}

/// Keep an in-flight readiness request alive while the exact restarted
/// payload still runs. Dropping the future cancels the request on exit.
async fn wait_after_restart(
    readiness: impl Future<Output = Result<()>>,
    exited: impl Fn() -> bool,
) -> Result<bool> {
    let mut readiness = std::pin::pin!(readiness);
    loop {
        if exited() {
            return Ok(false);
        }
        if let Ok(result) =
            tokio::time::timeout(Duration::from_millis(500), readiness.as_mut()).await
        {
            return if exited() {
                Ok(false)
            } else {
                result.map(|()| true)
            };
        }
    }
}

async fn readiness_checks(
    document: &ReleaseDocument,
    policy: &Policy,
    instance: &str,
    deadline: Instant,
) -> Result<()> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    let protected = if instance == "production" {
        policy.readiness.clone()
    } else {
        policy
            .previews
            .as_ref()
            .ok_or_else(|| anyhow!("preview readiness authority missing"))?
            .readiness
            .iter()
            .map(|p| {
                let mut p = p.clone();
                p.url = p.url.replace("{instance}", instance);
                p
            })
            .collect()
    };
    for check in document
        .release
        .workload
        .readiness
        .iter()
        .chain(protected.iter())
    {
        let mut last_error = "no response observed".to_owned();
        loop {
            ensure!(
                Instant::now() < deadline,
                "public readiness deadline exceeded for {}: {}",
                check.url,
                last_error
            );
            let result = async {
                let mut response = client
                    .get(&check.url)
                    .timeout(
                        deadline
                            .saturating_duration_since(Instant::now())
                            .min(Duration::from_secs(15)),
                    )
                    .header("Cache-Control", "no-cache")
                    .send()
                    .await?;
                ensure!(
                    response.status().as_u16() == check.status,
                    "readiness HTTP status {} differs from {}",
                    response.status().as_u16(),
                    check.status
                );
                ensure!(
                    response
                        .headers()
                        .get("X-Komizo-Release")
                        .and_then(|v| v.to_str().ok())
                        == Some(&document.digest),
                    "readiness response has no matching accepted release header"
                );
                let mut body = Vec::new();
                while let Some(chunk) = response.chunk().await? {
                    ensure!(
                        chunk.len() <= (1 << 20) - body.len(),
                        "readiness body exceeds bound"
                    );
                    body.extend_from_slice(&chunk);
                }
                if let Some(text) = &check.contains {
                    ensure!(
                        std::str::from_utf8(&body)?.contains(text),
                        "readiness response content differs"
                    );
                }
                if let Some(field) = &check.revision_field {
                    let value = bounded_value(&body, 1 << 20)?;
                    ensure!(
                        value.get(field).and_then(|v| v.as_str())
                            == Some(&document.release.source.revision),
                        "readiness source revision differs"
                    );
                }
                Ok(())
            }
            .await;
            match result {
                Ok(()) => break,
                Err(error) => last_error = format!("{error:#}").chars().take(768).collect(),
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }
    Ok(())
}

/// How far a backup got, for deciding whether its failure left nothing behind.
#[derive(Debug, Default)]
struct BackupProgress {
    stage: BackupStage,
    task: TaskEnd,
    /// Only a standalone backup asks its task to finish the watchdog on a
    /// program failure; a backup inside another action keeps the fence drop
    /// and reaper hand-off and is never settled.
    settles: bool,
}

/// The time at the end of a standalone backup that its program cannot use.
/// The host proves in it that a stopped program left nothing behind.
const CLEANUP_RESERVE: Duration = Duration::from_secs(120);
/// How long that proof may still run after the deadline of the operation.
pub(super) const CLEANUP_GRACE: Duration = Duration::from_secs(120);
/// The watchdog of a program that the host stops itself is armed this much
/// later. It ends the program if the host does not.
const WATCHDOG_MARGIN: Duration = Duration::from_secs(30);

/// When the host stops the program of a standalone backup, and when its
/// watchdog does. The watchdog never outlives the operation.
fn backup_limits(now: Instant, deadline: Instant, timeout_seconds: u32) -> (Instant, Instant) {
    let remaining = deadline.saturating_duration_since(now);
    let program = (remaining - CLEANUP_RESERVE.min(remaining / 4))
        .min(Duration::from_secs(u64::from(timeout_seconds)));
    let stop = now + program;
    (stop, deadline.min(stop + WATCHDOG_MARGIN))
}

impl BackupProgress {
    fn standalone() -> Self {
        Self {
            settles: true,
            ..Self::default()
        }
    }
    fn embedded() -> Self {
        Self::default()
    }
    /// What `backup()` hands to `run_task`.
    fn task_end(&mut self) -> Option<&mut TaskEnd> {
        self.settles.then_some(&mut self.task)
    }
    /// Only the program's own failure, its time limit, or a refused export of
    /// a completed task can settle; setup, watchdog and recording failures
    /// cannot.
    fn stopped(&self) -> backup_settlement::Stopped {
        match self.stage {
            BackupStage::Task if self.task.stopped => backup_settlement::Stopped::TimeLimit,
            BackupStage::Task if self.task.program_failed => {
                backup_settlement::Stopped::ProgramFailed
            }
            BackupStage::Verifying => backup_settlement::Stopped::ExportRefused,
            _ => backup_settlement::Stopped::Other,
        }
    }
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum BackupStage {
    #[default]
    Preparing,
    Task,
    Verifying,
    Recording,
}

fn backup(
    store: &Store,
    policy: &Policy,
    installed: &Installed,
    operation: &mut Operation,
    deadline: Instant,
    progress: &mut BackupProgress,
) -> Result<()> {
    let _disk_lease = retention::staging_lease(store, deadline)?;
    let task = policy
        .backup
        .as_ref()
        .ok_or_else(|| anyhow!("installed state requires a protected backup program"))?;
    let body = store::read_protected(Path::new(&task.program), 32 << 20)?;
    ensure!(
        document_digest(&body) == task.sha256,
        "protected backup bundle bytes changed"
    );
    let directory = store.root.join("exports").join(&operation.operation_id);
    store::protected_directory(&directory)?;
    ensure!(
        fs::read_dir(&directory)?.next().is_none(),
        "backup output directory is not fresh"
    );
    let now = Instant::now();
    // The program learns the time at which it ends, whoever ends it.
    let (program_end, task_deadline) = if progress.settles {
        let (stop, watchdog) = backup_limits(now, deadline, task.timeout_seconds);
        progress.task.stop_at = Some(stop);
        (stop, watchdog)
    } else {
        let end = deadline.min(now + Duration::from_secs(u64::from(task.timeout_seconds)));
        (end, end)
    };
    // A standalone backup has until the end of the operation for the check of
    // its export. A backup inside another action keeps the program's limit.
    let deadline = if progress.settles {
        deadline
    } else {
        program_end
    };
    let unix = controller::now()?
        + program_end
            .saturating_duration_since(Instant::now())
            .as_secs() as i64;
    let environment = BTreeMap::from([
        ("PATH".into(), "/usr/local/bin:/usr/bin:/bin".into()),
        ("HOME".into(), "/root".into()),
        ("LANG".into(), "C.UTF-8".into()),
        ("KOMIZO_APPLICATION".into(), installed.application.clone()),
        ("KOMIZO_INSTANCE".into(), installed.instance.clone()),
        (
            "KOMIZO_RELEASE_DIGEST".into(),
            installed.release_digest.clone(),
        ),
        ("KOMIZO_OPERATION_ID".into(), operation.operation_id.clone()),
        (
            "KOMIZO_OUTPUT_DIRECTORY".into(),
            directory.to_str().unwrap().into(),
        ),
        ("KOMIZO_DEADLINE_UNIX".into(), unix.to_string()),
    ]);
    let input = canonical(
        &json!({"kind":"komizo.backup-request","version":1,"application":installed.application,"instance":installed.instance,"release_digest":installed.release_digest,"operation_id":operation.operation_id,"output_directory":directory,"deadline_unix":unix}),
    )?;
    if operation.phase == "admitted" {
        advance(store, operation, "staging")?;
    }
    if progress.settles {
        hold_cleanup_space(store, &operation.operation_id)?;
    }
    if operation.phase == "staging" {
        advance(store, operation, "jobs")?;
    }
    progress.stage = BackupStage::Task;
    let ran = run_task(
        store,
        &operation.operation_id,
        "backup",
        task,
        &input,
        &environment,
        task_deadline,
        progress.task_end(),
    );
    release_cleanup_space(store, &operation.operation_id)?;
    ran?;
    progress.stage = BackupStage::Verifying;
    ensure!(
        fs::read_dir(&directory)?.count() == 2,
        "backup emitted an unrecognized export"
    );
    let mut files = Vec::new();
    for name in ["snapshot.cms", "receipt.json"] {
        let path = directory.join(name);
        let mut file = store::open_protected(&path, task.max_export_bytes)?;
        let size = file.metadata()?.len();
        ensure!(size > 0, "backup export is empty");
        let hash = hash_file(&mut file, Some(deadline))?;
        files.push(store::Export {
            name: name.into(),
            size_bytes: size,
            sha256: hash,
        });
    }
    let receipt = bounded_value(
        &store::read_protected(&directory.join("receipt.json"), 1 << 20)?,
        1 << 20,
    )?;
    ensure!(
        receipt["deployment"]["application"] == installed.application
            && receipt["deployment"]["release_digest"] == installed.release_digest
            && receipt["deployment"]["source"]
                == serde_json::to_value(store.release(&installed.release_digest)?.release.source)?
            && receipt["deployment"]["provider"]
                == serde_json::to_value(
                    store.release(&installed.release_digest)?.release.providers
                )?
            && receipt["ciphertext_sha256"].as_str().is_some_and(|hash| {
                files.iter().any(|file| {
                    file.name == "snapshot.cms" && file.sha256 == format!("sha256:{hash}")
                })
            }),
        "backup receipt differs from installed source authority"
    );
    progress.stage = BackupStage::Recording;
    operation.backup = Some(store::Backup {
        status: "ready".into(),
        release_digest: Some(installed.release_digest.clone()),
        files,
    });
    store.save_operation(operation)?;
    store::atomic(
        &backup_pointer(store, installed)?,
        &canonical(
            &json!({"operation_id":operation.operation_id,"release_digest":installed.release_digest,"installed_operation_id":installed.operation_id,"created_at":controller::now()?}),
        )?,
        0o600,
    )
}

/// The space that the host keeps for itself while a backup program runs. A
/// program that fills the disk leaves it enough to record the failure and to
/// remove what the program wrote.
const CLEANUP_SPACE: u64 = 8 << 20;

fn cleanup_space(store: &Store, operation_id: &str) -> PathBuf {
    store
        .root
        .join("journal")
        .join(operation_id)
        .join("cleanup-space")
}

/// Called before the operation counts as started, so a full disk still ends
/// it as failed.
fn hold_cleanup_space(store: &Store, operation_id: &str) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let path = cleanup_space(store, operation_id);
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&path)?;
    // Written bytes and not a length, so that the blocks really belong to it.
    let block = vec![0_u8; 1 << 20];
    let held = (0..CLEANUP_SPACE >> 20)
        .try_for_each(|_| file.write_all(&block))
        .and_then(|()| file.sync_data());
    if held.is_err() {
        let _ = fs::remove_file(&path);
    }
    held.context("cannot reserve disk space for the cleanup of a backup")
}

fn release_cleanup_space(store: &Store, operation_id: &str) -> Result<()> {
    match fs::remove_file(cleanup_space(store, operation_id)) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error.into()),
        _ => Ok(()),
    }
}

fn backup_pointer(store: &Store, installed: &Installed) -> Result<PathBuf> {
    Ok(store.root.join("backups").join(format!(
        "{}.json",
        Store::instance_key(&installed.application, &installed.instance)?
    )))
}

/// The checksum of the backup pointer, or `None` when there is none.
fn backup_pointer_digest(store: &Store, installed: &Installed) -> Result<Option<String>> {
    let path = backup_pointer(store, installed)?;
    if !path.try_exists()? {
        return Ok(None);
    }
    Ok(Some(document_digest(&store::read_protected(&path, 4096)?)))
}

/// A requested backup on its own. A failure that provably left nothing
/// behind ends the operation as `failed`; any other failure, and every
/// backup inside `start` or `deploy`, still awaits owner reconciliation.
fn standalone_backup(
    store: &Store,
    policy: &Policy,
    installed: &Installed,
    operation: &mut Operation,
    job: &Job,
) -> Result<()> {
    // Read before anything else; an unreadable pointer is simply unproven.
    let pointer = backup_pointer_digest(store, installed);
    let mut progress = BackupProgress::standalone();
    let Err(error) = backup(
        store,
        policy,
        installed,
        operation,
        job.deadline,
        &mut progress,
    ) else {
        return Ok(());
    };
    if operation.phase != "jobs" {
        // Before `jobs` the worker already ends it as failed; nothing ran.
        return Err(error);
    }
    let stopped = progress.stopped();
    let mut facts = BackupFacts {
        store,
        operation,
        installed,
        pointer,
        watchdog_exited: progress.task.watchdog_exited,
        runner: &operation.operation_id,
        deadline: job.deadline + CLEANUP_GRACE,
        refused: None,
    };
    let saved = operation.backup.is_some();
    let verdict = backup_settlement::decide(&mut facts, stopped, saved);
    Err(settlement_error(error, verdict, facts.refused.as_deref()))
}

/// A settled failure carries the marker the worker honours; a blocked one
/// names the proof that did not hold. Either way the error's typed reason
/// and its own text stay, after this context.
fn settlement_error(
    error: anyhow::Error,
    verdict: backup_settlement::Verdict,
    cause: Option<&str>,
) -> anyhow::Error {
    match verdict {
        backup_settlement::Verdict::Settled => error.context(super::failure::Settled),
        backup_settlement::Verdict::Blocked { proof, expired } => error.context(format!(
            "failed backup awaits owner reconciliation: {} {}{}",
            proof.code(),
            if expired {
                "not proven before the deadline"
            } else {
                "not proven"
            },
            cause.map_or_else(String::new, |cause| format!(" ({cause})"))
        )),
    }
}

struct BackupFacts<'a> {
    store: &'a Store,
    operation: &'a Operation,
    installed: &'a Installed,
    /// The checksum of the backup pointer before the backup.
    pointer: Result<Option<String>>,
    watchdog_exited: bool,
    /// The operation that runs the cleanup: the failed backup itself, or the
    /// internal operation that repairs it after a start of Core.
    runner: &'a str,
    deadline: Instant,
    /// Why a proof could not be made.
    refused: Option<String>,
}

impl backup_settlement::Facts for BackupFacts<'_> {
    fn expired(&self) -> bool {
        Instant::now() >= self.deadline
    }
    fn pointer_unchanged(&mut self) -> Result<bool> {
        let before = self
            .pointer
            .as_ref()
            .map_err(|_| anyhow!("backup pointer was unreadable before the backup"))?;
        Ok(backup_pointer_digest(self.store, self.installed)? == *before)
    }
    fn installed_unchanged(&mut self) -> Result<bool> {
        let operation = &self.operation;
        let admitted: Installed = serde_json::from_slice(&store::read_protected(
            &self
                .store
                .root
                .join("journal")
                .join(&operation.operation_id)
                .join("previous.json"),
            MAX_DOCUMENT_BYTES,
        )?)?;
        let current = self
            .store
            .installed(&operation.application, &operation.instance)?
            .ok_or_else(|| anyhow!("installed record disappeared"))?;
        Ok(serde_json::to_value(&admitted)? == serde_json::to_value(&current)?)
    }
    fn quiesce_tasks(&mut self) -> Result<()> {
        reconcile_tasks(
            self.store,
            self.operation,
            &System {
                deadline: self.deadline,
            },
        )
    }
    fn watchdog_exited(&self) -> bool {
        self.watchdog_exited
    }
    fn refused(&mut self, cause: &anyhow::Error) {
        self.refused = Some(cause.to_string());
    }
    fn capture_residue(&mut self) -> Result<bool> {
        capture_residue(self.store, &self.operation.operation_id)
    }
    fn clean_captures(&mut self) -> Result<()> {
        let cleanup = capture_cleanup(self.store, self.operation, self.deadline)?;
        run_capture_cleanup(self.store, self.operation, self.runner, &cleanup)?;
        ensure!(
            !self
                .store
                .root
                .join("exports")
                .join(&self.operation.operation_id)
                .join(".capture-staging.json")
                .try_exists()?,
            "capture plaintext staging marker remains"
        );
        Ok(())
    }
    fn jobs_empty(&mut self) -> Result<bool> {
        super::cgroups::jobs_empty(&self.operation.application, &self.operation.instance)
    }
    fn remove_export(&mut self) -> Result<()> {
        let directory = self
            .store
            .root
            .join("exports")
            .join(&self.operation.operation_id);
        let Some(metadata) = fs::symlink_metadata(&directory)
            .map(Some)
            .or_else(|error| {
                (error.kind() == std::io::ErrorKind::NotFound)
                    .then_some(None)
                    .ok_or(error)
            })?
        else {
            return Ok(());
        };
        ensure!(
            metadata.is_dir(),
            "backup export directory is not a directory"
        );
        let mut partial = Vec::new();
        for entry in fs::read_dir(&directory)? {
            let entry = entry?;
            ensure!(
                ["snapshot.cms", "receipt.json"]
                    .iter()
                    .any(|name| entry.file_name() == *name)
                    && entry.file_type()?.is_file(),
                "backup export directory holds an unrecognized entry"
            );
            partial.push(entry.path());
        }
        for path in partial {
            fs::remove_file(path)?;
        }
        fs::remove_dir(&directory)?;
        Ok(())
    }
}

pub fn file_hash(mut file: fs::File) -> Result<String> {
    hash_file(&mut file, None)
}

pub fn hash_file(file: &mut fs::File, deadline: Option<Instant>) -> Result<String> {
    use sha2::{Digest, Sha256};
    let mut hash = Sha256::new();
    let mut buffer = [0u8; 65536];
    loop {
        ensure!(
            deadline.is_none_or(|end| Instant::now() < end),
            "protected file verification deadline expired"
        );
        let n = file.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        hash.update(&buffer[..n]);
    }
    Ok(finish_digest(hash))
}

fn require_backup(store: &Store, installed: &Installed) -> Result<()> {
    let path = store.root.join("backups").join(format!(
        "{}.json",
        Store::instance_key(&installed.application, &installed.instance)?
    ));
    let value = bounded_value(&store::read_protected(&path, 4096)?, 4096)?;
    let at = value["created_at"]
        .as_i64()
        .ok_or_else(|| anyhow!("backup time missing"))?;
    let now = controller::now()?;
    ensure!(
        value["release_digest"] == installed.release_digest
            && value["installed_operation_id"] == installed.operation_id
            && at <= now
            && now - at <= 1800,
        "activation requires a recent backup of the actual installed release"
    );
    let operation = store.operation(
        value["operation_id"]
            .as_str()
            .ok_or_else(|| anyhow!("backup operation missing"))?,
    )?;
    ensure!(
        operation.ok
            && operation
                .backup
                .as_ref()
                .is_some_and(|b| b.status == "ready"),
        "backup operation has not completed"
    );
    Ok(())
}

fn needs_backup(_policy: &Policy, instance: &str, document: &ReleaseDocument) -> bool {
    !document.release.workload.volumes.is_empty() && instance == "production"
}

fn require_retirement_target(
    installed: &Installed,
    volumes: &BTreeMap<String, String>,
) -> Result<()> {
    ensure!(
        installed.instance == "production" && !installed.desired_running && !installed.removed,
        "production removal requires a deliberately stopped installed instance"
    );
    ensure!(
        volumes.len() == installed.resources.volumes.len()
            && installed
                .resources
                .volumes
                .iter()
                .all(|(logical, record)| volumes.get(logical) == Some(&record.id)),
        "production removal fingerprints differ from the installed volumes"
    );
    Ok(())
}

fn finish_remove(
    store: &Store,
    installed: &mut Installed,
    engine: &Engine,
    system: &System,
    operation_id: &str,
    retirement: Option<(&BTreeMap<String, String>, &str)>,
) -> Result<()> {
    ensure!(
        (installed.instance == "production") == retirement.is_some(),
        "production removal requires explicit volume authority"
    );
    if let Some((volumes, _)) = retirement {
        ensure!(
            !installed.desired_running
                && installed
                    .resources
                    .volumes
                    .iter()
                    .all(|(logical, record)| volumes.get(logical) == Some(&record.id)),
            "production removal no longer matches the stopped instance"
        );
    }
    let pending = store.unresolved(&installed.application, &installed.instance)?;
    for old in pending
        .iter()
        .filter(|old| old.operation_id != operation_id)
    {
        super::recovery::reconcile_units(
            store,
            &installed.application,
            &installed.instance,
            &old.operation_id,
            system.deadline,
        )?;
        reconcile_tasks(store, old, system)?;
        super::recovery::reconcile_objects(store, installed, &old.operation_id, engine)?;
        reconcile_services(store, old, installed, engine, system)?;
        super::recovery::reconcile_object_removals(store, installed, &old.operation_id, engine)?;
    }
    if retirement.is_some() {
        for record in installed.resources.volumes.values() {
            engine.owned_object("volume", record)?;
        }
    }
    stop_services(store, installed, engine, system, true, operation_id)?;
    jobs::cleanup_removed(
        store,
        installed,
        operation_id,
        retirement.is_some(),
        engine.deadline,
    )?;
    for (logical, record) in installed.resources.volumes.clone() {
        remove_object(
            store,
            installed,
            engine,
            operation_id,
            "volume",
            &logical,
            &record,
        )?;
        installed.resources.volumes.remove(&logical);
        store.save_installed(installed)?;
    }
    for (logical, record) in installed.resources.networks.clone() {
        remove_object(
            store,
            installed,
            engine,
            operation_id,
            "network",
            &logical,
            &record,
        )?;
        installed.resources.networks.remove(&logical);
        store.save_installed(installed)?;
    }
    engine.prove_absent(&units::namespace(
        &installed.application,
        &installed.instance,
    )?)?;
    let prepared = prepared_path(store, &installed.application, &installed.instance)?;
    if prepared.try_exists()? {
        fs::remove_file(prepared)?;
    }
    if let Some((_, retirement_operation)) = retirement {
        data::archive_enrollment(store, installed, retirement_operation)?;
    }
    installed.expires_at = None;
    installed.resources.udp.clear();
    installed.removed = true;
    installed.operation_id = operation_id.into();
    store.save_installed(installed)?;
    capacity::release(store, &installed.application, &installed.instance)?;
    for old in pending
        .iter()
        .filter(|old| old.operation_id != operation_id)
    {
        store::atomic(
            &store
                .root
                .join("reconciliations")
                .join(format!("{}.json", old.operation_id)),
            &canonical(
                &json!({"resolved_by":operation_id,"outcome":if retirement.is_some() {"production_removed"} else {"ephemeral_removed"}}),
            )?,
            0o600,
        )?;
    }
    Ok(())
}

impl Backend for Native {
    fn maintenance(&self, store: &Store) -> Result<()> {
        let services = maintain_services(store);
        let routes = super::fault::point("proxy-background").and_then(|()| {
            proxy::refresh_background(store, Instant::now() + Duration::from_secs(20))
        });
        services?;
        routes
    }
    fn unfinished(&self, store: &Store) -> Vec<Operation> {
        super::return_record::unfinished(store)
    }
    fn execute(
        &self,
        store: &Store,
        policy: &Policy,
        job: &Job,
        operation: &mut Operation,
    ) -> Result<()> {
        let outcome = self.run_effect(store, policy, job, operation);
        if outcome.is_err()
            && matches!(job.request.action.as_str(), "deploy" | "start" | "restart")
            && startup_quiescent(store, operation).unwrap_or(false)
        {
            // Release temporary capacity after the tasks are quiet. Preserve the
            // operation outcome and its requirement for explicit reconciliation.
            let deadline = Instant::now() + Duration::from_secs(5);
            let _ = capacity::release_startup(store, operation, false, deadline);
        }
        // The settled records decide which ports stay reserved, whatever the
        // outcome. A port kept by a failure here is reclaimed or settled later.
        udp::settle_after(
            store,
            &job.request.application,
            &job.request.instance,
            &operation.operation_id,
        );
        // Retention never changes the outcome of an otherwise good deploy.
        if outcome.is_ok() && job.request.action == "deploy" && operation.phase == "ready" {
            retention::after_deploy(store, operation, job.deadline);
        }
        outcome
    }
}

impl Native {
    fn run_effect(
        &self,
        store: &Store,
        policy: &Policy,
        job: &Job,
        operation: &mut Operation,
    ) -> Result<()> {
        if job.internal {
            return return_resume::resume(store, policy, job, operation);
        }
        let application = &job.request.application;
        let instance = &job.request.instance;
        let engine = Engine {
            deadline: job.deadline,
        };
        let system = System {
            deadline: job.deadline,
        };
        let mut previous = store.installed(application, instance)?;
        if matches!(job.request.action.as_str(), "deploy" | "data-prepare")
            && previous.as_ref().is_some_and(|installed| installed.removed)
        {
            if let Some(retired) = previous.as_ref().filter(|_| instance == "production") {
                let receipt = store.operation(&retired.operation_id)?;
                ensure!(
                    receipt.ok
                        && receipt.application == *application
                        && receipt.instance == *instance
                        && receipt.release_digest == retired.release_digest
                        && !data::enrolled(store, retired)?,
                    "production recreation requires completed retirement"
                );
            }
            engine.prove_absent(&units::namespace(application, instance)?)?;
            previous = None;
        }
        match job.request.action.as_str() {
            "data-prepare" => {
                let document = store.release(&job.request.release_digest)?;
                ensure!(
                    !document.release.workload.volumes.is_empty(),
                    "data preparation requires retained volumes"
                );
                policy.admit(&document.release, instance)?;
                proxy::check_routes(&document.release)?;
                advance(store, operation, "staging")?;
                let ports = udp::reserve(store, policy, &document.release, instance)?;
                stage(store, policy, &document, job)?;
                let snapshots = secrets::stage(&store.root, &document, policy, instance)?;
                let mut resources = if let Some(previous) = previous {
                    ensure!(
                        !previous.desired_running
                            && previous.release_digest == document.digest
                            && !data::enrolled(store, &previous)?,
                        "owner data preparation cannot replace accepted or active data"
                    );
                    for record in previous.resources.containers.values() {
                        ensure!(
                            !engine.exists("container", &record.name)?,
                            "owner data preparation refuses an existing service"
                        );
                    }
                    previous.resources
                } else {
                    Resources::default()
                };
                resources.udp = ports;
                let mut installed = Installed {
                    kind: "komizo.installed".into(),
                    version: 1,
                    application: application.clone(),
                    instance: instance.clone(),
                    release_digest: document.digest.clone(),
                    operation_id: operation.operation_id.clone(),
                    desired_running: false,
                    removed: false,
                    expires_at: None,
                    resources,
                    secret_snapshots: snapshots,
                };
                advance(store, operation, "jobs")?;
                store.save_installed(&installed)?;
                retained(store, &mut installed, &document, &engine)?;
                install_units(store, &mut installed, &document, &system)?;
                advance(store, operation, "installing")?;
                advance(store, operation, "prepared_stopped")
            }
            "data-accept" => {
                let installed = previous.ok_or_else(|| anyhow!("data preparation is required"))?;
                ensure!(
                    store
                        .release(&installed.release_digest)?
                        .release
                        .workload
                        .volumes
                        .keys()
                        .eq(installed.resources.volumes.keys()),
                    "data preparation has not created every declared retained volume"
                );
                data::accept(
                    store,
                    &installed,
                    job.request
                        .data_evidence
                        .as_deref()
                        .ok_or_else(|| anyhow!("owner data evidence missing"))?,
                    &operation.operation_id,
                    controller::now()?,
                    &engine,
                )?;
                advance(store, operation, "ready")
            }
            "deploy" => {
                let document = store.release(&job.request.release_digest)?;
                policy.admit(&document.release, instance)?;
                proxy::check_routes(&document.release)?;
                if instance == "production" && !document.release.workload.volumes.is_empty() {
                    let enrolled = previous.as_ref().ok_or_else(|| {
                        anyhow!(
                            "stateful production requires owner data preparation and acceptance"
                        )
                    })?;
                    data::require(store, enrolled, &document, &engine)?;
                }
                if let Some(previous) = &previous {
                    retained_topology(&store.release(&previous.release_digest)?, &document)?;
                }
                preview_capacity(store, policy, instance)?;
                // Komizo itself stopped a first release that failed. The next
                // deployment activates; only an owner stop keeps it stopped.
                let failed_first = match &previous {
                    Some(previous) => super::return_record::never_ran(store, previous)?,
                    None => true,
                };
                let stopped =
                    !failed_first && previous.as_ref().is_some_and(|p| !p.desired_running);
                if !stopped {
                    let capacity = capacity::read(Path::new("/etc/komizo/capacity.json"))?;
                    capacity::preflight(store, &capacity, policy, &document, job)?;
                }
                advance(store, operation, "staging")?;
                udp::preflight(&document.release, job.deadline)?;
                let ports = udp::reserve(store, policy, &document.release, instance)?;
                super::tls::reserve(store, &document, instance, controller::now()?)?;
                stage(store, policy, &document, job)?;
                let mut preparation = TaskEnd::default();
                let staged = prepare_preview(store, policy, job, operation, &mut preparation)
                    .and_then(|()| super::fault::point("prepared"))
                    .and_then(|()| secrets::stage(&store.root, &document, policy, instance));
                let snapshots = staged.map_err(|error| {
                    settle_preparation(store, operation, previous.as_ref(), &preparation, error)
                })?;
                // Before the first effect on the running release: a release
                // with a job that already failed can never become ready.
                if let Some(previous) = &previous {
                    let mut candidate = previous.clone();
                    candidate.release_digest = document.digest.clone();
                    candidate.secret_snapshots = snapshots.clone();
                    jobs::require_other_jobs(store, &document, &candidate).map_err(|error| {
                        settle_preparation(store, operation, Some(previous), &preparation, error)
                    })?;
                }
                if let Some(previous) = previous.as_ref().filter(|_| stopped) {
                    let mut resources = previous.resources.clone();
                    resources.udp = ports;
                    let prepared = Installed {
                        kind: "komizo.installed".into(),
                        version: 1,
                        application: application.clone(),
                        instance: instance.clone(),
                        release_digest: document.digest.clone(),
                        operation_id: operation.operation_id.clone(),
                        desired_running: false,
                        removed: false,
                        expires_at: job
                            .request
                            .ttl_seconds
                            .map(|n| job.admitted_at + i64::from(n)),
                        resources,
                        secret_snapshots: snapshots,
                    };
                    return prepare_stopped(store, previous, &prepared, operation);
                }
                let goal = if failed_first {
                    Goal::Nothing
                } else {
                    Goal::PreviousRelease
                };
                // The backup is proven before the capacity changes, and both
                // before the first effect on the previous release.
                let planned = capacity::allocation(store, application, instance)
                    .and_then(|allocation| {
                        return_effects::plan(
                            store,
                            policy,
                            operation,
                            &document,
                            return_effects::Before {
                                goal,
                                previous: previous.as_ref(),
                                allocation,
                            },
                            job.deadline,
                        )
                    })
                    .and_then(|plan| {
                        let capacity = capacity::read(Path::new("/etc/komizo/capacity.json"))?;
                        capacity::reserve(store, &capacity, policy, &document, job, true)?;
                        Ok(plan)
                    });
                let plan = planned.map_err(|error| {
                    settle_preparation(store, operation, previous.as_ref(), &preparation, error)
                })?;
                let effects = |operation: &mut Operation, deadline: Instant| {
                    let engine = Engine { deadline };
                    let system = System { deadline };
                    let mut resources = Resources::default();
                    if let Some(mut previous) = previous {
                        if operation.phase == "staging" {
                            advance(store, operation, "jobs")?;
                        }
                        stop_services(
                            store,
                            &mut previous,
                            &engine,
                            &system,
                            true,
                            &job.operation_id,
                        )?;
                        resources = previous.resources;
                        // activation's jobs transition is entered below; the stop
                        // effect is journalled before touching the prior services.
                    }
                    super::fault::point("previous-stopped")?;
                    resources.udp = ports;
                    let mut installed = Installed {
                        kind: "komizo.installed".into(),
                        version: 1,
                        application: application.clone(),
                        instance: instance.clone(),
                        release_digest: document.digest.clone(),
                        operation_id: operation.operation_id.clone(),
                        desired_running: false,
                        removed: false,
                        expires_at: job
                            .request
                            .ttl_seconds
                            .map(|n| job.admitted_at + i64::from(n)),
                        resources,
                        secret_snapshots: snapshots,
                    };
                    let prepared = prepared_path(store, application, instance)?;
                    if prepared.try_exists()? {
                        fs::remove_file(prepared)?;
                    }
                    store.save_installed(&installed)?;
                    activate(
                        store,
                        policy,
                        &mut installed,
                        &document,
                        job,
                        operation,
                        deadline,
                    )
                };
                return_effects::attempt(store, policy, operation, plan, effects)
            }
            "backup" => {
                ensure!(
                    instance == "production",
                    "logical backup requires a production instance"
                );
                if let Some(installed) = previous {
                    ensure!(
                        installed.desired_running,
                        "a deliberately stopped instance cannot produce a logical backup"
                    );
                    standalone_backup(store, policy, &installed, operation, job)?;
                } else {
                    ensure!(
                        !prepared_path(store, application, instance)?.try_exists()?,
                        "prepared state prevents absence assertion"
                    );
                    engine.prove_absent(&units::namespace(application, instance)?)?;
                    operation.backup = Some(store::Backup {
                        status: "absent".into(),
                        release_digest: None,
                        files: Vec::new(),
                    });
                }
                advance(store, operation, "ready")
            }
            "stop" => {
                let mut installed = previous.ok_or_else(|| anyhow!("instance absent"))?;
                ensure!(
                    !installed.removed,
                    "removed preview requires a fresh admitted deployment"
                );
                advance(store, operation, "staging")?;
                advance(store, operation, "installing")?;
                stop_services(
                    store,
                    &mut installed,
                    &engine,
                    &system,
                    false,
                    &job.operation_id,
                )?;
                capacity::release(store, application, instance)?;
                advance(store, operation, "prepared_stopped")
            }
            "start" | "restart" => {
                let mut installed = previous.ok_or_else(|| anyhow!("instance absent"))?;
                ensure!(
                    !installed.removed,
                    "removed preview requires a fresh admitted deployment"
                );
                advance(store, operation, "staging")?;
                let prepared = prepared_path(store, application, instance)?;
                if prepared.try_exists()?
                    && job.request.action == "start"
                    && !installed.desired_running
                {
                    let mut next: Installed = serde_json::from_slice(&store::read_protected(
                        &prepared,
                        MAX_DOCUMENT_BYTES,
                    )?)?;
                    ensure!(
                        next.release_digest == job.request.release_digest
                            && !installed.desired_running,
                        "prepared start target changed after admission"
                    );
                    let accepted = store.operation(&next.operation_id)?;
                    ensure!(
                        accepted.ok && accepted.phase == "prepared_stopped",
                        "prepared source did not finish accepted staging"
                    );
                    let old_document = store.release(&installed.release_digest)?;
                    let document = store.release(&next.release_digest)?;
                    policy.admit(&document.release, instance)?;
                    proxy::check_routes(&document.release)?;
                    retained_topology(&old_document, &document)?;
                    data::require(store, &installed, &document, &engine)?;
                    let backup_first = needs_backup(policy, instance, &document)
                        && !data::fresh_empty(store, &installed, &engine)?;
                    if backup_first {
                        udp::authorize_backup(policy, &old_document.release, &installed)?;
                        udp::preflight(&old_document.release, job.deadline)?;
                    }
                    udp::preflight(&document.release, job.deadline)?;
                    let ports = udp::reserve(store, policy, &document.release, instance)?;
                    let capacity = capacity::read(Path::new("/etc/komizo/capacity.json"))?;
                    let allocation = capacity::allocation(store, application, instance)?;
                    capacity::reserve(store, &capacity, policy, &document, job, true)?;
                    if backup_first {
                        // Bring up only the previous release's data services;
                        // its exact installed descriptor remains authoritative
                        // throughout capture, before any new migration runs.
                        advance(store, operation, "jobs")?;
                        // Restored data may never have started a workload, so
                        // its instance parent must precede the backup services.
                        system::instance_allocation(store, &system, policy, instance)?;
                        installed.desired_running = true;
                        store.save_installed(&installed)?;
                        install_missing(
                            store,
                            &mut installed,
                            &old_document,
                            true,
                            &system,
                            &job.operation_id,
                        )?;
                        wanted(store, &mut installed, true, &system, &job.operation_id)?;
                        for name in order(&old_document)? {
                            if policy
                                .backup
                                .as_ref()
                                .is_some_and(|task| task.services.contains(&name))
                            {
                                start_service(
                                    store,
                                    policy,
                                    &mut installed,
                                    &old_document,
                                    &name,
                                    &engine,
                                    &system,
                                )?;
                            }
                        }
                        // Inside a start, a failed backup always awaits owner
                        // reconciliation: no settlement is attempted here.
                        backup(
                            store,
                            policy,
                            &installed,
                            operation,
                            job.deadline,
                            &mut BackupProgress::embedded(),
                        )?;
                    }
                    let plan = return_effects::plan(
                        store,
                        policy,
                        operation,
                        &document,
                        return_effects::Before {
                            goal: Goal::PreparedRelease,
                            previous: Some(&installed),
                            allocation,
                        },
                        job.deadline,
                    )?;
                    let effects = |operation: &mut Operation, deadline: Instant| {
                        let engine = Engine { deadline };
                        let system = System { deadline };
                        if operation.phase == "staging" {
                            advance(store, operation, "jobs")?;
                        }
                        stop_services(
                            store,
                            &mut installed,
                            &engine,
                            &system,
                            true,
                            &job.operation_id,
                        )?;
                        super::fault::point("previous-stopped")?;
                        next.resources = installed.resources;
                        next.resources.udp = ports;
                        next.operation_id = job.operation_id.clone();
                        store.save_installed(&next)?;
                        fs::remove_file(prepared)?;
                        activate(
                            store, policy, &mut next, &document, job, operation, deadline,
                        )
                    };
                    return_effects::attempt(store, policy, operation, plan, effects)
                } else {
                    let document = store.release(&installed.release_digest)?;
                    let admission = bounded_value(
                        &store::read_protected(
                            &store
                                .root
                                .join("journal")
                                .join(&installed.operation_id)
                                .join("admission.json"),
                            MAX_DOCUMENT_BYTES,
                        )?,
                        MAX_DOCUMENT_BYTES,
                    )?;
                    ensure!(
                        admission["action"] != "data-prepare",
                        "owner data preparation cannot activate an unstaged application source"
                    );
                    policy.admit(&document.release, instance)?;
                    udp::authorize(policy, &document.release, &installed, None)?;
                    udp::preflight(&document.release, job.deadline)?;
                    proxy::check_routes(&document.release)?;
                    data::require(store, &installed, &document, &engine)?;
                    let missing = document
                        .release
                        .workload
                        .services
                        .keys()
                        .filter(|name| !installed.resources.containers.contains_key(*name))
                        .collect::<Vec<_>>();
                    // A start runs no job, so a release that never ran completely
                    // must be deployed again. Say so before the first effect.
                    for name in document.release.workload.jobs.keys() {
                        ensure!(
                            jobs::completed(store, &document, name, &installed)?,
                            super::failure::Failure::new(
                                super::failure::Reason::JobNotCompleted {
                                    job: super::failure::Name::new(name),
                                },
                                "a job of the installed release never completed"
                            )
                        );
                    }
                    let capacity = capacity::read(Path::new("/etc/komizo/capacity.json"))?;
                    capacity::reserve(store, &capacity, policy, &document, job, true)?;
                    advance(store, operation, "jobs")?;
                    system::instance_allocation(store, &system, policy, instance)?;
                    if job.request.action == "restart" {
                        stop_services(
                            store,
                            &mut installed,
                            &engine,
                            &system,
                            false,
                            &job.operation_id,
                        )?;
                    }
                    installed.desired_running = true;
                    installed.operation_id = job.operation_id.clone();
                    store.save_installed(&installed)?;
                    if !missing.is_empty() {
                        install_missing(
                            store,
                            &mut installed,
                            &document,
                            true,
                            &system,
                            &job.operation_id,
                        )?;
                    }
                    wanted(store, &mut installed, true, &system, &job.operation_id)?;
                    for name in order(&document)? {
                        if document.release.workload.services.contains_key(&name) {
                            start_service(
                                store,
                                policy,
                                &mut installed,
                                &document,
                                &name,
                                &engine,
                                &system,
                            )?;
                        } else {
                            ensure!(
                                jobs::completed(store, &document, &name, &installed)?,
                                "start cannot replay a one-shot job"
                            );
                        }
                    }
                    advance(store, operation, "installing")?;
                    advance(store, operation, "activating")?;
                    proxy::refresh(store, job.deadline)?;
                    advance(store, operation, "readiness")?;
                    readiness(&document, policy, instance, job.deadline)?;
                    capacity::reserve(store, &capacity, policy, &document, job, false)?;
                    advance(store, operation, "ready")
                }
            }
            "remove" => {
                let mut installed = previous.ok_or_else(|| anyhow!("instance absent"))?;
                let retirement = job
                    .request
                    .remove_volumes
                    .as_ref()
                    .map(|volumes| (volumes, job.operation_id.as_str()));
                if let Some((volumes, _)) = retirement {
                    require_retirement_target(&installed, volumes)?;
                }
                advance(store, operation, "staging")?;
                advance(store, operation, "installing")?;
                finish_remove(
                    store,
                    &mut installed,
                    &engine,
                    &system,
                    &job.operation_id,
                    retirement,
                )?;
                advance(store, operation, "prepared_stopped")
            }
            "secret-set" => {
                let mut policy = policy.clone();
                secrets::rotate(
                    &Path::new(observation::POLICIES).join(format!("{application}.json")),
                    &mut policy,
                    &job.request.secret_updates,
                    &store.root,
                )?;
                advance(store, operation, "ready")
            }
            "recover" => {
                let target =
                    job.request.operation.as_deref().ok_or_else(|| {
                        anyhow!("recovery requires its exact uncertain operation")
                    })?;
                let uncertain = store.operation(target)?;
                ensure!(
                    uncertain.application == *application
                        && uncertain.instance == *instance
                        && uncertain.reconciliation_required,
                    "recovery target is outside this uncertain instance"
                );
                let interrupted_journal = store.root.join("journal").join(target);
                let admission = bounded_value(
                    &store::read_protected(
                        &interrupted_journal.join("admission.json"),
                        MAX_DOCUMENT_BYTES,
                    )?,
                    MAX_DOCUMENT_BYTES,
                )?;
                ensure!(
                    admission["kind"] == "komizo.admission"
                        && admission["version"] == 1
                        && admission["operation_id"] == target,
                    "interrupted admission identity differs"
                );
                let action = admission["action"]
                    .as_str()
                    .ok_or_else(|| anyhow!("interrupted action missing"))?;
                ensure!(
                    [
                        "deploy",
                        "start",
                        "restart",
                        "stop",
                        "backup",
                        "remove",
                        "data-prepare",
                        "data-accept",
                        "secret-set",
                        "recover"
                    ]
                    .contains(&action),
                    "interrupted action has no reviewed recovery path"
                );
                let retirement = if action == "remove" && instance == "production" {
                    let volumes: BTreeMap<String, String> =
                        serde_json::from_value(admission["remove_volumes"].clone())?;
                    let original: Installed = serde_json::from_slice(&store::read_protected(
                        &interrupted_journal.join("previous.json"),
                        MAX_DOCUMENT_BYTES,
                    )?)?;
                    original.validate()?;
                    ensure!(
                        original.application == *application
                            && original.instance == *instance
                            && original.release_digest == uncertain.release_digest,
                        "retirement recovery differs from the original installed instance"
                    );
                    require_retirement_target(&original, &volumes)?;
                    Some(volumes)
                } else {
                    None
                };
                super::recovery::reconcile_units(
                    store,
                    application,
                    instance,
                    target,
                    job.deadline,
                )?;
                reconcile_tasks(store, &uncertain, &system)?;
                cleanup_captures(store, &uncertain, job, operation)?;
                if let Some(mut installed) = previous {
                    if action == "remove" {
                        ensure!(
                            job.request.release_digest == installed.release_digest
                                && uncertain.release_digest == installed.release_digest,
                            "removal recovery source changed"
                        );
                        if operation.phase == "admitted" {
                            advance(store, operation, "staging")?;
                        }
                        if operation.phase == "staging" {
                            advance(store, operation, "jobs")?;
                        }
                        finish_remove(
                            store,
                            &mut installed,
                            &engine,
                            &system,
                            &job.operation_id,
                            retirement.as_ref().map(|volumes| (volumes, target)),
                        )?;
                        return advance(store, operation, "ready");
                    }
                    let document = store.release(&installed.release_digest)?;
                    ensure!(
                        job.request.release_digest == installed.release_digest,
                        "owner recovery target differs from installed source"
                    );
                    super::recovery::reconcile_objects(store, &mut installed, target, &engine)?;
                    reconcile_services(store, &uncertain, &mut installed, &engine, &system)?;
                    reconcile_container_ids(store, &mut installed, &document, &engine, target)?;
                    super::recovery::reconcile_object_removals(
                        store,
                        &mut installed,
                        target,
                        &engine,
                    )?;
                    let staged_jobs = ["deploy", "start", "restart"].contains(&action)
                        && installed.operation_id == target;
                    let allow_failed = if let Some(expected) = &job.request.recovery_evidence {
                        ensure!(
                            staged_jobs,
                            "owner data evidence does not select a staged job operation"
                        );
                        let body = store::read_protected(
                            &store
                                .root
                                .join("recovery-evidence")
                                .join(format!("{target}.json")),
                            16384,
                        )?;
                        ensure!(
                            document_digest(&body) == *expected,
                            "owner recovery evidence bytes changed"
                        );
                        let evidence: RecoveryEvidence =
                            serde_json::from_value(bounded_value(&body, 16384)?)?;
                        verify_forward_evidence(
                            &evidence,
                            &installed,
                            &document,
                            target,
                            controller::now()?,
                        )?;
                        true
                    } else {
                        false
                    };
                    if let Some(statement) = &job.request.recovery_statement {
                        ensure!(
                            staged_jobs,
                            "owner data evidence does not select a staged job operation"
                        );
                        ensure!(
                            controller::now()?
                                .checked_sub(statement.created_at)
                                .is_some_and(|age| (-5..=86400).contains(&age)),
                            "the recovery evidence is older than one day"
                        );
                        // What the owner found, before it has an effect.
                        store::atomic(
                            &store
                                .root
                                .join("journal")
                                .join(&operation.operation_id)
                                .join("recovery-evidence.json"),
                            &serde_json::to_vec(statement)?,
                            0o600,
                        )?;
                        jobs::reconcile_with_statement(
                            store,
                            &document,
                            &installed,
                            target,
                            job.deadline,
                            &statement.jobs,
                        )?;
                    } else if staged_jobs {
                        jobs::reconcile_with_evidence(
                            store,
                            &document,
                            &installed,
                            target,
                            job.deadline,
                            allow_failed,
                        )?;
                    }
                    for volume in installed.resources.volumes.values() {
                        engine.owned_object("volume", volume)?;
                    }
                    for network in installed.resources.networks.values() {
                        engine.owned_object("network", network)?;
                    }
                    if action == "stop" {
                        ensure!(
                            !installed.desired_running,
                            "interrupted stop has not persisted stop intent"
                        );
                        stop_services(store, &mut installed, &engine, &system, false, target)?;
                        capacity::release(store, application, instance)?;
                    }
                } else {
                    ensure!(
                        job.request.release_digest == uncertain.release_digest
                            && job.request.recovery_evidence.is_none()
                            && job.request.recovery_statement.is_none(),
                        "uninstalled recovery source differs from interrupted admission"
                    );
                    engine.prove_absent(&units::namespace(application, instance)?)?;
                }
                if super::cgroups::jobs_empty(application, instance)? {
                    capacity::release_startup(store, &uncertain, true, job.deadline)?;
                }
                store::atomic(
                    &store
                        .root
                        .join("reconciliations")
                        .join(format!("{target}.json")),
                    &canonical(&json!({"resolved_by":operation.operation_id}))?,
                    0o600,
                )?;
                advance(store, operation, "ready")
            }
            _ => Err(anyhow!("unsupported native effect")),
        }
    }
}

pub fn expire() -> Result<()> {
    ensure!(
        unsafe { libc::geteuid() } == 0,
        "preview expiry requires owner identity"
    );
    let store = Store::new(Path::new(observation::STATE).into())?;
    for installed in proxy::instances(&store)? {
        let now = controller::now()?;
        if installed.instance == "production" || installed.expires_at.is_none_or(|n| n > now) {
            continue;
        }
        let request = json!({"kind":"komizo.request","version":1,"authority":"owner","application":installed.application,"instance":installed.instance,"action":"remove","release_digest":installed.release_digest,"nonce":store::identity()?,"issued_at":now,"expires_at":now+120,"timeout_seconds":1200});
        let mut response = Vec::new();
        super::transport::submit(
            &mut &canonical(&request)?[..],
            &mut response,
            &mut std::io::stderr(),
        )?;
        let value = bounded_value(&response, 16384)?;
        ensure!(
            value["ok"] == true,
            "preview expiry requires reconciliation"
        );
    }
    Ok(())
}

/// `komizo-box gc [--dry-run]`: owner command that collects what superseded
/// releases left on the host, or with `--dry-run` reports what it would.
pub fn gc(dry_run: bool, output: &mut dyn std::io::Write) -> Result<()> {
    ensure!(
        unsafe { libc::geteuid() } == 0,
        "release collection requires owner identity"
    );
    let store = Store::new(Path::new(observation::STATE).into())?;
    let lease = retention::try_lease(&store)?.ok_or_else(|| {
        anyhow!("a deploy is staging or another collection is running; retry when it ends")
    })?;
    let report = retention::collect(
        &retention::Context {
            store: &store,
            assets: Path::new(system::ASSETS),
            own_operation: None,
            dry_run,
        },
        &lease,
        &retention::NativeRuntime {
            engine: Engine {
                deadline: Instant::now() + Duration::from_secs(1200),
            },
        },
    )?;
    serde_json::to_writer(&mut *output, &report)?;
    output.write_all(b"\n")?;
    ensure!(
        report.errors.is_empty(),
        "release collection left {} item(s) in place; see the report",
        report.errors.len()
    );
    Ok(())
}

#[cfg(test)]
mod startup_asset_tests {
    use super::*;

    struct Fixture {
        _directory: tempfile::TempDir,
        store: Store,
        document: ReleaseDocument,
        installed: Installed,
        physical: PathBuf,
    }

    impl Fixture {
        fn new(removed: bool, assets: bool) -> Self {
            let directory =
                tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
            let store = Store::new(directory.path().join("state")).unwrap();
            let mut source: serde_json::Value = serde_json::from_slice(include_bytes!(
                "../../tests/fixtures/deployment/release.json"
            ))
            .unwrap();
            if !assets {
                source["artifacts"].as_object_mut().unwrap().remove("web");
                source["workload"]["assets"] = json!({});
                source["workload"]["routes"]
                    .as_array_mut()
                    .unwrap()
                    .remove(0);
            }
            let document = read_release(&serde_json::to_vec(&source).unwrap()).unwrap();
            store.save_release(&document).unwrap();
            let installed = Installed {
                kind: "komizo.installed".into(),
                version: 1,
                application: "mailroom".into(),
                instance: "pr-1".into(),
                release_digest: document.digest.clone(),
                operation_id: "a".repeat(32),
                desired_running: !removed,
                removed,
                expires_at: None,
                resources: Resources::default(),
                secret_snapshots: BTreeMap::new(),
            };
            store.save_installed(&installed).unwrap();
            let physical = directory.path().join("index.html");
            fs::write(&physical, b"accepted source").unwrap();
            let fixture = Self {
                _directory: directory,
                store,
                document,
                installed,
                physical,
            };
            if assets {
                store::atomic(
                    &fixture.seal_path(),
                    &canonical(&json!({"web": document_digest(b"accepted source")})).unwrap(),
                    0o600,
                )
                .unwrap();
            }
            fixture
        }

        fn seal_path(&self) -> PathBuf {
            self.store
                .root
                .join("assets")
                .join(format!("{}.json", &self.document.digest[7..]))
        }

        fn release_path(&self) -> PathBuf {
            self.store
                .root
                .join("releases")
                .join(format!("{}.json", &self.document.digest[7..]))
        }

        fn instance_path(&self) -> PathBuf {
            self.store
                .root
                .join("instances")
                .join("mailroom--pr-1.json")
        }

        fn verify_physical(&self, _: &ReleaseDocument) -> Result<()> {
            ensure!(
                document_digest(&fs::read(&self.physical)?) == document_digest(b"accepted source"),
                "physical asset changed"
            );
            Ok(())
        }
    }

    #[test]
    fn current_and_stopped_assets_remain_required_but_removed_cache_is_disposable() {
        for running in [true, false] {
            let mut fixture = Fixture::new(false, true);
            fixture.installed.desired_running = running;
            fixture.store.save_installed(&fixture.installed).unwrap();
            assert!(
                verify_startup_assets(&fixture.store, |doc| fixture.verify_physical(doc)).is_ok()
            );
            fs::write(&fixture.physical, b"changed source").unwrap();
            assert!(
                verify_startup_assets(&fixture.store, |doc| fixture.verify_physical(doc)).is_err()
            );
            fs::remove_file(&fixture.physical).unwrap();
            assert!(
                verify_startup_assets(&fixture.store, |doc| fixture.verify_physical(doc)).is_err()
            );
            // A normal removed record closes every resource and running intent.
            fixture.installed.removed = true;
            fixture.installed.desired_running = false;
            fixture.store.save_installed(&fixture.installed).unwrap();
            let paths = [
                fixture.instance_path(),
                fixture.release_path(),
                fixture.seal_path(),
            ];
            let before: Vec<_> = paths.iter().map(|path| fs::read(path).unwrap()).collect();
            verify_startup_assets(&fixture.store, |_| panic!("removed cache was accessed"))
                .unwrap();
            assert_eq!(
                before,
                paths
                    .iter()
                    .map(|path| fs::read(path).unwrap())
                    .collect::<Vec<_>>()
            );
        }
    }

    #[test]
    fn removed_ownership_still_requires_valid_release_tombstone_and_seal_metadata() {
        for invalid in [
            "running",
            "expiry",
            "resources",
            "missing-release",
            "changed-release",
            "other-application",
            "missing-seal",
            "wrong-asset",
            "bad-digest",
            "noncanonical-seal",
        ] {
            let fixture = Fixture::new(true, true);
            match invalid {
                "running" | "expiry" | "resources" => {
                    let mut value = serde_json::to_value(&fixture.installed).unwrap();
                    match invalid {
                        "running" => value["desired_running"] = json!(true),
                        "expiry" => value["expires_at"] = json!(100),
                        _ => value["resources"]["networks"] = json!({"app":{"name":"owned","id":"b".repeat(64)}}),
                    }
                    store::atomic(&fixture.instance_path(), &serde_json::to_vec(&value).unwrap(), 0o600).unwrap();
                }
                "missing-release" => fs::remove_file(fixture.release_path()).unwrap(),
                "changed-release" => {
                    let mut source: serde_json::Value = serde_json::from_slice(&fixture.document.canonical).unwrap();
                    source["source"]["revision"] = json!("b".repeat(40));
                    store::atomic(&fixture.release_path(), &canonical(&source).unwrap(), 0o600).unwrap();
                }
                "other-application" => {
                    let mut source: serde_json::Value = serde_json::from_slice(&fixture.document.canonical).unwrap();
                    source["application"] = json!("another");
                    let document = read_release(&canonical(&source).unwrap()).unwrap();
                    fixture.store.save_release(&document).unwrap();
                    let mut installed = fixture.installed.clone();
                    installed.release_digest = document.digest;
                    fixture.store.save_installed(&installed).unwrap();
                }
                "missing-seal" => fs::remove_file(fixture.seal_path()).unwrap(),
                "wrong-asset" => store::atomic(&fixture.seal_path(), &canonical(&json!({"other": document_digest(b"accepted source")})).unwrap(), 0o600).unwrap(),
                "bad-digest" => store::atomic(&fixture.seal_path(), &canonical(&json!({"web": "not-a-digest"})).unwrap(), 0o600).unwrap(),
                "noncanonical-seal" => store::atomic(&fixture.seal_path(), b"{\n  \"web\": \"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"\n}", 0o600).unwrap(),
                _ => unreachable!(),
            }
            let mut calls = 0;
            let result = verify_startup_assets(&fixture.store, |_| {
                calls += 1;
                Ok(())
            });
            assert!(
                result.is_err(),
                "invalid removed metadata accepted: {invalid}"
            );
            assert_eq!(
                calls, 0,
                "invalid metadata reached physical verifier: {invalid}"
            );
        }
    }

    #[test]
    fn releases_without_assets_do_not_acquire_a_seal_or_cache_requirement() {
        for removed in [false, true] {
            let fixture = Fixture::new(removed, false);
            fs::remove_file(&fixture.physical).unwrap();
            verify_startup_assets(&fixture.store, |document| {
                proxy::verify_assets(&fixture.store, document)
            })
            .unwrap();
            assert!(!fixture.seal_path().exists());
        }
    }
}

#[cfg(test)]
mod recovery_tests {
    use super::*;

    /// Where a backup stopped decides whether it may settle: only the
    /// program's own failure, or a refused export of a completed task.
    #[test]
    fn only_a_failed_program_or_a_refused_export_can_settle_a_backup() {
        use backup_settlement::Stopped;
        let progress = |stage, program_failed| BackupProgress {
            stage,
            task: TaskEnd {
                program_failed,
                watchdog_exited: true,
                ..TaskEnd::default()
            },
            settles: true,
        };
        for (stage, program_failed, expected) in [
            (BackupStage::Preparing, false, Stopped::Other),
            (BackupStage::Task, false, Stopped::Other),
            (BackupStage::Task, true, Stopped::ProgramFailed),
            (BackupStage::Verifying, false, Stopped::ExportRefused),
            (BackupStage::Recording, false, Stopped::Other),
        ] {
            assert_eq!(progress(stage, program_failed).stopped(), expected);
        }
    }

    /// The program of a standalone backup ends early enough for the proof, its
    /// watchdog comes after it, and neither outlives the operation.
    #[test]
    fn a_backup_program_leaves_time_for_its_cleanup() {
        let now = Instant::now();
        let limits = |remaining, timeout| {
            let (stop, watchdog) =
                backup_limits(now, now + Duration::from_secs(remaining), timeout);
            ((stop - now).as_secs(), (watchdog - now).as_secs())
        };
        assert_eq!(limits(1500, 1500), (1380, 1410));
        assert_eq!(limits(900, 900), (780, 810));
        // The policy's own limit is smaller than the time of the operation.
        assert_eq!(limits(1500, 900), (900, 930));
        assert_eq!(limits(1500, 1370), (1370, 1400));
        // A short operation gives a quarter of its time.
        assert_eq!(limits(180, 90), (90, 120));
        assert_eq!(limits(12, 90), (9, 12));
        assert_eq!(limits(0, 90), (0, 0));
        // The same request limit as the program limit: the longest lifetime
        // that the task accepts is not smaller than its watchdog.
        let end = TaskEnd {
            stop_at: Some(now),
            ..TaskEnd::default()
        };
        let program: ProtectedTask = serde_json::from_value(json!({
            "program":"/x","sha256":"x","timeout_seconds":900,"max_export_bytes":1,"services":[]
        }))
        .unwrap();
        assert_eq!(task_seconds(&program, Some(&end)), 930);
        assert_eq!(task_seconds(&program, Some(&TaskEnd::default())), 900);
        assert_eq!(task_seconds(&program, None), 900);
    }

    #[test]
    fn the_space_for_a_cleanup_is_held_once_and_released_always() {
        let fixture = ExportFixture::new();
        let id = &fixture.operation.operation_id;
        let path = cleanup_space(&fixture.store, id);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        release_cleanup_space(&fixture.store, id).unwrap();
        hold_cleanup_space(&fixture.store, id).unwrap();
        assert_eq!(fs::metadata(&path).unwrap().len(), CLEANUP_SPACE);
        assert!(hold_cleanup_space(&fixture.store, id).is_err());
        release_cleanup_space(&fixture.store, id).unwrap();
        assert!(!path.exists());
    }

    #[test]
    fn a_backup_stopped_at_its_time_limit_can_settle() {
        let mut progress = BackupProgress::standalone();
        progress.stage = BackupStage::Task;
        progress.task_end().unwrap().stopped = true;
        assert_eq!(progress.stopped(), backup_settlement::Stopped::TimeLimit);
    }

    /// Only a standalone backup asks `run_task` to finish the watchdog of a
    /// failed program. A backup inside another action passes nothing, so
    /// `run_task` takes the fence drop and reaper hand-off it always took,
    /// and never reports a program failure that could settle.
    #[test]
    fn an_embedded_backup_keeps_the_old_failed_task_path() {
        let mut embedded = BackupProgress::embedded();
        assert!(embedded.task_end().is_none());
        assert_eq!(embedded.stopped(), backup_settlement::Stopped::Other);
        embedded.stage = BackupStage::Task;
        assert_eq!(embedded.stopped(), backup_settlement::Stopped::Other);
        let mut standalone = BackupProgress::standalone();
        standalone.task_end().unwrap().program_failed = true;
        standalone.stage = BackupStage::Task;
        assert_eq!(
            standalone.stopped(),
            backup_settlement::Stopped::ProgramFailed
        );
    }

    fn task_failure() -> anyhow::Error {
        super::super::failure::Failure::new(
            super::super::failure::Reason::task_failed("backup", Some(3), None),
            "protected task did not complete successfully",
        )
        .into()
    }

    /// The failure record's context names the proof that did not hold, or
    /// says the backup left nothing behind; the typed reason is kept.
    #[test]
    fn a_settlement_names_its_outcome_and_keeps_the_task_reason() {
        use super::super::failure::{self, Reason};
        let reason = Reason::task_failed("backup", Some(3), None);
        let blocked = settlement_error(
            task_failure(),
            backup_settlement::Verdict::Blocked {
                proof: backup_settlement::Proof::Captures,
                expired: false,
            },
            Some("the cleanup failed"),
        );
        assert_eq!(
            format!("{blocked:#}"),
            "failed backup awaits owner reconciliation: captures not proven (the cleanup failed): protected task did not complete successfully"
        );
        assert!(!failure::settled(&blocked));
        assert_eq!(failure::reason(&blocked), reason);
        let expired = settlement_error(
            task_failure(),
            backup_settlement::Verdict::Blocked {
                proof: backup_settlement::Proof::Jobs,
                expired: true,
            },
            None,
        );
        assert!(format!("{expired:#}").starts_with(
            "failed backup awaits owner reconciliation: jobs not proven before the deadline: "
        ));
        let settled = settlement_error(task_failure(), backup_settlement::Verdict::Settled, None);
        assert_eq!(
            format!("{settled:#}"),
            "failed backup left nothing behind: protected task did not complete successfully"
        );
        assert!(failure::settled(&settled));
        assert_eq!(failure::reason(&settled), reason);
        // The marker is found below a later context too.
        assert!(failure::settled(&settled.context("outer")));
    }

    struct ExportFixture {
        _directory: tempfile::TempDir,
        store: Store,
        operation: Operation,
        installed: Installed,
    }
    impl ExportFixture {
        fn new() -> Self {
            let directory =
                tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
            let store = Store::new(directory.path().join("state")).unwrap();
            let operation = Operation {
                kind: "komizo.operation".into(),
                version: 1,
                operation_id: "a".repeat(32),
                application: "mailroom".into(),
                instance: "production".into(),
                release_digest: format!("sha256:{}", "d".repeat(64)),
                phase: "jobs".into(),
                ok: false,
                previous_release_digest: None,
                reconciliation_required: false,
                backup: None,
            };
            let installed = Installed {
                kind: "komizo.installed".into(),
                version: 1,
                application: "mailroom".into(),
                instance: "production".into(),
                release_digest: operation.release_digest.clone(),
                operation_id: "b".repeat(32),
                desired_running: true,
                removed: false,
                expires_at: None,
                resources: Default::default(),
                secret_snapshots: BTreeMap::new(),
            };
            Self {
                _directory: directory,
                store,
                operation,
                installed,
            }
        }
        fn facts(&self, pointer: Result<Option<Vec<u8>>>) -> BackupFacts<'_> {
            let pointer = pointer.map(|body| body.map(|body| document_digest(&body)));
            BackupFacts {
                store: &self.store,
                operation: &self.operation,
                installed: &self.installed,
                pointer,
                watchdog_exited: true,
                runner: &self.operation.operation_id,
                deadline: Instant::now() + Duration::from_secs(60),
                refused: None,
            }
        }
        fn export(&self) -> PathBuf {
            self.store
                .root
                .join("exports")
                .join(&self.operation.operation_id)
        }
        fn pointer(&self) -> PathBuf {
            backup_pointer(&self.store, &self.installed).unwrap()
        }
    }

    /// The export proof removes only the two regular partial files and
    /// their directory; anything else refuses before anything is deleted.
    #[test]
    fn the_export_proof_removes_only_partial_exports_or_nothing() {
        use backup_settlement::Facts;
        use std::os::unix::fs::symlink;
        let fixture = ExportFixture::new();
        let export = fixture.export();
        // Absent: nothing to remove.
        fixture.facts(Ok(None)).remove_export().unwrap();
        fs::create_dir_all(&export).unwrap();
        fs::write(export.join("snapshot.cms"), b"partial").unwrap();
        fs::write(export.join("receipt.json"), b"{}").unwrap();
        fixture.facts(Ok(None)).remove_export().unwrap();
        assert!(!export.exists());
        fs::create_dir_all(&export).unwrap();
        fixture.facts(Ok(None)).remove_export().unwrap();
        assert!(!export.exists());

        let elsewhere = fixture.store.root.join("elsewhere");
        fs::write(&elsewhere, b"kept").unwrap();
        type Plant = fn(&Path, &Path);
        let cases: [(&str, Plant); 4] = [
            ("symlink named as an export", |export, target| {
                symlink(target, export.join("receipt.json")).unwrap()
            }),
            ("directory named as an export", |export, _| {
                fs::create_dir(export.join("receipt.json")).unwrap()
            }),
            ("file with another name", |export, _| {
                fs::write(export.join(".capture-staging.json"), b"{}").unwrap()
            }),
            ("plaintext staging directory", |export, _| {
                fs::create_dir(export.join(".export-1")).unwrap()
            }),
        ];
        for (name, plant) in cases {
            fs::create_dir_all(&export).unwrap();
            fs::write(export.join("snapshot.cms"), b"partial").unwrap();
            plant(&export, &elsewhere);
            assert!(fixture.facts(Ok(None)).remove_export().is_err(), "{name}");
            assert!(export.join("snapshot.cms").is_file(), "{name}");
            assert_eq!(fs::read_dir(&export).unwrap().count(), 2, "{name}");
            fs::remove_dir_all(&export).unwrap();
        }
        // A link in place of the export directory refuses and keeps both.
        let target = fixture.store.root.join("target");
        fs::create_dir(&target).unwrap();
        fs::write(target.join("snapshot.cms"), b"kept").unwrap();
        fs::create_dir_all(export.parent().unwrap()).unwrap();
        symlink(&target, &export).unwrap();
        assert!(fixture.facts(Ok(None)).remove_export().is_err());
        assert!(export.symlink_metadata().unwrap().file_type().is_symlink());
        assert!(target.join("snapshot.cms").is_file());
        assert_eq!(fs::read(&elsewhere).unwrap(), b"kept");
    }

    /// The backup pointer must hold exactly the bytes it held before the
    /// backup, including being absent both times.
    #[test]
    fn the_backup_pointer_proof_compares_exact_bytes() {
        use backup_settlement::Facts;
        let fixture = ExportFixture::new();
        let path = fixture.pointer();
        let before = br#"{"operation_id":"before"}"#.to_vec();
        // Absent before and after.
        assert!(fixture.facts(Ok(None)).pointer_unchanged().unwrap());
        // Absent before, present after.
        store::atomic(&path, &before, 0o600).unwrap();
        assert!(!fixture.facts(Ok(None)).pointer_unchanged().unwrap());
        // Identical bytes.
        assert!(
            fixture
                .facts(Ok(Some(before.clone())))
                .pointer_unchanged()
                .unwrap()
        );
        // Changed bytes, even when equal as JSON.
        store::atomic(&path, br#"{"operation_id": "before"}"#, 0o600).unwrap();
        assert!(
            !fixture
                .facts(Ok(Some(before.clone())))
                .pointer_unchanged()
                .unwrap()
        );
        // Present before, absent after.
        fs::remove_file(&path).unwrap();
        assert!(!fixture.facts(Ok(Some(before))).pointer_unchanged().unwrap());
        // The first read failed: unproven whatever is there now.
        assert!(
            fixture
                .facts(Err(anyhow!("unreadable")))
                .pointer_unchanged()
                .is_err()
        );
        // The value read before the backup is what the proof compares with.
        assert_eq!(
            backup_pointer_digest(&fixture.store, &fixture.installed).unwrap(),
            None
        );
    }

    /// A failed backup's own capture cleanup task passes the admission
    /// check of a later owner recovery; a cleanup task of any other
    /// admission, or one that selects another operation, does not.
    #[cfg(target_os = "linux")]
    #[test]
    fn only_recovery_or_the_failed_backup_itself_may_own_a_cleanup_task() {
        let refusal = "cleanup task does not select its admitted interrupted operation";
        let id = "a".repeat(32);
        for (action, selected, allowed) in [
            ("backup", id.clone(), true),
            ("backup", "b".repeat(32), false),
            ("deploy", id.clone(), false),
            ("start", id.clone(), false),
        ] {
            let directory =
                tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
            let store = Store::new(directory.path().join("state")).unwrap();
            let journal = store.root.join("journal").join(&id);
            let request = canonical(&json!({"kind":"komizo.capture-reconcile","version":1,
                "application":"mailroom","instance":"production","operation_id":selected,
                "deadline_unix":1}))
            .unwrap();
            store::atomic(&journal.join("reconcile-request.json"), &request, 0o600).unwrap();
            let digest = format!("sha256:{}", "c".repeat(64));
            let intent = TaskIntent {
                kind: "komizo.task".into(),
                version: 1,
                application: "mailroom".into(),
                instance: "production".into(),
                operation_id: id.clone(),
                task: "reconcile".into(),
                unit: format!("komizo-reconcile-{id}.service"),
                unit_sha256: digest.clone(),
                program: "/usr/local/lib/komizo/backup.bundle".into(),
                program_sha256: digest,
                request_sha256: document_digest(&request),
                request_operation_id: selected.clone(),
                environment: BTreeMap::new(),
                boot_id: "boot".into(),
                deadline_monotonic_ns: 1,
            };
            store::atomic(
                &journal.join("reconcile-task.json"),
                &serde_json::to_vec(&intent).unwrap(),
                0o600,
            )
            .unwrap();
            store::atomic(
                &journal.join("admission.json"),
                &serde_json::to_vec(&json!({"kind":"komizo.admission","version":1,
                    "operation_id":id,"action":action,"target_operation":null}))
                .unwrap(),
                0o600,
            )
            .unwrap();
            let operation = Operation {
                kind: "komizo.operation".into(),
                version: 1,
                operation_id: id.clone(),
                application: "mailroom".into(),
                instance: "production".into(),
                release_digest: format!("sha256:{}", "d".repeat(64)),
                phase: "needs_reconciliation".into(),
                ok: false,
                previous_release_digest: None,
                reconciliation_required: true,
                backup: None,
            };
            let system = System {
                deadline: Instant::now() + Duration::from_secs(5),
            };
            // Past the admission check the host's own task groups decide;
            // only the admission refusal is asserted here.
            let refused = reconcile_tasks(&store, &operation, &system)
                .err()
                .is_some_and(|error| format!("{error:#}").contains(refusal));
            assert_eq!(refused, !allowed, "{action} selecting {selected}");
        }
    }
    #[test]
    fn only_fully_verified_healthy_reads_skip_the_effect_lease_boundary() {
        assert!(!maintenance_commit_required(&Ok(Some(true)), false, None));
        for (probed, checked) in [(true, None), (true, Some(100)), (false, Some(100))] {
            assert!(maintenance_commit_required(
                &Ok(Some(true)),
                probed,
                checked
            ));
        }
        for observed in [
            Ok(Some(false)),
            Ok(None),
            Err(anyhow!("live kernel ownership refused")),
        ] {
            assert!(maintenance_commit_required(&observed, false, None));
            assert!(maintenance_commit_required(&observed, true, None));
        }
    }

    #[test]
    fn service_observation_discards_replaced_or_restarted_process_generations() {
        let observed = json!({"Id":"a".repeat(64),"State":{"Running":true,"Pid":123,"StartedAt":"2026-11-11T00:00:00Z"}});
        assert!(same_service_generation(&observed, &observed));
        let mut terminal = observed.clone();
        terminal["State"]["Running"] = json!(false);
        terminal["State"]["Pid"] = json!(0);
        assert!(same_service_generation(&observed, &terminal));
        let mut changed = observed.clone();
        changed["Id"] = json!("b".repeat(64));
        assert!(!same_service_generation(&observed, &changed));
        changed = observed.clone();
        changed["State"]["StartedAt"] = json!("2026-11-11T00:00:01Z");
        assert!(!same_service_generation(&observed, &changed));
        changed = observed.clone();
        changed["State"]["Pid"] = json!(124);
        assert!(!same_service_generation(&observed, &changed));
        assert!(!same_service_generation(&terminal, &observed));
    }

    #[test]
    fn health_schedule_honors_start_period_interval_and_exact_native_identity() {
        let health = Health {
            command: vec!["/app/health".into()],
            interval_seconds: 30,
            timeout_seconds: 3,
            retries: 3,
            start_period_seconds: 60,
            start_interval_seconds: Some(2),
        };
        let started = "2026-11-11T00:00:00Z";
        let epoch = chrono::DateTime::parse_from_rfc3339(started)
            .unwrap()
            .timestamp();
        assert_eq!(health_interval(&health, started, epoch + 59).unwrap(), 2);
        assert_eq!(health_interval(&health, started, epoch + 60).unwrap(), 30);
        assert!(health_interval(&health, "missing", epoch).is_err());
        let id = "a".repeat(64);
        let previous = json!({"kind":"komizo.probe","version":1,"container_id":id,"started_at":started,"checked_at":epoch});
        assert!(!probe_due(Some(&previous), &id, started, epoch + 29, 30).unwrap());
        assert!(probe_due(Some(&previous), &id, started, epoch + 30, 30).unwrap());
        assert!(probe_due(Some(&previous), &"b".repeat(64), started, epoch + 1, 30).unwrap());
        assert!(probe_due(Some(&json!({})), &id, started, epoch, 30).is_err());
        // Native restarts preserve CID. The old generation must not suppress
        // the first probe for an hour when the new start period is zero.
        assert!(!probe_due(Some(&previous), &id, started, epoch + 1, 3600).unwrap());
        assert!(
            probe_due(
                Some(&previous),
                &id,
                "2026-11-11T00:00:01Z",
                epoch + 1,
                3600
            )
            .unwrap()
        );
        let mut legacy = previous.clone();
        legacy.as_object_mut().unwrap().remove("started_at");
        assert!(probe_due(Some(&legacy), &id, started, epoch + 1, 3600).is_err());
        let mut foreign = previous.clone();
        foreign["unexpected"] = json!(true);
        assert!(probe_due(Some(&foreign), &id, started, epoch + 1, 3600).is_err());
        assert!(probe_due(None, &id, "invalid", epoch, 3600).is_err());
        assert!(probe_due(None, "foreign", started, epoch, 3600).is_err());
    }

    #[test]
    fn every_early_return_has_its_own_reason() {
        // Each silent-return site must name itself uniquely, or the record
        // cannot tell the next investigation which one fired.
        let source = include_str!("native.rs");
        let body = &source[source.find("fn maintain_service_traced").unwrap()..];
        let body = &body[..body.find("fn maintenance_eligible").unwrap()];
        let mut reasons = Vec::new();
        for marker in ["trace.skip(\"", "trace.absent_at(reason, \""] {
            let mut rest = body;
            while let Some(at) = rest.find(marker) {
                rest = &rest[at + marker.len()..];
                reasons.push(format!("{marker}{}", &rest[..rest.find('"').unwrap()]));
            }
        }
        assert!(reasons.len() >= 14, "{reasons:?}");
        let unique = reasons.iter().collect::<BTreeSet<_>>();
        assert_eq!(
            unique.len(),
            reasons.len(),
            "duplicate reason in {reasons:?}"
        );
    }

    #[test]
    fn a_refusal_by_the_present_policy_has_its_own_stage() {
        let trace = Trace {
            stage: "snapshot",
            ..Default::default()
        };
        let refusal = Err::<(), _>(anyhow!("route is outside admitted hostnames"))
            .context(present_policy::Refused::NotAdmitted);
        let pass = trace.pass(&refusal);
        assert_eq!(pass.outcome, "error");
        assert_eq!(pass.stage.as_deref(), Some("policy"));
        assert_eq!(
            pass.error.as_deref(),
            Some(
                "the present policy refuses the installed release; change the policy or deploy: route is outside admitted hostnames"
            )
        );
        let other = trace.pass(&Err(anyhow!("unit has no protected ownership record")));
        assert_eq!(other.stage.as_deref(), Some("snapshot"));
    }

    #[test]
    fn absent_authority_names_what_was_missing_and_only_ineligibility_clears_timers() {
        let mut trace = Trace::default();
        trace.absent_at("not-eligible", "before-restart").unwrap();
        assert!(trace.ineligible);
        assert_eq!(
            trace.skipped.as_deref(),
            Some("not-eligible-before-restart")
        );
        let mut trace = Trace::default();
        trace.absent("no-service-record").unwrap();
        assert!(!trace.ineligible);
        assert_eq!(trace.skipped.as_deref(), Some("no-service-record"));
    }

    #[test]
    fn pass_results_classify_into_outcomes_and_only_reading_failures_are_benign() {
        let unavailable = || -> Result<()> {
            Err(anyhow::Error::new(
                super::super::engine::NoReading::for_test("podman hung"),
            ))
        };
        // A failed read while reading is a skip that keeps its text.
        for stage in ["inspect-container", "observe-health"] {
            let (outcome, stage, error) = classify(&unavailable(), stage, None, None);
            assert_eq!(outcome, "skipped:engine-unavailable");
            assert!(stage.is_none() && error.unwrap().contains("podman hung"));
        }
        // The same failure while stopping or starting is an error with its stage.
        for stage in [
            "restart-start",
            "stop-service",
            "commit-inspect",
            "probe-unavailable",
        ] {
            let (outcome, recorded, error) = classify(&unavailable(), stage, None, None);
            assert_eq!(outcome, "error");
            assert_eq!(recorded.as_deref(), Some(stage));
            assert!(error.is_some());
        }
        let refused: Result<()> = Err(anyhow!("service start refused"));
        let (outcome, stage, _) = classify(&refused, "start-guard", None, None);
        assert_eq!(
            (outcome.as_str(), stage.as_deref()),
            ("error", Some("start-guard"))
        );
        let (outcome, _, error) =
            classify(&Ok(()), "x", Some("unhealthy-unconfirmed"), Some("slow"));
        assert_eq!(outcome, "skipped:unhealthy-unconfirmed");
        assert_eq!(error.as_deref(), Some("slow"));
        assert_eq!(classify(&Ok(()), "x", None, None).0, "ok");
    }

    #[test]
    fn service_fingerprint_changes_with_the_instance_release_and_container() {
        let record = |id: &str| store::ContainerRecord {
            name: "kmz-web".into(),
            id: id.into(),
            image: "unused".into(),
            config_digest: format!("sha256:{}", "b".repeat(64)),
            release_digest: format!("sha256:{}", "a".repeat(64)),
            ownership: "c".repeat(32),
            unit_sha256: format!("sha256:{}", "d".repeat(64)),
            volumes: BTreeMap::new(),
        };
        let mut installed = Installed {
            kind: "komizo.installed".into(),
            version: 1,
            application: "mailroom".into(),
            instance: "production".into(),
            release_digest: format!("sha256:{}", "a".repeat(64)),
            operation_id: "a".repeat(32),
            desired_running: true,
            removed: false,
            expires_at: None,
            resources: Resources::default(),
            secret_snapshots: BTreeMap::new(),
        };
        installed
            .resources
            .containers
            .insert("web".into(), record(&"1".repeat(64)));
        let base = service_fingerprint(&installed, "web");
        assert_eq!(base, service_fingerprint(&installed.clone(), "web"));
        let mut other = installed.clone();
        other.operation_id = "b".repeat(32);
        assert_ne!(base, service_fingerprint(&other, "web"));
        let mut other = installed.clone();
        other.release_digest = format!("sha256:{}", "e".repeat(64));
        assert_ne!(base, service_fingerprint(&other, "web"));
        let mut other = installed.clone();
        other.desired_running = false;
        assert_ne!(base, service_fingerprint(&other, "web"));
        let mut other = installed.clone();
        other
            .resources
            .containers
            .insert("web".into(), record(&"2".repeat(64)));
        assert_ne!(base, service_fingerprint(&other, "web"));
        // Another service's record does not change this service's identity.
        other
            .resources
            .containers
            .insert("worker".into(), record(&"3".repeat(64)));
        assert_ne!(
            service_fingerprint(&other, "worker"),
            service_fingerprint(&other, "web")
        );
    }

    fn world_judge(
        readings: &std::cell::RefCell<(
            service_maintenance::Observed,
            Vec<service_maintenance::Observed>,
        )>,
        verdict: service_maintenance::Verdict,
    ) -> impl FnOnce(service_maintenance::Observed) -> service_maintenance::Verdict + '_ {
        move |kind| {
            readings.borrow_mut().1.push(kind);
            verdict
        }
    }

    #[test]
    fn decisions_map_closure_results_to_readings_and_verdicts_to_actions() {
        use service_maintenance::{Observed, Verdict};
        let seen = std::cell::RefCell::new((Observed::Healthy, Vec::new()));
        let hung = || -> Result<Option<bool>> {
            Err(anyhow::Error::new(
                super::super::engine::NoReading::for_test("probe hung"),
            ))
        };
        // A hung probe is no reading; the judge says wait, so nothing happens.
        let waiting = decide(
            hung(),
            false,
            true,
            false,
            world_judge(&seen, Verdict::Wait("engine-unavailable")),
        );
        assert!(matches!(waiting.observed, Ok(None)));
        assert_eq!(waiting.skipped, Some("engine-unavailable"));
        assert!(waiting.no_reading.unwrap().contains("probe hung"));
        // Past the bound the action is a graceful restart marked stuck, not an error.
        let gave_up = decide(
            hung(),
            false,
            true,
            false,
            world_judge(&seen, Verdict::GiveUp),
        );
        assert!(matches!(gave_up.observed, Ok(Some(false))));
        assert_eq!(gave_up.force_stuck, Some("probe-unavailable"));
        // Proof failures keep the immediate cleanup path.
        let failed = decide(
            Err(anyhow!("cgroup escaped")),
            false,
            true,
            false,
            world_judge(&seen, Verdict::Kill),
        );
        assert!(
            failed
                .observed
                .unwrap_err()
                .to_string()
                .contains("cgroup escaped")
        );
        // Unhealthy running carries whether this pass probed; stopped does not.
        let _ = decide(
            Ok(Some(false)),
            true,
            true,
            false,
            world_judge(&seen, Verdict::Restart),
        );
        let _ = decide(
            Ok(Some(false)),
            false,
            false,
            false,
            world_judge(&seen, Verdict::Restart),
        );
        let _ = decide(
            Ok(None),
            false,
            true,
            false,
            world_judge(&seen, Verdict::Keep),
        );
        let healthy = decide(
            Ok(Some(true)),
            false,
            false,
            true,
            world_judge(&seen, Verdict::Keep),
        );
        assert!(healthy.steady && healthy.healthy && matches!(healthy.observed, Ok(Some(true))));
        let unconfirmed = decide(
            Ok(Some(false)),
            true,
            false,
            false,
            world_judge(&seen, Verdict::Wait("unhealthy-unconfirmed")),
        );
        assert!(matches!(unconfirmed.observed, Ok(None)));
        assert_eq!(
            seen.borrow().1,
            vec![
                Observed::NoReading,
                Observed::NoReading,
                Observed::Failed,
                Observed::Unhealthy { probed: true },
                Observed::NotRunning,
                Observed::Unreadable,
                Observed::Healthy,
                Observed::Unhealthy { probed: false },
            ]
        );
        // A suppressed bound is visible, and long suppression is stuck.
        let short = decide(
            hung(),
            false,
            true,
            false,
            world_judge(&seen, Verdict::Suppressed { long: false }),
        );
        assert_eq!(short.skipped, Some("probe-unavailable-suppressed"));
        assert!(short.force_stuck.is_none() && matches!(short.observed, Ok(None)));
        let long = decide(
            hung(),
            false,
            true,
            false,
            world_judge(&seen, Verdict::Suppressed { long: true }),
        );
        assert_eq!(long.force_stuck, Some("probe-unavailable-suppressed"));
        // A healthy reading only counts as steady when the judge kept it.
        let waited = decide(Ok(Some(true)), false, false, true, |_| Verdict::Wait("x"));
        assert!(!waited.steady);
    }

    #[test]
    fn a_due_unhealthy_sighting_forces_a_probe_without_waiting_for_the_interval() {
        assert!(probe_wanted(true, || panic!("interval is not consulted")).unwrap());
        assert!(probe_wanted(false, || Ok(true)).unwrap());
        assert!(!probe_wanted(false, || Ok(false)).unwrap());
        assert!(probe_wanted(false, || Err(anyhow!("probe record unreadable"))).is_err());
    }

    #[test]
    fn a_started_container_counts_as_a_restart_even_when_a_later_step_fails() {
        let trace = Trace {
            stage: "restart-readiness",
            restarted: true,
            ..Default::default()
        };
        let failed: Result<()> = Err(anyhow!("readiness failed"));
        let pass = trace.pass(&failed);
        assert!(pass.restarted);
        assert_eq!(pass.outcome, "error");
        assert_eq!(pass.stage.as_deref(), Some("restart-readiness"));
        assert!(!Trace::default().pass(&Ok(())).restarted);
    }

    #[test]
    fn an_exited_restart_cancels_in_flight_readiness() {
        use std::cell::Cell;

        struct Request<'a>(&'a Cell<bool>);
        impl Drop for Request<'_> {
            fn drop(&mut self) {
                self.0.set(true);
            }
        }

        let checks = Cell::new(0);
        let cancelled = Cell::new(false);
        let ready = readiness_runtime()
            .unwrap()
            .block_on(wait_after_restart(
                async {
                    let _request = Request(&cancelled);
                    std::future::pending().await
                },
                || {
                    checks.set(checks.get() + 1);
                    checks.get() == 2
                },
            ))
            .unwrap();
        assert!(!ready);
        assert!(cancelled.get());
    }

    #[test]
    fn a_live_restart_keeps_its_slow_readiness_request_and_its_errors() {
        let runtime = readiness_runtime().unwrap();
        let ready = runtime
            .block_on(wait_after_restart(
                async {
                    tokio::time::sleep(Duration::from_millis(550)).await;
                    Ok(())
                },
                || false,
            ))
            .unwrap();
        assert!(ready);
        let error = runtime
            .block_on(wait_after_restart(
                async { Err(anyhow!("readiness refused")) },
                || false,
            ))
            .unwrap_err();
        assert_eq!(error.to_string(), "readiness refused");
    }

    #[test]
    fn unavailable_health_observations_never_promote_stale_success_or_hide_failure() {
        for status in ["healthy", "starting"] {
            assert_eq!(health_observation(status, true).unwrap(), None);
            assert_eq!(health_observation(status, false).unwrap(), Some(true));
        }
        for unavailable in [true, false] {
            assert_eq!(
                health_observation("unhealthy", unavailable).unwrap(),
                Some(false)
            );
            for unknown in ["", "missing", "exited", "private-sentinel"] {
                assert!(health_observation(unknown, unavailable).is_err());
            }
        }
    }

    #[test]
    fn service_restart_backoff_is_finite_and_unknown_native_states_never_start() {
        let record = store::ContainerRecord {
            name: "synthetic".into(),
            id: "a".repeat(64),
            image: "unused".into(),
            config_digest: format!("sha256:{}", "b".repeat(64)),
            release_digest: format!("sha256:{}", "c".repeat(64)),
            ownership: "d".repeat(32),
            unit_sha256: format!("sha256:{}", "e".repeat(64)),
            volumes: BTreeMap::new(),
        };
        let previous = json!({"kind":"komizo.service-backoff","version":1,"container_id":record.id,
            "unit_sha256":record.unit_sha256,"attempted_at":100});
        assert!(!restart_due(Some(&previous), &record, 102).unwrap());
        assert!(restart_due(Some(&previous), &record, 103).unwrap());
        assert!(!restart_due(Some(&previous), &record, 99).unwrap());
        let mut replacement = record.clone();
        replacement.id = "f".repeat(64);
        assert!(restart_due(Some(&previous), &replacement, 101).unwrap());
        assert!(
            unstarted_service(
                &json!({"State":{"Status":"created","Running":false,"Paused":false,"Pid":0}})
            )
            .is_ok()
        );
        assert!(
            unstarted_service(
                &json!({"State":{"Status":"exited","Running":false,"Paused":false,"Pid":0}})
            )
            .is_err()
        );
        for status in ["configured", "created", "exited", "stopped"] {
            stopped_service(
                &json!({"State":{"Status":status,"Running":false,"Paused":false,"Pid":0}}),
            )
            .unwrap();
        }
        for state in [
            json!({}),
            json!({"Status":"unknown","Running":false,"Paused":false,"Pid":0}),
            json!({"Status":"running","Running":true,"Paused":false,"Pid":42}),
            json!({"Status":"exited","Running":false,"Paused":false,"Pid":42}),
        ] {
            assert!(stopped_service(&json!({"State":state})).is_err());
        }
    }

    fn service_creation_fixture() -> (
        tempfile::TempDir,
        Store,
        ReleaseDocument,
        Installed,
        Operation,
        ServiceIntent,
    ) {
        let document = read_release(include_bytes!(
            "../../tests/fixtures/deployment/release.json"
        ))
        .unwrap();
        let Artifact::Image {
            reference,
            config_digest,
            ..
        } = &document.release.artifacts["api"]
        else {
            panic!()
        };
        let directory = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
        let store = Store::new(directory.path().join("state")).unwrap();
        let environment = store.root.join("runtime.env");
        let secret = b"TOKEN=synthetic-only\n";
        store::atomic(&environment, secret, 0o600).unwrap();
        let installed = Installed {
            kind: "komizo.installed".into(),
            version: 1,
            application: "mailroom".into(),
            instance: "production".into(),
            release_digest: document.digest.clone(),
            operation_id: "a".repeat(32),
            desired_running: false,
            removed: false,
            expires_at: None,
            resources: Resources {
                networks: BTreeMap::from([(
                    "backend".into(),
                    ObjectRecord {
                        name: "kmz-owned-network".into(),
                        id: "c".repeat(64),
                    },
                )]),
                ..Default::default()
            },
            secret_snapshots: BTreeMap::from([(
                "runtime".into(),
                secrets::Snapshot {
                    generation: "synthetic-generation".into(),
                    path: environment.to_str().unwrap().into(),
                    sha256: document_digest(secret),
                },
            )]),
        };
        let operation = Operation {
            kind: "komizo.operation".into(),
            version: 1,
            operation_id: installed.operation_id.clone(),
            application: installed.application.clone(),
            instance: installed.instance.clone(),
            release_digest: document.digest.clone(),
            phase: "needs_reconciliation".into(),
            ok: false,
            previous_release_digest: None,
            reconciliation_required: true,
            backup: None,
        };
        let body = String::from_utf8(
            service_configuration(&store, &installed, &document, "api", &"b".repeat(32), true)
                .unwrap()
                .bytes()
                .unwrap(),
        )
        .unwrap();
        let intent = ServiceIntent {
            kind: "komizo.service-creation".into(),
            version: 1,
            application: installed.application.clone(),
            instance: installed.instance.clone(),
            operation_id: operation.operation_id.clone(),
            release_digest: document.digest.clone(),
            service: "api".into(),
            record: store::ContainerRecord {
                name: format!(
                    "{}-api",
                    units::namespace("mailroom", "production").unwrap()
                ),
                id: String::new(),
                image: reference.clone(),
                config_digest: config_digest.clone(),
                release_digest: document.digest.clone(),
                ownership: "b".repeat(32),
                unit_sha256: document_digest(body.as_bytes()),
                volumes: BTreeMap::new(),
            },
            unit_body: Some(body),
        };
        (directory, store, document, installed, operation, intent)
    }

    #[test]
    fn service_startup_context_stays_in_the_protected_journal() {
        let (_directory, store, document, mut installed, mut operation, intent) =
            service_creation_fixture();
        installed
            .resources
            .containers
            .insert("api".into(), intent.record);
        installed.desired_running = true;
        store.save_release(&document).unwrap();
        store.save_installed(&installed).unwrap();
        let policy: Policy = serde_json::from_value(json!({
            "kind":"komizo.policy","version":1,"application":installed.application,
            "authority":{"kind":"owner"},"artifact_prefixes":["ghcr.io/example/mailroom"],
            "hostnames":["mail.example"], "limits":document.release.workload.services["api"].limits
        }))
        .unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        // The isolated Store has no protected unit ledger. Configuration must
        // fail before the first engine command or cgroup change.
        let error = start_service(
            &store,
            &policy,
            &mut installed,
            &document,
            "api",
            &Engine { deadline },
            &System { deadline },
        )
        .unwrap_err()
        .context("untrusted extra context with a private credential");
        assert!(installed.resources.containers["api"].id.is_empty());
        operation.phase = "jobs".into();
        operation.reconciliation_required = false;
        let request: Request = serde_json::from_value(json!({
            "kind":"komizo.request","version":1,"authority":"owner","action":"start",
            "application":operation.application,"instance":operation.instance,
            "release_digest":operation.release_digest,"nonce":"c".repeat(32),
            "issued_at":1000,"expires_at":1120,"proof":""
        }))
        .unwrap();
        controller::record_failure(&store, &request, &operation, Some(&error)).unwrap();
        let failure = store
            .root
            .join("journal")
            .join(&operation.operation_id)
            .join("failure.json");
        let journal =
            bounded_value(&store::read_protected(&failure, 16384).unwrap(), 16384).unwrap();
        assert_eq!(
            fs::metadata(failure).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(journal["phase"], "jobs");
        assert_eq!(journal["code"], "jobs_failed");
        assert_eq!(
            journal["context"],
            "service=api stage=configure category=missing-file"
        );

        operation.transition("needs_reconciliation").unwrap();
        let receipt = serde_json::to_value(operation).unwrap();
        assert!(serde_json::from_value::<Operation>(receipt.clone()).is_ok());
        assert!(receipt.get("context").is_none());
        assert!(receipt.get("failure").is_none());
        let mut with_failure = receipt;
        with_failure["failure"] = journal;
        assert!(serde_json::from_value::<Operation>(with_failure).is_err());
    }

    #[test]
    fn unknown_service_startup_errors_use_only_bounded_allowlisted_context() {
        let cause = anyhow::Error::new(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "PRIVATE_REGISTRY_TOKEN TOKEN=synthetic-only /protected/native-output\n",
        ))
        .context("untrusted stderr with an unrecognized credential");
        assert_eq!(
            StartupFailure::new("api", StartupStage::Start, &cause, true).to_string(),
            "service=api stage=start category=missing-file cleanup=unproven"
        );
        let error = anyhow!("deadline exceeded\nsecret={}", "private".repeat(1000));
        let diagnostic = StartupFailure::new("bad\nname", StartupStage::Guard, &error, false);
        assert_eq!(
            diagnostic.to_string(),
            "service=<invalid> stage=guard category=check-failed"
        );
        let name = "a".repeat(63);
        let diagnostic = StartupFailure::new(&name, StartupStage::HealthProbe, &error, true);
        assert_eq!(
            diagnostic.to_string(),
            format!("service={name} stage=health-probe category=check-failed cleanup=unproven")
        );
        assert!(diagnostic.to_string().len() <= 160);
    }

    #[test]
    fn service_creation_recovery_accepts_current_stopped_identity_and_preserves_original_intent() {
        let (_directory, store, document, mut installed, operation, intent) =
            service_creation_fixture();
        let original = serde_json::to_vec(&intent).unwrap();
        installed.desired_running = true;
        installed
            .resources
            .containers
            .insert("api".into(), intent.record.clone());
        validate_service_intent(&store, &intent, &operation, &installed, &document).unwrap();
        assert_eq!(
            accepted_service_creation_record(&store, &intent, &installed, &document)
                .unwrap()
                .unit_sha256,
            intent.record.unit_sha256
        );
        // Normal Stop retains this creation's source/token and operation ID,
        // changing only desired state and the accepted service configuration.
        installed.desired_running = false;
        let mut stopped =
            units::ServiceConfig::parse(intent.unit_body.as_ref().unwrap().as_bytes()).unwrap();
        stopped.wanted = false;
        let hash = document_digest(&stopped.bytes().unwrap());
        let record = installed.resources.containers.get_mut("api").unwrap();
        record.unit_sha256 = hash.clone();
        record.id = "c".repeat(64);
        let before = serde_json::to_vec(&installed).unwrap();
        let accepted =
            accepted_service_creation_record(&store, &intent, &installed, &document).unwrap();
        assert_eq!(accepted.unit_sha256, hash);
        assert_eq!(accepted.id, "c".repeat(64));
        assert_ne!(accepted.unit_sha256, intent.record.unit_sha256);
        assert_eq!(installed.operation_id, operation.operation_id);
        assert_eq!(serde_json::to_vec(&installed).unwrap(), before);
        assert_eq!(serde_json::to_vec(&intent).unwrap(), original);
        validate_service_intent(&store, &intent, &operation, &installed, &document).unwrap();
    }

    #[test]
    fn service_creation_recovery_refuses_foreign_record_even_with_its_own_canonical_hash() {
        let (_directory, store, document, mut installed, _operation, intent) =
            service_creation_fixture();
        installed.desired_running = true;
        installed
            .resources
            .containers
            .insert("api".into(), intent.record.clone());
        for field in ["ownership", "name", "image", "config", "release", "volumes"] {
            let mut candidate = installed.clone();
            let record = candidate.resources.containers.get_mut("api").unwrap();
            match field {
                "ownership" => record.ownership = "f".repeat(32),
                "name" => record.name = format!("{}-foreign", units::namespace("mailroom", "production").unwrap()),
                "image" => record.image = "registry.example.test/foreign@sha256:0000000000000000000000000000000000000000000000000000000000000000".into(),
                "config" => record.config_digest = format!("sha256:{}", "f".repeat(64)),
                "release" => record.release_digest = format!("sha256:{}", "f".repeat(64)),
                "volumes" => { record.volumes.insert("foreign".into(), "foreign-volume".into()); },
                _ => unreachable!(),
            }
            let ownership = record.ownership.clone();
            let hash = document_digest(
                &service_configuration(&store, &candidate, &document, "api", &ownership, true)
                    .unwrap()
                    .bytes()
                    .unwrap(),
            );
            candidate
                .resources
                .containers
                .get_mut("api")
                .unwrap()
                .unit_sha256 = hash;
            assert!(
                accepted_service_creation_record(&store, &intent, &candidate, &document).is_err(),
                "{field}"
            );
        }
    }

    #[test]
    fn service_creation_recovery_requires_exact_hash_and_complete_current_wanted_configuration() {
        let (_directory, store, document, mut installed, operation, mut intent) =
            service_creation_fixture();
        installed
            .resources
            .containers
            .insert("api".into(), intent.record.clone());
        // The old wanted=true bytes cannot stand in for current stopped state.
        assert!(accepted_service_creation_record(&store, &intent, &installed, &document).is_err());
        let mut config =
            units::ServiceConfig::parse(intent.unit_body.as_ref().unwrap().as_bytes()).unwrap();
        config.wanted = false;
        installed
            .resources
            .containers
            .get_mut("api")
            .unwrap()
            .unit_sha256 = document_digest(&config.bytes().unwrap());
        accepted_service_creation_record(&store, &intent, &installed, &document).unwrap();
        for field in ["hash", "wanted", "command", "options"] {
            let mut candidate = installed.clone();
            let mut changed = config.clone();
            match field {
                "hash" => {}
                "wanted" => changed.wanted = true,
                "command" => changed.command.push("unadmitted".into()),
                "options" => changed.options.push("--privileged".into()),
                _ => unreachable!(),
            }
            candidate
                .resources
                .containers
                .get_mut("api")
                .unwrap()
                .unit_sha256 = if field == "hash" {
                format!("sha256:{}", "f".repeat(64))
            } else {
                document_digest(&changed.bytes().unwrap())
            };
            assert!(
                accepted_service_creation_record(&store, &intent, &candidate, &document).is_err(),
                "{field}"
            );
        }
        // Recovery still authenticates the immutable original running body.
        intent.unit_body = Some(String::from_utf8(config.bytes().unwrap()).unwrap());
        intent.record.unit_sha256 = document_digest(intent.unit_body.as_ref().unwrap().as_bytes());
        assert!(
            validate_service_intent(&store, &intent, &operation, &installed, &document).is_err()
        );
        installed.resources.containers.clear();
        installed.desired_running = true;
        assert!(accepted_service_creation_record(&store, &intent, &installed, &document).is_err());
    }

    #[test]
    fn service_creation_and_removal_intents_bind_exact_source_token_unit_and_volume_authority() {
        let (_directory, store, document, installed, operation, mut intent) =
            service_creation_fixture();
        validate_service_intent(&store, &intent, &operation, &installed, &document).unwrap();
        assert_eq!(service_epoch(&store, &installed).unwrap(), None);
        advance_service_epoch(&store, &installed).unwrap();
        let first_epoch = service_epoch(&store, &installed).unwrap().unwrap();
        assert!(hex(&first_epoch, 32));
        advance_service_epoch(&store, &installed).unwrap();
        assert_ne!(
            service_epoch(&store, &installed).unwrap().unwrap(),
            first_epoch
        );
        let epoch_path = service_epoch_path(&store, &installed).unwrap();
        let mut foreign: serde_json::Value =
            serde_json::from_slice(&store::read_protected(&epoch_path, 4096).unwrap()).unwrap();
        foreign["instance"] = json!("foreign");
        store::atomic(&epoch_path, &canonical(&foreign).unwrap(), 0o600).unwrap();
        assert!(service_epoch(&store, &installed).is_err());
        advance_service_epoch(&store, &installed).unwrap();
        fs::set_permissions(&epoch_path, fs::Permissions::from_mode(0o666)).unwrap();
        assert!(service_epoch(&store, &installed).is_err());
        fs::set_permissions(&epoch_path, fs::Permissions::from_mode(0o600)).unwrap();
        let original_body = intent.unit_body.clone().unwrap();
        let mut forged = units::ServiceConfig::parse(original_body.as_bytes()).unwrap();
        forged.command.push("unadmitted".into());
        let forged_body = String::from_utf8(forged.bytes().unwrap()).unwrap();
        intent.record.unit_sha256 = document_digest(forged_body.as_bytes());
        intent.unit_body = Some(forged_body);
        assert!(
            validate_service_intent(&store, &intent, &operation, &installed, &document).is_err()
        );
        intent.record.unit_sha256 = document_digest(original_body.as_bytes());
        intent.unit_body = Some(original_body);
        let mut ready = operation.clone();
        ready.phase = "ready".into();
        ready.ok = true;
        ready.reconciliation_required = false;
        let mut desired = installed.clone();
        desired.desired_running = true;
        assert!(maintenance_eligible(&desired, &ready, false, 100));
        assert!(!maintenance_eligible(&desired, &ready, true, 100));
        assert!(!maintenance_eligible(&desired, &operation, false, 100));
        assert!(!maintenance_eligible(&installed, &ready, false, 100));
        desired.expires_at = Some(100);
        assert!(!maintenance_eligible(&desired, &ready, false, 100));
        desired.expires_at = None;
        ready.application = "foreign".into();
        assert!(!maintenance_eligible(&desired, &ready, false, 100));
        intent.record.ownership = "wrong".into();
        assert!(
            validate_service_intent(&store, &intent, &operation, &installed, &document).is_err()
        );
        intent.record.ownership = "b".repeat(32);
        intent.unit_body = Some("changed".into());
        assert!(
            validate_service_intent(&store, &intent, &operation, &installed, &document).is_err()
        );
        intent.kind = "komizo.service-removal".into();
        intent.unit_body = None;
        validate_service_intent(&store, &intent, &operation, &installed, &document).unwrap();
        intent
            .record
            .volumes
            .insert("foreign".into(), "foreign-data".into());
        assert!(
            validate_service_intent(&store, &intent, &operation, &installed, &document).is_err()
        );
    }
}

#[cfg(test)]
mod staging_gate_tests {
    use super::*;
    use std::{cell::Cell, cell::RefCell, io::Write, os::unix::fs::PermissionsExt};

    const BLOCK: u64 = capacity::STAGING_BLOCK;

    fn policy() -> Policy {
        serde_json::from_value(json!({"kind":"komizo.policy","version":1,"application":"example",
            "authority":{"kind":"owner"},"artifact_prefixes":["ghcr.io/example/app"],
            "hostnames":["app.example"],
            "limits":{"memory_bytes":1048576,"memory_swap_bytes":1048576,"milli_cpus":100,"pids":32}}))
        .unwrap()
    }
    fn private_root() -> tempfile::TempDir {
        let directory = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
        directory
    }
    /// A gzip static archive holding one five-byte `index.html`.
    fn payload() -> (Vec<u8>, String) {
        let mut archive = tar::Builder::new(Vec::new());
        let mut header = tar::Header::new_ustar();
        header.set_size(5);
        header.set_mode(0o644);
        archive
            .append_data(&mut header, "index.html", &b"hello"[..])
            .unwrap();
        let mut stream = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        stream.write_all(&archive.into_inner().unwrap()).unwrap();
        let bytes = stream.finish().unwrap();
        let digest = super::super::validation::document_digest(&bytes);
        (bytes, digest)
    }
    fn later() -> Instant {
        Instant::now() + std::time::Duration::from_secs(10)
    }

    #[test]
    fn archive_is_measured_before_download_and_again_before_extraction() {
        let root = private_root();
        let (bytes, digest) = payload();
        let file = root.path().join("web.oci");
        let targets = [
            root.path().join("public/web"),
            root.path().join("public/copy"),
        ];
        let requested = RefCell::new(Vec::new());
        let gate = |bytes: u64| {
            requested.borrow_mut().push(bytes);
            Ok(())
        };
        stage_archive(
            &file,
            &digest,
            bytes.len() as u64,
            &targets,
            &policy(),
            later(),
            &gate,
            |file| Ok(fs::write(file, &bytes)?),
        )
        .unwrap();
        let fetch = staging_required(
            capacity::Staging::ArchiveFetch {
                size: bytes.len() as u64,
            },
            &policy(),
        )
        .unwrap();
        // One member with one content block, for each of two targets, plus
        // each target's own directory.
        let extract = staging_required(
            capacity::Staging::ArchiveExtract {
                footprint: 2 * BLOCK + super::super::assets::TAR_HEADER_METADATA,
                assets: 2,
            },
            &policy(),
        )
        .unwrap();
        assert_eq!(
            extract,
            6 * BLOCK + 2 * super::super::assets::TAR_HEADER_METADATA
        );
        assert_eq!(*requested.borrow(), [fetch, extract]);
        for target in &targets {
            assert_eq!(fs::read(target.join("index.html")).unwrap(), b"hello");
        }
        assert!(!file.exists());
    }

    #[test]
    fn the_download_is_removed_on_every_failure_after_it_starts() {
        let (bytes, digest) = payload();
        for failure in ["partial", "digest", "extract-gate", "fetch-gate"] {
            let root = private_root();
            let file = root.path().join("web.oci");
            let target = root.path().join("public/web");
            let calls = Cell::new(0);
            let gate = |_: u64| {
                calls.set(calls.get() + 1);
                let refused = match failure {
                    "extract-gate" => calls.get() == 2,
                    "fetch-gate" => true,
                    _ => false,
                };
                ensure!(!refused, capacity::DISK_REFUSAL);
                Ok(())
            };
            let result = stage_archive(
                &file,
                if failure == "digest" {
                    "sha256:0000000000000000000000000000000000000000000000000000000000000000"
                } else {
                    &digest
                },
                bytes.len() as u64,
                std::slice::from_ref(&target),
                &policy(),
                later(),
                &gate,
                |file| {
                    if failure == "partial" {
                        fs::write(file, &bytes[..bytes.len() / 2])?;
                        return Err(anyhow!("static blob transfer failed"));
                    }
                    Ok(fs::write(file, &bytes)?)
                },
            );
            assert!(result.is_err(), "{failure}");
            assert!(!file.exists(), "{failure}");
            assert!(!target.exists(), "{failure}");
            let expected_calls = match failure {
                "extract-gate" => 2,
                _ => 1,
            };
            assert_eq!(calls.get(), expected_calls, "{failure}");
        }
    }

    #[test]
    fn collection_runs_at_most_once_across_every_check_of_one_staging() {
        let reclaimed = Cell::new(false);
        let (measured, collected) = (Cell::new(0), Cell::new(0));
        let refuse = || -> Result<()> {
            measured.set(measured.get() + 1);
            Err(anyhow!(capacity::DISK_REFUSAL))
        };
        for _ in 0..3 {
            let error = reclaim_once(&reclaimed, refuse, || collected.set(collected.get() + 1))
                .unwrap_err();
            assert_eq!(error.to_string(), capacity::DISK_REFUSAL);
        }
        // The first refusal collects and measures again; later ones do not.
        assert_eq!((collected.get(), measured.get()), (1, 4));

        // A collection that frees enough space lets that check and every
        // later one pass without collecting again.
        let reclaimed = Cell::new(false);
        let (freed, collected) = (Cell::new(false), Cell::new(0));
        let measure = || -> Result<()> {
            ensure!(freed.get(), capacity::DISK_REFUSAL);
            Ok(())
        };
        let collect = || {
            collected.set(collected.get() + 1);
            freed.set(true);
        };
        reclaim_once(&reclaimed, measure, collect).unwrap();
        reclaim_once(&reclaimed, measure, || collected.set(collected.get() + 1)).unwrap();
        assert_eq!(collected.get(), 1);

        // A failure to measure is not a refusal and does not collect.
        let reclaimed = Cell::new(false);
        assert!(
            reclaim_once(
                &reclaimed,
                || Err(anyhow!("disk capacity measurement unavailable")),
                || panic!("collection must not run")
            )
            .is_err()
        );
        assert!(!reclaimed.get());
    }
}
