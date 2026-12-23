use super::{store::*, validation::*};
use crate::process::{CaptureFailure, Captured};
use anyhow::{Result, anyhow, ensure};
use serde_json::Value;
use std::{
    path::Path,
    process::Command,
    time::{Duration, Instant},
};

pub struct Engine {
    pub deadline: Instant,
}
#[derive(Debug, PartialEq, Eq)]
pub(super) enum HealthProbe {
    Passed,
    Failed,
    Unavailable125,
}

/// A native command that failed to run or hit its own deadline. It says
/// nothing about the workload, so observers treat it as "no reading" and never
/// as evidence of an unhealthy or missing service.
#[derive(Debug)]
pub(super) struct NoReading(String, EngineFailure);
impl std::fmt::Display for NoReading {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}
impl std::error::Error for NoReading {}
#[cfg(test)]
impl NoReading {
    pub(super) fn for_test(message: &str) -> Self {
        NoReading(message.into(), EngineFailure::NoReading)
    }
}
pub(super) fn no_reading(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| cause.is::<NoReading>())
}
fn unavailable(message: &str) -> anyhow::Error {
    NoReading(message.into(), EngineFailure::NoReading).into()
}
fn deadline_expired() -> anyhow::Error {
    NoReading(
        "native engine deadline expired".into(),
        EngineFailure::Deadline,
    )
    .into()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EngineFailure {
    Deadline,
    Spawn,
    OutputLimit,
    Capture,
    Exit,
    Signal,
    NoReading,
}
impl EngineFailure {
    fn category(self) -> &'static str {
        match self {
            Self::Deadline => "deadline-exceeded",
            Self::Spawn => "spawn-failed",
            Self::OutputLimit => "output-limit",
            Self::Capture => "capture-failed",
            Self::Exit => "command-exit",
            Self::Signal => "command-signal",
            Self::NoReading => "no-reading",
        }
    }
}

#[derive(Debug)]
struct Refused(EngineFailure, String);
impl std::fmt::Display for Refused {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "native engine operation refused: {}", self.1)
    }
}
impl std::error::Error for Refused {}

pub(super) fn failure_category(error: &anyhow::Error) -> Option<&'static str> {
    if let Some(reading) = error.downcast_ref::<NoReading>() {
        return Some(reading.1.category());
    }
    error
        .downcast_ref::<Refused>()
        .map(|refused| refused.0.category())
}

fn capture_failed(error: anyhow::Error) -> anyhow::Error {
    let failure = match error.downcast_ref::<CaptureFailure>() {
        Some(CaptureFailure::Deadline) => EngineFailure::Deadline,
        Some(CaptureFailure::Spawn) => EngineFailure::Spawn,
        Some(CaptureFailure::OutputLimit) => EngineFailure::OutputLimit,
        None => EngineFailure::Capture,
    };
    NoReading(
        "native engine process failed or exceeded its deadline".into(),
        failure,
    )
    .into()
}

fn checked_output(output: Captured) -> Result<Captured> {
    if output.status.success() {
        return Ok(output);
    }
    let failure = if output.status.code().is_some() {
        EngineFailure::Exit
    } else {
        EngineFailure::Signal
    };
    Err(anyhow::Error::new(Refused(
        failure,
        String::from_utf8_lossy(&output.stderr)
            .chars()
            .take(2048)
            .collect(),
    )))
}

/// The result of a removal, decided by the container and not only by the exit
/// code. A kernel kill can end the clean-up that the monitor of a container
/// starts, after it released the network address and before it saved this.
/// Podman then removes the container completely, but reports an error for the
/// address. Only a certain "does not exist" replaces that error.
pub(super) fn removed(
    removal: Result<Vec<u8>>,
    exists: impl FnOnce() -> Result<bool>,
) -> Result<()> {
    let Err(error) = removal else {
        return Ok(());
    };
    match exists() {
        Ok(false) => Ok(()),
        Ok(true) | Err(_) => Err(error),
    }
}

fn existence(code: Option<i32>) -> Result<bool> {
    match code {
        Some(0) => Ok(true),
        Some(1) => Ok(false),
        // The command failed to answer; that is no reading, not a verdict.
        _ => Err(unavailable("native engine object existence is uncertain")),
    }
}

fn health_probe_status(code: Option<i32>) -> Result<HealthProbe> {
    match code {
        Some(0) => Ok(HealthProbe::Passed),
        Some(1) => Ok(HealthProbe::Failed),
        Some(125) => Ok(HealthProbe::Unavailable125),
        _ => Err(unavailable("native health probe could not complete")),
    }
}
pub fn workload_group(value: &Value, group: &super::cgroups::Group) -> Result<()> {
    super::workload_guard::verify(value, group)
}
pub fn workload_limits(
    value: &Value,
    group: &super::cgroups::Group,
    limits: &super::model::Limits,
) -> Result<()> {
    super::workload_guard::verify_limits(value, group, limits)
}
pub fn normalize_id(value: &str) -> String {
    if value.starts_with("sha256:") {
        value.to_owned()
    } else {
        format!("sha256:{value}")
    }
}

pub fn workload_profile(value: &Value) -> Result<()> {
    ensure!(
        value["AppArmorProfile"] == super::bootstrap::WORKLOAD_PROFILE,
        "native workload is outside its protected AppArmor profile"
    );
    Ok(())
}

pub fn workload_label(label: &str) -> Result<()> {
    let profile = super::bootstrap::WORKLOAD_PROFILE;
    ensure!(
        label == format!("{profile} (enforce)")
            || label == format!("{profile}//&crun (enforce)")
            || label == format!("{profile}//&crun (mixed)")
            || label == format!("crun//&{profile} (enforce)")
            || label == format!("crun//&{profile} (mixed)"),
        "native workload has an unexpected or non-enforcing kernel AppArmor label"
    );
    Ok(())
}

fn alpine_release(os: &str) -> Result<()> {
    let field = |name: &str| -> Result<&str> {
        let values = os
            .lines()
            .filter_map(|line| line.strip_prefix(&format!("{name}=")))
            .collect::<Vec<_>>();
        ensure!(values.len() == 1, "ambiguous host release identity");
        let value = values[0];
        if let Some(value) = value.strip_prefix('"') {
            value
                .strip_suffix('"')
                .filter(|value| !value.contains('"'))
                .ok_or_else(|| anyhow!("invalid quoted host release identity"))
        } else {
            ensure!(!value.contains('"'), "invalid quoted host release identity");
            Ok(value)
        }
    };
    let version = field("VERSION_ID")?.split('.').collect::<Vec<_>>();
    ensure!(
        field("ID")? == "alpine"
            && matches!(version.len(), 2 | 3)
            && version[0] == "3"
            && version[1] == "24"
            && version
                .iter()
                .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit())),
        "host requires the supported Alpine 3.24 baseline"
    );
    Ok(())
}

/// Podman completes the configuration at the first start: it adds its own
/// annotations, the default limits, and `HOME` and `HOSTNAME`. An inspection
/// from before the start does not have them. Everything else must be equal.
fn started_with(actual: &Value, expected: &Value) -> bool {
    let additions = |actual: &Value, expected: &Value, allowed: &[&str]| {
        let (Some(actual), Some(expected)) = (actual.as_array(), expected.as_array()) else {
            return actual == expected;
        };
        actual.starts_with(expected)
            && actual[expected.len()..].iter().all(|value| {
                let name = value.as_str().or_else(|| value["Name"].as_str());
                name.is_some_and(|name| allowed.iter().any(|allowed| name.starts_with(allowed)))
            })
    };
    let annotations = |actual: &Value, expected: &Value| {
        let expected = expected.as_object();
        expected.is_none_or(|expected| {
            expected
                .iter()
                .all(|(key, value)| actual.get(key) == Some(value))
        }) && actual.as_object().is_none_or(|actual| {
            actual.keys().all(|key| {
                expected.is_some_and(|expected| expected.contains_key(key))
                    || [
                        "io.container.manager",
                        "org.opencontainers.image.stopSignal",
                        "org.systemd.property.KillSignal",
                        "org.systemd.property.TimeoutStopUSec",
                    ]
                    .contains(&key.as_str())
            })
        })
    };
    let rest = |value: &Value| {
        let mut value = value.clone();
        if let Some(value) = value.as_object_mut() {
            for key in ["Annotations", "Env", "Ulimits"] {
                value.remove(key);
            }
        }
        value
    };
    ["Config", "HostConfig"].iter().all(|key| {
        let (actual, expected) = (&actual[key], &expected[key]);
        rest(actual) == rest(expected)
            && annotations(&actual["Annotations"], &expected["Annotations"])
            && additions(&actual["Env"], &expected["Env"], &["HOME=", "HOSTNAME="])
            && additions(
                &actual["Ulimits"],
                &expected["Ulimits"],
                &["RLIMIT_NOFILE", "RLIMIT_NPROC"],
            )
    })
}

fn cleanup_identity(actual: &Value, expected: &Value) -> Result<String> {
    let id = expected["Id"]
        .as_str()
        .filter(|id| hex(id, 64))
        .ok_or_else(|| anyhow!("owned cleanup requires an exact recorded container ID"))?;
    let labels = &expected["Config"]["Labels"];
    ensure!(
        expected["Config"].is_object()
            && expected["HostConfig"].is_object()
            && expected["Mounts"].is_array()
            && expected["Name"].is_string()
            && labels["io.komizo.application"].as_str().is_some_and(name)
            && labels["io.komizo.instance"].as_str().is_some_and(name)
            && labels["io.komizo.service"].as_str().is_some_and(name)
            && labels["io.komizo.release"].as_str().is_some_and(digest)
            && labels["io.komizo.ownership"]
                .as_str()
                .is_some_and(|value| hex(value, 32))
            && expected["Image"]
                .as_str()
                .is_some_and(|value| digest(&normalize_id(value)))
            && expected["AppArmorProfile"] == super::bootstrap::WORKLOAD_PROFILE
            && actual["Id"] == id
            && ["Mounts", "Image", "Name", "AppArmorProfile", "OCIRuntime"]
                .iter()
                .all(|key| actual[key] == expected[key])
            && started_with(actual, expected),
        "owned cleanup refused changed or incomplete immutable container identity"
    );
    Ok(id.to_owned())
}

/// `stopped` is an ended payload whose network was not cleaned up yet.
fn network_released(value: &Value) -> bool {
    let state = &value["State"];
    state["Running"] == false
        && state["Paused"] == false
        && state["Pid"] == 0
        && ["exited", "created", "configured"]
            .iter()
            .any(|status| state["Status"] == *status)
}
fn cleanup_signal_needed(value: &Value) -> Result<bool> {
    use super::workload_guard::{NativeStatus, native_status};
    super::workload_guard::same_execution(value, value)?;
    if super::workload_guard::native_exit(value)?.is_some() {
        return Ok(false);
    }
    ensure!(
        value["State"]["Pid"].as_u64().is_some_and(|pid| pid > 1)
            && ((native_status(value) == NativeStatus::Running
                && value["State"]["Running"] == true
                && value["State"]["Paused"] == false)
                || (native_status(value) == NativeStatus::Paused
                    && value["State"]["Running"] == false
                    && value["State"]["Paused"] == true)),
        "owned cleanup refuses an unknown native execution state; status={:?}",
        native_status(value)
    );
    Ok(true)
}

fn terminal_after_ended(
    original: &Value,
    group: &super::cgroups::Group,
    limits: Option<&super::model::Limits>,
    deadline: Instant,
    mut inspect: impl FnMut() -> Result<Value>,
) -> Result<Value> {
    loop {
        ensure!(
            Instant::now() < deadline,
            "finite terminal observation deadline expired"
        );
        let current = inspect()?;
        // All identity/execution/runtime/limit errors fail on this observation;
        // only incomplete publication of the same ending execution can wait.
        let complete = super::workload_guard::terminal_observation(&current, original, group)?;
        if let Some(limits) = limits {
            super::workload_guard::configuration_limits(&current, limits)?;
        }
        ensure!(
            Instant::now() < deadline,
            "finite terminal observation deadline expired"
        );
        if complete {
            return Ok(current);
        }
        std::thread::sleep(
            Duration::from_millis(10).min(deadline.saturating_duration_since(Instant::now())),
        );
    }
}

impl Engine {
    /// Cleanup-only: never creates, starts or extends a workload's lifetime.
    /// A separately bounded caller may use this after its execution budget.
    pub fn kill_owned(&self, expected: &Value) -> Result<()> {
        let id = cleanup_identity(expected, expected)?;
        let inspect = || -> Result<Value> {
            let value = self.json(&["container", "inspect", &id])?;
            let entries = value
                .as_array()
                .filter(|entries| entries.len() == 1)
                .ok_or_else(|| anyhow!("owned cleanup inspection is ambiguous"))?;
            cleanup_identity(&entries[0], expected)?;
            Ok(entries[0].clone())
        };
        // Native stopped means the payload exited, even before OCI cleanup.
        // Do not wait for cgroup emptiness here: both callers unconditionally
        // kill/remove that exact subtree AFTER this native phase returns.
        let terminal = |value: &Value| -> Result<bool> {
            Ok(super::workload_guard::native_exit(value)?.is_some())
        };
        let actual = inspect()?;
        ensure!(
            Instant::now() < self.deadline,
            "owned native cleanup deadline expired"
        );
        if !cleanup_signal_needed(&actual)? {
            return Ok(());
        }
        let killed = self
            .capture(&["kill", "--signal", "KILL", &id])?
            .status
            .success();
        loop {
            let current = inspect()?;
            // expected may be a pre-start/pre-restart snapshot. Freeze the
            // first ACTUAL execution instead; never compare it to pre-start time.
            super::workload_guard::same_execution(&current, &actual)?;
            ensure!(
                current["State"]["Pid"] == actual["State"]["Pid"] || current["State"]["Pid"] == 0,
                "owned cleanup payload execution changed"
            );
            ensure!(
                Instant::now() < self.deadline,
                "owned native cleanup deadline expired"
            );
            if terminal(&current)? {
                return Ok(());
            }
            ensure!(
                matches!(
                    super::workload_guard::native_status(&current),
                    super::workload_guard::NativeStatus::Running
                        | super::workload_guard::NativeStatus::Paused
                        | super::workload_guard::NativeStatus::Stopping
                        | super::workload_guard::NativeStatus::Stopped
                        | super::workload_guard::NativeStatus::Exited
                ),
                "owned cleanup observed an ineligible native state; status={:?}",
                super::workload_guard::native_status(&current)
            );
            ensure!(
                killed && Instant::now() < self.deadline,
                "owned container termination remains unproven"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    /// Finite jobs may exit between inspection and a captured proc read. Only
    /// that typed terminal race permits same-CID read-only observations within
    /// this Engine's original absolute deadline. Caller retirement stays mandatory.
    /// Services use the strict free function during activation.
    pub fn workload_group(
        &self,
        value: &Value,
        group: &super::cgroups::Group,
    ) -> Result<Option<Value>> {
        self.finite_workload(value, group, None)
    }
    pub fn workload_limits(
        &self,
        value: &Value,
        group: &super::cgroups::Group,
        limits: &super::model::Limits,
    ) -> Result<Option<Value>> {
        self.finite_workload(value, group, Some(limits))
    }
    fn finite_workload(
        &self,
        value: &Value,
        group: &super::cgroups::Group,
        limits: Option<&super::model::Limits>,
    ) -> Result<Option<Value>> {
        let proof = if let Some(limits) = limits {
            workload_limits(value, group, limits)
        } else {
            workload_group(value, group)
        };
        match proof {
            Ok(()) => Ok(None),
            Err(error) if super::workload_guard::process_ended(&error) => {
                let id = value["Id"]
                    .as_str()
                    .filter(|id| hex(id, 64))
                    .ok_or_else(|| anyhow!("finite workload lacks an exact inspection ID"))?;
                terminal_after_ended(value, group, limits, self.deadline, || {
                    self.inspect("container", id)
                })
                .map(Some)
            }
            Err(error) => Err(error),
        }
    }
    fn command(&self, arguments: &[&str]) -> Result<Command> {
        let remaining = self.deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(deadline_expired());
        }
        // The independent watchdog also survives controller death. Otherwise
        // an interrupted import could outlive the worker's userspace deadline.
        let mut command = Command::new("/usr/bin/timeout");
        command
            .env_clear()
            .env(
                "PATH",
                "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            )
            .env("HOME", "/root")
            .env("LANG", "C.UTF-8")
            .arg("--signal=KILL")
            .arg(format!("{:.3}s", remaining.as_secs_f64().max(0.001)))
            .arg("/usr/bin/podman")
            .arg("--remote=false")
            .arg("--cgroup-manager=cgroupfs")
            .args(arguments);
        Ok(command)
    }
    fn capture(&self, arguments: &[&str]) -> Result<crate::process::Captured> {
        let mut command = self.command(arguments)?;
        crate::process::capture(&mut command, None, 4 << 20, self.deadline, || false)
            .map_err(capture_failed)
    }
    /// Bind this owned child and every forked monitor before either timeout or
    /// Podman executes. No existing process is selected or moved by PID.
    fn capture_in_group(
        &self,
        arguments: &[&str],
        group: &super::cgroups::Group,
    ) -> Result<crate::process::Captured> {
        #[cfg(target_os = "linux")]
        {
            use std::os::{fd::AsRawFd, unix::process::CommandExt};
            let entry = super::cgroups::process_entry(group)?;
            let mut command = self.command(arguments)?;
            unsafe {
                command.pre_exec(move || {
                    if libc::write(entry.as_raw_fd(), b"0".as_ptr().cast(), 1) != 1 {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
            crate::process::capture(&mut command, None, 4 << 20, self.deadline, || false)
                .map_err(capture_failed)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (arguments, group);
            Err(anyhow!(
                "native process placement requires the supported Alpine host"
            ))
        }
    }
    pub fn start_in_group(&self, id: &str, monitor: &super::cgroups::Group) -> Result<()> {
        ensure!(
            hex(id, 64),
            "native start requires an exact owned container ID"
        );
        checked_output(self.capture_in_group(&["start", id], monitor)?)?;
        Ok(())
    }
    pub fn logs(&self, id: &str, maximum: usize) -> Result<(Vec<u8>, Vec<u8>)> {
        use std::{cell::RefCell, io::Write, rc::Rc};
        ensure!(
            hex(id, 64) && maximum > 0 && maximum <= 256 << 10,
            "native logs require an exact owned container ID and bounded tail"
        );
        // Podman sends container stdout and stderr on separate descriptors.
        // Keep both tails separate until each has passed secret redaction.
        struct Tail {
            bytes: Rc<RefCell<Vec<u8>>>,
            maximum: usize,
        }
        impl Write for Tail {
            fn write(&mut self, input: &[u8]) -> std::io::Result<usize> {
                let mut bytes = self.bytes.borrow_mut();
                if input.len() >= self.maximum {
                    bytes.clear();
                    bytes.extend_from_slice(&input[input.len() - self.maximum..]);
                } else {
                    let remove = (bytes.len() + input.len()).saturating_sub(self.maximum);
                    bytes.drain(..remove);
                    bytes.extend_from_slice(input);
                }
                Ok(input.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let output = Rc::new(RefCell::new(Vec::new()));
        let errors = Rc::new(RefCell::new(Vec::new()));
        let mut stdout = Tail {
            bytes: output.clone(),
            maximum,
        };
        let mut stderr = Tail {
            bytes: errors.clone(),
            maximum,
        };
        let mut command = self.command(&["logs", "--tail", "200", id])?;
        let result = crate::process::stream(
            &mut command,
            None,
            maximum,
            self.deadline,
            || false,
            &mut stdout,
            &mut stderr,
        )?;
        ensure!(
            result.status.success(),
            "bounded native log observation failed"
        );
        drop(stdout);
        drop(stderr);
        let output = Rc::try_unwrap(output)
            .map_err(|_| anyhow!("log observation retained an unexpected writer"))?
            .into_inner();
        let errors = Rc::try_unwrap(errors)
            .map_err(|_| anyhow!("log observation retained an unexpected writer"))?
            .into_inner();
        Ok((output, errors))
    }
    pub fn run(&self, arguments: &[&str]) -> Result<Vec<u8>> {
        Ok(checked_output(self.capture(arguments)?)?.stdout)
    }
    /// Podman does not sync all the files that it writes for a new object. After
    /// a loss of power the object would be gone or damaged, but the record of
    /// Komizo, which is synced, would still name it. So sync the object first.
    pub fn persist(&self) -> Result<()> {
        #[cfg(target_os = "linux")]
        for directory in ["/etc/containers", "/var/lib/containers"] {
            use std::os::fd::AsRawFd;
            let directory = std::fs::File::open(directory)?;
            ensure!(
                unsafe { libc::syncfs(directory.as_raw_fd()) } == 0,
                "native engine state could not be synced"
            );
        }
        Ok(())
    }
    /// Have the engine drop the port mapping of a container whose payload has
    /// ended. Its monitor normally does so, but may be killed first. `cleanup`
    /// succeeds without effect while the engine still believes the container
    /// runs, so only the state afterwards counts, never a command's status.
    pub fn release_network(&self, id: &str) -> Result<()> {
        ensure!(
            hex(id, 64),
            "network release requires an exact owned container ID"
        );
        let released =
            || -> Result<bool> { Ok(network_released(&self.inspection("container", id)?)) };
        let _ = self.capture(&["container", "cleanup", "--", id]);
        if released()? {
            return Ok(());
        }
        let _ = self.capture(&["stop", "--time", "0", "--", id]);
        ensure!(
            released()?,
            "ended container still holds its published ports"
        );
        Ok(())
    }
    pub fn health(&self, id: &str) -> Result<()> {
        ensure!(
            hex(id, 64),
            "native health probe requires an exact owned container ID"
        );
        let output = self.capture(&["healthcheck", "run", id])?;
        ensure!(
            matches!(output.status.code(), Some(0 | 1)),
            "native health probe could not complete"
        );
        Ok(())
    }
    /// Charge the client, timeout and their descendants to this exact owned
    /// probe leaf before any executable or health effect can run.
    pub fn health_in_group(&self, id: &str, group: &super::cgroups::Group) -> Result<()> {
        ensure!(
            self.health_probe_in_group(id, group)? != HealthProbe::Unavailable125,
            "native health probe could not complete"
        );
        Ok(())
    }
    /// A completed Podman internal error is an unavailable observation, not a
    /// health result. Maintenance must prove the live workload again before
    /// leaving it alone; activation and owner probes retain the strict wrapper.
    pub(super) fn health_probe_in_group(
        &self,
        id: &str,
        group: &super::cgroups::Group,
    ) -> Result<HealthProbe> {
        ensure!(
            hex(id, 64),
            "native health probe requires an exact owned container ID"
        );
        let output = self.capture_in_group(&["healthcheck", "run", id], group)?;
        health_probe_status(output.status.code())
    }
    pub fn json(&self, arguments: &[&str]) -> Result<Value> {
        crate::strict::value(&self.run(arguments)?, 4 << 20)
    }
    /// Remove a stopped container by its recorded ID, never by force.
    pub(super) fn remove_container(&self, id: &str) -> Result<()> {
        ensure!(
            hex(id, 64),
            "native removal requires an exact owned container ID"
        );
        removed(self.run(&["rm", "--", id]), || self.exists("container", id))
    }
    pub fn exists(&self, kind: &str, name_value: &str) -> Result<bool> {
        ensure!(
            ["container", "network", "volume", "secret", "image"].contains(&kind),
            "invalid engine object kind"
        );
        let output = self.capture(&[kind, "exists", name_value])?;
        existence(output.status.code())
    }
    pub fn preflight(&self) -> Result<()> {
        ensure!(
            unsafe { libc::geteuid() } == 0
                && Path::new("/run/openrc").is_dir()
                && Path::new("/sbin/supervise-daemon").is_file()
                && Path::new("/sys/fs/cgroup/cgroup.controllers").is_file(),
            "host requires protected root execution, OpenRC and unified cgroup v2"
        );
        alpine_release(&std::fs::read_to_string("/etc/os-release")?)?;
        for (path, maximum) in [
            ("/usr/bin/podman", 128 << 20),
            ("/usr/bin/crun", 32 << 20),
            ("/usr/bin/conmon", 32 << 20),
        ] {
            super::bootstrap::public_root_file(Path::new(path), maximum, 0o755)?;
        }
        let info = self.json(&["info", "--format=json"])?;
        let host = &info["host"];
        ensure!(
            host["cgroupVersion"] == "v2"
                && host["cgroupManager"] == "cgroupfs"
                && host["security"]["rootless"] == false
                && host["security"]["apparmorEnabled"] == true
                && host["ociRuntime"]["name"] == "crun"
                && host["ociRuntime"]["path"] == "/usr/bin/crun"
                && host["conmon"]["path"] == "/usr/bin/conmon"
                && host["networkBackend"] == "netavark",
            "native engine has an unsupported authority or cgroup configuration"
        );
        let controllers = host["cgroupControllers"]
            .as_array()
            .ok_or_else(|| anyhow!("native cgroup controller evidence is unavailable"))?;
        ensure!(
            ["memory", "cpu", "pids", "io"]
                .iter()
                .all(|c| controllers.iter().any(|v| v == c)),
            "host lacks required memory, CPU, PID or I/O controllers"
        );
        Ok(())
    }
    pub fn platform(&self) -> Result<String> {
        let info = self.json(&["info", "--format=json"])?;
        let arch = info["host"]["arch"]
            .as_str()
            .ok_or_else(|| anyhow!("native host architecture is unavailable"))?;
        ensure!(
            ["amd64", "arm64"].contains(&arch),
            "native host architecture is unsupported"
        );
        Ok(format!("linux/{arch}"))
    }
    fn inspection(&self, kind: &str, name: &str) -> Result<Value> {
        ensure!(
            ["container", "network", "volume", "image", "secret"].contains(&kind),
            "invalid inspection kind"
        );
        let output = self.capture(&[kind, "inspect", name])?;
        if !output.status.success() {
            return Err(unavailable(&format!(
                "native engine inspection refused: {}",
                String::from_utf8_lossy(&output.stderr)
                    .chars()
                    .take(512)
                    .collect::<String>()
            )));
        }
        let value: Value = crate::strict::value(&output.stdout, 4 << 20)?;
        let array = value
            .as_array()
            .ok_or_else(|| anyhow!("native engine returned ambiguous inspection"))?;
        ensure!(
            array.len() == 1,
            "native engine inspection did not select one object"
        );
        Ok(array[0].clone())
    }
    pub fn inspect(&self, kind: &str, name: &str) -> Result<Value> {
        let value = self.inspection(kind, name)?;
        if kind == "container" {
            workload_profile(&value)?;
        }
        Ok(value)
    }
    pub fn image(&self, reference: &str, config_digest: &str) -> Result<()> {
        let value = self.inspect("image", reference)?;
        ensure!(
            normalize_id(value["Id"].as_str().unwrap_or("")) == config_digest,
            "installed image differs from its admitted configuration"
        );
        Ok(())
    }
    pub fn import(&self, path: &Path, config_digest: &str) -> Result<()> {
        self.run(&[
            "load",
            "--input",
            path.to_str()
                .ok_or_else(|| anyhow!("invalid staged image path"))?,
        ])?;
        self.image(config_digest, config_digest)
    }
    pub fn container_metadata(
        &self,
        record: &ContainerRecord,
        application: &str,
        instance: &str,
        service: &str,
    ) -> Result<Option<Value>> {
        container_metadata_from(
            record,
            application,
            instance,
            service,
            self.deadline,
            || self.inspection("container", &record.name),
            || self.exists("container", &record.name),
        )
    }

    pub fn owned_container(
        &self,
        record: &ContainerRecord,
        application: &str,
        instance: &str,
        service: &str,
    ) -> Result<Option<Value>> {
        let value = self.container_metadata(record, application, instance, service)?;
        if let Some(value) = &value {
            workload_group(
                value,
                &super::cgroups::workload_group(
                    application,
                    instance,
                    super::cgroups::WorkloadKind::Service,
                    service,
                    &record.ownership,
                )?,
            )?;
        }
        Ok(value)
    }
    pub fn owned_object(&self, kind: &str, record: &ObjectRecord) -> Result<Value> {
        ensure!(
            self.exists(kind, &record.name)?,
            "retained engine object is missing"
        );
        let value = self.inspect(kind, &record.name)?;
        let actual = if kind == "network" {
            value["id"].as_str().unwrap_or("").to_owned()
        } else if kind == "volume" {
            volume_identity(&value)?
        } else {
            return Err(anyhow!("invalid retained object kind"));
        };
        ensure!(
            actual == record.id,
            "engine object differs from retained ownership"
        );
        Ok(value)
    }
    pub fn wait_healthy(&self, name: &str, health: bool) -> Result<Value> {
        loop {
            ensure!(
                Instant::now() < self.deadline,
                "native service readiness deadline exceeded"
            );
            let value = self.inspect("container", name)?;
            ensure!(
                value["State"]["Running"] == true,
                "native service exited before readiness"
            );
            if !health || value["State"]["Health"]["Status"] == "healthy" {
                return Ok(value);
            }
            ensure!(
                value["State"]["Health"]["Status"] != "unhealthy",
                "native service healthcheck failed"
            );
            std::thread::sleep(Duration::from_millis(250));
        }
    }
    pub fn stop_owned(
        &self,
        record: &ContainerRecord,
        application: &str,
        instance: &str,
        service: &str,
        timeout: u32,
    ) -> Result<()> {
        if let Some(value) = self.owned_container(record, application, instance, service)? {
            self.run(&[
                "stop",
                "--time",
                &timeout.to_string(),
                value["Id"].as_str().unwrap(),
            ])?;
        }
        Ok(())
    }
    pub fn prove_absent(&self, namespace: &str) -> Result<()> {
        for args in [
            vec!["container", "ls", "--all", "--format=json"],
            vec!["network", "ls", "--format=json"],
            vec!["volume", "ls", "--format=json"],
        ] {
            let value = self.json(&args)?;
            let array = value
                .as_array()
                .ok_or_else(|| anyhow!("absence inventory is ambiguous"))?;
            for object in array {
                let names = object
                    .get("Names")
                    .or_else(|| object.get("Name"))
                    .or_else(|| object.get("name"))
                    .ok_or_else(|| anyhow!("absence inventory omitted an object name"))?;
                let names = if let Some(s) = names.as_str() {
                    vec![s]
                } else {
                    names
                        .as_array()
                        .ok_or_else(|| anyhow!("invalid absence inventory names"))?
                        .iter()
                        .map(|n| {
                            n.as_str()
                                .ok_or_else(|| anyhow!("invalid absence inventory name"))
                        })
                        .collect::<Result<Vec<_>>>()?
                };
                ensure!(
                    names.iter().all(|n| !n.starts_with(namespace)),
                    "unreconciled instance resources prevent an absence assertion"
                );
            }
        }
        Ok(())
    }
}
pub fn volume_identity(value: &Value) -> Result<String> {
    ensure!(
        value["Name"].as_str().is_some()
            && value["CreatedAt"].as_str().is_some()
            && value["Driver"] == "local",
        "volume ownership evidence is unavailable"
    );
    Ok(document_digest(&canonical(
        &serde_json::json!({"Name":value["Name"],"CreatedAt":value["CreatedAt"],"Driver":value["Driver"],"Mountpoint":value["Mountpoint"],"Options":value["Options"]}),
    )?))
}

pub fn service_mounts(
    value: &Value,
    record: &ContainerRecord,
    container: &super::model::Container,
) -> Result<()> {
    let expected = container
        .volumes
        .iter()
        .map(|mount| {
            record
                .volumes
                .get(&mount.name)
                .map(|physical| (physical.as_str(), mount.target.as_str(), !mount.read_only))
                .ok_or_else(|| anyhow!("declared retained mount has no protected binding"))
        })
        .collect::<Result<std::collections::BTreeSet<_>>>()?;
    let actual = value["Mounts"]
        .as_array()
        .ok_or_else(|| anyhow!("native retained mount evidence missing"))?
        .iter()
        .filter(|mount| mount["Type"] == "volume")
        .map(|mount| {
            Ok((
                mount["Name"]
                    .as_str()
                    .ok_or_else(|| anyhow!("native retained mount name missing"))?,
                mount["Destination"]
                    .as_str()
                    .ok_or_else(|| anyhow!("native retained mount target missing"))?,
                mount["RW"]
                    .as_bool()
                    .ok_or_else(|| anyhow!("native retained mount access missing"))?,
            ))
        })
        .collect::<Result<std::collections::BTreeSet<_>>>()?;
    ensure!(
        actual == expected
            && value["Mounts"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|mount| mount["Type"] == "volume")
                .count()
                == expected.len(),
        "native retained mount targets or access differ from the installed descriptor"
    );
    Ok(())
}

fn container_metadata_from(
    record: &ContainerRecord,
    application: &str,
    instance: &str,
    service: &str,
    deadline: Instant,
    inspect: impl FnOnce() -> Result<Value>,
    exists: impl FnOnce() -> Result<bool>,
) -> Result<Option<Value>> {
    if Instant::now() >= deadline {
        return Err(deadline_expired());
    }
    let inspected = inspect();
    if Instant::now() >= deadline {
        return Err(deadline_expired());
    }
    let value = match inspected {
        Ok(value) => value,
        Err(original) => {
            // Missing objects and failed inspection are distinct facts. Most
            // observations need one CLI; only an error needs classification.
            let present = exists()?;
            if Instant::now() >= deadline {
                return Err(deadline_expired());
            }
            if !present {
                return Ok(None);
            }
            return Err(original);
        }
    };
    workload_profile(&value)?;
    let id = value["Id"].as_str().unwrap_or("");
    let labels = &value["Config"]["Labels"];
    ensure!(
        hex(id, 64)
            && id == record.id
            && value["Name"]
                .as_str()
                .is_some_and(|actual| actual.strip_prefix('/').unwrap_or(actual) == record.name)
            && hex(&record.ownership, 32)
            && labels["io.komizo.application"] == application
            && labels["io.komizo.instance"] == instance
            && labels["io.komizo.service"] == service
            && labels["io.komizo.release"] == record.release_digest
            && labels["io.komizo.ownership"] == record.ownership
            && normalize_id(value["Image"].as_str().unwrap_or("")) == record.config_digest,
        "container is outside its recorded immutable ownership"
    );
    // The creation intent persists this CID before start. Supervisor
    // restarts reuse it; explicit recovery must persist its own candidate.
    let mounts = value["Mounts"]
        .as_array()
        .ok_or_else(|| anyhow!("container mount evidence missing"))?;
    let observed = mounts
        .iter()
        .filter(|m| m["Type"] == "volume")
        .map(|m| m["Name"].as_str().unwrap_or(""))
        .collect::<std::collections::BTreeSet<_>>();
    let expected = record
        .volumes
        .values()
        .map(String::as_str)
        .collect::<std::collections::BTreeSet<_>>();
    ensure!(
        observed == expected,
        "container retained-volume bindings changed"
    );
    super::workload_guard::configuration(
        &value,
        &super::cgroups::workload_group(
            application,
            instance,
            super::cgroups::WorkloadKind::Service,
            service,
            &record.ownership,
        )?,
    )?;
    Ok(Some(value))
}

#[cfg(test)]
mod host_tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn a_failed_removal_counts_only_if_the_container_is_proven_gone() {
        let refused = || Err(anyhow!("IPAM error: failed to get ips"));
        assert!(removed(Ok(vec![]), || panic!("a success needs no question")).is_ok());
        assert!(removed(refused(), || Ok(false)).is_ok());
        for exists in [Ok(true), Err(anyhow!("existence is uncertain"))] {
            let error = removed(refused(), || exists).unwrap_err();
            assert!(error.to_string().contains("IPAM error"));
        }
    }
    #[test]
    fn a_failed_inspection_followed_by_an_uncertain_existence_is_no_reading() {
        let (record, _) = metadata_fixture();
        let error = container_metadata_from(
            &record,
            "mailroom",
            "production",
            "api",
            Instant::now() + Duration::from_secs(5),
            || Err(unavailable("native engine inspection refused")),
            || existence(Some(2)),
        )
        .unwrap_err();
        assert!(no_reading(&error));
        assert!(!existence(Some(1)).unwrap());
        assert!(existence(Some(0)).unwrap());
        assert!(no_reading(&existence(None).unwrap_err()));
    }

    #[test]
    fn failed_or_overdue_commands_are_no_reading_but_refusals_of_proof_are_not() {
        assert!(no_reading(&unavailable("native engine deadline expired")));
        assert!(no_reading(
            &unavailable("probe").context("service observation")
        ));
        assert!(no_reading(&health_probe_status(Some(137)).unwrap_err()));
        assert!(no_reading(&health_probe_status(None).unwrap_err()));
        assert!(!no_reading(&anyhow!("service generation changed")));
        assert_eq!(
            health_probe_status(Some(125)).unwrap(),
            HealthProbe::Unavailable125
        );
    }

    #[test]
    fn bounded_command_capture_classifies_spawn_deadline_and_output_failures() {
        let run = |command: &mut Command, maximum, deadline| {
            let Err(error) = crate::process::capture(command, None, maximum, deadline, || false)
            else {
                panic!("fixture unexpectedly finished within its capture bounds");
            };
            let error = capture_failed(error);
            assert!(no_reading(&error));
            error
        };
        let deadline = Instant::now() + Duration::from_secs(2);
        let missing = tempfile::tempdir().unwrap().path().join("absent");
        assert_eq!(
            failure_category(&run(&mut Command::new(missing), 32, deadline)),
            Some("spawn-failed")
        );
        assert_eq!(
            failure_category(&run(
                Command::new("/bin/sh").args(["-c", "while :; do :; done"]),
                32,
                Instant::now() + Duration::from_millis(30)
            )),
            Some("deadline-exceeded")
        );
        assert_eq!(
            failure_category(&run(
                Command::new("/bin/sh").args(["-c", "printf private-output"]),
                4,
                deadline
            )),
            Some("output-limit")
        );
        assert_eq!(
            failure_category(&capture_failed(anyhow!("diagnostic contains private data"))),
            Some("capture-failed")
        );
    }

    #[test]
    fn command_exit_and_signal_have_categories_independent_of_output() {
        use std::{os::unix::process::ExitStatusExt, process::ExitStatus};
        let output = |status| Captured {
            status: ExitStatus::from_raw(status),
            stdout: b"PRIVATE_STDOUT".to_vec(),
            stderr: b"PRIVATE_STDERR\nprocess deadline exceeded".to_vec(),
        };
        assert!(checked_output(output(0)).is_ok());
        for (status, category) in [
            (125 << 8, "command-exit"),
            (libc::SIGKILL, "command-signal"),
        ] {
            let Err(error) = checked_output(output(status)) else {
                panic!("invalid command status succeeded");
            };
            assert_eq!(failure_category(&error), Some(category));
            assert!(!no_reading(&error));
        }
    }
    fn metadata_fixture() -> (ContainerRecord, Value) {
        use serde_json::json;
        let record = ContainerRecord {
            name: "synthetic-api".into(),
            id: "a".repeat(64),
            image: "unused".into(),
            config_digest: format!("sha256:{}", "b".repeat(64)),
            release_digest: format!("sha256:{}", "c".repeat(64)),
            ownership: "d".repeat(32),
            unit_sha256: format!("sha256:{}", "e".repeat(64)),
            volumes: Default::default(),
        };
        let group = super::super::cgroups::workload_group(
            "fixture",
            "production",
            super::super::cgroups::WorkloadKind::Service,
            "api",
            &record.ownership,
        )
        .unwrap();
        let value = json!({"Id":record.id,"Name":record.name,"Image":record.config_digest,
            "AppArmorProfile":super::super::bootstrap::WORKLOAD_PROFILE,"OCIRuntime":"crun","Mounts":[],
            "Config":{"Labels":{"io.komizo.application":"fixture","io.komizo.instance":"production",
                "io.komizo.service":"api","io.komizo.release":record.release_digest,"io.komizo.ownership":record.ownership}},
            "HostConfig":{"CgroupParent":group.relative(),"CgroupManager":"cgroupfs","LogConfig":{"Type":"k8s-file"}}});
        (record, value)
    }
    #[test]
    fn healthy_metadata_needs_one_command_and_drift_never_becomes_absence() {
        use std::cell::Cell;
        let (record, value) = metadata_fixture();
        let calls = Cell::new(0);
        let result = container_metadata_from(
            &record,
            "fixture",
            "production",
            "api",
            Instant::now() + Duration::from_secs(1),
            || {
                calls.set(calls.get() + 1);
                Ok(value.clone())
            },
            || panic!("healthy inspection must not run exists"),
        )
        .unwrap();
        assert_eq!(result.unwrap(), value);
        assert_eq!(calls.get(), 1);
        for field in [
            "Id",
            "Name",
            "Image",
            "AppArmorProfile",
            "Config",
            "Mounts",
            "HostConfig",
            "OCIRuntime",
        ] {
            let mut foreign = value.clone();
            foreign[field] = serde_json::json!("foreign");
            assert!(
                container_metadata_from(
                    &record,
                    "fixture",
                    "production",
                    "api",
                    Instant::now() + Duration::from_secs(1),
                    || Ok(foreign),
                    || panic!("ownership drift must fail without an absence fallback")
                )
                .is_err(),
                "{field}"
            );
        }
    }
    #[test]
    fn failed_inspection_classifies_absence_without_hiding_uncertainty() {
        use std::cell::RefCell;
        let (record, _) = metadata_fixture();
        for present in [false, true] {
            let calls = RefCell::new(Vec::new());
            let result = container_metadata_from(
                &record,
                "fixture",
                "production",
                "api",
                Instant::now() + Duration::from_secs(1),
                || {
                    calls.borrow_mut().push("inspect");
                    Err(anyhow!("original inspection failure"))
                },
                || {
                    calls.borrow_mut().push("exists");
                    Ok(present)
                },
            );
            assert_eq!(*calls.borrow(), ["inspect", "exists"]);
            if present {
                assert_eq!(
                    result.unwrap_err().to_string(),
                    "original inspection failure"
                );
            } else {
                assert!(result.unwrap().is_none());
            }
        }
        let error = container_metadata_from(
            &record,
            "fixture",
            "production",
            "api",
            Instant::now() + Duration::from_secs(1),
            || Err(anyhow!("original inspection failure")),
            || Err(anyhow!("presence classification failed")),
        )
        .unwrap_err();
        assert_eq!(error.to_string(), "presence classification failed");
        assert!(
            container_metadata_from(
                &record,
                "fixture",
                "production",
                "api",
                Instant::now(),
                || panic!("expired observation cannot execute"),
                || panic!("expired observation cannot classify")
            )
            .is_err()
        );
        assert!(
            container_metadata_from(
                &record,
                "fixture",
                "production",
                "api",
                Instant::now() + Duration::from_millis(10),
                || {
                    std::thread::sleep(Duration::from_millis(20));
                    Err(anyhow!("late inspection"))
                },
                || panic!("inspection cannot reset the deadline for classification")
            )
            .is_err()
        );
    }
    fn ending_workload() -> (super::super::cgroups::Group, Value, Value) {
        use serde_json::json;
        let group = super::super::cgroups::workload_group(
            "fixture",
            "production",
            super::super::cgroups::WorkloadKind::Job,
            "migrate",
            &"a".repeat(32),
        )
        .unwrap();
        let live = json!({"Id":"b".repeat(64),"Image":"sha256:fixed","Name":"synthetic-job",
            "AppArmorProfile":super::super::bootstrap::WORKLOAD_PROFILE,"OCIRuntime":"crun","RestartCount":0,
            "Config":{"Labels":{"ownership":"same"}},"Mounts":[],
            "HostConfig":{"CgroupParent":group.relative(),"CgroupManager":"cgroupfs","LogConfig":{"Type":"k8s-file"},
                "Memory":67108864,"MemorySwap":100663296,"PidsLimit":32,"CpuPeriod":1000000,"CpuQuota":250000},
            "State":{"Pid":101,"ConmonPid":102,"Status":"running","Running":true,"Paused":false,
                "ExitCode":0,"StartedAt":"2026-11-12T00:00:00Z","FinishedAt":"0001-01-01T00:00:00Z"}});
        let mut stopped = live.clone();
        stopped["State"]["Status"] = json!("stopped");
        stopped["State"]["Running"] = json!(false);
        stopped["State"]["Pid"] = json!(0);
        stopped["State"]["ConmonPid"] = json!(0);
        stopped["State"]["FinishedAt"] = json!("2026-11-12T00:00:01Z");
        (group, live, stopped)
    }
    #[test]
    fn finite_terminal_observations_settle_without_waiting_for_runtime_cleanup() {
        let (group, live, stopped) = ending_workload();
        let mut incomplete = stopped.clone();
        incomplete["State"]["FinishedAt"] = serde_json::json!("0001-01-01T00:00:00Z");
        let mut observations =
            std::collections::VecDeque::from([live.clone(), incomplete, stopped.clone()]);
        let mut reads = 0;
        let result = terminal_after_ended(
            &live,
            &group,
            None,
            Instant::now() + Duration::from_secs(1),
            || {
                reads += 1;
                Ok(observations
                    .pop_front()
                    .expect("only planned read-only observations"))
            },
        )
        .unwrap();
        assert_eq!(reads, 3);
        assert_eq!(result, stopped);
        assert_eq!(result["State"]["Status"], "stopped");
        for exit in [0, 17, 137, 255] {
            let mut value = stopped.clone();
            value["State"]["ExitCode"] = serde_json::json!(exit);
            let observed = terminal_after_ended(
                &live,
                &group,
                None,
                Instant::now() + Duration::from_secs(1),
                || Ok(value.clone()),
            )
            .unwrap();
            assert_eq!(observed["State"]["ExitCode"], exit);
        }
    }
    #[test]
    fn finite_terminal_identity_execution_runtime_and_limit_drift_refuse_immediately() {
        let (group, live, stopped) = ending_workload();
        let limits = super::super::model::Limits {
            memory_bytes: 64 << 20,
            memory_swap_bytes: 96 << 20,
            milli_cpus: 250,
            pids: 32,
        };
        for key in [
            "Id",
            "Config",
            "HostConfig",
            "Mounts",
            "Image",
            "Name",
            "AppArmorProfile",
            "OCIRuntime",
            "RestartCount",
        ] {
            let mut bad = live.clone();
            bad[key] = serde_json::json!("SYNTHETIC_PRIVATE_DRIFT");
            let mut reads = 0;
            let error = terminal_after_ended(
                &live,
                &group,
                Some(&limits),
                Instant::now() + Duration::from_secs(1),
                || {
                    reads += 1;
                    assert_eq!(reads, 1, "identity drift must not be retried");
                    Ok(bad.clone())
                },
            )
            .unwrap_err()
            .to_string();
            assert_eq!(reads, 1);
            assert!(!error.contains("SYNTHETIC_PRIVATE_DRIFT"));
        }
        let mut wrong_limits = limits.clone();
        wrong_limits.milli_cpus = 500;
        let mut reads = 0;
        assert!(
            terminal_after_ended(
                &live,
                &group,
                Some(&wrong_limits),
                Instant::now() + Duration::from_secs(1),
                || {
                    reads += 1;
                    Ok(stopped.clone())
                }
            )
            .is_err()
        );
        assert_eq!(reads, 1);
    }
    #[test]
    fn finite_terminal_errors_and_elapsed_deadline_never_refresh_execution_budget() {
        let (group, live, stopped) = ending_workload();
        let mut reads = 0;
        assert!(
            terminal_after_ended(&live, &group, None, Instant::now(), || {
                reads += 1;
                Ok(stopped.clone())
            })
            .is_err()
        );
        assert_eq!(reads, 0);
        let mut reads = 0;
        assert!(
            terminal_after_ended(
                &live,
                &group,
                None,
                Instant::now() + Duration::from_secs(1),
                || {
                    reads += 1;
                    Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied).into())
                }
            )
            .is_err()
        );
        assert_eq!(reads, 1);
        let mut reads = 0;
        assert!(
            terminal_after_ended(
                &live,
                &group,
                None,
                Instant::now() + Duration::from_millis(100),
                || {
                    reads += 1;
                    std::thread::sleep(Duration::from_millis(150));
                    Ok(stopped.clone())
                }
            )
            .is_err()
        );
        assert_eq!(reads, 1);
        assert!(
            terminal_after_ended(
                &live,
                &group,
                None,
                Instant::now() + Duration::from_millis(1),
                || Ok(live.clone())
            )
            .is_err()
        );
    }
    #[test]
    fn native_cleanup_signals_only_live_execution_and_freezes_actual_not_prestart_time() {
        use serde_json::json;
        let (_, live, stopped) = ending_workload();
        assert!(cleanup_signal_needed(&live).unwrap());
        for status in ["stopped", "exited"] {
            let mut value = stopped.clone();
            value["State"]["Status"] = json!(status);
            assert!(!cleanup_signal_needed(&value).unwrap());
            super::super::workload_guard::same_execution(&value, &live).unwrap();
        }
        let mut paused = live.clone();
        paused["State"]["Status"] = json!("paused");
        paused["State"]["Running"] = json!(false);
        paused["State"]["Paused"] = json!(true);
        assert!(cleanup_signal_needed(&paused).unwrap());
        let mut prestart = live.clone();
        prestart["State"] = json!({"Running":false,"Paused":false,"Pid":0,"Status":"created","StartedAt":"0001-01-01T00:00:00Z"});
        assert!(cleanup_signal_needed(&prestart).is_err());
        assert!(super::super::workload_guard::same_execution(&stopped, &prestart).is_err());
        // Native cleanup must not use that pre-start State as an execution fence.
        assert!(!cleanup_signal_needed(&stopped).unwrap());
        let mut restarted = stopped.clone();
        restarted["State"]["StartedAt"] = json!("2026-11-12T00:00:02Z");
        assert!(super::super::workload_guard::same_execution(&restarted, &live).is_err());
        for status in ["unknown", "removing", "SYNTHETIC_PRIVATE_STATUS"] {
            let mut value = stopped.clone();
            value["State"]["Status"] = json!(status);
            let error = cleanup_signal_needed(&value).unwrap_err().to_string();
            assert!(!error.contains("SYNTHETIC_PRIVATE_STATUS"));
        }
    }
    #[test]
    fn only_a_completed_internal_probe_error_is_an_unavailable_observation() {
        assert_eq!(health_probe_status(Some(0)).unwrap(), HealthProbe::Passed);
        assert_eq!(health_probe_status(Some(1)).unwrap(), HealthProbe::Failed);
        assert_eq!(
            health_probe_status(Some(125)).unwrap(),
            HealthProbe::Unavailable125
        );
        for status in [None, Some(2), Some(124), Some(126), Some(127), Some(137)] {
            assert!(health_probe_status(status).is_err());
        }
    }
    #[test]
    fn only_a_cleaned_up_container_has_released_its_ports() {
        let state = |status: &str, running: bool, pid: u32| {
            network_released(
                &json!({"State":{"Status":status,"Running":running,"Paused":false,"Pid":pid}}),
            )
        };
        assert!(state("exited", false, 0) && state("created", false, 0));
        assert!(!state("stopped", false, 0));
        assert!(!state("running", true, 41));
        assert!(!state("exited", false, 41));
        assert!(!network_released(&json!({})));
        let error = Engine {
            deadline: Instant::now(),
        }
        .release_network("mailroom")
        .unwrap_err();
        assert!(error.to_string().contains("exact owned container ID"));
    }

    #[test]
    fn scoped_start_refuses_names_and_delegated_branches_before_execution() {
        let engine = Engine {
            deadline: Instant::now() + Duration::from_secs(1),
        };
        let group = super::super::cgroups::root_group();
        for id in ["container-name", "", "../foreign", &"a".repeat(63)] {
            let error = engine.start_in_group(id, &group).unwrap_err();
            assert!(error.to_string().contains("exact owned container ID"));
        }
        let error = engine.start_in_group(&"a".repeat(64), &group).unwrap_err();
        #[cfg(target_os = "linux")]
        assert!(
            error
                .to_string()
                .contains("process cannot enter a delegated resource branch")
        );
        #[cfg(not(target_os = "linux"))]
        assert!(error.to_string().contains("supported Alpine host"));
    }
    #[test]
    fn alpine_baseline_accepts_patch_updates_but_not_another_distro_or_minor() {
        for version in ["3.24", "3.24.0", "3.24.3", "3.24.99"] {
            assert!(alpine_release(&format!("ID=alpine\nVERSION_ID=\"{version}\"\n")).is_ok());
        }
        for os in [
            "ID=debian\nVERSION_ID=13\n",
            "ID=alpine\nVERSION_ID=3.23.9\n",
            "ID=alpine\nVERSION_ID=3.25.0\n",
            "ID=alpine\nVERSION_ID=3.24.invalid\n",
            "ID=alpine\nVERSION_ID=3.24.3.extra\n",
            "ID=\"alpine\nVERSION_ID=3.24.3\n",
            "ID=alpine\nID=debian\nVERSION_ID=3.24.3\n",
        ] {
            assert!(alpine_release(os).is_err(), "{os:?}");
        }
    }
    #[test]
    fn cleanup_can_only_select_the_recorded_container_and_unchanged_immutable_bytes() {
        use serde_json::json;
        let expected = json!({"Id":"b".repeat(64),"Image":"sha256:".to_owned()+&"c".repeat(64),"Name":"kmz-fixed-job-fixed","AppArmorProfile":super::super::bootstrap::WORKLOAD_PROFILE,"OCIRuntime":"crun","HostConfig":{"CgroupParent":"/komizo/production/fixed"},"Mounts":[],"Config":{"Labels":{"io.komizo.application":"alpha","io.komizo.instance":"production","io.komizo.service":"migrate","io.komizo.release":"sha256:".to_owned()+&"d".repeat(64),"io.komizo.ownership":"a".repeat(32)}}});
        assert_eq!(
            cleanup_identity(&expected, &expected).unwrap(),
            "b".repeat(64)
        );
        for key in [
            "Id",
            "Image",
            "Name",
            "AppArmorProfile",
            "OCIRuntime",
            "HostConfig",
            "Mounts",
            "Config",
        ] {
            let mut foreign = expected.clone();
            foreign[key] = json!("foreign-private-sentinel");
            let error = cleanup_identity(&foreign, &expected).unwrap_err();
            assert!(!error.to_string().contains("foreign-private-sentinel"));
        }
        let mut incomplete = expected.clone();
        incomplete["Config"] = json!({});
        assert!(cleanup_identity(&incomplete, &incomplete).is_err());
    }

    #[test]
    fn cleanup_accepts_only_what_the_first_start_adds() {
        use serde_json::json;
        // Podman 5.8 on Alpine 3.24, before and after `podman start`.
        let before = json!({"Id":"b".repeat(64),"Image":"sha256:".to_owned()+&"c".repeat(64),"Name":"kmz-fixed-api","AppArmorProfile":super::super::bootstrap::WORKLOAD_PROFILE,"OCIRuntime":"crun","Mounts":[],
            "HostConfig":{"CgroupParent":"/komizo/production/fixed","Annotations":null,"Ulimits":[{"Name":"RLIMIT_NOFILE","Soft":100,"Hard":200}]},
            "Config":{"Annotations":null,"Env":["A=1","PATH=/usr/bin","container=podman"],"Labels":{"io.komizo.application":"alpha","io.komizo.instance":"production","io.komizo.service":"api","io.komizo.release":"sha256:".to_owned()+&"d".repeat(64),"io.komizo.ownership":"a".repeat(32)}}});
        let annotations = json!({"io.container.manager":"libpod","org.opencontainers.image.stopSignal":"15",
            "org.systemd.property.KillSignal":"15","org.systemd.property.TimeoutStopUSec":"uint64 10000000"});
        let mut started = before.clone();
        started["Config"]["Annotations"] = annotations.clone();
        started["HostConfig"]["Annotations"] = annotations;
        for entry in ["HOME=/", "HOSTNAME=0123456789ab"] {
            let environment = started["Config"]["Env"].as_array_mut().unwrap();
            environment.push(json!(entry));
        }
        let limits = started["HostConfig"]["Ulimits"].as_array_mut().unwrap();
        limits.push(json!({"Name":"RLIMIT_NPROC","Soft":1048576,"Hard":1048576}));
        cleanup_identity(&started, &before).unwrap();
        cleanup_identity(&started, &started).unwrap();
        // A started container never loses these facts again.
        assert!(cleanup_identity(&before, &started).is_err());
        for (pointer, value) in [
            ("/Config/Env/0", json!("A=2")),
            ("/Config/Env/3", json!("LD_PRELOAD=/x")),
            ("/Config/Annotations", json!({"run.oci.handler":"x"})),
            ("/Config/Labels/io.komizo.ownership", json!("e".repeat(32))),
            ("/HostConfig/CgroupParent", json!("/other")),
            ("/HostConfig/Ulimits/0/Hard", json!(300)),
            ("/HostConfig/Ulimits/1/Name", json!("RLIMIT_CORE")),
        ] {
            let mut foreign = started.clone();
            *foreign.pointer_mut(pointer).unwrap() = value;
            assert!(cleanup_identity(&foreign, &before).is_err(), "{pointer}");
        }
    }
}
