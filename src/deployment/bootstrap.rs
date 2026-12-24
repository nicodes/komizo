//! Install the native host boundary from explicit owner-provided keys and capacity.
use super::{
    capacity::Capacity,
    engine::Engine,
    store::{self, Store},
    system::{self, System},
    validation::{document_digest, finish_digest},
};
use anyhow::{Context, Result, anyhow, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::{self, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    process::Command,
    time::{Duration, Instant},
};

pub const CONTROLLER: &str = "komizo-controller";
pub const PROXY: &str = "komizo-proxy";
const SHELL: &str = "/usr/local/libexec/komizo-submit-shell";
const CONFIG: &str = "/etc/komizo";
const LEDGER: &str = "/etc/komizo/bootstrap.json";
const KEYS: &str = "/etc/ssh/komizo-submit/authorized_keys";
const CLI: &str = "/usr/local/bin/komizo-box";
pub(crate) const DNS_BINARY: &str = "/usr/libexec/podman/aardvark-dns";
pub(crate) const DNS_CONFIG: &str = "/run/containers/networks/aardvark-dns";
const DNS_SERVICE: &str = "komizo-dns";
const DNS_HELPER: &str = "/usr/local/libexec/komizo-network/aardvark-dns";
const ENGINE_CONFIG: &str = "/etc/containers/containers.conf.d/80-komizo-network.conf";
const DNS_WRAPPER: &str = "#!/bin/sh\nexec /usr/bin/env -i PATH=/usr/bin:/bin LANG=C.UTF-8 /usr/local/bin/komizo-box dns \"$@\"\n";
const ENGINE_NETWORK: &str = "[containers]\napparmor_profile=\"komizo-workload\"\n[engine]\ncgroup_manager=\"cgroupfs\"\nhelper_binaries_dir=[\"/usr/local/libexec/komizo-network\",\"/usr/libexec/podman\"]\n[network]\nnetwork_backend=\"netavark\"\nfirewall_driver=\"nftables\"\ndns_bind_port=53\n";

pub const WORKLOAD_PROFILE: &str = "komizo-workload";
const APPARMOR_FILE: &str = "/etc/apparmor.d/komizo-workload";
const APPARMOR_PARSER: &str = "/sbin/apparmor_parser";
const APPARMOR_POLICY: &[u8] = include_bytes!("apparmor-workload");
const APPARMOR_LICENSE: &[u8] = include_bytes!("apparmor-workload.LICENSE");
const INFRASTRUCTURE_PROFILE: &str = "/etc/apparmor.d/komizo-infrastructure";
const INFRASTRUCTURE_POLICY: &[u8] = include_bytes!("apparmor-infrastructure");

fn kernel_text(path: &Path, maximum: u64) -> Result<String> {
    let mut input = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?
        .take(maximum + 1);
    let mut body = String::new();
    input.read_to_string(&mut body)?;
    ensure!(
        body.len() as u64 <= maximum,
        "kernel confinement metadata exceeds bounds"
    );
    Ok(body)
}

fn enforcing_profile(enabled: &str, profiles: &str) -> Result<()> {
    ensure!(enabled.trim() == "Y", "AppArmor confinement is unavailable");
    ensure!(
        profiles
            .lines()
            .filter(|line| *line == "komizo-workload (enforce)")
            .count()
            == 1,
        "the reviewed workload AppArmor profile is not enforcing"
    );
    Ok(())
}

fn configured_profile(body: &[u8]) -> Result<Option<String>> {
    let text = std::str::from_utf8(body)
        .map_err(|_| anyhow!("root container configuration is not UTF-8"))?;
    let value: toml::Value = toml::from_str(text)
        .map_err(|_| anyhow!("root container configuration is invalid TOML"))?;
    let tables = value
        .as_table()
        .ok_or_else(|| anyhow!("invalid root container configuration table"))?;
    let matches = tables
        .iter()
        .filter(|(key, _)| key.eq_ignore_ascii_case("containers"))
        .collect::<Vec<_>>();
    ensure!(
        matches.len() <= 1,
        "ambiguous root container configuration table"
    );
    let Some((_, containers)) = matches.first() else {
        return Ok(None);
    };
    let fields = containers
        .as_table()
        .ok_or_else(|| anyhow!("invalid root container settings"))?;
    let profiles = fields
        .iter()
        .filter(|(key, _)| key.replace('_', "").eq_ignore_ascii_case("apparmorprofile"))
        .collect::<Vec<_>>();
    ensure!(
        profiles.len() <= 1,
        "ambiguous root container AppArmor selection"
    );
    profiles
        .first()
        .map(|(_, value)| {
            value
                .as_str()
                .map(str::to_owned)
                .ok_or_else(|| anyhow!("root container AppArmor selection must be literal"))
        })
        .transpose()
}

fn configuration_profile() -> Result<()> {
    for name in [
        "CONTAINERS_CONF",
        "CONTAINERS_CONF_OVERRIDE",
        "XDG_CONFIG_HOME",
    ] {
        ensure!(
            std::env::var_os(name).is_none_or(|value| value.is_empty()),
            "root container configuration has an unreviewed environment selector"
        );
    }
    ensure!(
        std::env::var_os("HOME").is_none_or(|value| value == "/root"),
        "root container configuration requires the fixed owner home"
    );
    // containers/common v0.62.3 new.go systemConfigs/addConfigs. Modules are
    // opt-in CLI arguments and are absent from all approved native helper argv.
    let mut paths = vec![
        Path::new("/usr/share/containers/containers.conf").to_path_buf(),
        Path::new("/etc/containers/containers.conf").to_path_buf(),
    ];
    for (directory, main) in [
        ("/etc/containers/containers.conf.d", None),
        (
            "/root/.config/containers/containers.conf.d",
            Some("/root/.config/containers/containers.conf"),
        ),
    ] {
        if let Some(main) = main {
            paths.push(Path::new(main).to_path_buf());
        }
        match fs::symlink_metadata(directory) {
            Ok(info) => {
                ensure!(
                    info.is_dir()
                        && !info.file_type().is_symlink()
                        && info.uid() == 0
                        && info.mode() & 0o022 == 0,
                    "unsafe root container configuration directory"
                );
                let mut entries = fs::read_dir(directory)?.collect::<std::io::Result<Vec<_>>>()?;
                ensure!(
                    entries.len() <= 64,
                    "root container configuration exceeds bounds"
                );
                entries.sort_by_key(|entry| entry.file_name());
                for entry in entries {
                    if !entry.file_type()?.is_dir()
                        && entry.file_name().as_encoded_bytes().ends_with(b".conf")
                    {
                        paths.push(entry.path());
                    }
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    ensure!(
        paths.len() <= 64,
        "root container configuration exceeds bounds"
    );
    let mut selected = None;
    for path in paths {
        match fs::symlink_metadata(&path) {
            Ok(_) => {
                if let Some(profile) = configured_profile(&protected_file(&path, 256 << 10)?)? {
                    selected = Some(profile);
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    ensure!(
        selected.as_deref() == Some(WORKLOAD_PROFILE),
        "effective root container defaults select an unreviewed AppArmor profile"
    );
    Ok(())
}

/// The shared service and job profile is fixed owner-installed policy, never source input.
pub fn apparmor_guard() -> Result<()> {
    ensure!(
        unsafe { libc::geteuid() } == 0,
        "workload confinement guard requires the owner identity"
    );
    let ledger: Ledger = serde_json::from_value(crate::strict::value(
        &protected_file(Path::new(LEDGER), 65536)?,
        65536,
    )?)?;
    let identity = ledger
        .files
        .get(APPARMOR_FILE)
        .ok_or_else(|| anyhow!("workload confinement is not owner installed"))?;
    ensure!(
        ledger.kind == "komizo.bootstrap" && ledger.version == 1 && identity.mode == 0o644,
        "invalid workload confinement ownership record"
    );
    let body = protected_file(Path::new(APPARMOR_FILE), 65536)?;
    ensure!(
        body == APPARMOR_POLICY
            && document_digest(&body) == identity.sha256
            && fs::symlink_metadata(APPARMOR_FILE)?.mode() & 0o7777 == 0o644,
        "workload confinement differs from the reviewed installed policy"
    );
    let config = protected_file(Path::new(ENGINE_CONFIG), 65536)?;
    let configured = ledger
        .files
        .get(ENGINE_CONFIG)
        .ok_or_else(|| anyhow!("root container defaults are not owner installed"))?;
    ensure!(
        config == ENGINE_NETWORK.as_bytes()
            && document_digest(&config) == configured.sha256
            && configured.mode == 0o644
            && fs::symlink_metadata(ENGINE_CONFIG)?.mode() & 0o7777 == 0o644,
        "root container defaults changed after installation"
    );
    configuration_profile()?;
    enforcing_profile(
        &kernel_text(Path::new("/sys/module/apparmor/parameters/enabled"), 32)?,
        &kernel_text(Path::new("/sys/kernel/security/apparmor/profiles"), 2 << 20)?,
    )
}

pub const PROXY_RECEIPT: &str = "/etc/komizo-proxy/binary.json";
const PROXY_BINARY: &str = "/usr/local/bin/caddy";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProxyBuild {
    kind: String,
    version: u32,
    tools_revision: String,
    platform: String,
    go_version: String,
    caddy_version: String,
    source_sha256: BTreeMap<String, String>,
    binary_sha256: String,
}

/// Receipt for the Caddy project's published release binary, admitted by pinned checksums.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProxyDownload {
    kind: String,
    version: u32,
    platform: String,
    caddy_version: String,
    source_url: String,
    archive_sha256: String,
    binary_sha256: String,
}

/// Caddy version of the source-build receipts already installed on hosts; never changes.
const PROXY_BUILD_CADDY_VERSION: &str = "2.11.6";
/// The single Caddy release the published-binary receipt may name; the next bump edits only this.
const PROXY_DOWNLOAD_CADDY_VERSION: &str = "2.11.9";

/// Returns the receipt's binary digest after checking the receipt kind it declares.
/// Hosts installed before the move to published releases keep the source-build receipt.
fn proxy_receipt_digest(body: &[u8], platform: &str) -> Result<String> {
    let value = crate::strict::value(body, 16384)?;
    match value.get("kind").and_then(serde_json::Value::as_str) {
        Some("komizo.proxy-build") => proxy_build(value, platform),
        Some("komizo.proxy-download") => proxy_download(value, platform),
        _ => Err(anyhow!("proxy provenance has an unreviewed receipt kind")),
    }
}

fn proxy_build(value: serde_json::Value, platform: &str) -> Result<String> {
    let value: ProxyBuild = serde_json::from_value(value)?;
    ensure!(
        value.kind == "komizo.proxy-build"
            && value.version == 1
            && super::validation::hex(&value.tools_revision, 40)
            && value.platform == platform
            && ["linux/amd64", "linux/arm64"].contains(&platform)
            && value.go_version == "1.27.4"
            && value.caddy_version == PROXY_BUILD_CADDY_VERSION
            && value
                .source_sha256
                .keys()
                .map(String::as_str)
                .collect::<Vec<_>>()
                == ["caddy-build.sh", "caddy.go.mod", "caddy.go.sum"]
            && value
                .source_sha256
                .values()
                .all(|v| super::validation::digest(v))
            && super::validation::digest(&value.binary_sha256),
        "proxy provenance differs from the reviewed native proxy build or published release"
    );
    Ok(value.binary_sha256)
}

fn proxy_release_url(architecture: &str) -> String {
    let version = PROXY_DOWNLOAD_CADDY_VERSION;
    format!(
        "https://github.com/caddyserver/caddy/releases/download/v{version}/caddy_{version}_linux_{architecture}.tar.gz"
    )
}

fn proxy_download(value: serde_json::Value, platform: &str) -> Result<String> {
    let value: ProxyDownload = serde_json::from_value(value)?;
    let architecture = match platform {
        "linux/amd64" => "amd64",
        "linux/arm64" => "arm64",
        _ => return Err(anyhow!("native proxy requires a reviewed Linux platform")),
    };
    ensure!(
        value.kind == "komizo.proxy-download"
            && value.version == 1
            && value.platform == platform
            && value.caddy_version == PROXY_DOWNLOAD_CADDY_VERSION
            && value.source_url == proxy_release_url(architecture)
            && super::validation::digest(&value.archive_sha256)
            && super::validation::digest(&value.binary_sha256),
        "proxy provenance differs from the reviewed native proxy build or published release"
    );
    Ok(value.binary_sha256)
}

pub(crate) fn public_root_file(path: &Path, maximum: u64, mode: u32) -> Result<fs::File> {
    ensure!(
        path.is_absolute(),
        "proxy provenance requires fixed absolute paths"
    );
    for parent in path.ancestors().skip(1) {
        let info = fs::symlink_metadata(parent)?;
        ensure!(
            info.is_dir()
                && !info.file_type().is_symlink()
                && info.uid() == 0
                && info.mode() & 0o022 == 0
                && info.mode() & 0o111 == 0o111,
            "proxy provenance traverses an unsafe parent"
        );
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)?;
    let info = file.metadata()?;
    ensure!(
        info.is_file()
            && info.uid() == 0
            && info.nlink() == 1
            && info.mode() & 0o022 == 0
            && info.mode() & 0o7777 == mode
            && info.len() > 0
            && info.len() <= maximum,
        "proxy provenance input is not a protected ordinary file"
    );
    Ok(file)
}

/// Public provenance can be checked inside the unprivileged ingress sandbox.
pub fn proxy_guard() -> Result<()> {
    ensure!(
        std::env::consts::OS == "linux",
        "native proxy requires Linux"
    );
    let platform = match std::env::consts::ARCH {
        "x86_64" => "linux/amd64",
        "aarch64" => "linux/arm64",
        _ => return Err(anyhow!("unsupported native proxy architecture")),
    };
    let mut body = Vec::new();
    public_root_file(Path::new(PROXY_RECEIPT), 16384, 0o644)?
        .take(16385)
        .read_to_end(&mut body)?;
    let expected = proxy_receipt_digest(&body, platform)?;
    let mut binary = public_root_file(Path::new(PROXY_BINARY), 128 << 20, 0o755)?;
    let before = binary.metadata()?;
    ensure!(
        before.mode() & 0o111 == 0o111,
        "proxy binary is not publicly executable"
    );
    let mut hash = Sha256::new();
    let mut header = [0u8; 64];
    binary.read_exact(&mut header)?;
    let machine = u16::from_le_bytes([header[18], header[19]]);
    ensure!(
        header[..7] == *b"\x7fELF\x02\x01\x01"
            && machine == if platform == "linux/amd64" { 62 } else { 183 },
        "installed proxy is not the declared native Linux executable"
    );
    let offset = u64::from_le_bytes(header[32..40].try_into().unwrap());
    let size = u16::from_le_bytes(header[54..56].try_into().unwrap());
    let count = u16::from_le_bytes(header[56..58].try_into().unwrap());
    ensure!(
        size == 56
            && (1..=128).contains(&count)
            && offset >= 64
            && offset
                .checked_add(u64::from(size) * u64::from(count))
                .is_some_and(|end| end <= before.len()),
        "installed proxy has invalid bounded ELF program metadata"
    );
    let mut programs = vec![0; usize::from(size) * usize::from(count)];
    binary.seek(SeekFrom::Start(offset))?;
    binary.read_exact(&mut programs)?;
    ensure!(
        programs
            .chunks_exact(56)
            .all(|entry| u32::from_le_bytes(entry[..4].try_into().unwrap()) != 3),
        "installed proxy requires an unapproved host interpreter"
    );
    binary.seek(SeekFrom::Start(0))?;
    let mut buffer = [0u8; 65536];
    loop {
        let count = binary.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        hash.update(&buffer[..count]);
    }
    let after = binary.metadata()?;
    ensure!(
        before.len() == after.len()
            && before.mtime() == after.mtime()
            && before.mtime_nsec() == after.mtime_nsec()
            && before.ctime() == after.ctime()
            && before.ctime_nsec() == after.ctime_nsec()
            && finish_digest(hash) == expected,
        "installed proxy binary differs from its protected source receipt"
    );
    Ok(())
}

const SUBMISSION_SHELL: &str = r#"#!/bin/sh
# OpenSSH invokes this root-owned account shell with its fixed forced command.
set -eu
[ "$#" -eq 2 ] && [ "$1" = -c ] && [ "$2" = /usr/local/libexec/komizo-submit-shell ] || exit 126
[ "${SSH_ORIGINAL_COMMAND:-}" = 'komizo-box submit' ] || exit 126
exec /usr/bin/env -i PATH=/usr/bin:/bin LANG=C.UTF-8 /usr/local/bin/komizo-box submit
"#;

const SSH_CONFIG: &str = "# Managed native submission boundary. Owner root SSH remains separate.\nMatch User komizo-submit\n    AuthenticationMethods publickey\n    AuthorizedKeysFile /etc/ssh/komizo-submit/authorized_keys\n    PasswordAuthentication no\n    KbdInteractiveAuthentication no\n    PermitTTY no\n    DisableForwarding yes\n    AllowAgentForwarding no\n    AllowTcpForwarding no\n    X11Forwarding no\n    PermitTunnel no\n    PermitUserRC no\n    ForceCommand /usr/local/libexec/komizo-submit-shell\nMatch all\n";

fn submission_settings(body: &[u8]) -> Result<()> {
    let text = std::str::from_utf8(body)?;
    for (key, expected) in [
        ("authenticationmethods", "publickey"),
        ("authorizedkeysfile", KEYS),
        ("passwordauthentication", "no"),
        ("kbdinteractiveauthentication", "no"),
        ("permittty", "no"),
        ("disableforwarding", "yes"),
        ("allowagentforwarding", "no"),
        ("allowtcpforwarding", "no"),
        ("x11forwarding", "no"),
        ("permittunnel", "no"),
        ("permituserrc", "no"),
        ("forcecommand", SHELL),
    ] {
        let values = text
            .lines()
            .filter_map(|line| line.split_once(' '))
            .filter_map(|(name, value)| (name == key).then_some(value))
            .collect::<Vec<_>>();
        ensure!(
            values == [expected],
            "effective SSH submission settings bypass the installed forced-command boundary"
        );
    }
    Ok(())
}

fn dns_arguments(args: &[String]) -> Result<()> {
    ensure!(
        args.iter().map(String::as_str).collect::<Vec<_>>()
            == ["--config", DNS_CONFIG, "-p", "53", "run"],
        "container DNS helper accepts only its fixed rootful configuration and port"
    );
    Ok(())
}

// Only the Linux DNS runner reads the recorded process this way.
#[cfg(target_os = "linux")]
pub(crate) fn dns_pid() -> Result<Option<u32>> {
    let path = Path::new(DNS_CONFIG).join("aardvark.pid");
    if !path.try_exists()? {
        return Ok(None);
    }
    let body = protected_file(&path, 32)?;
    let text = std::str::from_utf8(&body)?;
    ensure!(
        !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()),
        "invalid rootful DNS process identity"
    );
    let pid = text.parse::<u32>()?;
    ensure!(pid > 1, "invalid rootful DNS process identity");
    Ok(Some(pid))
}

fn recorded_dns_files() -> Result<()> {
    let ledger: Ledger = serde_json::from_slice(&protected_file(Path::new(LEDGER), 65536)?)?;
    ensure!(
        ledger.kind == "komizo.bootstrap" && ledger.version == 1,
        "native bootstrap identity missing"
    );
    for path in [
        DNS_HELPER.to_owned(),
        ENGINE_CONFIG.to_owned(),
        format!("/etc/init.d/{DNS_SERVICE}"),
    ] {
        let identity = ledger
            .files
            .get(&path)
            .ok_or_else(|| anyhow!("container DNS boundary is not owner installed"))?;
        ensure!(
            document_digest(&protected_file(Path::new(&path), 65536)?) == identity.sha256
                && fs::symlink_metadata(&path)?.mode() & 0o7777 == identity.mode,
            "container DNS boundary changed after installation"
        );
    }
    Ok(())
}

/// Read access to the process facts the container DNS guard relies on. The
/// host reads `/proc`; tests drive the same decision over a process table.
pub(crate) trait DnsHost {
    type Pin;
    fn pidfile(&self) -> Result<Option<Vec<u8>>>;
    fn processes(&self) -> Result<Vec<u32>>;
    /// Bind `pid` before reading its facts, so a reused pid cannot mix two
    /// processes. `Ok(None)` only when the process no longer exists; any
    /// other failure is an error, never a reason to skip a process.
    fn pin(&self, pid: u32) -> std::io::Result<Option<Self::Pin>>;
    /// The pinned process has exited; a zombie has exited.
    fn exited(&self, pin: &Self::Pin) -> bool;
    fn exe(&self, pid: u32) -> std::io::Result<PathBuf>;
    /// The executable as seen through any live thread of `pid`. It differs
    /// from `exe` only when the thread-group leader has exited.
    fn task_exe(&self, pid: u32) -> std::io::Result<PathBuf>;
    /// Device and inode of the executable the process runs.
    fn exe_file(&self, pid: u32) -> std::io::Result<(u64, u64)>;
    fn uid(&self, pid: u32) -> std::io::Result<u32>;
    fn comm(&self, pid: u32) -> std::io::Result<String>;
    fn cmdline(&self, pid: u32) -> std::io::Result<Vec<u8>>;
    fn network(&self, pid: u32) -> std::io::Result<PathBuf>;
    fn cgroup(&self, pid: u32) -> std::io::Result<String>;
    fn parent(&self, pid: u32) -> Result<u32>;
    /// `pid` is the verified fixed DNS runner, child of its recorded monitor.
    fn runner(&self, pid: u32) -> Result<()>;
}

/// The protected facts of the one DNS daemon Komizo runs.
pub(crate) struct DnsExpected {
    pub binary: (u64, u64),
    pub network: PathBuf,
    pub cgroup: String,
    /// How long to wait for the facts of a process that starts or exits.
    pub changing: Duration,
}

/// How a live `aardvark-dns` process descends from Komizo's fixed DNS runner
/// (`komizo-box infrastructure-run dns`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DnsLineage {
    /// Direct child of the verified runner: a launcher still waiting for its
    /// server, or the server after the launcher exited and it was reparented.
    Runner,
    /// Child of a verified launcher that is itself the runner's direct child.
    /// Aardvark forks its server and records its pid before binding; the
    /// launcher exits only after the server reports readiness.
    Launcher,
    /// Anything else, including a parent that could not be verified.
    Foreign,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum DnsExecutable {
    Exact,
    /// The exact path, replaced or removed on disk while the process ran.
    Deleted,
    Other(PathBuf),
    /// A live process named aardvark-dns whose executable cannot be read.
    Unreadable,
}

/// Facts observed about one live `aardvark-dns` process.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DnsProcess {
    pub pid: u32,
    pub executable: DnsExecutable,
    pub host_network: bool,
    pub lineage: DnsLineage,
    /// Why the lineage is foreign, or the first protected fact that differs.
    pub reason: Option<String>,
    /// Every runner and launcher its lineage relied on was still alive after
    /// all of its facts were read.
    pub settled: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct DnsObservation {
    pub recorded: Option<u32>,
    /// The recorded daemon owned by the runner. Only the recorded pid with
    /// runner lineage is ever the daemon.
    pub daemon: Option<u32>,
    /// Komizo-launched aardvark-dns processes that are not the recorded
    /// daemon: a launch in progress, or a daemon stopping.
    pub unrecorded: Vec<u32>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum DnsRefusal {
    /// A process Komizo did not start, or one launched by its runner that
    /// differs from the installed daemon: never adopted, signalled or replaced.
    Unknown(DnsProcess),
    /// Komizo's own daemon whose executable was replaced or removed.
    Deleted(u32),
    /// The pidfile names a live process that is not a host aardvark-dns.
    UnrelatedPidfile { pid: u32, other_network: bool },
}

/// Decide from observed facts whether the shared DNS daemon state is Komizo's
/// own. Processes that exited during inspection are not in `processes`, and
/// `recorded_alive` is false for an exited or zombie recorded process.
pub(crate) fn assess_dns(
    recorded: Option<u32>,
    recorded_alive: bool,
    processes: &[DnsProcess],
) -> std::result::Result<DnsObservation, DnsRefusal> {
    let mut observation = DnsObservation {
        recorded,
        ..DnsObservation::default()
    };
    let mut matched = false;
    let mut other_network = false;
    for process in processes {
        let owned = process.lineage != DnsLineage::Foreign;
        // An application's private network namespace cannot supply this
        // host's shared rootful DNS: its process name is not host authority.
        if !owned && !process.host_network {
            other_network |= recorded == Some(process.pid);
            continue;
        }
        match (&process.executable, owned) {
            (DnsExecutable::Deleted, true) => return Err(DnsRefusal::Deleted(process.pid)),
            (DnsExecutable::Exact, true) if process.reason.is_none() => {}
            _ => return Err(DnsRefusal::Unknown(process.clone())),
        }
        if process.lineage == DnsLineage::Runner && process.settled && recorded == Some(process.pid)
        {
            observation.daemon = Some(process.pid);
        } else {
            observation.unrecorded.push(process.pid);
        }
        matched |= recorded == Some(process.pid);
    }
    if let Some(pid) = recorded
        && recorded_alive
        && !matched
    {
        return Err(DnsRefusal::UnrelatedPidfile { pid, other_network });
    }
    Ok(observation)
}

/// One line, control characters escaped, at most about `limit` bytes.
fn dns_fact(text: &str, limit: usize) -> String {
    let mut out = String::new();
    for escaped in text.chars().map(char::escape_debug) {
        let piece = escaped.to_string();
        if out.len() + piece.len() > limit {
            out.push_str("...");
            break;
        }
        out.push_str(&piece);
    }
    out
}

fn dns_refusal_message(refusal: &DnsRefusal, recorded: Option<u32>) -> String {
    let pidfile = format!("{DNS_CONFIG}/aardvark.pid");
    let recorded = recorded.map_or_else(|| "no daemon".to_owned(), |pid| format!("process {pid}"));
    match refusal {
        DnsRefusal::Unknown(process) => {
            let executable = match &process.executable {
                DnsExecutable::Exact => DNS_BINARY.to_owned(),
                DnsExecutable::Deleted => format!("{DNS_BINARY} (deleted)"),
                DnsExecutable::Other(path) => dns_fact(&path.to_string_lossy(), 256),
                DnsExecutable::Unreadable => "unreadable".to_owned(),
            };
            let reason = process.reason.as_deref().map_or_else(
                || match process.executable {
                    DnsExecutable::Unreadable => {
                        "its name is aardvark-dns but its executable cannot be read".to_owned()
                    }
                    _ => "its executable is not the distribution aardvark-dns".to_owned(),
                },
                |reason| dns_fact(reason, 256),
            );
            let pid = process.pid;
            let what = if process.lineage == DnsLineage::Foreign {
                format!("is not Komizo's own DNS daemon: {reason}")
            } else {
                format!(
                    "was launched by Komizo's DNS runner but does not match the installed \
                     daemon: {reason}"
                )
            };
            format!(
                "unknown existing container DNS daemon requires owner reconciliation: process {pid} \
                 (executable \"{executable}\") {what}; {pidfile} records {recorded}. Komizo does \
                 not adopt, signal or replace a DNS daemon it cannot verify. Read what started it \
                 with `cat /proc/{pid}/status` and `tr '\\0' ' ' </proc/{pid}/cmdline`; after it \
                 is stopped, retry the operation and Komizo starts its own daemon under the \
                 {DNS_SERVICE} service"
            )
        }
        DnsRefusal::Deleted(pid) => format!(
            "unknown existing container DNS daemon requires owner reconciliation: process {pid} \
             is Komizo's own DNS daemon, but {DNS_BINARY} was replaced or removed on disk while \
             it ran (for example by a package upgrade). Once the package's binary is present at \
             {DNS_BINARY}, `rc-service {DNS_SERVICE} restart` stops every process of the DNS \
             service and relaunches it; container name resolution pauses until it is ready"
        ),
        DnsRefusal::UnrelatedPidfile { pid, other_network } => {
            let what = if *other_network {
                "an aardvark-dns process in another network namespace, which cannot serve this \
                 host's container networks"
            } else {
                "a live process that is not aardvark-dns, so the pidfile is stale and its pid was \
                 reused"
            };
            format!(
                "container DNS pidfile selects an unrelated live process: {pidfile} records \
                 process {pid}, {what}. Komizo does not signal it; inspect it with \
                 `cat /proc/{pid}/status`. Removing the stale {pidfile} lets the next container \
                 start launch Komizo's own daemon"
            )
        }
    }
}

/// The helper waited for Komizo's daemon and did not see it become ready.
fn dns_not_ready_message(observation: &DnsObservation, waited: Duration) -> String {
    let recorded = observation
        .recorded
        .map_or_else(|| "no daemon".to_owned(), |pid| format!("process {pid}"));
    let unrecorded = observation
        .unrecorded
        .iter()
        .take(8)
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    let state = match (observation.daemon, observation.unrecorded.is_empty()) {
        (_, false) => format!(
            "Komizo's DNS runner still has aardvark-dns process(es) {unrecorded} that the pidfile \
             does not record: a launch that did not finish, a daemon whose pidfile was removed, \
             or one that is not stopping. `rc-service {DNS_SERVICE} restart` stops every process \
             of the DNS service and relaunches it"
        ),
        (None, true) => format!(
            "no aardvark-dns process is running and the {DNS_SERVICE} runner did not launch one; \
             check `rc-service {DNS_SERVICE} status`"
        ),
        (Some(_), true) => "the recorded daemon is ready".to_owned(),
    };
    format!(
        "shared container DNS did not become ready: after {}s {DNS_CONFIG}/aardvark.pid records \
         {recorded}; {state}",
        waited.as_secs()
    )
}

/// The guard could not bind a process, so it cannot vouch for any of them.
fn dns_pin<H: DnsHost>(host: &H, pid: u32) -> Result<Option<H::Pin>> {
    host.pin(pid).map_err(|error| {
        anyhow!(
            "container DNS guard could not verify running processes: binding process {pid} \
             failed: {}",
            dns_fact(&error.to_string(), 128)
        )
    })
}

/// The first protected fact of `pid` that differs from the installed daemon.
fn dns_identity<H: DnsHost>(
    host: &H,
    pid: u32,
    expected: &DnsExpected,
) -> std::result::Result<(), &'static str> {
    let argv = format!("{DNS_BINARY}\0--config\0{DNS_CONFIG}\0-p\053\0run\0");
    let checks: [(bool, &'static str); 6] = [
        (
            host.exe(pid)
                .is_ok_and(|path| path == Path::new(DNS_BINARY)),
            "its executable path differs",
        ),
        (
            host.exe_file(pid).is_ok_and(|file| file == expected.binary),
            "its executable is not the installed file",
        ),
        (
            host.uid(pid).is_ok_and(|uid| uid == 0),
            "it is not owned by root",
        ),
        (
            host.cmdline(pid)
                .is_ok_and(|value| value == argv.as_bytes()),
            "its arguments differ",
        ),
        (
            host.network(pid)
                .is_ok_and(|value| value == expected.network),
            "it is in a different network namespace than the host",
        ),
        (
            host.cgroup(pid)
                .is_ok_and(|value| value.trim() == expected.cgroup),
            "it is outside the protected DNS control group",
        ),
    ];
    match checks.into_iter().find(|(ok, _)| !ok) {
        Some((_, reason)) => Err(reason),
        None => Ok(()),
    }
}

/// The verified lineage of a process, and the pins of the runner and launcher
/// it relied on, which must still be alive once all facts have been read.
struct DnsAncestry<P> {
    lineage: DnsLineage,
    reason: String,
    pins: Vec<P>,
}

/// Verify descent from the runner, rereading once the parent changes: a
/// launcher exits at readiness and its server is reparented to the runner.
fn dns_lineage<H: DnsHost>(
    host: &H,
    pid: u32,
    expected: &DnsExpected,
) -> Result<DnsAncestry<H::Pin>> {
    let foreign = |reason: String| DnsAncestry {
        lineage: DnsLineage::Foreign,
        reason,
        pins: Vec::new(),
    };
    let mut reason = "its parent could not be read".to_owned();
    for _ in 0..3 {
        let Ok(parent) = host.parent(pid) else {
            break;
        };
        if parent <= 1 {
            return Ok(foreign(format!(
                "its parent is pid {parent}, not Komizo's DNS runner"
            )));
        }
        let Some(pin) = dns_pin(host, parent)? else {
            continue;
        };
        let runner = host.runner(parent);
        let mut grandparent_pin = None;
        if runner.is_err() && dns_identity(host, parent, expected).is_ok() {
            let grandparent = host.parent(parent).ok().filter(|value| *value > 1);
            if let Some(grandparent) = grandparent
                && let Some(pinned) = dns_pin(host, grandparent)?
                && host.runner(grandparent).is_ok()
                && host.parent(parent).ok() == Some(grandparent)
            {
                grandparent_pin = Some(pinned);
            }
        }
        if host.exited(&pin) || host.parent(pid).ok() != Some(parent) {
            continue;
        }
        match (runner, grandparent_pin) {
            (Ok(()), _) => {
                return Ok(DnsAncestry {
                    lineage: DnsLineage::Runner,
                    reason: String::new(),
                    pins: vec![pin],
                });
            }
            (Err(_), Some(grandparent)) => {
                return Ok(DnsAncestry {
                    lineage: DnsLineage::Launcher,
                    reason: String::new(),
                    pins: vec![pin, grandparent],
                });
            }
            (Err(error), None) => {
                reason = format!("parent {parent} is not Komizo's DNS runner: {error}");
                break;
            }
        }
    }
    Ok(foreign(reason))
}

fn dns_named(path: &Path) -> bool {
    path.file_name()
        .is_some_and(|name| name.to_string_lossy().starts_with("aardvark-dns"))
}

/// The executable of `pid`, through a live thread if its leader has exited.
fn dns_executable<H: DnsHost>(host: &H, pid: u32) -> Option<PathBuf> {
    host.exe(pid).or_else(|_| host.task_exe(pid)).ok()
}

/// A process whose executable cannot be read is a DNS suspect only when its
/// own name or first argument says aardvark-dns. Kernel threads and other
/// processes with unreadable executables are not.
fn dns_suspect<H: DnsHost>(host: &H, pid: u32) -> bool {
    host.comm(pid)
        .is_ok_and(|comm| comm.trim_end().starts_with("aardvark-dns"))
        || host.cmdline(pid).is_ok_and(|argv| {
            argv.split(|byte| *byte == 0)
                .next()
                .is_some_and(|first| dns_named(Path::new(&*String::from_utf8_lossy(first))))
        })
}

/// How long a process may stay without a command line: the kernel gives it one
/// at the end of its start, and takes it away before it reports the exit. On a
/// busy host each of the two can take more than 100 milliseconds.
const DNS_CHANGING: Duration = Duration::from_secs(2);
/// The guard may itself wait for a processor, so the time alone is no proof
/// that it looked often enough.
const DNS_LOOKS: u32 = 20;

/// The installed program, run by root only to print its version. Each `podman
/// info` does that through Komizo's helper, also the one that another guard
/// started. It answers no DNS query, so it is not a daemon.
fn dns_version_query<H: DnsHost>(host: &H, pid: u32, expected: &DnsExpected) -> bool {
    host.exe_file(pid).is_ok_and(|file| file == expected.binary)
        && host.uid(pid).is_ok_and(|uid| uid == 0)
        && host
            .cmdline(pid)
            .is_ok_and(|argv| argv == format!("{DNS_BINARY}\0--version\0").as_bytes())
}

/// Facts about `pid` if it is a live process named aardvark-dns. Facts that
/// refuse a process count only if it had a command line before and after they
/// were read, so that a process which starts or exits is not judged by half of
/// its facts. A process that stays without one is judged as it is.
fn dns_inspect<H: DnsHost>(
    host: &H,
    pid: u32,
    expected: &DnsExpected,
) -> Result<Option<DnsProcess>> {
    let began = Instant::now();
    let mut complete = false;
    let mut looks = 0;
    loop {
        looks += 1;
        let Some(process) = dns_inspect_once(host, pid, expected)? else {
            return Ok(None);
        };
        if process.executable == DnsExecutable::Exact && process.reason.is_none() {
            return Ok(Some(process));
        }
        let has_command_line = host.cmdline(pid).is_ok_and(|argv| !argv.is_empty());
        if (complete && has_command_line)
            || (looks >= DNS_LOOKS && began.elapsed() >= expected.changing)
        {
            return Ok(Some(process));
        }
        complete = has_command_line;
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// One inspection. A process that exits while it is inspected is skipped,
/// whatever its reads returned.
fn dns_inspect_once<H: DnsHost>(
    host: &H,
    pid: u32,
    expected: &DnsExpected,
) -> Result<Option<DnsProcess>> {
    // Order: an unpinned name read only filters (so not every /proc entry is
    // bound); then pin; then read every fact again, so each fact belongs to
    // the pinned process unless it has exited; then check the pin. A pid
    // whose unpinned name was not aardvark-dns either still is not, or now
    // belongs to a process that appeared after the listing, which a snapshot
    // can miss in any order.
    let named = match dns_executable(host, pid) {
        Some(path) => dns_named(&path),
        None => dns_suspect(host, pid),
    };
    if !named {
        return Ok(None);
    }
    let Some(pin) = dns_pin(host, pid)? else {
        return Ok(None);
    };
    let target = dns_executable(host, pid);
    if target.as_deref().is_some_and(|path| !dns_named(path))
        || (target.is_none() && !dns_suspect(host, pid))
    {
        return Ok(None);
    }
    // A namespace that cannot be read (as for an exited thread-group leader)
    // is never taken as proof that the process is an application's own.
    let host_network = host
        .network(pid)
        .map_or(true, |value| value == expected.network);
    let executable = match target {
        None => DnsExecutable::Unreadable,
        Some(path) if path == Path::new(DNS_BINARY) => DnsExecutable::Exact,
        Some(path) if path == Path::new(&format!("{DNS_BINARY} (deleted)")) => {
            DnsExecutable::Deleted
        }
        Some(path) => DnsExecutable::Other(path),
    };
    if executable == DnsExecutable::Exact && dns_version_query(host, pid, expected) {
        return Ok(None);
    }
    let ancestry = dns_lineage(host, pid, expected)?;
    let reason = if ancestry.lineage == DnsLineage::Foreign {
        Some(ancestry.reason)
    } else if executable == DnsExecutable::Exact {
        dns_identity(host, pid, expected).err().map(str::to_owned)
    } else {
        None
    };
    if host.exited(&pin) {
        return Ok(None);
    }
    let settled = ancestry.pins.iter().all(|pin| !host.exited(pin));
    Ok(Some(DnsProcess {
        pid,
        executable,
        host_network,
        lineage: ancestry.lineage,
        reason,
        settled,
    }))
}

/// aardvark-dns creates its pidfile and then writes it: empty means absent.
fn dns_pidfile(body: Option<Vec<u8>>) -> Result<Option<u32>> {
    let Some(body) = body.filter(|body| !body.is_empty()) else {
        return Ok(None);
    };
    let text = std::str::from_utf8(&body)?;
    ensure!(
        text.bytes().all(|value| value.is_ascii_digit()),
        "invalid rootful DNS process identity"
    );
    let pid = text.parse::<u32>()?;
    ensure!(pid > 1, "invalid rootful DNS process identity");
    Ok(Some(pid))
}

pub(crate) fn dns_observe_with<H: DnsHost>(
    host: &H,
    expected: &DnsExpected,
) -> Result<DnsObservation> {
    let recorded = dns_pidfile(host.pidfile()?)?;
    let recorded_pin = match recorded {
        Some(pid) => dns_pin(host, pid)?,
        None => None,
    };
    // Inspect all actual instances, including a live daemon with a missing or
    // stale pidfile. Selection uses its real executable, never process text.
    let mut processes = Vec::new();
    for pid in host.processes()? {
        if let Some(process) = dns_inspect(host, pid, expected)? {
            processes.push(process);
        }
    }
    let recorded_alive = recorded_pin.is_some_and(|pin| !host.exited(&pin));
    assess_dns(recorded, recorded_alive, &processes)
        .map_err(|refusal| anyhow!(dns_refusal_message(&refusal, recorded)))
}

struct ProcHost;

impl DnsHost for ProcHost {
    type Pin = std::os::fd::OwnedFd;
    fn pidfile(&self) -> Result<Option<Vec<u8>>> {
        let path = Path::new(DNS_CONFIG).join("aardvark.pid");
        match fs::symlink_metadata(&path) {
            Ok(_) => match protected_file(&path, 32) {
                Ok(body) => Ok(Some(body)),
                // Removed by its exiting daemon between the two checks. The
                // name itself must be gone: a link that leads nowhere is not
                // an absent pidfile.
                Err(error) => match fs::symlink_metadata(&path) {
                    Err(gone) if gone.kind() == std::io::ErrorKind::NotFound => Ok(None),
                    _ => Err(error),
                },
            },
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error.into()),
        }
    }
    fn processes(&self) -> Result<Vec<u32>> {
        let mut pids = Vec::new();
        for entry in fs::read_dir("/proc")? {
            if let Some(pid) = entry?.file_name().to_str().and_then(|v| v.parse().ok()) {
                pids.push(pid);
            }
        }
        Ok(pids)
    }
    #[cfg(target_os = "linux")]
    fn pin(&self, pid: u32) -> std::io::Result<Option<Self::Pin>> {
        use std::os::fd::FromRawFd;
        let descriptor = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) } as i32;
        if descriptor >= 0 {
            return Ok(Some(unsafe {
                std::os::fd::OwnedFd::from_raw_fd(descriptor)
            }));
        }
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::ESRCH) {
            return Ok(None);
        }
        Err(error)
    }
    #[cfg(not(target_os = "linux"))]
    fn pin(&self, _: u32) -> std::io::Result<Option<Self::Pin>> {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "process binding requires the supported Alpine host",
        ))
    }
    #[cfg(target_os = "linux")]
    fn exited(&self, pin: &Self::Pin) -> bool {
        use std::os::fd::AsRawFd;
        let mut poll = libc::pollfd {
            fd: pin.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // A pidfd becomes readable when its process exits, zombie included.
        let ready = unsafe { libc::poll(&mut poll, 1, 0) };
        ready > 0 && poll.revents & libc::POLLIN != 0
    }
    #[cfg(not(target_os = "linux"))]
    fn exited(&self, _: &Self::Pin) -> bool {
        false
    }
    fn exe(&self, pid: u32) -> std::io::Result<PathBuf> {
        fs::read_link(format!("/proc/{pid}/exe"))
    }
    fn task_exe(&self, pid: u32) -> std::io::Result<PathBuf> {
        let mut last = std::io::Error::from(std::io::ErrorKind::NotFound);
        for task in fs::read_dir(format!("/proc/{pid}/task"))?.take(4096) {
            match fs::read_link(task?.path().join("exe")) {
                Ok(path) => return Ok(path),
                Err(error) => last = error,
            }
        }
        Err(last)
    }
    fn exe_file(&self, pid: u32) -> std::io::Result<(u64, u64)> {
        let file = fs::metadata(format!("/proc/{pid}/exe"))?;
        Ok((file.dev(), file.ino()))
    }
    fn uid(&self, pid: u32) -> std::io::Result<u32> {
        Ok(fs::metadata(format!("/proc/{pid}"))?.uid())
    }
    fn comm(&self, pid: u32) -> std::io::Result<String> {
        fs::read_to_string(format!("/proc/{pid}/comm"))
    }
    fn cmdline(&self, pid: u32) -> std::io::Result<Vec<u8>> {
        let mut body = Vec::new();
        fs::File::open(format!("/proc/{pid}/cmdline"))?
            .take(65536)
            .read_to_end(&mut body)?;
        Ok(body)
    }
    fn network(&self, pid: u32) -> std::io::Result<PathBuf> {
        fs::read_link(format!("/proc/{pid}/ns/net"))
    }
    fn cgroup(&self, pid: u32) -> std::io::Result<String> {
        fs::read_to_string(format!("/proc/{pid}/cgroup"))
    }
    fn parent(&self, pid: u32) -> Result<u32> {
        super::infrastructure::parent(pid)
    }
    fn runner(&self, pid: u32) -> Result<()> {
        super::infrastructure::verify_dns_runner(pid)
    }
}

/// Observe the shared DNS daemon; refuse one Komizo did not start.
pub(crate) fn dns_observe() -> Result<DnsObservation> {
    ensure!(
        unsafe { libc::geteuid() } == 0,
        "container DNS guard requires the host owner identity"
    );
    let binary = public_root_file(Path::new(DNS_BINARY), 64 << 20, 0o755)?.metadata()?;
    let expected = DnsExpected {
        binary: (binary.dev(), binary.ino()),
        network: fs::read_link("/proc/self/ns/net")?,
        cgroup: format!(
            "0::{}",
            super::cgroups::control_leaf(super::cgroups::ControlLeaf::Dns).relative()
        ),
        changing: DNS_CHANGING,
    };
    let observation = dns_observe_with(&ProcHost, &expected)?;
    if observation.daemon.is_some() || !observation.unrecorded.is_empty() {
        recorded_dns_files()?;
    }
    Ok(observation)
}

/// Refuse an unrecorded shared DNS daemon; never move or stop foreign scopes.
/// The runner's own launch in progress is not foreign.
pub fn dns_guard() -> Result<()> {
    dns_observe().map(|_| ())
}

/// The installed helper must be the one Podman actually selects after all
/// system and owner configuration layers have been applied.
pub fn dns_configuration_guard() -> Result<()> {
    ensure!(
        unsafe { libc::geteuid() } == 0,
        "container DNS configuration requires the host owner identity"
    );
    recorded_dns_files()?;
    let info = Engine {
        deadline: Instant::now() + Duration::from_secs(15),
    }
    .json(&["info", "--format=json"])?;
    ensure!(
        info["host"]["networkBackendInfo"]["backend"] == "netavark"
            && info["host"]["networkBackendInfo"]["dns"]["path"] == DNS_HELPER
            && info["host"]["networkBackendInfo"]["path"] == "/usr/libexec/podman/netavark",
        "Podman bypassed the owner-installed container network helper"
    );
    Ok(())
}

/// Netavark's helper transport can request only the fixed distro DNS service.
pub fn dns(args: &[String], output: &mut dyn Write) -> Result<()> {
    ensure!(
        unsafe { libc::geteuid() } == 0,
        "container DNS helper requires the host owner identity"
    );
    if args == ["--version"] {
        public_root_file(Path::new(DNS_BINARY), 64 << 20, 0o755)?;
        output.write_all(&command(
            DNS_BINARY,
            &["--version"],
            Instant::now() + Duration::from_secs(5),
        )?)?;
        return Ok(());
    }
    dns_arguments(args)?;
    dns_guard()?;
    recorded_dns_files()?;
    for path in Path::new(DNS_CONFIG).ancestors() {
        let info = fs::symlink_metadata(path)?;
        ensure!(
            info.is_dir()
                && !info.file_type().is_symlink()
                && info.uid() == 0
                && info.mode() & 0o022 == 0,
            "container DNS configuration crosses an unsafe directory"
        );
    }
    let began = Instant::now();
    let deadline = began + Duration::from_secs(25);
    super::infrastructure::start(super::infrastructure::Role::Dns, deadline)?;
    // The service may already be running and relaunching aardvark for the
    // network entry netavark just wrote. Return only once its recorded daemon
    // is ready, which is what netavark expects from the aardvark launcher.
    loop {
        let observation = dns_observe()?;
        if observation.daemon.is_some() && observation.unrecorded.is_empty() {
            return Ok(());
        }
        ensure!(
            Instant::now() < deadline,
            "{}",
            dns_not_ready_message(&observation, began.elapsed())
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

pub fn infrastructure_supervise(role: &str) -> Result<()> {
    super::infrastructure::supervise(role)
}
pub fn infrastructure_run(role: &str) -> Result<()> {
    super::infrastructure::run(role)
}
pub fn infrastructure_stop(role: &str) -> Result<()> {
    super::infrastructure::stop_owned(super::infrastructure::Role::parse(role)?)
}

#[cfg(target_os = "linux")]
fn confinement_filter() -> Vec<libc::sock_filter> {
    fn load(offset: u32) -> libc::sock_filter {
        libc::sock_filter {
            code: 0x20,
            jt: 0,
            jf: 0,
            k: offset,
        }
    }
    fn equal(value: u32, yes: u8, no: u8) -> libc::sock_filter {
        libc::sock_filter {
            code: 0x15,
            jt: yes,
            jf: no,
            k: value,
        }
    }
    fn ret(value: u32) -> libc::sock_filter {
        libc::sock_filter {
            code: 0x06,
            jt: 0,
            jf: 0,
            k: value,
        }
    }
    #[cfg(target_arch = "x86_64")]
    const ARCH: u32 = 0xc000_003e;
    #[cfg(target_arch = "aarch64")]
    const ARCH: u32 = 0xc000_00b7;
    const DENY: u32 = 0x0005_0000 | libc::EPERM as u32;
    let mut rules = vec![load(4), equal(ARCH, 1, 0), ret(0x8000_0000), load(0)];
    #[cfg(target_arch = "x86_64")]
    rules.extend([
        libc::sock_filter {
            code: 0x45,
            jt: 0,
            jf: 1,
            k: 0x4000_0000,
        },
        ret(0x8000_0000),
    ]);
    for syscall in [
        libc::SYS_mount,
        libc::SYS_umount2,
        libc::SYS_pivot_root,
        libc::SYS_chroot,
        libc::SYS_unshare,
        libc::SYS_setns,
        libc::SYS_ptrace,
        libc::SYS_process_vm_readv,
        libc::SYS_process_vm_writev,
        libc::SYS_personality,
        libc::SYS_bpf,
        libc::SYS_perf_event_open,
        libc::SYS_keyctl,
        libc::SYS_add_key,
        libc::SYS_request_key,
        libc::SYS_userfaultfd,
        libc::SYS_kexec_load,
        libc::SYS_io_uring_setup,
    ] {
        rules.extend([equal(syscall as u32, 0, 1), ret(DENY)]);
    }
    // clone3's flags live behind a pointer: refuse with ENOSYS so libc/Go use
    // clone, whose namespace flags can be checked without following pointers.
    rules.extend([
        equal(libc::SYS_clone3 as u32, 0, 1),
        ret(0x0005_0000 | libc::ENOSYS as u32),
    ]);
    rules.extend([
        equal(libc::SYS_clone as u32, 0, 3),
        load(16),
        libc::sock_filter {
            code: 0x45,
            jt: 0,
            jf: 1,
            k: (libc::CLONE_NEWUSER
                | libc::CLONE_NEWNS
                | libc::CLONE_NEWNET
                | libc::CLONE_NEWPID
                | libc::CLONE_NEWIPC
                | libc::CLONE_NEWUTS
                | libc::CLONE_NEWCGROUP) as u32,
        },
        ret(DENY),
        load(0),
    ]);
    for syscall in [libc::SYS_mprotect, libc::SYS_pkey_mprotect] {
        rules.extend([
            equal(syscall as u32, 0, 3),
            load(32),
            libc::sock_filter {
                code: 0x45,
                jt: 0,
                jf: 1,
                k: libc::PROT_EXEC as u32,
            },
            ret(DENY),
            load(0),
        ]);
    }
    rules.extend([
        equal(libc::SYS_mmap as u32, 0, 4),
        load(32),
        libc::sock_filter {
            code: 0x54,
            jt: 0,
            jf: 0,
            k: (libc::PROT_WRITE | libc::PROT_EXEC) as u32,
        },
        equal((libc::PROT_WRITE | libc::PROT_EXEC) as u32, 0, 1),
        ret(DENY),
        ret(0x7fff_0000),
    ]);
    rules
}

/// Authenticate each fixed script and confinement policy against both its
/// compiled bytes and the owner-install ledger before service effects.
pub(crate) fn infrastructure_files_guard() -> Result<()> {
    let ledger: Ledger = serde_json::from_slice(&protected_file(Path::new(LEDGER), 65536)?)?;
    ensure!(
        ledger.kind == "komizo.bootstrap" && ledger.version == 1,
        "native bootstrap identity missing"
    );
    let mut expected = vec![(
        INFRASTRUCTURE_PROFILE.to_owned(),
        INFRASTRUCTURE_POLICY.to_vec(),
        0o644,
    )];
    for role in [
        super::infrastructure::Role::Controller,
        super::infrastructure::Role::Proxy,
        super::infrastructure::Role::Dns,
        super::infrastructure::Role::Expiry,
    ] {
        expected.push((
            format!("/etc/init.d/{}", role.service()),
            super::infrastructure::service_script(role).into_bytes(),
            0o755,
        ));
    }
    for (path, body, mode) in expected {
        let record = ledger
            .files
            .get(&path)
            .ok_or_else(|| anyhow!("fixed infrastructure is not owner installed"))?;
        ensure!(
            record.sha256 == document_digest(&body)
                && record.mode == mode
                && protected_file(Path::new(&path), 65536)? == body
                && fs::symlink_metadata(path)?.mode() & 0o7777 == mode,
            "fixed infrastructure boundary differs from its owner installation"
        );
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) fn confine(process: &mut Command, proxy: bool) -> Result<()> {
    use std::os::unix::process::CommandExt;
    infrastructure_files_guard()?;
    let profiles = kernel_text(Path::new("/sys/kernel/security/apparmor/profiles"), 2 << 20)?;
    let profile = if proxy { "komizo-proxy" } else { "komizo-dns" };
    ensure!(
        profiles
            .lines()
            .filter(|line| *line == format!("{profile} (enforce)"))
            .count()
            == 1,
        "fixed infrastructure AppArmor profile is not enforcing"
    );
    let identity = if proxy {
        let deadline = Instant::now() + Duration::from_secs(5);
        let row = lookup("passwd", "komizo-proxy", deadline)?
            .ok_or_else(|| anyhow!("proxy identity is missing"))?;
        let fields = row.trim_end().split(':').collect::<Vec<_>>();
        ensure!(
            fields.len() == 7
                && fields[0] == "komizo-proxy"
                && fields[5] == "/var/lib/komizo-proxy"
                && fields[6] == "/sbin/nologin",
            "proxy identity differs from its fixed account"
        );
        let uid = fields[2].parse::<u32>()?;
        let gid = fields[3].parse::<u32>()?;
        ensure!(uid > 0 && gid > 0, "proxy identity must be unprivileged");
        Some((uid, gid))
    } else {
        None
    };
    let last_cap = kernel_text(Path::new("/proc/sys/kernel/cap_last_cap"), 16)?
        .trim()
        .parse::<u32>()?;
    ensure!(
        (10..64).contains(&last_cap),
        "unsupported kernel capability boundary"
    );
    let transition = format!("exec {profile}").into_bytes();
    let filter = confinement_filter();
    unsafe {
        process.pre_exec(move || {
            let check = |result: i32| -> std::io::Result<()> {
                if result < 0 {
                    Err(std::io::Error::last_os_error())
                } else {
                    Ok(())
                }
            };
            check(libc::setgroups(0, std::ptr::null()))?;
            // NOROOT and NO_SETUID_FIXUP locked: a later root exec cannot regain
            // capabilities. Only low-port binding survives in all capability sets.
            check(libc::prctl(libc::PR_SET_SECUREBITS, 1 | 2 | 4 | 8, 0, 0, 0))?;
            for cap in 0..=last_cap {
                if cap != 10 {
                    check(libc::prctl(libc::PR_CAPBSET_DROP, cap, 0, 0, 0))?;
                }
            }
            if let Some((uid, gid)) = identity {
                check(libc::setgid(gid))?;
                check(libc::setuid(uid))?;
            }
            #[repr(C)]
            struct Header {
                version: u32,
                pid: i32,
            }
            #[repr(C)]
            struct Data {
                effective: u32,
                permitted: u32,
                inheritable: u32,
            }
            let header = Header {
                version: 0x2008_0522,
                pid: 0,
            };
            let data = [
                Data {
                    effective: 1 << 10,
                    permitted: 1 << 10,
                    inheritable: 1 << 10,
                },
                Data {
                    effective: 0,
                    permitted: 0,
                    inheritable: 0,
                },
            ];
            check(libc::syscall(libc::SYS_capset, &header, data.as_ptr()) as i32)?;
            check(libc::prctl(
                libc::PR_CAP_AMBIENT,
                libc::PR_CAP_AMBIENT_CLEAR_ALL,
                0,
                0,
                0,
            ))?;
            check(libc::prctl(
                libc::PR_CAP_AMBIENT,
                libc::PR_CAP_AMBIENT_RAISE,
                10,
                0,
                0,
            ))?;
            check(libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0))?;
            // Resolve self in the child. An FD opened in the parent would select
            // the parent's proc task even when inherited across fork.
            let descriptor = libc::open(
                c"/proc/self/attr/apparmor/exec".as_ptr(),
                libc::O_WRONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            );
            check(descriptor)?;
            let written = libc::write(descriptor, transition.as_ptr().cast(), transition.len());
            let failure = std::io::Error::last_os_error();
            libc::close(descriptor);
            if written != transition.len() as isize {
                return Err(failure);
            }
            let program = libc::sock_fprog {
                len: filter.len() as u16,
                filter: filter.as_ptr().cast_mut(),
            };
            check(libc::prctl(libc::PR_SET_SECCOMP, 2, &program, 0, 0))?;
            Ok(())
        });
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn confine(_: &mut Command, _: bool) -> Result<()> {
    Err(anyhow!(
        "fixed infrastructure requires the supported Alpine host"
    ))
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Ledger {
    kind: String,
    version: u32,
    files: BTreeMap<String, FileRecord>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileRecord {
    sha256: String,
    mode: u32,
}

pub fn authorized_keys(body: &[u8]) -> Result<Vec<u8>> {
    ensure!(
        !body.is_empty() && body.len() <= 65536,
        "submission public keys exceed bounds"
    );
    let text = std::str::from_utf8(body)?;
    ensure!(
        !text.contains('\r') && !text.contains('\0'),
        "invalid submission public key text"
    );
    let mut keys = BTreeMap::new();
    for line in text.lines().filter(|line| !line.trim().is_empty()) {
        ensure!(
            line.len() <= 2048 && !line.chars().any(char::is_control),
            "invalid public key line"
        );
        let fields = line.split_whitespace().collect::<Vec<_>>();
        ensure!(
            fields.len() >= 2 && fields[0] == "ssh-ed25519",
            "submission requires plain Ed25519 public keys without options"
        );
        let blob = STANDARD.decode(fields[1])?;
        ensure!(
            blob.len() == 51
                && blob[..4] == [0, 0, 0, 11]
                && &blob[4..15] == b"ssh-ed25519"
                && blob[15..19] == [0, 0, 0, 32],
            "invalid Ed25519 public key encoding"
        );
        let canonical = STANDARD.encode(blob);
        ensure!(
            keys.insert(canonical, ()).is_none() && keys.len() <= 64,
            "submission public keys must be distinct and bounded"
        );
    }
    ensure!(!keys.is_empty(), "at least one submission key is required");
    Ok(keys
        .keys()
        .map(|key| format!("restrict,command=\"{SHELL}\" ssh-ed25519 {key}\n"))
        .collect::<String>()
        .into_bytes())
}

pub(super) fn command(program: &str, arguments: &[&str], deadline: Instant) -> Result<Vec<u8>> {
    let mut process = Command::new(program);
    process
        .env_clear()
        .env(
            "PATH",
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        )
        .env("LANG", "C.UTF-8")
        .args(arguments);
    let output = crate::process::capture(&mut process, None, 65536, deadline, || false)?;
    ensure!(
        output.status.success(),
        "native bootstrap command {program} failed: {}",
        String::from_utf8_lossy(&output.stderr)
            .chars()
            .take(2048)
            .collect::<String>()
    );
    Ok(output.stdout)
}

fn lookup(database: &str, name: &str, deadline: Instant) -> Result<Option<String>> {
    let mut process = Command::new("/usr/bin/getent");
    process
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .args([database, name]);
    let output = crate::process::capture(&mut process, None, 4096, deadline, || false)?;
    match output.status.code() {
        Some(0) => Ok(Some(String::from_utf8(output.stdout)?)),
        Some(2) => Ok(None),
        _ => Err(anyhow!("account lookup failed")),
    }
}

fn managed_group_members(name: &str, members: &str) -> bool {
    members.is_empty() || members == name
}

fn account(name: &str, home: &str, shell: &str, deadline: Instant) -> Result<u32> {
    if lookup("group", name, deadline)?.is_none() {
        command("/usr/sbin/addgroup", &["-S", name], deadline)?;
    }
    let group =
        lookup("group", name, deadline)?.ok_or_else(|| anyhow!("system group is missing"))?;
    let group = group.trim_end_matches('\n').split(':').collect::<Vec<_>>();
    ensure!(
        group.len() == 4 && group[0] == name && managed_group_members(name, group[3]),
        "submission groups may not contain other accounts"
    );
    let gid = group[2].parse::<u32>()?;
    ensure!(gid > 0, "system group may not be root");
    if lookup("passwd", name, deadline)?.is_none() {
        command(
            "/usr/sbin/adduser",
            &["-S", "-D", "-H", "-h", home, "-s", shell, "-G", name, name],
            deadline,
        )?;
    }
    let user =
        lookup("passwd", name, deadline)?.ok_or_else(|| anyhow!("system account is missing"))?;
    let fields = user.trim_end().split(':').collect::<Vec<_>>();
    ensure!(
        fields.len() == 7
            && fields[0] == name
            && fields[2].parse::<u32>()? > 0
            && fields[3].parse::<u32>()? == gid
            && fields[5] == home
            && fields[6] == shell,
        "existing account differs from the protected native identity"
    );
    let groups = command("/usr/bin/id", &["-G", name], deadline)?;
    ensure!(
        std::str::from_utf8(&groups)?
            .split_whitespace()
            .collect::<Vec<_>>()
            == [group[2]],
        "system account has unexpected supplemental authority"
    );
    if name == "komizo-submit" {
        // BusyBox adduser -D writes '!', which Linux OpenSSH treats as an
        // account lock even for public-key authentication without PAM.
        // '*' cannot authenticate any password; the effective SSH Match also
        // requires publickey and disables password/interactive authentication.
        let mut process = Command::new("/usr/sbin/chpasswd");
        process
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .env("LANG", "C.UTF-8")
            .arg("-e");
        let result = crate::process::capture(
            &mut process,
            Some(b"komizo-submit:*\n"),
            4096,
            deadline,
            || false,
        )?;
        ensure!(
            result.status.success(),
            "cannot establish the fixed key-only submission identity"
        );
    }
    Ok(gid)
}

fn directory(path: &str, mode: u32) -> Result<()> {
    let path = Path::new(path);
    for parent in path.ancestors().skip(1) {
        if !parent.exists() {
            continue;
        }
        let info = fs::symlink_metadata(parent)?;
        ensure!(
            info.is_dir()
                && !info.file_type().is_symlink()
                && info.uid() == 0
                && info.mode() & 0o022 == 0,
            "bootstrap path crosses an unsafe parent"
        );
    }
    if !path.try_exists()? {
        fs::create_dir(path)
            .with_context(|| format!("create protected bootstrap directory {}", path.display()))?;
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).with_context(|| {
            format!("set protected bootstrap directory mode {}", path.display())
        })?;
    }
    let info = fs::symlink_metadata(path)?;
    ensure!(
        info.is_dir()
            && !info.file_type().is_symlink()
            && info.uid() == 0
            && info.mode() & 0o777 == mode,
        "bootstrap directory ownership or mode changed"
    );
    Ok(())
}

fn identity_directory(path: &str, uid: u32, gid: u32, mode: u32) -> Result<()> {
    let destination = Path::new(path);
    let parent = destination
        .parent()
        .ok_or_else(|| anyhow!("runtime directory lacks a parent"))?;
    let info = fs::symlink_metadata(parent)?;
    ensure!(
        info.is_dir()
            && !info.file_type().is_symlink()
            && info.uid() == 0
            && info.mode() & 0o022 == 0,
        "runtime directory parent is unsafe"
    );
    if !destination.try_exists()? {
        fs::create_dir(destination)?;
        fs::set_permissions(destination, fs::Permissions::from_mode(mode))?;
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(destination)?;
        use std::os::fd::AsRawFd;
        ensure!(
            unsafe { libc::fchown(file.as_raw_fd(), uid, gid) } == 0,
            "cannot set fixed runtime directory ownership"
        );
    }
    let info = fs::symlink_metadata(destination)?;
    ensure!(
        info.is_dir()
            && !info.file_type().is_symlink()
            && info.uid() == uid
            && info.gid() == gid
            && info.mode() & 0o7777 == mode,
        "fixed runtime directory identity changed"
    );
    Ok(())
}

pub(crate) fn proxy_identity() -> Result<(u32, u32)> {
    let deadline = Instant::now() + Duration::from_secs(5);
    let row = lookup("passwd", "komizo-proxy", deadline)?
        .ok_or_else(|| anyhow!("proxy account is missing"))?;
    let fields = row.trim_end().split(':').collect::<Vec<_>>();
    ensure!(fields.len() == 7, "invalid proxy account");
    let uid = fields[2].parse::<u32>()?;
    let gid = fields[3].parse::<u32>()?;
    ensure!(
        uid > 0 && gid > 0,
        "proxy runtime identity must be unprivileged"
    );
    ensure!(
        fields[0] == "komizo-proxy"
            && fields[5] == "/var/lib/komizo-proxy"
            && fields[6] == "/sbin/nologin",
        "proxy account differs from its fixed identity"
    );
    Ok((uid, gid))
}

pub(crate) fn runtime_directories() -> Result<()> {
    let (uid, gid) = proxy_identity()?;
    identity_directory("/var/lib/komizo-proxy", uid, gid, 0o700)?;
    identity_directory("/run/komizo-proxy", uid, gid, 0o700)?;
    directory(super::infrastructure::DIRECTORY, 0o700)?;
    let config = crate::strict::value(
        &protected_file(Path::new("/etc/komizo/controller.json"), 65536)?,
        65536,
    )?;
    ensure!(
        config["kind"] == "komizo.controller" && config["version"] == 1,
        "invalid runtime submission identity"
    );
    let submit_gid = config["submission_gid"]
        .as_u64()
        .filter(|id| *id > 0 && *id <= u32::MAX as u64)
        .ok_or_else(|| anyhow!("invalid submission group"))? as u32;
    identity_directory("/run/komizo", 0, submit_gid, 0o750)
}

pub(crate) fn protected_file(path: &Path, maximum: usize) -> Result<Vec<u8>> {
    ensure!(
        path.is_absolute(),
        "bootstrap input requires an absolute owner path"
    );
    for parent in path.ancestors().skip(1) {
        let info = fs::symlink_metadata(parent)?;
        ensure!(
            info.is_dir()
                && !info.file_type().is_symlink()
                && info.uid() == 0
                && info.mode() & 0o022 == 0,
            "bootstrap input traverses an unsafe parent"
        );
    }
    let info = fs::symlink_metadata(path)?;
    ensure!(
        info.is_file()
            && !info.file_type().is_symlink()
            && info.uid() == 0
            && info.nlink() == 1
            && info.mode() & 0o022 == 0
            && info.len() <= maximum as u64,
        "bootstrap input {} is not a protected ordinary file within {maximum} bytes",
        path.display()
    );
    store::read_protected(path, maximum)
}

fn managed(ledger: &mut Ledger, path: &str, body: &[u8], mode: u32) -> Result<()> {
    let exists = match fs::symlink_metadata(path) {
        Ok(_) => true,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        Err(error) => return Err(error.into()),
    };
    if exists {
        let old = ledger
            .files
            .get(path)
            .ok_or_else(|| anyhow!("unrecorded bootstrap file cannot be replaced"))?;
        let bytes = protected_file(Path::new(path), 65536)?;
        ensure!(
            document_digest(&bytes) == old.sha256
                && fs::symlink_metadata(path)?.mode() & 0o7777 == old.mode,
            "bootstrap file differs from its recorded identity"
        );
    } else {
        ensure!(
            !ledger.files.contains_key(path),
            "recorded bootstrap file is missing"
        );
    }
    store::atomic(Path::new(path), body, mode)?;
    ledger.files.insert(
        path.into(),
        FileRecord {
            sha256: document_digest(body),
            mode,
        },
    );
    store::atomic(Path::new(LEDGER), &serde_json::to_vec(ledger)?, 0o600)
}

pub fn install(public_keys: &Path) -> Result<()> {
    ensure!(
        unsafe { libc::geteuid() } == 0,
        "native bootstrap requires the local owner identity"
    );
    let keys = authorized_keys(&protected_file(public_keys, 65536)?)?;
    protected_file(Path::new(CLI), 128 << 20)?;
    proxy_guard()?;
    dns_guard()?;
    let deadline = Instant::now() + Duration::from_secs(180);
    Engine { deadline }.preflight()?;
    let capacity: Capacity = serde_json::from_value(crate::strict::value(
        &protected_file(Path::new("/etc/komizo/capacity.json"), 65536)?,
        65536,
    )?)?;
    capacity.measured()?;
    protected_file(Path::new("/etc/komizo/proxy.json"), 16384)?;
    let proxy_policy = super::proxy::policy()?;
    let initial_proxy = super::proxy::globals(&proxy_policy)
        + &super::proxy::platform_site(&proxy_policy)
        + &super::render::catchall();
    for (path, mode) in [
        (CONFIG, 0o700),
        ("/etc/komizo/apps", 0o700),
        ("/etc/ssh/komizo-submit", 0o755),
        ("/var/lib/komizo", 0o700),
        (system::SERVICE_CONFIGS, 0o700),
        (super::infrastructure::DIRECTORY, 0o700),
        ("/var/lib/komizo-assets", 0o755),
        ("/etc/komizo-proxy", 0o755),
        ("/usr/local/libexec", 0o755),
        ("/usr/local/libexec/komizo-network", 0o755),
        ("/etc/containers", 0o755),
        ("/etc/apparmor.d", 0o755),
        ("/usr/share/doc", 0o755),
        ("/usr/share/doc/komizo", 0o755),
        ("/etc/containers/containers.conf.d", 0o755),
    ] {
        directory(path, mode)?;
    }
    let mut ledger: Ledger = if Path::new(LEDGER).try_exists()? {
        serde_json::from_value(crate::strict::value(
            &protected_file(Path::new(LEDGER), 65536)?,
            65536,
        )?)?
    } else {
        Ledger {
            kind: "komizo.bootstrap".into(),
            version: 1,
            files: BTreeMap::new(),
        }
    };
    ensure!(
        ledger.kind == "komizo.bootstrap" && ledger.version == 1,
        "invalid native bootstrap ownership record"
    );
    public_root_file(Path::new(APPARMOR_PARSER), 32 << 20, 0o755)?;
    managed(
        &mut ledger,
        "/usr/share/doc/komizo/apparmor-workload.LICENSE",
        APPARMOR_LICENSE,
        0o644,
    )?;
    managed(&mut ledger, APPARMOR_FILE, APPARMOR_POLICY, 0o644)?;
    command(APPARMOR_PARSER, &["-r", APPARMOR_FILE], deadline)?;
    managed(&mut ledger, DNS_HELPER, DNS_WRAPPER.as_bytes(), 0o755)?;
    managed(&mut ledger, ENGINE_CONFIG, ENGINE_NETWORK.as_bytes(), 0o644)?;
    apparmor_guard()?;
    managed(&mut ledger, SHELL, SUBMISSION_SHELL.as_bytes(), 0o755)?;
    let gid = account("komizo-submit", "/nonexistent", SHELL, deadline)?;
    account(
        "komizo-proxy",
        "/var/lib/komizo-proxy",
        "/sbin/nologin",
        deadline,
    )?;
    managed(&mut ledger, KEYS, &keys, 0o644)?;
    managed(
        &mut ledger,
        "/etc/komizo/controller.json",
        &serde_json::to_vec(
            &serde_json::json!({"kind":"komizo.controller","version":1,"submission_gid":gid}),
        )?,
        0o600,
    )?;
    managed(
        &mut ledger,
        "/etc/ssh/sshd_config.d/80-komizo-submit.conf",
        SSH_CONFIG.as_bytes(),
        0o600,
    )?;
    managed(
        &mut ledger,
        INFRASTRUCTURE_PROFILE,
        INFRASTRUCTURE_POLICY,
        0o644,
    )?;
    command(APPARMOR_PARSER, &["-r", INFRASTRUCTURE_PROFILE], deadline)?;
    for role in [
        super::infrastructure::Role::Controller,
        super::infrastructure::Role::Proxy,
        super::infrastructure::Role::Dns,
        super::infrastructure::Role::Expiry,
    ] {
        managed(
            &mut ledger,
            &format!("/etc/init.d/{}", role.service()),
            super::infrastructure::service_script(role).as_bytes(),
            0o755,
        )?;
    }
    let state = Store::new(Path::new("/var/lib/komizo").into())?;
    if Path::new(system::PROXY_CONFIG).try_exists()? {
        let hash = document_digest(&protected_file(Path::new(system::PROXY_CONFIG), 1 << 20)?);
        system::verify_unit(
            &state,
            Path::new(system::PROXY_CONFIG),
            "platform",
            "proxy",
            &hash,
        )?;
    } else {
        system::install(
            &state,
            Path::new(system::PROXY_CONFIG),
            "platform",
            "proxy",
            initial_proxy.as_bytes(),
            deadline,
        )?;
    }
    system::caddy_validate(Path::new(system::PROXY_CONFIG), deadline)?;
    command("/usr/sbin/sshd", &["-t"], deadline)?;
    submission_settings(&command(
        "/usr/sbin/sshd",
        &[
            "-T",
            "-C",
            "user=komizo-submit,host=localhost,addr=127.0.0.1",
        ],
        deadline,
    )?)?;
    super::proxy::publish_configured_keys(&proxy_policy, deadline)?;
    let system = System { deadline };
    system::host_pools(&state, &system, &capacity)?;
    infrastructure_files_guard()?;
    for role in [
        super::infrastructure::Role::Proxy,
        super::infrastructure::Role::Controller,
        super::infrastructure::Role::Expiry,
    ] {
        command(
            "/sbin/rc-update",
            &["add", role.service(), "default"],
            deadline,
        )?;
        super::infrastructure::start(role, deadline)?;
    }
    command("/sbin/rc-service", &["sshd", "reload"], deadline)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn managed_group_members_accept_only_empty_or_the_exact_account() {
        let name = "komizo-submit";
        assert!(super::managed_group_members(name, ""));
        assert!(super::managed_group_members(name, name));
        for members in [
            "foreign",
            "komizo-submit,foreign",
            "komizo-submit,komizo-submit",
            "komizo-submit,",
            " komizo-submit",
            "komizo-submit ",
        ] {
            assert!(!super::managed_group_members(name, members));
        }
    }
    use super::*;

    mod dns_host {
        use super::super::*;
        use std::cell::{Cell, RefCell};
        use std::collections::{BTreeMap, BTreeSet};

        pub const RUNNER: u32 = 10;
        pub const MONITOR: u32 = 9;

        #[derive(Clone, Debug)]
        pub enum Exit {
            Zombie,
            Slow,
            Reaped,
            /// Reaped, and its pid immediately reused by another process.
            Reused(Entry),
        }

        #[derive(Clone, Debug)]
        pub struct Entry {
            pub exe: PathBuf,
            pub comm: String,
            pub file: (u64, u64),
            pub uid: u32,
            pub cmdline: Vec<u8>,
            pub network: PathBuf,
            pub cgroup: String,
            pub parent: u32,
            pub generation: u32,
            pub zombie: bool,
            pub listed: bool,
            /// The thread-group leader exited while other threads still run.
            pub leader_dead: bool,
            /// No thread's executable can be read.
            pub unreadable: bool,
        }

        pub fn aardvark(parent: u32) -> Entry {
            Entry {
                exe: DNS_BINARY.into(),
                comm: "aardvark-dns\n".into(),
                file: (1, 2),
                uid: 0,
                cmdline: format!("{DNS_BINARY}\0--config\0{DNS_CONFIG}\0-p\053\0run\0")
                    .into_bytes(),
                network: "net:[1]".into(),
                cgroup: "0::/komizo/dns\n".into(),
                parent,
                generation: 0,
                zombie: false,
                listed: true,
                leader_dead: false,
                unreadable: false,
            }
        }

        pub fn other(exe: &str, parent: u32) -> Entry {
            let name = Path::new(exe)
                .file_name()
                .map(|name| name.to_string_lossy().chars().take(15).collect::<String>())
                .unwrap_or_default();
            Entry {
                exe: exe.into(),
                comm: format!("{name}\n"),
                cmdline: format!("{exe}\0").into_bytes(),
                ..aardvark(parent)
            }
        }

        pub fn expected() -> DnsExpected {
            DnsExpected {
                binary: (1, 2),
                network: "net:[1]".into(),
                cgroup: "0::/komizo/dns".into(),
                // As if the guard got no processor until the time was over:
                // only the number of its looks can protect a process.
                changing: Duration::ZERO,
            }
        }

        /// A process table in which `exit` happens after a given number of
        /// reads: the process becomes a zombie, is reaped, or is reaped and
        /// its pid reused. Its children are reparented as the kernel does: to
        /// the subreaping runner, or to pid 1 when the runner itself exits.
        pub struct Fake {
            pub pidfile: Option<Vec<u8>>,
            pub table: RefCell<BTreeMap<u32, Entry>>,
            pub reads: Cell<usize>,
            pub exit: Option<(usize, u32, Exit)>,
            /// Binding these fails with a resource error, not "no process".
            pub unpinnable: BTreeSet<u32>,
        }

        impl Fake {
            pub fn new(pidfile: Option<&str>, processes: &[(u32, Entry)]) -> Self {
                let mut table = BTreeMap::from([
                    (MONITOR, other("/sbin/supervise-daemon", 1)),
                    (RUNNER, other("/usr/local/bin/komizo-box", MONITOR)),
                ]);
                table.extend(processes.iter().cloned());
                Self {
                    pidfile: pidfile.map(|text| text.as_bytes().to_vec()),
                    table: RefCell::new(table),
                    reads: Cell::new(0),
                    exit: None,
                    unpinnable: BTreeSet::new(),
                }
            }
            fn tick(&self) {
                self.reads.set(self.reads.get() + 1);
                let Some((at, pid, exit)) = &self.exit else {
                    return;
                };
                let mut table = self.table.borrow_mut();
                if matches!(exit, Exit::Slow)
                    && self.reads.get() == *at + 4
                    && let Some(entry) = table.get_mut(pid)
                {
                    entry.zombie = true;
                }
                if self.reads.get() != *at {
                    return;
                }
                let heir = if *pid == RUNNER { 1 } else { RUNNER };
                for entry in table.values_mut() {
                    if entry.parent == *pid {
                        entry.parent = heir;
                    }
                }
                match exit {
                    Exit::Zombie => {
                        if let Some(entry) = table.get_mut(pid) {
                            entry.zombie = true;
                        }
                    }
                    // The memory goes first, then the kernel reports the exit.
                    Exit::Slow => {
                        if let Some(entry) = table.get_mut(pid) {
                            entry.unreadable = true;
                            entry.file = (0, 0);
                            entry.cmdline.clear();
                        }
                    }
                    Exit::Reaped => {
                        table.remove(pid);
                    }
                    Exit::Reused(next) => {
                        let generation = table.get(pid).map_or(0, |entry| entry.generation + 1);
                        table.insert(
                            *pid,
                            Entry {
                                generation,
                                ..next.clone()
                            },
                        );
                    }
                }
            }
            fn entry(&self, pid: u32) -> std::io::Result<Entry> {
                self.tick();
                self.table
                    .borrow()
                    .get(&pid)
                    .cloned()
                    .ok_or_else(|| std::io::ErrorKind::NotFound.into())
            }
            /// What a live thread-group leader still answers.
            fn live(&self, pid: u32) -> std::io::Result<Entry> {
                let entry = self.entry(pid)?;
                if entry.zombie || entry.leader_dead {
                    return Err(std::io::ErrorKind::NotFound.into());
                }
                Ok(entry)
            }
        }

        impl DnsHost for Fake {
            type Pin = (u32, u32);
            fn pidfile(&self) -> Result<Option<Vec<u8>>> {
                Ok(self.pidfile.clone())
            }
            fn processes(&self) -> Result<Vec<u32>> {
                self.tick();
                Ok(self
                    .table
                    .borrow()
                    .iter()
                    .filter(|(_, entry)| entry.listed)
                    .map(|(pid, _)| *pid)
                    .collect())
            }
            fn pin(&self, pid: u32) -> std::io::Result<Option<(u32, u32)>> {
                if self.unpinnable.contains(&pid) {
                    return Err(std::io::Error::from_raw_os_error(libc::EMFILE));
                }
                Ok(self.entry(pid).ok().map(|entry| (pid, entry.generation)))
            }
            fn exited(&self, (pid, generation): &(u32, u32)) -> bool {
                self.entry(*pid).map_or(true, |entry| {
                    entry.zombie || entry.generation != *generation
                })
            }
            fn exe(&self, pid: u32) -> std::io::Result<PathBuf> {
                let entry = self.live(pid)?;
                if entry.unreadable {
                    return Err(std::io::ErrorKind::PermissionDenied.into());
                }
                Ok(entry.exe)
            }
            fn task_exe(&self, pid: u32) -> std::io::Result<PathBuf> {
                let entry = self.entry(pid)?;
                if entry.zombie || entry.unreadable {
                    return Err(std::io::ErrorKind::NotFound.into());
                }
                Ok(entry.exe)
            }
            fn exe_file(&self, pid: u32) -> std::io::Result<(u64, u64)> {
                Ok(self.live(pid)?.file)
            }
            fn uid(&self, pid: u32) -> std::io::Result<u32> {
                Ok(self.entry(pid)?.uid)
            }
            fn comm(&self, pid: u32) -> std::io::Result<String> {
                Ok(self.entry(pid)?.comm)
            }
            fn cmdline(&self, pid: u32) -> std::io::Result<Vec<u8>> {
                let entry = self.entry(pid)?;
                Ok(if entry.zombie || entry.leader_dead {
                    Vec::new()
                } else {
                    entry.cmdline
                })
            }
            fn network(&self, pid: u32) -> std::io::Result<PathBuf> {
                Ok(self.live(pid)?.network)
            }
            fn cgroup(&self, pid: u32) -> std::io::Result<String> {
                Ok(self.entry(pid)?.cgroup)
            }
            fn parent(&self, pid: u32) -> Result<u32> {
                Ok(self.entry(pid)?.parent)
            }
            fn runner(&self, pid: u32) -> Result<()> {
                let entry = self.live(pid)?;
                ensure!(
                    pid == RUNNER && entry.parent == MONITOR,
                    "fixed DNS lifetime runner executable is foreign"
                );
                Ok(())
            }
        }

        pub fn observe(fake: &Fake) -> Result<DnsObservation> {
            dns_observe_with(fake, &expected())
        }
    }

    use dns_host::{Exit, Fake, RUNNER, aardvark, observe, other};

    type Table = Vec<(u32, dns_host::Entry)>;

    const PREFIX: &str = "unknown existing container DNS daemon requires owner reconciliation";

    fn state(daemon: Option<u32>, unrecorded: &[u32]) -> (Option<u32>, Vec<u32>) {
        (daemon, unrecorded.to_vec())
    }

    fn summary(observation: DnsObservation) -> (Option<u32>, Vec<u32>) {
        (observation.daemon, observation.unrecorded)
    }

    #[test]
    fn dns_relaunch_after_the_last_network_returns_is_komizos_own_launch() {
        // Stop removed the last DNS network: the old daemon 30 removed its
        // pidfile and exited. Start wrote a new entry; the runner relaunches
        // aardvark while netavark's helper inspects. Launcher 40 forks server
        // 41, which records itself before binding; 40 exits once 41 is ready.
        for (pidfile, processes, expected) in [
            (None, vec![(40, aardvark(RUNNER))], state(None, &[40])),
            // The pidfile is created, then written.
            (Some(""), vec![(40, aardvark(RUNNER))], state(None, &[40])),
            (
                None,
                vec![(40, aardvark(RUNNER)), (41, aardvark(40))],
                state(None, &[40, 41]),
            ),
            (
                Some("41"),
                vec![(40, aardvark(RUNNER)), (41, aardvark(40))],
                state(None, &[40, 41]),
            ),
            // The recorded server still parented by its launcher, alone in the
            // scan (the launcher is missed by the directory listing), is
            // launching, never the daemon.
            (
                Some("41"),
                vec![
                    (41, aardvark(40)),
                    (
                        40,
                        dns_host::Entry {
                            listed: false,
                            ..aardvark(RUNNER)
                        },
                    ),
                ],
                state(None, &[41]),
            ),
            // Pidfile read before 41 wrote it, after 40 exited.
            (None, vec![(41, aardvark(RUNNER))], state(None, &[41])),
            // The old daemon still exiting after it removed its pidfile.
            (None, vec![(30, aardvark(RUNNER))], state(None, &[30])),
            // A stale pidfile of a daemon that was killed and reaped.
            (Some("30"), vec![(40, aardvark(RUNNER))], state(None, &[40])),
            // Ready, and ready while an unrecorded runner child is present.
            (
                Some("41"),
                vec![(41, aardvark(RUNNER))],
                state(Some(41), &[]),
            ),
            (
                Some("41"),
                vec![(41, aardvark(RUNNER)), (42, aardvark(RUNNER))],
                state(Some(41), &[42]),
            ),
            // A recorded daemon that has exited, or is a zombie, is absent.
            (Some("41"), vec![], state(None, &[])),
            (
                Some("41"),
                vec![(
                    41,
                    dns_host::Entry {
                        zombie: true,
                        ..aardvark(RUNNER)
                    },
                )],
                state(None, &[]),
            ),
            (None, vec![], state(None, &[])),
        ] {
            let fake = Fake::new(pidfile, &processes);
            assert_eq!(summary(observe(&fake).unwrap()), expected, "{pidfile:?}");
        }
    }

    #[test]
    fn dns_processes_exiting_at_any_inspection_step_are_never_refused() {
        // The launcher exits at readiness (WNOWAIT keeps it a zombie), the old
        // daemon exits after removing its pidfile, or the new server dies.
        let scenarios: [(Option<&str>, Table); 3] = [
            (None, vec![(40, aardvark(RUNNER)), (41, aardvark(40))]),
            (Some("41"), vec![(40, aardvark(RUNNER)), (41, aardvark(40))]),
            (None, vec![(30, aardvark(RUNNER)), (40, aardvark(RUNNER))]),
        ];
        let mut cases = 0;
        for (pidfile, processes) in &scenarios {
            let total = {
                let fake = Fake::new(*pidfile, processes);
                observe(&fake).unwrap();
                fake.reads.get()
            };
            for (pid, _) in processes {
                for exit in [Exit::Zombie, Exit::Reaped] {
                    for at in 1..=total + 1 {
                        let mut fake = Fake::new(*pidfile, processes);
                        fake.exit = Some((at, *pid, exit.clone()));
                        let observation = observe(&fake)
                            .unwrap_or_else(|error| panic!("{pid} {exit:?} at {at}: {error}"));
                        // Only the recorded pid with runner lineage is the daemon.
                        if let Some(daemon) = observation.daemon {
                            assert_eq!(Some(daemon), pidfile.map(|v| v.parse().unwrap()));
                            assert_eq!(fake.table.borrow()[&daemon].parent, RUNNER);
                        }
                        cases += 1;
                    }
                }
            }
        }
        assert!(cases > 100, "{cases}");
    }

    #[test]
    fn dns_pid_reuse_and_runner_exit_never_become_acceptance() {
        let processes = vec![(40, aardvark(RUNNER)), (41, aardvark(40))];
        let total = {
            let fake = Fake::new(Some("41"), &processes);
            observe(&fake).unwrap();
            fake.reads.get()
        };
        // A foreign aardvark-dns takes over a pid mid-inspection: either the
        // pin shows the inspected process gone, or the newcomer is inspected
        // and refused. It is never counted as Komizo's.
        // A non-DNS process taking over the recorded pid before it is bound
        // makes the pidfile genuinely stale, which is refused as such.
        let stale = "container DNS pidfile selects an unrelated live process";
        for pid in [40, 41] {
            for newcomer in [aardvark(1), other("/bin/busybox", 1)] {
                for at in 1..=total + 1 {
                    let mut fake = Fake::new(Some("41"), &processes);
                    fake.exit = Some((at, pid, Exit::Reused(newcomer.clone())));
                    match observe(&fake) {
                        Ok(observation) => assert_ne!(observation.daemon, Some(pid)),
                        Err(error) => {
                            let text = error.to_string();
                            assert!(
                                text.starts_with(&format!("{PREFIX}: process {pid} "))
                                    || (pid == 41 && text.starts_with(stale)),
                                "{text}"
                            );
                        }
                    }
                }
            }
        }
        // The runner exits while a ready daemon is inspected; its server is
        // reparented to pid 1. Before the final liveness read, the guard
        // either refuses or reports not ready; afterwards the snapshot was
        // complete while the runner lived.
        let ready = vec![(41, aardvark(RUNNER))];
        let total = {
            let fake = Fake::new(Some("41"), &ready);
            observe(&fake).unwrap();
            fake.reads.get()
        };
        for exit in [Exit::Zombie, Exit::Reaped] {
            for at in 1..total {
                let mut fake = Fake::new(Some("41"), &ready);
                fake.exit = Some((at, RUNNER, exit.clone()));
                match observe(&fake) {
                    Ok(observation) => assert!(
                        observation.daemon.is_none() || !observation.unrecorded.is_empty(),
                        "{exit:?} at {at}: {observation:?}"
                    ),
                    Err(error) => assert!(error.to_string().starts_with(PREFIX), "{error}"),
                }
            }
        }
    }

    #[test]
    fn dns_guard_fails_closed_when_it_cannot_bind_a_process() {
        let cases: [(Option<&str>, Table, u32); 4] = [
            // A live foreign daemon.
            (None, vec![(50, aardvark(1))], 50),
            // The recorded pid, a live unrelated process.
            (Some("60"), vec![(60, other("/bin/busybox", 1))], 60),
            // The runner Komizo's own daemon relies on.
            (Some("41"), vec![(41, aardvark(RUNNER))], RUNNER),
            // A launcher whose server is being inspected.
            (None, vec![(40, aardvark(RUNNER)), (41, aardvark(40))], 40),
        ];
        for (pidfile, processes, pid) in cases {
            let mut fake = Fake::new(pidfile, &processes);
            fake.unpinnable.insert(pid);
            let text = observe(&fake).unwrap_err().to_string();
            assert!(
                text.starts_with(&format!(
                    "container DNS guard could not verify running processes: binding process {pid} failed: "
                )),
                "{text}"
            );
            assert!(!text.contains('\n'));
        }
        // Processes that are not DNS suspects are never bound.
        let mut fake = Fake::new(None, &[(70, other("/bin/busybox", 1))]);
        fake.unpinnable.insert(70);
        assert!(observe(&fake).is_ok());
    }

    /// Podman asks for the version of its DNS program in each `podman info`.
    /// Komizo's helper passes that on, so the query runs under any caller.
    fn version_query(parent: u32) -> dns_host::Entry {
        dns_host::Entry {
            cmdline: b"/usr/libexec/podman/aardvark-dns\0--version\0".to_vec(),
            cgroup: "0::/komizo/control/controller".into(),
            ..aardvark(parent)
        }
    }

    #[test]
    fn dns_version_query_is_not_a_daemon() {
        // Before the first daemon, during a launch, and next to a daemon.
        for (pidfile, mut processes, expected) in [
            (None, vec![], state(None, &[])),
            (None, vec![(40, aardvark(RUNNER))], state(None, &[40])),
            (
                Some("41"),
                vec![(41, aardvark(RUNNER))],
                state(Some(41), &[]),
            ),
        ] {
            processes.push((60, other("/usr/local/bin/komizo-box", 1)));
            processes.push((61, version_query(60)));
            let fake = Fake::new(pidfile, &processes);
            assert_eq!(summary(observe(&fake).unwrap()), expected, "{pidfile:?}");
        }
    }

    #[test]
    fn dns_process_that_only_looks_like_a_version_query_is_refused() {
        let binary = "/usr/libexec/podman/aardvark-dns";
        let query = || version_query(1);
        let argv = |text: String| dns_host::Entry {
            cmdline: text.into_bytes(),
            ..query()
        };
        for entry in [
            // Another file, another owner, or another command line.
            dns_host::Entry {
                file: (9, 9),
                ..query()
            },
            dns_host::Entry {
                uid: 1000,
                ..query()
            },
            dns_host::Entry {
                exe: "/tmp/aardvark-dns".into(),
                ..query()
            },
            dns_host::Entry {
                exe: format!("{binary} (deleted)").into(),
                ..query()
            },
            argv(format!("{binary}\0--version\0run\0")),
            argv(format!("{binary}\0run\0--version\0")),
            argv("aardvark-dns\0--version\0".into()),
            argv(format!("{binary}\0")),
        ] {
            let text = observe(&Fake::new(None, &[(61, entry.clone())]))
                .map(summary)
                .unwrap_err()
                .to_string();
            assert!(text.starts_with(PREFIX), "{text}");
        }
        // The pidfile names it: that is not Komizo's daemon.
        assert!(observe(&Fake::new(Some("61"), &[(61, query())])).is_err());
    }

    #[test]
    fn dns_version_query_that_starts_or_exits_at_any_step_is_not_refused() {
        let total = {
            let fake = Fake::new(None, &[(61, version_query(1))]);
            observe(&fake).unwrap();
            fake.reads.get()
        };
        let starting = dns_host::Entry {
            cmdline: Vec::new(),
            ..version_query(1)
        };
        for at in 1..=total + 100 {
            for (entry, change) in [
                (version_query(1), Exit::Zombie),
                (version_query(1), Exit::Reaped),
                (version_query(1), Exit::Slow),
                // The command line appears after the program.
                (starting.clone(), Exit::Reused(version_query(1))),
            ] {
                let mut fake = Fake::new(None, &[(61, entry)]);
                fake.exit = Some((at, 61, change.clone()));
                let seen =
                    observe(&fake).unwrap_or_else(|error| panic!("{change:?} at {at}: {error}"));
                assert_eq!(summary(seen), state(None, &[]), "{change:?} at {at}");
            }
        }
    }

    #[test]
    fn dns_daemon_with_an_unreadable_leader_executable_is_still_judged() {
        // The leader exited while worker threads keep serving.
        let mut threads = aardvark(1);
        threads.leader_dead = true;
        let text = observe(&Fake::new(None, &[(50, threads)]))
            .unwrap_err()
            .to_string();
        assert!(
            text.starts_with(&format!("{PREFIX}: process 50 ")),
            "{text}"
        );
        // No executable at all, but named aardvark-dns: refused.
        let mut hidden = aardvark(1);
        hidden.unreadable = true;
        let text = observe(&Fake::new(None, &[(50, hidden.clone())]))
            .unwrap_err()
            .to_string();
        assert!(text.contains("(executable \"unreadable\")"), "{text}");
        hidden.comm = "worker\n".into();
        assert!(observe(&Fake::new(None, &[(50, hidden)])).is_err());
        // A kernel thread or other process with an unreadable executable is
        // not a DNS suspect.
        let mut kernel = other("/kworker", 2);
        kernel.unreadable = true;
        kernel.comm = "kworker/0:1\n".into();
        kernel.cmdline.clear();
        assert!(observe(&Fake::new(None, &[(70, kernel)])).is_ok());
    }

    #[test]
    fn dns_daemon_komizo_did_not_start_is_still_refused() {
        let refused = |pidfile: Option<&str>, processes: Vec<(u32, dns_host::Entry)>| {
            observe(&Fake::new(pidfile, &processes))
                .unwrap_err()
                .to_string()
        };
        // Started outside the runner, even when it names itself in the pidfile.
        for pidfile in [None, Some("50")] {
            let text = refused(pidfile, vec![(41, aardvark(RUNNER)), (50, aardvark(1))]);
            assert!(
                text.starts_with(&format!("{PREFIX}: process 50 ")),
                "{text}"
            );
            assert!(text.contains("its parent is pid 1"), "{text}");
        }
        // A server reparented to pid 1 stays refused; so does a child of a
        // process that is not the verified runner, or of an unverified launcher.
        assert!(
            refused(
                None,
                vec![(41, aardvark(77)), (77, other("/bin/sh", RUNNER))]
            )
            .starts_with(PREFIX)
        );
        assert!(
            refused(
                None,
                vec![
                    (41, aardvark(40)),
                    (40, aardvark(77)),
                    (77, other("/bin/sh", 1))
                ]
            )
            .starts_with(PREFIX)
        );
        let bad_launcher = dns_host::Entry {
            cmdline: b"aardvark-dns\0".to_vec(),
            ..aardvark(RUNNER)
        };
        assert!(
            refused(
                Some("41"),
                vec![
                    (40, aardvark(RUNNER)),
                    (41, aardvark(42)),
                    (42, bad_launcher.clone())
                ]
            )
            .starts_with(PREFIX)
        );
        // A foreign process at another path, in the host namespace.
        let text = refused(None, vec![(50, other("/tmp/aardvark-dns", 1))]);
        assert!(
            text.starts_with(PREFIX) && text.contains("/tmp/aardvark-dns"),
            "{text}"
        );
        // Correct lineage with a protected fact that differs.
        for (entry, reason) in [
            (bad_launcher, "its arguments differ"),
            (
                dns_host::Entry {
                    network: "net:[2]".into(),
                    ..aardvark(RUNNER)
                },
                "it is in a different network namespace than the host",
            ),
            (
                dns_host::Entry {
                    cgroup: "0::/elsewhere".into(),
                    ..aardvark(RUNNER)
                },
                "it is outside the protected DNS control group",
            ),
            (
                dns_host::Entry {
                    uid: 1000,
                    ..aardvark(RUNNER)
                },
                "it is not owned by root",
            ),
            (
                dns_host::Entry {
                    file: (1, 3),
                    ..aardvark(RUNNER)
                },
                "its executable is not the installed file",
            ),
        ] {
            let text = refused(Some("41"), vec![(41, entry)]);
            assert!(
                text.starts_with(&format!("{PREFIX}: process 41 ")),
                "{text}"
            );
            assert!(text.contains(reason), "{text}");
            assert!(
                text.contains("was launched by Komizo's DNS runner"),
                "{text}"
            );
        }
        // Komizo's own daemon after a package upgrade replaced its binary.
        let text = refused(
            Some("41"),
            vec![(41, other(&format!("{DNS_BINARY} (deleted)"), RUNNER))],
        );
        assert!(
            text.starts_with(PREFIX) && text.contains("rc-service komizo-dns restart"),
            "{text}"
        );
        assert!(text.contains("replaced or removed") && text.contains("binary is present"));
        // A container's own aardvark-dns in its private namespace is ignored.
        let container = dns_host::Entry {
            network: "net:[9]".into(),
            ..aardvark(1)
        };
        assert!(observe(&Fake::new(None, &[(60, container.clone())])).is_ok());
        // ...but the pidfile cannot name it, nor an unrelated live process.
        let text = refused(Some("60"), vec![(60, container)]);
        assert!(text.starts_with("container DNS pidfile selects an unrelated live process"));
        assert!(text.contains("another network namespace"), "{text}");
        let text = refused(Some("60"), vec![(60, other("/bin/busybox", 1))]);
        assert!(text.starts_with("container DNS pidfile selects an unrelated live process"));
        assert!(text.contains("not aardvark-dns"), "{text}");
        assert!(observe(&Fake::new(Some("x1"), &[])).is_err());
    }

    #[test]
    fn dns_refusal_facts_are_single_line_and_bounded() {
        for path in [
            "/tmp/evil\nline/aardvark-dns".to_owned(),
            format!("/{}/aardvark-dns", "a".repeat(4096)),
        ] {
            let text = observe(&Fake::new(None, &[(50, other(&path, 1))]))
                .unwrap_err()
                .to_string();
            assert!(text.starts_with(PREFIX), "{text}");
            assert!(!text.contains('\n') && text.len() < 1500, "{}", text.len());
            assert!(text.contains("cat /proc/50/status") && text.contains("</proc/50/cmdline"));
            assert!(!text.contains("ps -o"));
        }
        let waiting = DnsObservation {
            recorded: None,
            daemon: None,
            unrecorded: vec![30],
        };
        let text = dns_not_ready_message(&waiting, Duration::from_secs(25));
        assert!(text.starts_with("shared container DNS did not become ready: after 25s"));
        assert!(text.contains("records no daemon") && text.contains("process(es) 30"));
        assert!(text.contains("rc-service komizo-dns restart"));
        assert!(
            dns_not_ready_message(&DnsObservation::default(), Duration::from_secs(25))
                .contains("did not launch one")
        );
    }

    fn key(byte: u8) -> String {
        let mut blob = b"\0\0\0\x0bssh-ed25519\0\0\0\x20".to_vec();
        blob.extend([byte; 32]);
        format!("ssh-ed25519 {} harmless comment\n", STANDARD.encode(blob))
    }
    #[test]
    fn ssh_submission_requires_effective_match_settings_not_only_valid_syntax() {
        let valid = b"authenticationmethods publickey\nauthorizedkeysfile /etc/ssh/komizo-submit/authorized_keys\npasswordauthentication no\nkbdinteractiveauthentication no\npermittty no\ndisableforwarding yes\nallowagentforwarding no\nallowtcpforwarding no\nx11forwarding no\npermittunnel no\npermituserrc no\nforcecommand /usr/local/libexec/komizo-submit-shell\n";
        submission_settings(valid).unwrap();
        assert!(submission_settings(b"").is_err());
        let text = std::str::from_utf8(valid).unwrap();
        assert!(
            submission_settings(
                text.replace("disableforwarding yes", "disableforwarding no")
                    .as_bytes()
            )
            .is_err()
        );
        assert!(
            submission_settings(
                text.replace(
                    "forcecommand /usr/local/libexec/komizo-submit-shell",
                    "forcecommand none"
                )
                .as_bytes()
            )
            .is_err()
        );
        assert!(
            submission_settings(
                format!("{text}forcecommand /usr/local/libexec/komizo-submit-shell\n").as_bytes()
            )
            .is_err()
        );
    }
    #[test]
    fn root_profile_configuration_is_literal_and_case_ambiguity_is_refused() {
        let configuration: toml::Value = toml::from_str(ENGINE_NETWORK).unwrap();
        assert_eq!(
            configuration["network"]["network_backend"].as_str(),
            Some("netavark")
        );
        assert_eq!(
            configuration["network"]["firewall_driver"].as_str(),
            Some("nftables")
        );
        assert_eq!(
            configured_profile(ENGINE_NETWORK.as_bytes())
                .unwrap()
                .as_deref(),
            Some(WORKLOAD_PROFILE)
        );
        assert_eq!(
            configured_profile(b"[engine]\nnetwork_cmd_path='/usr/bin/pasta'\n").unwrap(),
            None
        );
        assert_eq!(
            configured_profile(b"[Containers]\nAppArmor_Profile='komizo-workload'\n")
                .unwrap()
                .as_deref(),
            Some(WORKLOAD_PROFILE)
        );
        for invalid in [
            "[containers]\napparmor_profile=false",
            "[containers]\napparmor_profile='one'\nAppArmor_Profile='two'",
            "[containers]\napparmor_profile='one'\n[CONTAINERS]\napparmor_profile='two'",
            "[containers]\napparmor_profile=['invalid']",
            "malformed secret-value",
        ] {
            let error = configured_profile(invalid.as_bytes())
                .unwrap_err()
                .to_string();
            assert!(!error.contains("secret-value"));
        }
    }

    #[test]
    fn workload_profile_requires_enforcement_and_only_the_reviewed_stacked_peer() {
        enforcing_profile("Y\n", "distro (enforce)\nkomizo-workload (enforce)\n").unwrap();
        for (enabled, profiles) in [
            ("N", "komizo-workload (enforce)"),
            ("Y", "komizo-workload (complain)"),
            ("Y", "other (enforce)"),
            ("Y", "komizo-workload (enforce)\nkomizo-workload (enforce)"),
        ] {
            assert!(enforcing_profile(enabled, profiles).is_err());
        }
        let profile = std::str::from_utf8(APPARMOR_POLICY).unwrap();
        assert!(profile.contains("signal (send,receive) peer=crun//&komizo-workload,"));
        assert!(!profile.contains("peer=komizo-workload//&*"));
        for denied in [
            "deny mount,",
            "deny @{PROC}/kcore rwklx,",
            "deny /sys/kernel/security/** rwklx,",
        ] {
            assert!(profile.contains(denied));
        }
        assert_eq!(
            profile
                .lines()
                .filter(|line| line.contains("signal (send,receive)"))
                .count(),
            2
        );
    }

    #[test]
    fn keys_are_forced_restricted_and_do_not_preserve_source_options() {
        let value = String::from_utf8(authorized_keys(key(1).as_bytes()).unwrap()).unwrap();
        assert!(value.starts_with(
            "restrict,command=\"/usr/local/libexec/komizo-submit-shell\" ssh-ed25519 "
        ));
        assert!(!value.contains("harmless"));
        for invalid in [
            String::new(),
            "ssh-ed25519 broken".into(),
            format!("command=\"/bin/sh\" {}", key(1)),
            format!("{}{}", key(1), key(1)),
            key(1).replace('\n', "\r\n"),
        ] {
            assert!(authorized_keys(invalid.as_bytes()).is_err());
        }
    }
    #[test]
    fn dns_helper_cannot_select_another_program_path_port_or_mode() {
        let valid = ["--config", DNS_CONFIG, "-p", "53", "run"]
            .map(str::to_owned)
            .to_vec();
        assert!(dns_arguments(&valid).is_ok());
        for (index, replacement) in [
            (0, "--shell"),
            (1, "/tmp/foreign"),
            (1, "/run/user/1000/aardvark-dns"),
            (3, "5353"),
            (4, "version"),
        ] {
            let mut invalid = valid.clone();
            invalid[index] = replacement.into();
            assert!(dns_arguments(&invalid).is_err());
        }
        let mut extra = valid.clone();
        extra.push("/bin/sh".into());
        assert!(dns_arguments(&extra).is_err());
        assert!(dns_arguments(&[]).is_err());
        let script =
            super::super::infrastructure::service_script(super::super::infrastructure::Role::Dns);
        assert!(!script.contains("need komizo-controller"));
        assert!(!script.contains("rc-update"));
    }

    #[test]
    fn infrastructure_profiles_allow_only_the_two_fixed_daemons_and_owned_writes() {
        let text = std::str::from_utf8(INFRASTRUCTURE_POLICY).unwrap();
        for profile in ["profile komizo-proxy", "profile komizo-dns"] {
            assert!(text.contains(profile));
        }
        for denied in [
            "deny /etc/komizo/** rwklx",
            "deny /var/lib/komizo/** rwklx",
            "deny /root/** rwklx",
            "deny /var/lib/containers/** rwklx",
            "deny mount",
        ] {
            assert_eq!(text.matches(denied).count(), 2);
        }
        assert!(text.contains("owner /var/lib/komizo-proxy/** rwk"));
        assert!(text.contains("owner /run/containers/networks/aardvark-dns/** rwk"));
        let (proxy, dns) = text.split_once("profile komizo-dns").unwrap();
        for rule in [
            "/usr/share/ca-certificates/ r,",
            "/usr/share/ca-certificates/** r,",
            "/usr/local/share/ca-certificates/ r,",
            "/usr/local/share/ca-certificates/** r,",
        ] {
            assert!(proxy.lines().any(|line| line.trim() == rule));
        }
        assert!(!dns.contains("/usr/share/ca-certificates"));
        assert!(!dns.contains("/usr/local/share/ca-certificates"));
        assert_eq!(
            dns.lines()
                .map(str::trim)
                .filter(|line| line.contains("/sys/fs/cgroup"))
                .collect::<Vec<_>>(),
            [
                "/sys/fs/cgroup/cpu.max r,",
                "/sys/fs/cgroup/komizo/cpu.max r,",
                "/sys/fs/cgroup/komizo/control/cpu.max r,",
                "/sys/fs/cgroup/komizo/control/dns/cpu.max r,",
            ]
        );
        assert!(!text.contains("capability,"));
        assert!(!text.contains("file,"));
        assert!(!text.contains("#include <abstractions/base>"));
        assert!(!text.contains(".Private/**"));
        assert!(!text.contains("ptrace (trace)"));
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn sandbox_filter_denies_foreign_abi_namespaces_and_executable_writable_memory() {
        // Evaluate the actual shipped cBPF instructions on synthetic seccomp
        // metadata; no filter is installed in the test runner.
        fn evaluate(nr: u32, arch: u32, args: [u64; 6]) -> u32 {
            let mut data = Vec::from(nr.to_ne_bytes());
            data.extend(arch.to_ne_bytes());
            data.extend(0u64.to_ne_bytes());
            for argument in args {
                data.extend(argument.to_ne_bytes());
            }
            let code = confinement_filter();
            let (mut pc, mut accumulator) = (0usize, 0u32);
            for _ in 0..256 {
                let instruction = &code[pc];
                match instruction.code {
                    0x20 => {
                        accumulator = u32::from_ne_bytes(
                            data[instruction.k as usize..instruction.k as usize + 4]
                                .try_into()
                                .unwrap(),
                        );
                        pc += 1;
                    }
                    0x15 => {
                        pc += 1 + usize::from(if accumulator == instruction.k {
                            instruction.jt
                        } else {
                            instruction.jf
                        })
                    }
                    0x45 => {
                        pc += 1 + usize::from(if accumulator & instruction.k != 0 {
                            instruction.jt
                        } else {
                            instruction.jf
                        })
                    }
                    0x54 => {
                        accumulator &= instruction.k;
                        pc += 1;
                    }
                    0x06 => return instruction.k,
                    other => panic!("unexpected shipped filter opcode {other}"),
                }
            }
            panic!("non-terminating sandbox filter")
        }
        #[cfg(target_arch = "x86_64")]
        const ARCH: u32 = 0xc000_003e;
        #[cfg(target_arch = "aarch64")]
        const ARCH: u32 = 0xc000_00b7;
        let allowed = 0x7fff_0000;
        let denied = 0x0005_0000 | libc::EPERM as u32;
        assert_eq!(evaluate(libc::SYS_read as u32, ARCH, [0; 6]), allowed);
        assert_eq!(evaluate(libc::SYS_read as u32, 0, [0; 6]), 0x8000_0000);
        #[cfg(target_arch = "x86_64")]
        assert_eq!(
            evaluate(libc::SYS_read as u32 | 0x4000_0000, ARCH, [0; 6]),
            0x8000_0000
        );
        for nr in [
            libc::SYS_mount,
            libc::SYS_ptrace,
            libc::SYS_personality,
            libc::SYS_setns,
        ] {
            assert_eq!(evaluate(nr as u32, ARCH, [0; 6]), denied);
        }
        assert_eq!(
            evaluate(
                libc::SYS_clone as u32,
                ARCH,
                [libc::CLONE_NEWUSER as u64, 0, 0, 0, 0, 0]
            ),
            denied
        );
        assert_eq!(
            evaluate(
                libc::SYS_clone as u32,
                ARCH,
                [libc::CLONE_THREAD as u64, 0, 0, 0, 0, 0]
            ),
            allowed
        );
        assert_eq!(
            evaluate(libc::SYS_clone3 as u32, ARCH, [0; 6]),
            0x0005_0000 | libc::ENOSYS as u32
        );
        for nr in [libc::SYS_mprotect, libc::SYS_pkey_mprotect] {
            assert_eq!(
                evaluate(nr as u32, ARCH, [0, 0, libc::PROT_EXEC as u64, 0, 0, 0]),
                denied
            );
            assert_eq!(
                evaluate(nr as u32, ARCH, [0, 0, libc::PROT_READ as u64, 0, 0, 0]),
                allowed
            );
        }
        assert_eq!(
            evaluate(
                libc::SYS_mmap as u32,
                ARCH,
                [0, 0, (libc::PROT_WRITE | libc::PROT_EXEC) as u64, 0, 0, 0]
            ),
            denied
        );
        assert_eq!(
            evaluate(
                libc::SYS_mmap as u32,
                ARCH,
                [0, 0, (libc::PROT_READ | libc::PROT_EXEC) as u64, 0, 0, 0]
            ),
            allowed
        );
    }

    fn build_receipt() -> serde_json::Value {
        serde_json::json!({
            "kind":"komizo.proxy-build","version":1,"tools_revision":"a".repeat(40),
            "platform":"linux/amd64","go_version":"1.27.4","caddy_version":"2.11.6",
            "source_sha256":{"caddy.go.mod":format!("sha256:{}","b".repeat(64)),
                "caddy.go.sum":format!("sha256:{}","c".repeat(64)),
                "caddy-build.sh":format!("sha256:{}","d".repeat(64))},
            "binary_sha256":format!("sha256:{}","e".repeat(64))
        })
    }

    fn download_receipt(arch: &str) -> serde_json::Value {
        serde_json::json!({
            "kind":"komizo.proxy-download","version":1,"platform":format!("linux/{arch}"),
            "caddy_version":"2.11.9",
            "source_url":format!("https://github.com/caddyserver/caddy/releases/download/v2.11.9/caddy_2.11.9_linux_{arch}.tar.gz"),
            "archive_sha256":format!("sha256:{}","a".repeat(64)),
            "binary_sha256":format!("sha256:{}","b".repeat(64))
        })
    }

    fn receipt_digest(receipt: &serde_json::Value, platform: &str) -> Result<String> {
        proxy_receipt_digest(&serde_json::to_vec(receipt).unwrap(), platform)
    }

    #[test]
    fn proxy_receipt_binds_the_closed_native_source_and_compiler_identity() {
        let receipt = build_receipt();
        assert_eq!(
            receipt_digest(&receipt, "linux/amd64").unwrap(),
            receipt["binary_sha256"].as_str().unwrap()
        );
        for (field, replacement) in [
            ("tools_revision", serde_json::json!("short")),
            ("platform", serde_json::json!("linux/arm64")),
            ("go_version", serde_json::json!("1.26.0")),
            ("caddy_version", serde_json::json!("2.11.5")),
            ("binary_sha256", serde_json::json!("e".repeat(64))),
            (
                "source_sha256",
                serde_json::json!({"unexpected":"sha256:bad"}),
            ),
        ] {
            let mut changed = receipt.clone();
            changed[field] = replacement;
            assert!(receipt_digest(&changed, "linux/amd64").is_err(), "{field}");
        }
    }

    #[test]
    fn proxy_receipt_binds_the_published_release_for_each_native_platform() {
        for arch in ["amd64", "arm64"] {
            let receipt = download_receipt(arch);
            assert_eq!(
                receipt_digest(&receipt, &format!("linux/{arch}")).unwrap(),
                receipt["binary_sha256"].as_str().unwrap()
            );
        }
        let receipt = download_receipt("amd64");
        assert!(receipt_digest(&receipt, "linux/arm64").is_err());
        assert!(receipt_digest(&receipt, "linux/riscv64").is_err());
        let release = "https://github.com/caddyserver/caddy/releases/download/";
        for (field, replacement) in [
            ("version", serde_json::json!(2)),
            ("platform", serde_json::json!("linux/arm64")),
            ("caddy_version", serde_json::json!("2.11.5")),
            (
                "source_url",
                serde_json::json!("https://example.com/caddy_2.11.9_linux_amd64.tar.gz"),
            ),
            (
                "source_url",
                serde_json::json!(format!("{release}v2.11.9/caddy_2.11.9_linux_arm64.tar.gz")),
            ),
            (
                "source_url",
                serde_json::json!(format!("{release}v2.11.5/caddy_2.11.5_linux_amd64.tar.gz")),
            ),
            (
                "source_url",
                serde_json::json!(format!(
                    "{release}v2.11.9/caddy_2.11.9_linux_amd64.tar.gz?x"
                )),
            ),
            ("archive_sha256", serde_json::json!("a".repeat(64))),
            ("archive_sha256", serde_json::json!("sha256:short")),
            ("binary_sha256", serde_json::json!("b".repeat(64))),
            (
                "binary_sha256",
                serde_json::json!(format!("sha256:{}", "B".repeat(64))),
            ),
        ] {
            let mut changed = receipt.clone();
            changed[field] = replacement;
            assert!(receipt_digest(&changed, "linux/amd64").is_err(), "{field}");
        }
        let mut superseded = receipt.clone();
        superseded["caddy_version"] = serde_json::json!("2.11.6");
        superseded["source_url"] =
            serde_json::json!(format!("{release}v2.11.6/caddy_2.11.6_linux_amd64.tar.gz"));
        assert!(receipt_digest(&superseded, "linux/amd64").is_err());
        let mut missing = receipt.clone();
        missing.as_object_mut().unwrap().remove("archive_sha256");
        assert!(receipt_digest(&missing, "linux/amd64").is_err());
    }

    #[test]
    fn proxy_receipt_kinds_never_mix_fields_or_accept_unknown_fields() {
        let download = download_receipt("amd64");
        let mut extra = download.clone();
        extra["unexpected"] = serde_json::json!(true);
        assert!(receipt_digest(&extra, "linux/amd64").is_err());
        for (field, value) in [
            ("go_version", serde_json::json!("1.27.4")),
            ("tools_revision", serde_json::json!("a".repeat(40))),
            ("source_sha256", serde_json::json!({})),
        ] {
            let mut mixed = download.clone();
            mixed[field] = value;
            assert!(receipt_digest(&mixed, "linux/amd64").is_err(), "{field}");
        }
        let mut build = build_receipt();
        assert!(receipt_digest(&build, "linux/amd64").is_ok());
        for field in ["source_url", "archive_sha256"] {
            build[field] = download[field].clone();
            assert!(receipt_digest(&build, "linux/amd64").is_err(), "{field}");
        }
        let mut crossed = download.clone();
        crossed["kind"] = serde_json::json!("komizo.proxy-build");
        assert!(receipt_digest(&crossed, "linux/amd64").is_err());
        let mut unknown = download;
        unknown["kind"] = serde_json::json!("komizo.proxy-other");
        assert!(receipt_digest(&unknown, "linux/amd64").is_err());
        assert!(proxy_receipt_digest(b"[]", "linux/amd64").is_err());
        assert!(proxy_receipt_digest(b"{}", "linux/amd64").is_err());
    }
}
