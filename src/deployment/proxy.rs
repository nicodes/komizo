//! One protected ingress configuration, assembled from installed ownership.
use super::{
    engine::Engine,
    model::*,
    render,
    store::{self, Installed, Operation, Store},
    system,
    validation::*,
};
use anyhow::{Result, anyhow, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

const SSH_KEYS_PATH: &str = "/etc/komizo-proxy/ssh-host-keys.json";
const SSH_KEYS_MAXIMUM: usize = 16 * 1024;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub kind: String,
    pub version: u32,
    pub trusted_proxies: Vec<String>,
    ssh_host_keys: Option<SshHost>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SshHost {
    hostname: String,
    port: u16,
}

#[derive(Serialize, Eq, Ord, PartialEq, PartialOrd)]
struct SshKey<'a> {
    #[serde(rename = "type")]
    kind: &'a str,
    blob: &'a str,
}

pub(super) fn policy() -> Result<Policy> {
    let p: Policy = serde_json::from_value(bounded_value(
        &store::read_protected(Path::new("/etc/komizo/proxy.json"), 16384)?,
        16384,
    )?)?;
    ensure!(
        p.kind == "komizo.proxy" && p.version == 1 && p.trusted_proxies.len() <= 64,
        "invalid host ingress policy"
    );
    for cidr in &p.trusted_proxies {
        let (ip, bits) = cidr
            .split_once('/')
            .ok_or_else(|| anyhow!("trusted proxy requires an explicit CIDR"))?;
        let ip: IpAddr = ip.parse()?;
        let bits: u32 = bits.parse()?;
        ensure!(
            bits > 0 && bits <= if ip.is_ipv4() { 32 } else { 128 },
            "unbounded trusted proxy range"
        );
    }
    if let Some(host) = &p.ssh_host_keys {
        ensure!(
            hostname(&host.hostname) && host.hostname.parse::<IpAddr>().is_err() && host.port != 0,
            "SSH host key discovery requires an exact DNS hostname and SSH port"
        );
    }
    Ok(p)
}

pub fn globals(p: &Policy) -> String {
    let mut out = String::from(
        "{\nadmin unix//run/komizo-proxy/admin.sock\nstorage file_system /var/lib/komizo-proxy/data\nservers {\n",
    );
    if !p.trusted_proxies.is_empty() {
        out.push_str(&format!("trusted_proxies static {}\ntrusted_proxies_strict\nclient_ip_headers X-Forwarded-For\n", p.trusted_proxies.join(" ")));
    }
    out.push_str("}\n}\n");
    out
}

pub(super) fn platform_site(policy: &Policy) -> String {
    let Some(host) = &policy.ssh_host_keys else {
        return String::new();
    };
    render::ssh_host_keys(&host.hostname, SSH_KEYS_PATH)
}

impl Policy {
    fn check_routes(&self, release: &Release) -> Result<()> {
        if let Some(host) = &self.ssh_host_keys {
            ensure!(
                release
                    .workload
                    .routes
                    .iter()
                    .all(|route| route.host != host.hostname),
                "application route uses the platform SSH discovery hostname"
            );
        }
        Ok(())
    }
}

pub(super) fn check_routes(release: &Release) -> Result<()> {
    policy()?.check_routes(release)
}

fn ssh_key(output: &str) -> Result<Option<SshKey<'_>>> {
    let mut fields = output.split_ascii_whitespace();
    let kind = fields
        .next()
        .ok_or_else(|| anyhow!("missing SSH public key type"))?;
    let blob = fields
        .next()
        .ok_or_else(|| anyhow!("missing SSH public key blob"))?;
    if ![
        "ssh-ed25519",
        "ssh-rsa",
        "ecdsa-sha2-nistp256",
        "ecdsa-sha2-nistp384",
        "ecdsa-sha2-nistp521",
    ]
    .contains(&kind)
    {
        return Ok(None);
    }
    ensure!(blob.len() <= 4096, "SSH public key exceeds bounds");
    let bytes = STANDARD.decode(blob)?;
    let length = (kind.len() as u32).to_be_bytes();
    ensure!(
        bytes.starts_with(&length) && bytes.get(4..4 + kind.len()) == Some(kind.as_bytes()),
        "SSH public key type differs from its wire encoding"
    );
    Ok(Some(SshKey { kind, blob }))
}

pub(super) fn publish_configured_keys(policy: &Policy, deadline: Instant) -> Result<()> {
    let Some(host) = &policy.ssh_host_keys else {
        return Ok(());
    };
    let settings = super::bootstrap::command("/usr/sbin/sshd", &["-T"], deadline)?;
    let mut ports = BTreeSet::new();
    let mut paths = BTreeSet::new();
    let mut algorithms = BTreeSet::new();
    for line in std::str::from_utf8(&settings)?.lines() {
        if let Some(value) = line.strip_prefix("port ") {
            ports.insert(value.parse::<u16>()?);
        }
        if let Some(path) = line.strip_prefix("hostkey ") {
            ensure!(absolute(path), "unsupported effective SSH host key path");
            paths.insert(path);
        }
        if let Some(value) = line.strip_prefix("hostkeyalgorithms ") {
            algorithms.extend(value.split(','));
        }
    }
    ensure!(
        ports.contains(&host.port),
        "discovery port differs from sshd configuration"
    );
    ensure!(
        (1..=16).contains(&paths.len()),
        "invalid number of SSH host key paths"
    );
    let mut public = Vec::new();
    for path in paths {
        if !Path::new(path).try_exists()? {
            continue;
        }
        store::open_protected(Path::new(path), 64 << 10)?;
        public.push(super::bootstrap::command(
            "/usr/bin/ssh-keygen",
            &["-y", "-P", "", "-f", path],
            deadline,
        )?);
    }
    let mut keys = BTreeSet::new();
    for output in &public {
        if let Some(key) = ssh_key(std::str::from_utf8(output)?)?
            && (algorithms.contains(key.kind)
                || (key.kind == "ssh-rsa"
                    && (algorithms.contains("rsa-sha2-256")
                        || algorithms.contains("rsa-sha2-512"))))
        {
            keys.insert(key);
        }
    }
    ensure!(!keys.is_empty(), "sshd has no supported public host keys");
    let document = serde_json::to_vec(&serde_json::json!({
        "kind": "komizo.ssh-host-keys", "version": 1, "hostname": host.hostname,
        "port": host.port, "keys": keys,
    }))?;
    ensure!(
        document.len() <= SSH_KEYS_MAXIMUM,
        "SSH host key document exceeds bounds"
    );
    store::atomic(Path::new(SSH_KEYS_PATH), &document, 0o644)
}

pub(super) fn publish_ssh_host_keys() -> Result<()> {
    ensure!(
        unsafe { libc::geteuid() } == 0,
        "SSH host key publication requires the local owner"
    );
    let policy = policy()?;
    ensure!(
        policy.ssh_host_keys.is_some(),
        "SSH host key discovery is not configured"
    );
    let store = Store::new(Path::new(super::observation::STATE).into())?;
    for installed in instances(&store)?
        .into_iter()
        .filter(|instance| !instance.removed)
    {
        policy.check_routes(&store.release(&installed.release_digest)?.release)?;
    }
    publish_configured_keys(&policy, Instant::now() + Duration::from_secs(15))
}

pub fn asset_root(document: &ReleaseDocument) -> PathBuf {
    Path::new(system::ASSETS).join(&document.digest[7..])
}

pub fn instances(store: &Store) -> Result<Vec<Installed>> {
    instance_files(store)?
        .iter()
        .map(|path| instance(store, path))
        .collect()
}

/// Each complete record of the instance ledger.
pub(super) fn instance_files(store: &Store) -> Result<Vec<PathBuf>> {
    let mut paths = Vec::new();
    for entry in fs::read_dir(store.root.join("instances"))? {
        let path = entry?.path();
        if !store::pending(&path, MAX_DOCUMENT_BYTES as u64)? {
            paths.push(path);
        }
    }
    Ok(paths)
}

pub(super) fn instance(store: &Store, path: &Path) -> Result<Installed> {
    let record: Installed =
        serde_json::from_slice(&store::read_protected(path, MAX_DOCUMENT_BYTES)?)?;
    ensure!(
        path.file_name().and_then(|p| p.to_str())
            == Some(&format!(
                "{}.json",
                Store::instance_key(&record.application, &record.instance)?
            )),
        "instance ledger scope changed"
    );
    store
        .installed(&record.application, &record.instance)?
        .ok_or_else(|| anyhow!("instance ledger disappeared"))
}

pub fn upstreams(
    engine: &Engine,
    installed: &Installed,
    document: &ReleaseDocument,
) -> Result<BTreeMap<String, String>> {
    upstreams_from(installed, document, |record, name| {
        engine.owned_container(record, &installed.application, &installed.instance, name)
    })
}

/// The same as `upstreams`. A healthy service that the kernel proves
/// unchanged needs no new inspection. An instance that waits for its owner,
/// for example after a backup, gets no maintenance pass, so its inspections
/// are kept here.
fn upstreams_background(
    engine: &Engine,
    installed: &Installed,
    document: &ReleaseDocument,
) -> Result<BTreeMap<String, String>> {
    upstreams_from(installed, document, |record, name| {
        let scope = (
            installed.application.as_str(),
            installed.instance.as_str(),
            name,
        );
        let limits = &document.release.workload.services[name].limits;
        match super::inspections::glance_in_round(record, scope, limits) {
            Some(value) => Ok(Some((*value).clone())),
            None => {
                let began = Instant::now();
                let found = engine.owned_container(
                    record,
                    &installed.application,
                    &installed.instance,
                    name,
                )?;
                let checked = document.release.workload.services[name].health.is_some();
                if let Some(value) = &found
                    && healthy(value, checked)
                {
                    super::inspections::remember(record, scope, limits, value.clone(), began);
                }
                Ok(found)
            }
        }
    })
}

/// The service runs, and its last health probe passed if it has one.
fn healthy(value: &serde_json::Value, checked: bool) -> bool {
    value["State"]["Running"] == true
        && (!checked || value["State"]["Health"]["Status"] == "healthy")
}

fn upstreams_from(
    installed: &Installed,
    document: &ReleaseDocument,
    mut observe: impl FnMut(&store::ContainerRecord, &str) -> Result<Option<serde_json::Value>>,
) -> Result<BTreeMap<String, String>> {
    let mut upstreams = BTreeMap::new();
    for route in &document.release.workload.routes {
        let Some(RouteTarget::Service { name, port }) = &route.target else {
            continue;
        };
        let target = format!("{name}:{port}");
        if upstreams.contains_key(&target) {
            continue;
        }
        let record = installed
            .resources
            .containers
            .get(name)
            .ok_or_else(|| anyhow!("route service has no creation record"))?;
        let value = observe(record, name)?.ok_or_else(|| anyhow!("route service is absent"))?;
        ensure!(
            value["State"]["Running"] == true,
            "route service is stopped"
        );
        let networks = value["NetworkSettings"]["Networks"]
            .as_object()
            .ok_or_else(|| anyhow!("route bridge evidence missing"))?;
        let address = document.release.workload.services[name]
            .networks
            .iter()
            .find_map(|network| {
                let physical = &installed.resources.networks.get(network)?.name;
                networks.get(physical)?["IPAddress"]
                    .as_str()?
                    .parse::<IpAddr>()
                    .ok()
            })
            .ok_or_else(|| anyhow!("service has no owned private bridge address"))?;
        ensure!(
            !address.is_unspecified() && !address.is_loopback() && !address.is_multicast(),
            "route bridge address is invalid"
        );
        upstreams.insert(target, SocketAddr::new(address, *port).to_string());
    }
    Ok(upstreams)
}

pub fn refresh(store: &Store, deadline: Instant) -> Result<()> {
    let _lock = super::controller::resource_lease(store, "platform", "proxy", deadline)?;
    refresh_locked(store, deadline, false)
}

pub fn refresh_background(store: &Store, deadline: Instant) -> Result<()> {
    let Some(_lock) = super::controller::maintenance_lease(store, "platform", "proxy")? else {
        return Ok(());
    };
    refresh_locked(store, deadline, true)
}

/// The preparation of a new preview release failed before anything of the
/// running preview changed.
fn preparation_preserved_installation(
    store: &Store,
    operation: &Operation,
    installed: &Installed,
) -> Result<bool> {
    if installed.instance == "production"
        || operation.application != installed.application
        || operation.instance != installed.instance
        || operation.previous_release_digest.as_ref() != Some(&installed.release_digest)
    {
        return Ok(false);
    }
    preserved_by(store, operation, installed, "deploy")
}

pub(super) fn backup_preserved_installation(
    store: &Store,
    operation: &Operation,
    installed: &Installed,
) -> Result<bool> {
    if operation.application != installed.application
        || operation.instance != installed.instance
        || operation.release_digest != installed.release_digest
        || operation.previous_release_digest.as_ref() != Some(&installed.release_digest)
    {
        return Ok(false);
    }
    preserved_by(store, operation, installed, "backup")
}

/// The operation was admitted with `action`, and the installed record is still
/// the one from before it. The first effect on a release changes that record.
fn preserved_by(
    store: &Store,
    operation: &Operation,
    installed: &Installed,
    action: &str,
) -> Result<bool> {
    let journal = store.root.join("journal").join(&operation.operation_id);
    let admission = crate::strict::value(
        &store::read_protected(&journal.join("admission.json"), MAX_DOCUMENT_BYTES)?,
        MAX_DOCUMENT_BYTES,
    )?;
    if admission["kind"] != "komizo.admission"
        || admission["version"] != 1
        || admission["operation_id"] != operation.operation_id.as_str()
        || admission["action"] != action
    {
        return Ok(false);
    }
    let previous = crate::strict::value(
        &store::read_protected(&journal.join("previous.json"), MAX_DOCUMENT_BYTES)?,
        MAX_DOCUMENT_BYTES,
    )?;
    Ok(previous == serde_json::to_value(installed)?)
}

fn render_installations(store: &Store, background: bool) -> Result<Vec<Arc<Installed>>> {
    let mut installations = if background {
        super::ledger::instances(store)?
    } else {
        instances(store)?.into_iter().map(Arc::new).collect()
    };
    // Replacing an instance record can change its directory order without changing its routes.
    installations.sort_unstable_by(|left, right| {
        (&left.application, &left.instance).cmp(&(&right.application, &right.instance))
    });
    Ok(installations)
}

/// The maintenance loop runs this each second. In the `background` it uses
/// what it remembers of finished records and healthy services.
fn refresh_locked(store: &Store, deadline: Instant, background: bool) -> Result<()> {
    if background {
        system::reconcile_framework_units_background(store, "platform", "proxy", deadline)?;
    } else {
        system::reconcile_framework_units(store, "platform", "proxy", deadline)?;
    }
    let engine = Engine { deadline };
    let policy = policy()?;
    let mut body = globals(&policy);
    body.push_str(&platform_site(&policy));
    let mut hosts = BTreeMap::new();
    let installations = render_installations(store, background)?;
    for installed in installations.into_iter().filter(|r| r.desired_running) {
        let unresolved = if background {
            super::ledger::unresolved(store, &installed.application, &installed.instance)?
        } else {
            store.unresolved(&installed.application, &installed.instance)?
        };
        if unresolved.iter().any(|op| {
            // Backup uncertainty still blocks mutations. Existing routes
            // may serve after the unchanged installation is reobserved.
            op.reconciliation_required
                && !backup_preserved_installation(store, op, &installed).unwrap_or(false)
                && !preparation_preserved_installation(store, op, &installed).unwrap_or(false)
                && !super::return_record::returning(store, op, &installed).unwrap_or(false)
        }) {
            continue;
        }
        let document = if background {
            super::ledger::release(store, &installed.release_digest)?
        } else {
            Arc::new(store.release(&installed.release_digest)?)
        };
        policy.check_routes(&document.release)?;
        super::tls::require(store, &document, &installed.instance)?;
        for host in document
            .release
            .workload
            .routes
            .iter()
            .map(|r| &r.host)
            .collect::<BTreeSet<_>>()
        {
            ensure!(
                hosts
                    .insert(host.clone(), installed.application.clone())
                    .is_none(),
                "ingress hostname belongs to multiple instances"
            );
        }
        // Boot/restart may be between container creation and observation. Fail
        // closed for this instance while preserving all other installed sites.
        let addresses = if background {
            upstreams_background(&engine, &installed, &document)
        } else {
            upstreams(&engine, &installed, &document)
        };
        let Ok(upstreams) = addresses else {
            continue;
        };
        // The cache is root-owned and the proxy has read-only access. Full
        // byte verification happens at staging and controller startup; route
        // refreshes only check the protected accepted-tree inventory.
        if !document.release.workload.assets.is_empty() {
            let record = store
                .root
                .join("assets")
                .join(format!("{}.json", &document.digest[7..]));
            let recorded: BTreeMap<String, String> =
                serde_json::from_slice(&store::read_protected(&record, 1 << 20)?)?;
            ensure!(
                recorded.keys().eq(document.release.workload.assets.keys())
                    && recorded.values().all(|hash| digest(hash)),
                "public asset inventory differs from installed ownership"
            );
        }
        body.push_str(&render::sites(
            &document,
            asset_root(&document).to_str().unwrap(),
            &upstreams,
            false,
        )?);
    }
    body.push_str(&render::catchall());
    publish(&Host { store, deadline }, body.as_bytes())
}

/// What a new configuration changes on the host.
trait Publication {
    fn current(&self) -> Result<Vec<u8>>;
    /// The digest of the configuration that the running proxy accepted.
    fn loaded(&self) -> Result<Option<String>>;
    fn record(&self, digest: Option<&str>) -> Result<()>;
    fn validate(&self, body: &[u8]) -> Result<()>;
    fn install(&self, body: &[u8], rollback: bool) -> Result<()>;
    fn reload(&self) -> Result<()>;
}

/// Install and load a configuration. Equal bytes in the file do not prove that
/// the proxy runs them: a stop between the two steps leaves the old routes in
/// use. So the record of the loaded configuration goes away before the first
/// step and comes back after the last one. Without it, the proxy loads again.
fn publish(host: &impl Publication, body: &[u8]) -> Result<()> {
    let wanted = document_digest(body);
    let previous = host.current()?;
    if previous == body {
        if host.loaded()?.as_ref() == Some(&wanted) {
            return Ok(());
        }
        host.reload()?;
        return host.record(Some(&wanted));
    }
    host.validate(body)?;
    host.record(None)?;
    host.install(body, false)?;
    if let Err(error) = host.reload() {
        host.install(&previous, true)?;
        return Err(error);
    }
    host.record(Some(&wanted))
}

struct Host<'a> {
    store: &'a Store,
    deadline: Instant,
}

impl Host<'_> {
    fn record_path(&self) -> PathBuf {
        self.store.root.join("proxy-loaded.json")
    }
}

impl Publication for Host<'_> {
    fn current(&self) -> Result<Vec<u8>> {
        store::read_protected(Path::new(system::PROXY_CONFIG), 1 << 20)
    }
    fn loaded(&self) -> Result<Option<String>> {
        let path = self.record_path();
        if !path.try_exists()? {
            return Ok(None);
        }
        let value = crate::strict::value(&store::read_protected(&path, 4096)?, 4096)?;
        Ok(value["sha256"].as_str().map(str::to_owned))
    }
    fn record(&self, digest: Option<&str>) -> Result<()> {
        let path = self.record_path();
        match digest {
            Some(digest) => store::atomic(
                &path,
                &canonical(
                    &serde_json::json!({"kind":"komizo.proxy-loaded","version":1,"sha256":digest}),
                )?,
                0o600,
            ),
            None if path.try_exists()? => {
                fs::remove_file(&path)?;
                Ok(())
            }
            None => Ok(()),
        }
    }
    fn validate(&self, body: &[u8]) -> Result<()> {
        let staged = self.store.root.join("proxy-staged.caddy");
        store::atomic(&staged, body, 0o600)?;
        system::caddy_validate(&staged, self.deadline)
    }
    fn install(&self, body: &[u8], rollback: bool) -> Result<()> {
        let deadline = if rollback {
            Instant::now() + Duration::from_secs(5)
        } else {
            self.deadline
        };
        system::install(
            self.store,
            Path::new(system::PROXY_CONFIG),
            "platform",
            "proxy",
            body,
            deadline,
        )?;
        if rollback {
            return Ok(());
        }
        super::fault::point("proxy-installed")
    }
    fn reload(&self) -> Result<()> {
        system::caddy_reload(self.deadline)
    }
}

pub fn tree(path: &Path) -> Result<String> {
    use std::os::unix::fs::MetadataExt;
    fn visit(root: &Path, path: &Path, entries: &mut BTreeMap<String, String>) -> Result<()> {
        let info = fs::symlink_metadata(path)?;
        ensure!(
            !info.file_type().is_symlink() && info.uid() == 0 && info.mode() & 0o022 == 0,
            "public asset ownership changed"
        );
        let relative = path
            .strip_prefix(root)?
            .to_str()
            .ok_or_else(|| anyhow!("non UTF8 asset path"))?
            .to_owned();
        if info.is_dir() {
            entries.insert(relative, "directory".into());
            for entry in fs::read_dir(path)? {
                visit(root, &entry?.path(), entries)?;
            }
        } else {
            ensure!(
                info.is_file() && info.nlink() == 1 && info.mode() & 0o777 == 0o444,
                "public assets contain a non-file or hardlink"
            );
            let digest = super::native::file_hash(fs::File::open(path)?)?;
            entries.insert(relative, digest);
        }
        Ok(())
    }
    let mut entries = BTreeMap::new();
    visit(path, path, &mut entries)?;
    Ok(document_digest(&canonical(&serde_json::to_value(
        entries,
    )?)?))
}

pub fn seal_assets(store: &Store, document: &ReleaseDocument) -> Result<()> {
    let root = asset_root(document);
    let record = store
        .root
        .join("assets")
        .join(format!("{}.json", &document.digest[7..]));
    let mut identities = BTreeMap::new();
    for name in document.release.workload.assets.keys() {
        identities.insert(name, tree(&root.join(name))?);
    }
    let bytes = canonical(&serde_json::to_value(identities)?)?;
    if record.try_exists()? {
        ensure!(
            store::read_protected(&record, 1 << 20)? == bytes,
            "immutable public asset tree changed"
        );
    } else {
        store::atomic(&record, &bytes, 0o600)?;
    }
    Ok(())
}
pub fn verify_assets(store: &Store, document: &ReleaseDocument) -> Result<()> {
    if document.release.workload.assets.is_empty() {
        return Ok(());
    }
    let path = store
        .root
        .join("assets")
        .join(format!("{}.json", &document.digest[7..]));
    ensure!(
        path.try_exists()?,
        "public asset tree has no protected identity"
    );
    seal_assets(store, document)
}

pub fn verify_asset_inventory(store: &Store, document: &ReleaseDocument) -> Result<()> {
    if document.release.workload.assets.is_empty() {
        return Ok(());
    }
    let path = store
        .root
        .join("assets")
        .join(format!("{}.json", &document.digest[7..]));
    let raw = store::read_protected(&path, 1 << 20)?;
    let recorded: BTreeMap<String, String> =
        serde_json::from_value(crate::strict::value(&raw, 1 << 20)?)?;
    ensure!(
        recorded.keys().eq(document.release.workload.assets.keys())
            && recorded.values().all(|hash| digest(hash))
            && canonical(&serde_json::to_value(&recorded)?)? == raw,
        "public asset inventory differs from installed ownership"
    );
    Ok(())
}

#[cfg(test)]
mod observation_tests {
    use super::*;
    use serde_json::json;
    fn fixture() -> (Installed, ReleaseDocument, serde_json::Value) {
        let mut source: serde_json::Value =
            serde_json::from_str(include_str!("../../tests/fixtures/deployment/release.json"))
                .unwrap();
        let first = source["workload"]["routes"][1].clone();
        let mut duplicate = first.clone();
        duplicate["host"] = json!("mail.example");
        duplicate["path"] = json!("/api/*");
        let mut other_port = first.clone();
        other_port["path"] = json!("/other/*");
        other_port["target"]["port"] = json!(8081);
        source["workload"]["routes"]
            .as_array_mut()
            .unwrap()
            .extend([duplicate, other_port]);
        let document = read_release(&serde_json::to_vec(&source).unwrap()).unwrap();
        let record = store::ContainerRecord {
            name: "owned-api".into(),
            id: "a".repeat(64),
            image: "unused".into(),
            config_digest: format!("sha256:{}", "b".repeat(64)),
            release_digest: document.digest.clone(),
            ownership: "c".repeat(32),
            unit_sha256: format!("sha256:{}", "d".repeat(64)),
            volumes: Default::default(),
        };
        let installed = Installed {
            kind: "komizo.installed".into(),
            version: 1,
            application: "mailroom".into(),
            instance: "production".into(),
            release_digest: document.digest.clone(),
            operation_id: "e".repeat(32),
            desired_running: true,
            removed: false,
            expires_at: None,
            resources: store::Resources {
                containers: BTreeMap::from([("api".into(), record)]),
                networks: BTreeMap::from([(
                    "backend".into(),
                    store::ObjectRecord {
                        name: "owned-network".into(),
                        id: "f".repeat(64),
                    },
                )]),
                ..Default::default()
            },
            secret_snapshots: Default::default(),
        };
        let metadata = json!({"State":{"Running":true},"NetworkSettings":{"Networks":{"owned-network":{"IPAddress":"10.42.0.5"}}}});
        (installed, document, metadata)
    }
    #[test]
    fn only_the_inspection_of_a_healthy_service_is_kept() {
        let state = |running: bool, health: &str| json!({"State":{"Running":running,"Health":{"Status":health}}});
        assert!(healthy(&state(true, "healthy"), true));
        assert!(!healthy(&state(false, "healthy"), true));
        assert!(!healthy(&state(true, "starting"), true));
        assert!(!healthy(&state(true, "unhealthy"), true));
        assert!(healthy(&state(true, ""), false));
        assert!(!healthy(&state(false, ""), false));
        assert!(!healthy(&json!({}), false));
    }

    #[test]
    fn proxy_renders_installations_in_a_stable_order() {
        let (mut first, _, _) = fixture();
        first.application = "alpha".into();
        let mut preview = first.clone();
        preview.instance = "pr-1".into();
        let mut last = first.clone();
        last.application = "beta".into();

        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().canonicalize().unwrap();
        let entries = [&preview, &first, &last];
        let expected = [
            ("alpha", "pr-1"),
            ("alpha", "production"),
            ("beta", "production"),
        ];
        for (name, order) in [("forward", entries), ("reverse", [&last, &first, &preview])] {
            let store = Store::new(root.join(name)).unwrap();
            for installed in order {
                store.save_installed(installed).unwrap();
            }
            for background in [false, true] {
                let installed = render_installations(&store, background).unwrap();
                let actual: Vec<_> = installed
                    .iter()
                    .map(|record| (record.application.as_str(), record.instance.as_str()))
                    .collect();
                assert_eq!(actual, expected, "{name}, background={background}");
            }
        }
    }

    #[test]
    fn only_a_bound_backup_with_an_unchanged_installation_preserves_routes() {
        let directory = tempfile::tempdir().unwrap();
        let store = Store::new(directory.path().canonicalize().unwrap().join("state")).unwrap();
        let (mut installed, _, _) = fixture();
        let operation = Operation {
            kind: "komizo.operation".into(),
            version: 1,
            operation_id: "4".repeat(32),
            application: installed.application.clone(),
            instance: installed.instance.clone(),
            release_digest: installed.release_digest.clone(),
            phase: "needs_reconciliation".into(),
            ok: false,
            previous_release_digest: Some(installed.release_digest.clone()),
            reconciliation_required: true,
            backup: None,
        };
        let journal = store.root.join("journal").join(&operation.operation_id);
        store::protected_directory(&journal).unwrap();

        let mut admission = json!({"kind":"komizo.admission", "version":1,
            "operation_id":operation.operation_id, "action":"backup"});
        let write = |name: &str, value: &serde_json::Value| {
            store::atomic(
                &journal.join(name),
                &serde_json::to_vec(value).unwrap(),
                0o600,
            )
            .unwrap();
        };
        write("admission.json", &admission);
        assert!(backup_preserved_installation(&store, &operation, &installed).is_err());
        write("previous.json", &serde_json::to_value(&installed).unwrap());
        assert!(backup_preserved_installation(&store, &operation, &installed).unwrap());

        admission["action"] = json!("deploy");
        write("admission.json", &admission);
        assert!(!backup_preserved_installation(&store, &operation, &installed).unwrap());
        admission["action"] = json!("backup");
        write("admission.json", &admission);
        installed.resources.containers.get_mut("api").unwrap().id = "5".repeat(64);
        assert!(!backup_preserved_installation(&store, &operation, &installed).unwrap());
    }

    #[test]
    fn a_failed_preview_preparation_preserves_the_routes_of_the_running_preview() {
        let directory = tempfile::tempdir().unwrap();
        let store = Store::new(directory.path().canonicalize().unwrap().join("state")).unwrap();
        let (mut installed, _, _) = fixture();
        installed.instance = "pr-1".into();
        let operation = Operation {
            kind: "komizo.operation".into(),
            version: 1,
            operation_id: "4".repeat(32),
            application: installed.application.clone(),
            instance: installed.instance.clone(),
            release_digest: format!("sha256:{}", "9".repeat(64)),
            phase: "needs_reconciliation".into(),
            ok: false,
            previous_release_digest: Some(installed.release_digest.clone()),
            reconciliation_required: true,
            backup: None,
        };
        let journal = store.root.join("journal").join(&operation.operation_id);
        let write = |name: &str, value: serde_json::Value| {
            store::atomic(
                &journal.join(name),
                &serde_json::to_vec(&value).unwrap(),
                0o600,
            )
            .unwrap();
        };
        let preserved = |installed: &Installed| {
            preparation_preserved_installation(&store, &operation, installed).unwrap_or(false)
        };
        write("previous.json", serde_json::to_value(&installed).unwrap());
        assert!(!preserved(&installed), "no admission");
        for (action, expected) in [("deploy", true), ("start", false), ("backup", false)] {
            write(
                "admission.json",
                json!({"kind":"komizo.admission","version":1,
                    "operation_id":operation.operation_id,"action":action}),
            );
            assert_eq!(preserved(&installed), expected, "{action}");
        }
        write(
            "admission.json",
            json!({"kind":"komizo.admission","version":1,
                "operation_id":operation.operation_id,"action":"deploy"}),
        );
        // The first effect on the running preview changes its record.
        let mut stopping = installed.clone();
        stopping.desired_running = false;
        assert!(!preserved(&stopping));
        let mut production = installed.clone();
        production.instance = "production".into();
        assert!(!preserved(&production));
    }

    #[test]
    fn repeated_route_targets_share_one_fresh_observation_per_call() {
        let (installed, document, value) = fixture();
        let mut calls = 0;
        for round in 1..=2 {
            let upstreams = upstreams_from(&installed, &document, |record, name| {
                assert_eq!(record.id, installed.resources.containers["api"].id);
                assert_eq!(name, "api");
                calls += 1;
                Ok(Some(value.clone()))
            })
            .unwrap();
            assert_eq!(
                calls,
                round * 2,
                "two ports are distinct; repeated origins are not"
            );
            assert_eq!(
                upstreams,
                BTreeMap::from([
                    ("api:8080".into(), "10.42.0.5:8080".into()),
                    ("api:8081".into(), "10.42.0.5:8081".into())
                ])
            );
        }
    }
    #[test]
    fn upstream_reuse_never_turns_missing_stopped_or_invalid_native_proofs_into_routes() {
        let (installed, document, value) = fixture();
        assert!(upstreams_from(&installed, &document, |_, _| Ok(None)).is_err());
        assert!(
            upstreams_from(&installed, &document, |_, _| Err(anyhow!(
                "ownership refused"
            )))
            .is_err()
        );
        let mut stopped = value.clone();
        stopped["State"]["Running"] = json!(false);
        assert!(upstreams_from(&installed, &document, |_, _| Ok(Some(stopped.clone()))).is_err());
        for ip in ["127.0.0.1", "0.0.0.0", "224.0.0.1", "not-an-address"] {
            let mut bad = value.clone();
            bad["NetworkSettings"]["Networks"]["owned-network"]["IPAddress"] = json!(ip);
            assert!(
                upstreams_from(&installed, &document, |_, _| Ok(Some(bad.clone()))).is_err(),
                "{ip}"
            );
        }
    }
}

#[cfg(test)]
mod publication_tests {
    use super::*;
    use std::cell::{Cell, RefCell};

    /// A proxy with its file, its loaded configuration and one failing step.
    #[derive(Default)]
    struct Fake {
        file: RefCell<Vec<u8>>,
        running: RefCell<Vec<u8>>,
        loaded: RefCell<Option<String>>,
        reloads: Cell<u32>,
        fail: Cell<Option<&'static str>>,
    }
    impl Fake {
        fn step(&self, name: &'static str) -> Result<()> {
            ensure!(self.fail.get() != Some(name), "{name} failed");
            Ok(())
        }
    }
    impl Publication for Fake {
        fn current(&self) -> Result<Vec<u8>> {
            Ok(self.file.borrow().clone())
        }
        fn loaded(&self) -> Result<Option<String>> {
            Ok(self.loaded.borrow().clone())
        }
        fn record(&self, digest: Option<&str>) -> Result<()> {
            if digest.is_some() {
                self.step("record")?;
            }
            *self.loaded.borrow_mut() = digest.map(str::to_owned);
            Ok(())
        }
        fn validate(&self, _: &[u8]) -> Result<()> {
            self.step("validate")
        }
        fn install(&self, body: &[u8], rollback: bool) -> Result<()> {
            // A stop of the controller takes the rollback away too.
            ensure!(
                !(rollback && self.fail.get() == Some("stop before reload")),
                "stopped"
            );
            *self.file.borrow_mut() = body.to_vec();
            Ok(())
        }
        fn reload(&self) -> Result<()> {
            self.step("reload")?;
            self.step("stop before reload")?;
            self.reloads.set(self.reloads.get() + 1);
            *self.running.borrow_mut() = self.file.borrow().clone();
            Ok(())
        }
    }

    fn proxy() -> Fake {
        let proxy = Fake::default();
        publish(&proxy, b"old").unwrap();
        proxy
    }

    #[test]
    fn an_equal_configuration_is_loaded_one_time() {
        let proxy = proxy();
        publish(&proxy, b"old").unwrap();
        assert_eq!(proxy.reloads.get(), 1);
    }

    #[test]
    fn a_stop_between_the_file_and_the_reload_is_repaired() {
        let proxy = proxy();
        proxy.fail.set(Some("stop before reload"));
        assert!(publish(&proxy, b"new").is_err());
        assert_eq!(*proxy.file.borrow(), b"new");
        assert_eq!(*proxy.running.borrow(), b"old");
        proxy.fail.set(None);
        publish(&proxy, b"new").unwrap();
        assert_eq!(*proxy.running.borrow(), b"new");
        assert_eq!(proxy.reloads.get(), 2);
        publish(&proxy, b"new").unwrap();
        assert_eq!(proxy.reloads.get(), 2);
    }

    #[test]
    fn an_uncertain_reload_is_repeated() {
        let proxy = proxy();
        proxy.fail.set(Some("reload"));
        assert!(publish(&proxy, b"new").is_err());
        assert_eq!(*proxy.file.borrow(), b"old");
        // The proxy may have accepted the new routes before the error.
        *proxy.running.borrow_mut() = b"new".to_vec();
        assert!(publish(&proxy, b"old").is_err());
        proxy.fail.set(None);
        publish(&proxy, b"old").unwrap();
        assert_eq!(*proxy.running.borrow(), b"old");
    }

    #[test]
    fn a_refused_configuration_changes_nothing() {
        let proxy = proxy();
        proxy.fail.set(Some("validate"));
        assert!(publish(&proxy, b"new").is_err());
        assert_eq!(*proxy.file.borrow(), b"old");
        proxy.fail.set(None);
        publish(&proxy, b"old").unwrap();
        assert_eq!(proxy.reloads.get(), 1);
    }
}
