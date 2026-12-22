//! Public UDP ports for services: naming, policy grants and the host-wide port
//! ledger. Podman publishes the ports; nothing here touches the host firewall.
use super::{
    conntrack, controller,
    model::*,
    store::{self, Installed, Store, UdpBinding},
    validation::*,
};
use anyhow::{Context, Result, anyhow, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    net::{Ipv4Addr, Ipv6Addr, SocketAddrV4},
    path::Path,
    time::{Duration, Instant},
};

pub const RESERVED_ENVIRONMENT: &str = "KOMIZO_UDP_";
const LEDGER: &str = "udp-ports.json";
const LEDGER_BYTES: usize = 4 << 20;
const MAX_POLICIES: usize = 1024;

pub type Bindings = BTreeMap<String, UdpBinding>;

/// `^[a-z][a-z0-9-]{0,30}$`
pub fn entry_name(value: &str) -> bool {
    name(value) && value.len() <= 31
}
fn unprivileged(port: u16) -> bool {
    port >= 1024
}
fn public_addresses(values: &[String]) -> Result<()> {
    // Komizo's bridges carry IPv4 only, so an IPv6 mapping could never deliver.
    ensure!(
        values
            .iter()
            .all(|value| value.parse::<Ipv6Addr>().is_err()),
        "UDP grants support only IPv4 public addresses"
    );
    ensure!(
        (1..=4).contains(&values.len())
            && values.iter().collect::<BTreeSet<_>>().len() == values.len()
            && values.iter().all(
                |value| value
                    .parse::<Ipv4Addr>()
                    .is_ok_and(|ip| ip.to_string() == *value
                        && !ip.is_unspecified()
                        && !ip.is_loopback()
                        && !ip.is_multicast()
                        && !ip.is_broadcast())
            ),
        "UDP grants require one to four distinct canonical public addresses"
    );
    Ok(())
}

pub(super) fn container(value: &Container, job: bool, workload: &Workload) -> Result<()> {
    // Stored releases are validated at every load, so one from before UDP ports
    // existed must stay valid whatever its environment names are.
    ensure!(
        workload.services.values().all(|s| s.udp.is_empty())
            || value
                .environment
                .keys()
                .all(|key| !key.starts_with(RESERVED_ENVIRONMENT)),
        "environment names starting with KOMIZO_UDP_ are reserved"
    );
    if value.udp.is_empty() {
        return Ok(());
    }
    ensure!(!job, "jobs cannot declare UDP ports");
    ensure!(
        value.udp.keys().all(|key| entry_name(key)),
        "UDP entry names must match [a-z][a-z0-9-]{{0,30}}"
    );
    ensure!(
        value.udp.values().all(|p| unprivileged(p.container_port)),
        "UDP container port must be between 1024 and 65535"
    );
    let outward = value
        .networks
        .iter()
        .filter(|key| workload.networks.get(*key).is_some_and(|n| !n.internal))
        .count();
    ensure!(
        outward > 0,
        "UDP service requires a network that is not internal"
    );
    // With two, datagrams arrive on one and replies leave through the other.
    ensure!(
        outward == 1,
        "UDP service must join only one network that is not internal"
    );
    Ok(())
}
pub(super) fn workload(value: &Workload) -> Result<()> {
    ensure!(
        value.services.values().map(|s| s.udp.len()).sum::<usize>() <= 1,
        "only one UDP entry is supported per application"
    );
    Ok(())
}

impl UdpGrant {
    pub(super) fn validate(&self) -> Result<()> {
        public_addresses(&self.public_addresses)?;
        ensure!(
            (1..=16).contains(&self.ports.len())
                && self.ports.iter().collect::<BTreeSet<_>>().len() == self.ports.len()
                && self.ports.iter().all(|port| unprivileged(*port)),
            "UDP grant requires one to sixteen distinct ports between 1024 and 65535"
        );
        Ok(())
    }
}
impl PreviewUdpGrant {
    pub(super) fn validate(&self) -> Result<()> {
        public_addresses(&self.public_addresses)?;
        let [low, high] = self.port_range;
        ensure!(
            unprivileged(low) && low <= high && high - low < 4096,
            "preview UDP port range must be ordered, unprivileged and at most 4096 ports wide"
        );
        ensure!(
            (1..=16).contains(&self.max_ports_per_preview),
            "preview UDP grant requires one to sixteen ports per preview"
        );
        Ok(())
    }
    fn contains(&self, port: u16) -> bool {
        (self.port_range[0]..=self.port_range[1]).contains(&port)
    }
}

/// The production and preview grants, only when both are valid. Loading a
/// policy does not check them, so that a wrong grant never blocks stop, removal
/// or status; every other reader must take the grants from here.
fn grants(policy: &Policy) -> Result<(Option<&UdpGrant>, Option<&PreviewUdpGrant>)> {
    let production = policy.udp.as_ref();
    let preview = policy.previews.as_ref().and_then(|p| p.udp.as_ref());
    if let Some(grant) = production {
        grant.validate()?;
    }
    if let Some(grant) = preview {
        grant.validate()?;
    }
    if let (Some(production), Some(preview)) = (production, preview) {
        ensure!(
            production.ports.iter().all(|port| !preview.contains(*port)),
            "production UDP port lies inside this policy's preview range"
        );
    }
    Ok((production, preview))
}

/// Conflicts no single policy can show. Preview ranges may overlap: they are
/// one shared pool, and the ledger keeps each port on one instance.
pub fn validate_policy_set(policies: &[Policy]) -> Result<()> {
    let mut applications = BTreeSet::new();
    let mut owners = BTreeMap::new();
    for policy in policies {
        ensure!(
            applications.insert(&policy.application),
            "policy set repeats application {}",
            policy.application
        );
        for port in grants(policy)?.0.iter().flat_map(|grant| &grant.ports) {
            if let Some(other) = owners.insert(*port, &policy.application) {
                return Err(anyhow!(
                    "production UDP port {port} is granted to both {other} and {}",
                    policy.application
                ));
            }
        }
    }
    for policy in policies {
        let Some(grant) = grants(policy)?.1 else {
            continue;
        };
        if let Some((port, owner)) = owners.iter().find(|(port, _)| grant.contains(**port)) {
            return Err(anyhow!(
                "production UDP port {port} of {owner} lies inside the preview range of {}",
                policy.application
            ));
        }
    }
    Ok(())
}

/// Host-wide conflicts, checked only for an application with a UDP grant and
/// only before an action that can allocate a port or start a service, so stop,
/// removal and recovery always work. Any policy file that cannot be read or
/// parsed, or whose grant is wrong, refuses the action.
pub(super) fn check_host(directory: &Path, policy: &Policy, action: &str) -> Result<()> {
    if !["deploy", "data-prepare", "start", "restart"].contains(&action)
        || matches!(grants(policy)?, (None, None))
    {
        return Ok(());
    }
    let mut policies = Vec::new();
    for entry in fs::read_dir(directory)? {
        let path = entry?.path();
        if store::pending(&path, MAX_DOCUMENT_BYTES as u64)? {
            continue;
        }
        let Some(application) = path
            .file_name()
            .and_then(|n| n.to_str())
            .and_then(|n| n.strip_suffix(".json"))
        else {
            continue;
        };
        ensure!(
            policies.len() < MAX_POLICIES,
            "host policy inventory exceeds its bound"
        );
        policies.push(
            controller::policy(directory, application)
                .and_then(|(policy, _)| grants(&policy).map(drop).map(|()| policy))
                .map_err(|error| {
                    error.context("UDP grants require every host policy to be readable and valid")
                })?,
        );
    }
    // Directory order is arbitrary; a conflict must read the same every time.
    policies.sort_by(|a, b| a.application.cmp(&b.application));
    validate_policy_set(&policies)
}

/// Pure admission: is every declared entry covered by the instance's grant?
/// A wrong grant refuses every release of its application.
pub(super) fn admit(policy: &Policy, release: &Release, preview: bool) -> Result<()> {
    let (production, previews) = grants(policy)?;
    let count = declared(release).count();
    if count == 0 {
        return Ok(());
    }
    if preview {
        let grant = previews.ok_or_else(|| {
            anyhow!("release declares a UDP port that preview policy does not grant")
        })?;
        ensure!(
            count <= grant.max_ports_per_preview as usize,
            "release declares more UDP ports than policy allows per preview"
        );
    } else {
        let grant = production.ok_or_else(|| {
            anyhow!("release declares a UDP port that host policy does not grant")
        })?;
        ensure!(
            count <= grant.ports.len(),
            "release declares more UDP ports than host policy grants"
        );
    }
    Ok(())
}

fn declared(release: &Release) -> impl Iterator<Item = (&String, &String, u16)> {
    release
        .workload
        .services
        .iter()
        .flat_map(|(service, value)| {
            value
                .udp
                .iter()
                .map(move |(entry, port)| (entry, service, port.container_port))
        })
}

/// Before any start: the recorded bindings must be exactly what the release
/// declares and must still lie inside the policy in force now.
pub fn authorize(
    policy: &Policy,
    release: &Release,
    installed: &Installed,
    service: Option<&str>,
) -> Result<()> {
    let (production, previews) = grants(policy)?;
    let selected = |name: &str| service.is_none_or(|service| service == name);
    let expected = declared(release)
        .filter(|(_, service, _)| selected(service))
        .collect::<BTreeSet<_>>();
    let recorded = installed
        .resources
        .udp
        .iter()
        .filter(|(_, binding)| selected(&binding.service))
        .map(|(entry, binding)| (entry, &binding.service, binding.container_port))
        .collect::<BTreeSet<_>>();
    ensure!(
        expected == recorded,
        "recorded UDP ports differ from the installed release; redeploy the instance"
    );
    for binding in installed
        .resources
        .udp
        .values()
        .filter(|binding| selected(&binding.service))
    {
        let (addresses, port) = if installed.instance == "production" {
            (
                production.map(|g| &g.public_addresses),
                production.is_some_and(|g| g.ports.contains(&binding.host_port)),
            )
        } else {
            (
                previews.map(|g| &g.public_addresses),
                previews.is_some_and(|g| g.contains(binding.host_port)),
            )
        };
        ensure!(
            port && addresses.is_some_and(|granted| binding
                .public_addresses
                .iter()
                .all(|address| granted.contains(address))),
            "recorded UDP port or address is no longer granted by policy; restore the previous grant, or redeploy the instance (a stopped stateful production needs the previous grant until its next start completes)"
        );
    }
    Ok(())
}

/// Before a prepared start's first effect: may the installed release's data
/// services still start for the backup that precedes its replacement?
pub fn authorize_backup(policy: &Policy, release: &Release, installed: &Installed) -> Result<()> {
    policy
        .admit(release, &installed.instance)
        .and_then(|()| {
            policy
                .backup
                .iter()
                .flat_map(|task| &task.services)
                .try_for_each(|name| authorize(policy, release, installed, Some(name)))
        })
        .context("current policy no longer admits the installed release, whose data services must start for the backup before it is replaced; restore the previous grant until this start completes, then change it")
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Holder {
    application: String,
    instance: String,
    name: String,
}
impl Holder {
    fn is(&self, application: &str, instance: &str) -> bool {
        self.application == application && self.instance == instance
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Ledger {
    kind: String,
    version: u32,
    ports: BTreeMap<u16, Holder>,
}
impl Ledger {
    fn empty() -> Self {
        Self {
            kind: "komizo.udp-ports".into(),
            version: 1,
            ports: BTreeMap::new(),
        }
    }
    fn validate(&self) -> Result<()> {
        ensure!(
            self.kind == "komizo.udp-ports"
                && self.version == 1
                && self.ports.len() <= 16384
                && self.ports.iter().all(|(port, holder)| unprivileged(*port)
                    && name(&holder.application)
                    && name(&holder.instance)
                    && entry_name(&holder.name)),
            "invalid retained UDP port ledger"
        );
        Ok(())
    }
    fn read(store: &Store) -> Result<Self> {
        let path = store.root.join(LEDGER);
        let value = if path.try_exists()? {
            serde_json::from_value(crate::strict::value(
                &store::read_protected(&path, LEDGER_BYTES)?,
                LEDGER_BYTES,
            )?)?
        } else {
            Self::empty()
        };
        value.validate()?;
        Ok(value)
    }
    fn save(&self, store: &Store) -> Result<()> {
        self.validate()?;
        store::atomic(&store.root.join(LEDGER), &serde_json::to_vec(self)?, 0o600)
    }
}

fn lease(store: &Store) -> Result<store::Guard> {
    controller::resource_lease(
        store,
        "platform",
        "udp-ports",
        Instant::now() + Duration::from_secs(5),
    )
}

/// Reserve every declared port before any effect. An instance that already
/// holds other ports keeps them until `settle`, because its previous
/// containers may still publish them.
pub fn reserve(
    store: &Store,
    policy: &Policy,
    release: &Release,
    instance: &str,
) -> Result<Bindings> {
    if declared(release).next().is_none() {
        return Ok(Bindings::new());
    }
    let _lease = lease(store)?;
    let before = Ledger::read(store)?;
    let mut ledger = before.clone();
    reclaim(store, &mut ledger, &policy.application, instance)?;
    let bindings = allocate(policy, &mut ledger, release, instance)?;
    if ledger != before {
        ledger.save(store)?;
    }
    Ok(bindings)
}

/// Drop entries whose instance is provably absent or removed. The instance
/// lease excludes a concurrent deploy that has reserved a port but has not
/// recorded its instance yet.
fn reclaim(store: &Store, ledger: &mut Ledger, application: &str, instance: &str) -> Result<()> {
    let holders = ledger
        .ports
        .values()
        .filter(|holder| !holder.is(application, instance))
        .map(|holder| (holder.application.clone(), holder.instance.clone()))
        .collect::<BTreeSet<_>>();
    for (application, instance) in holders {
        let Some(_lease) = controller::maintenance_lease(store, &application, &instance)? else {
            continue;
        };
        if store
            .installed(&application, &instance)?
            .is_none_or(|installed| installed.removed)
        {
            ledger
                .ports
                .retain(|_, holder| !holder.is(&application, &instance));
        }
    }
    Ok(())
}

fn allocate(
    policy: &Policy,
    ledger: &mut Ledger,
    release: &Release,
    instance: &str,
) -> Result<Bindings> {
    let preview = instance != "production";
    admit(policy, release, preview)?;
    let (production, previews) = grants(policy)?;
    let application = &policy.application;
    let mut entries = declared(release).collect::<Vec<_>>();
    entries.sort();
    let mut granted = production
        .map(|grant| grant.ports.clone())
        .unwrap_or_default();
    granted.sort_unstable();
    let mut bindings = Bindings::new();
    for (index, (entry, service, container_port)) in entries.into_iter().enumerate() {
        let (host_port, public_addresses) = if preview {
            let grant = previews.ok_or_else(|| anyhow!("preview UDP grant missing"))?;
            let mut range = grant.port_range[0]..=grant.port_range[1];
            // This instance keeps the port it already holds, even when the
            // release renames the entry.
            let port = ledger
                .ports
                .range(range.clone())
                .filter(|(port, holder)| {
                    holder.is(application, instance)
                        && bindings.values().all(|b| b.host_port != **port)
                })
                .max_by_key(|(port, holder)| (holder.name == *entry, std::cmp::Reverse(**port)))
                .map(|(port, _)| *port)
                .or_else(|| range.find(|port| !ledger.ports.contains_key(port)))
                .ok_or_else(|| {
                    anyhow!("host preview UDP port pool is exhausted; remove a preview first")
                })?;
            (port, &grant.public_addresses)
        } else {
            let grant = production.ok_or_else(|| anyhow!("UDP grant missing"))?;
            let port = granted[index];
            ensure!(
                ledger
                    .ports
                    .get(&port)
                    .is_none_or(|holder| holder.is(application, instance)),
                "granted UDP port is held by another instance"
            );
            (port, &grant.public_addresses)
        };
        ledger.ports.insert(
            host_port,
            Holder {
                application: application.clone(),
                instance: instance.into(),
                name: entry.clone(),
            },
        );
        bindings.insert(
            entry.clone(),
            UdpBinding {
                service: service.clone(),
                container_port,
                host_port,
                public_addresses: public_addresses.clone(),
            },
        );
    }
    Ok(bindings)
}

/// Release every port of this instance that neither its installed nor its
/// prepared record uses. The caller holds the instance lease, and containers
/// only ever publish ports that the installed record names.
pub fn settle(store: &Store, application: &str, instance: &str) -> Result<()> {
    if !store.root.join(LEDGER).try_exists()? {
        return Ok(());
    }
    let _lease = lease(store)?;
    let mut ledger = Ledger::read(store)?;
    let (installed, prepared) = store.view(application, instance)?;
    let used = installed
        .iter()
        .chain(&prepared)
        .flat_map(|record| record.resources.udp.values())
        .map(|binding| binding.host_port)
        .collect::<BTreeSet<_>>();
    let before = ledger.ports.len();
    ledger
        .ports
        .retain(|port, holder| !holder.is(application, instance) || used.contains(port));
    if ledger.ports.len() != before {
        ledger.save(store)?;
    }
    Ok(())
}

pub(super) fn validate_bindings(bindings: &Bindings) -> Result<()> {
    ensure!(
        bindings.len() <= 16
            && bindings.iter().all(|(entry, binding)| entry_name(entry)
                && name(&binding.service)
                && unprivileged(binding.container_port)
                && unprivileged(binding.host_port))
            && bindings
                .values()
                .map(|binding| binding.host_port)
                .collect::<BTreeSet<_>>()
                .len()
                == bindings.len(),
        "invalid recorded UDP port binding"
    );
    for binding in bindings.values() {
        public_addresses(&binding.public_addresses)?;
    }
    Ok(())
}

/// Settle after an operation without changing its outcome. A failure keeps
/// ports reserved, so it is journalled for the owner.
pub(super) fn settle_after(store: &Store, application: &str, instance: &str, operation_id: &str) {
    if let Err(error) = settle(store, application, instance) {
        let _ = record_failure(
            store,
            operation_id,
            "udp-settle.json",
            json!({"kind":"komizo.udp-settle","version":1,"operation_id":operation_id,"application":application,"instance":instance,"outcome":"not_settled"}),
            &error,
        );
    }
}
fn record_failure(
    store: &Store,
    operation_id: &str,
    file: &str,
    mut value: Value,
    error: &anyhow::Error,
) -> Result<()> {
    value["context"] = json!(format!("{error:#}").chars().take(2048).collect::<String>());
    value["observed_at"] = json!(controller::now()?);
    store::atomic(
        &store.root.join("journal").join(operation_id).join(file),
        &serde_json::to_vec(&value)?,
        0o600,
    )
}

/// Tracking work is short; it never consumes a whole operation's budget.
fn tracking_deadline(deadline: Instant) -> Instant {
    deadline.min(Instant::now() + Duration::from_secs(10))
}

/// Before any effect of an operation that will publish this release's ports.
pub(super) fn preflight(release: &Release, deadline: Instant) -> Result<()> {
    if declared(release).next().is_none() {
        return Ok(());
    }
    conntrack::probe(tracking_deadline(deadline))
        .context("UDP ports require the host kernel's connection tracking interface")
}

/// A sender that never pauses keeps its tracked connection, and with it the
/// old destination or none. Forget those of this service's published ports
/// after its mapping was created or removed.
pub(super) fn forget_flows(installed: &Installed, service: &str, deadline: Instant) -> Result<()> {
    let targets = targets(&installed.resources.udp, service)?;
    if targets.is_empty() {
        return Ok(());
    }
    conntrack::forget(&targets, tracking_deadline(deadline))
        .context("stale UDP connections of a published port were not cleared")?;
    Ok(())
}
fn targets(bindings: &Bindings, service: &str) -> Result<BTreeSet<SocketAddrV4>> {
    let mut targets = BTreeSet::new();
    for binding in bindings.values().filter(|b| b.service == service) {
        for address in &binding.public_addresses {
            targets.insert(SocketAddrV4::new(address.parse()?, binding.host_port));
        }
    }
    Ok(targets)
}

pub(super) fn publishes(installed: &Installed, service: &str) -> bool {
    installed
        .resources
        .udp
        .values()
        .any(|binding| binding.service == service)
}

/// The same after a stop, which must succeed regardless. A failure, here or
/// while the engine dropped the mapping, is journalled; the next start on the
/// port clears its connections again.
pub(super) fn forget_stopped_flows(
    store: &Store,
    installed: &Installed,
    service: &str,
    operation_id: &str,
    mapping: Result<()>,
    deadline: Instant,
) {
    let flows = forget_flows(installed, service, deadline);
    if let Err(error) = mapping.and(flows) {
        let _ = record_failure(
            store,
            operation_id,
            &format!("udp-tracking-{service}.json"),
            json!({"kind":"komizo.udp-tracking","version":1,"operation_id":operation_id,"application":installed.application,"instance":installed.instance,"service":service,"outcome":"not_cleared"}),
            &error,
        );
    }
}
/// Podman arguments for the entries one service declares.
pub(super) fn options(
    service: &str,
    value: &Container,
    bindings: &Bindings,
) -> Result<Vec<String>> {
    let mut args = Vec::new();
    for (entry, port) in &value.udp {
        let binding = bindings
            .get(entry)
            .filter(|b| b.service == service && b.container_port == port.container_port)
            .ok_or_else(|| anyhow!("missing allocated UDP port binding"))?;
        for address in &binding.public_addresses {
            args.extend([
                "--publish".into(),
                format!(
                    "{address}:{}:{}/udp",
                    binding.host_port, binding.container_port
                ),
            ]);
        }
        let prefix = format!(
            "{RESERVED_ENVIRONMENT}{}",
            entry.to_ascii_uppercase().replace('-', "_")
        );
        for (key, value) in [
            ("CONTAINER_PORT", binding.container_port.to_string()),
            ("PUBLIC_PORT", binding.host_port.to_string()),
            ("PUBLIC_ADDRESSES", binding.public_addresses.join(",")),
        ] {
            args.extend(["--env".into(), format!("{prefix}_{key}={value}")]);
        }
    }
    Ok(args)
}

/// Add the owner-visible mapping, only when the instance has one.
pub(super) fn describe(value: &mut Value, bindings: &Bindings) {
    if !bindings.is_empty() {
        value["udp"] = bindings
            .iter()
            .map(|(entry, b)| {
                (
                    entry.clone(),
                    json!({"service":b.service,"container_port":b.container_port,"public_port":b.host_port,"public_addresses":b.public_addresses}),
                )
            })
            .collect::<serde_json::Map<_, _>>()
            .into();
    }
}

#[cfg(test)]
mod tests {
    use super::super::store::Resources;
    use super::*;

    fn release(udp: bool) -> Release {
        let mut value: Value =
            serde_json::from_str(include_str!("../../tests/fixtures/deployment/release.json"))
                .unwrap();
        if udp {
            value["workload"]["networks"]["backend"]["internal"] = json!(false);
            value["workload"]["services"]["api"]["udp"] =
                json!({"realtime":{"container_port":7000}});
        }
        read_release(&serde_json::to_vec(&value).unwrap())
            .unwrap()
            .release
    }
    fn policy(application: &str, ports: &[u16], range: Option<[u16; 2]>) -> Policy {
        let mut value = json!({
            "kind":"komizo.policy","version":1,"application":application,"authority":{"kind":"owner"},
            "artifact_prefixes":["ghcr.io/example/mailroom"],"hostnames":["mail.example"],
            "limits":{"memory_bytes":268435456,"memory_swap_bytes":268435456,"milli_cpus":500,"pids":256},
            "readiness":[{"url":"https://mail.example/","status":200}]
        });
        if !ports.is_empty() {
            value["udp"] = json!({"public_addresses":["203.0.113.10"],"ports":ports});
        }
        if let Some(range) = range {
            value["previews"] = json!({
                "hostname_suffix":"preview.example","max_instances":4,"max_ttl_seconds":3600,
                "limits":value["limits"],"readiness":[{"url":"https://{instance}.preview.example/","status":200}],
                "udp":{"public_addresses":["203.0.113.10"],"port_range":range,"max_ports_per_preview":1}
            });
        }
        let policy: Policy = serde_json::from_value(value).unwrap();
        policy.validate().unwrap();
        policy
    }
    fn state() -> (tempfile::TempDir, Store) {
        let directory = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
        let store = Store::new(directory.path().join("state")).unwrap();
        (directory, store)
    }
    fn installed(instance: &str, udp: Bindings) -> Installed {
        Installed {
            kind: "komizo.installed".into(),
            version: 1,
            application: "mailroom".into(),
            instance: instance.into(),
            release_digest: format!("sha256:{}", "a".repeat(64)),
            operation_id: "b".repeat(32),
            desired_running: true,
            removed: false,
            expires_at: None,
            resources: Resources {
                udp,
                ..Default::default()
            },
            secret_snapshots: BTreeMap::new(),
        }
    }
    fn held(store: &Store) -> BTreeMap<u16, String> {
        Ledger::read(store)
            .unwrap()
            .ports
            .into_iter()
            .map(|(port, holder)| (port, holder.instance))
            .collect()
    }
    fn refused<T: std::fmt::Debug>(result: Result<T>, message: &str) {
        let error = format!("{:#}", result.unwrap_err());
        assert!(error.contains(message), "{error}");
    }

    #[test]
    fn previews_get_distinct_ports_and_removal_frees_exactly_one() {
        let (_directory, store) = state();
        let (policy, release) = (policy("mailroom", &[], Some([24200, 24201])), release(true));
        for (instance, port) in [("pr-1", 24200), ("pr-2", 24201)] {
            let bindings = reserve(&store, &policy, &release, instance).unwrap();
            assert_eq!(bindings["realtime"].host_port, port);
            store
                .save_installed(&installed(instance, bindings.clone()))
                .unwrap();
            // A redeploy of the same instance changes nothing.
            assert_eq!(
                reserve(&store, &policy, &release, instance).unwrap(),
                bindings
            );
        }
        refused(
            reserve(&store, &policy, &release, "pr-3"),
            "host preview UDP port pool is exhausted",
        );
        assert_eq!(held(&store).len(), 2);
        let mut removed = installed("pr-1", Bindings::new());
        removed.removed = true;
        removed.desired_running = false;
        store.save_installed(&removed).unwrap();
        settle(&store, "mailroom", "pr-1").unwrap();
        assert_eq!(held(&store), BTreeMap::from([(24201, "pr-2".into())]));
        let next = reserve(&store, &policy, &release, "pr-3").unwrap();
        assert_eq!(next["realtime"].host_port, 24200);
    }

    #[test]
    fn more_entries_than_the_grant_allows_are_refused_without_a_reservation() {
        let (_directory, store) = state();
        // Release validation already allows only one entry in this version.
        let mut release = release(true);
        release
            .workload
            .services
            .get_mut("api")
            .unwrap()
            .udp
            .insert(
                "second".into(),
                UdpPort {
                    container_port: 7001,
                },
            );
        refused(
            reserve(
                &store,
                &policy("mailroom", &[], Some([24200, 24201])),
                &release,
                "pr-1",
            ),
            "release declares more UDP ports than policy allows per preview",
        );
        refused(
            reserve(
                &store,
                &policy("mailroom", &[24100], None),
                &release,
                "production",
            ),
            "release declares more UDP ports than host policy grants",
        );
        assert!(held(&store).is_empty());
    }

    #[test]
    fn concurrent_previews_never_share_a_port() {
        let (_directory, store) = state();
        let (policy, release) = (policy("mailroom", &[], Some([24200, 24207])), release(true));
        let ports = std::thread::scope(|scope| {
            (1..=8)
                .map(|n| {
                    let (store, policy, release) = (&store, &policy, &release);
                    scope.spawn(move || {
                        let instance = format!("pr-{n}");
                        let _operation = store.lock("mailroom", &instance).unwrap();
                        let bindings = reserve(store, policy, release, &instance).unwrap();
                        store
                            .save_installed(&installed(&instance, bindings.clone()))
                            .unwrap();
                        bindings["realtime"].host_port
                    })
                })
                .collect::<Vec<_>>()
                .into_iter()
                .map(|thread| thread.join().unwrap())
                .collect::<BTreeSet<_>>()
        });
        assert_eq!(ports.len(), 8);
    }

    #[test]
    fn only_an_absent_or_removed_instance_without_live_work_is_reclaimed() {
        let (_directory, store) = state();
        let (policy, release) = (policy("mailroom", &[], Some([24200, 24200])), release(true));
        let first = reserve(&store, &policy, &release, "pr-1").unwrap();
        // The first deploy reserved its port but has not recorded an instance.
        let operation = store.lock("mailroom", "pr-1").unwrap();
        refused(reserve(&store, &policy, &release, "pr-2"), "exhausted");
        drop(operation);
        // A deliberately stopped instance keeps its port.
        let mut stopped = installed("pr-1", first);
        stopped.desired_running = false;
        store.save_installed(&stopped).unwrap();
        refused(reserve(&store, &policy, &release, "pr-2"), "exhausted");
        stopped.removed = true;
        assert!(stopped.validate().is_err());
        stopped.resources.udp.clear();
        store.save_installed(&stopped).unwrap();
        reserve(&store, &policy, &release, "pr-2").unwrap();
        assert_eq!(held(&store), BTreeMap::from([(24200, "pr-2".into())]));
        // Interrupted before it was ever installed, then idle: reclaimable.
        reserve(&store, &policy, &release, "pr-3").unwrap();
        assert_eq!(held(&store), BTreeMap::from([(24200, "pr-3".into())]));
    }

    #[test]
    fn production_takes_the_lowest_grant_and_keeps_it_until_the_old_record_is_replaced() {
        let (_directory, store) = state();
        let release = release(true);
        let first = reserve(
            &store,
            &policy("mailroom", &[24101, 24100], None),
            &release,
            "production",
        )
        .unwrap();
        assert_eq!(first["realtime"].host_port, 24100);
        store
            .save_installed(&installed("production", first.clone()))
            .unwrap();
        // The owner moves the grant: both ports stay reserved until the new
        // record replaces the one whose container still publishes the old port.
        let moved = policy("mailroom", &[24102], None);
        let second = reserve(&store, &moved, &release, "production").unwrap();
        assert_eq!(held(&store).len(), 2);
        // A deploy that failed before replacing the record gives back only the new port.
        settle(&store, "mailroom", "production").unwrap();
        assert_eq!(held(&store).into_keys().collect::<Vec<_>>(), [24100]);
        reserve(&store, &moved, &release, "production").unwrap();
        store
            .save_installed(&installed("production", second))
            .unwrap();
        settle(&store, "mailroom", "production").unwrap();
        assert_eq!(held(&store).into_keys().collect::<Vec<_>>(), [24102]);
        // Another application whose policy was edited by hand cannot take it.
        let mut foreign = release.clone();
        foreign.application = "archive".into();
        refused(
            reserve(
                &store,
                &policy("archive", &[24102], None),
                &foreign,
                "production",
            ),
            "granted UDP port is held by another instance",
        );
    }

    #[test]
    fn a_renamed_entry_keeps_its_preview_port_and_plain_releases_touch_no_ledger() {
        let (_directory, store) = state();
        let policy = policy("mailroom", &[], Some([24200, 24200]));
        assert!(
            reserve(&store, &policy, &release(false), "pr-1")
                .unwrap()
                .is_empty()
        );
        settle(&store, "mailroom", "pr-1").unwrap();
        assert!(!store.root.join(LEDGER).exists());
        let mut release = release(true);
        let first = reserve(&store, &policy, &release, "pr-1").unwrap();
        store.save_installed(&installed("pr-1", first)).unwrap();
        let udp = &mut release.workload.services.get_mut("api").unwrap().udp;
        let port = udp.remove("realtime").unwrap();
        udp.insert("media".into(), port);
        let renamed = reserve(&store, &policy, &release, "pr-1").unwrap();
        assert_eq!(renamed["media"].host_port, 24200);
    }

    #[test]
    fn the_ledger_has_its_pinned_shape_and_refuses_damage() {
        let (_directory, store) = state();
        reserve(
            &store,
            &policy("mailroom", &[24100], None),
            &release(true),
            "production",
        )
        .unwrap();
        let path = store.root.join("udp-ports.json");
        assert_eq!(
            serde_json::from_slice::<Value>(&fs::read(&path).unwrap()).unwrap(),
            json!({"kind":"komizo.udp-ports","version":1,"ports":{"24100":{"application":"mailroom","instance":"production","name":"realtime"}}})
        );
        store::atomic(
            &path,
            br#"{"kind":"komizo.udp-ports","version":2,"ports":{}}"#,
            0o600,
        )
        .unwrap();
        refused(
            reserve(
                &store,
                &policy("mailroom", &[24100], None),
                &release(true),
                "production",
            ),
            "invalid retained UDP port ledger",
        );
    }

    #[test]
    fn starts_require_the_recorded_binding_to_stay_inside_current_policy() {
        let (_directory, store) = state();
        let release = release(true);
        for (instance, granted, port, address) in [
            (
                "production",
                policy("mailroom", &[24100], None),
                policy("mailroom", &[24101], None),
                "/udp/public_addresses",
            ),
            (
                "pr-1",
                policy("mailroom", &[], Some([24200, 24201])),
                policy("mailroom", &[], Some([24202, 24203])),
                "/previews/udp/public_addresses",
            ),
        ] {
            let bindings = reserve(&store, &granted, &release, instance).unwrap();
            let mut record = installed(instance, bindings);
            authorize(&granted, &release, &record, None).unwrap();
            authorize(&granted, &release, &record, Some("api")).unwrap();
            let mut other = serde_json::to_value(&granted).unwrap();
            *other.pointer_mut(address).unwrap() = json!(["203.0.113.11"]);
            for revoked in [
                port,
                serde_json::from_value(other).unwrap(),
                policy("mailroom", &[], None),
            ] {
                refused(
                    authorize(&revoked, &release, &record, None),
                    "no longer granted by policy; restore the previous grant, or redeploy",
                );
                // Another service of the instance publishes nothing.
                authorize(&revoked, &release, &record, Some("worker")).unwrap();
            }
            record.resources.udp.clear();
            refused(
                authorize(&granted, &release, &record, None),
                "recorded UDP ports differ from the installed release",
            );
        }
    }

    #[test]
    fn host_conflicts_refuse_only_actions_that_can_publish_a_port() {
        let (_directory, store) = state();
        let directory = store.root.join("policies");
        let write = |policy: &Policy| {
            store::atomic(
                &directory.join(format!("{}.json", policy.application)),
                &serde_json::to_vec(policy).unwrap(),
                0o600,
            )
            .unwrap();
        };
        let own = policy("mailroom", &[24100], None);
        let plain = policy("plain", &[], None);
        write(&own);
        write(&plain);
        check_host(&directory, &own, "deploy").unwrap();
        write(&policy("archive", &[24100], None));
        let refuses = |message: &str| {
            for action in ["deploy", "data-prepare", "start", "restart"] {
                refused(check_host(&directory, &own, action), message);
                check_host(&directory, &plain, action).unwrap();
            }
            for action in ["stop", "remove", "recover", "backup", "secret-set"] {
                check_host(&directory, &own, action).unwrap();
            }
        };
        refuses("production UDP port 24100 is granted to both archive and mailroom");
        write(&policy("archive", &[], Some([24090, 24110])));
        refuses("production UDP port 24100 of mailroom lies inside the preview range of archive");
        store::atomic(&directory.join("archive.json"), b"{", 0o600).unwrap();
        refuses("UDP grants require every host policy to be readable and valid");
        // Another application's wrong grant still loads, but refuses the same.
        let mut wrong = policy("archive", &[24101], None);
        wrong.udp.as_mut().unwrap().ports = vec![443];
        write(&wrong);
        controller::policy(&directory, "archive").unwrap();
        refuses("UDP grants require every host policy to be readable and valid");
        // So does its own, without a look at the other files.
        for action in ["deploy", "data-prepare", "start", "restart"] {
            refused(
                check_host(&directory, &wrong, action),
                "UDP grant requires one to sixteen distinct ports",
            );
        }
        check_host(&directory, &wrong, "stop").unwrap();
    }

    #[test]
    fn a_failed_settle_is_journalled_and_a_good_one_is_silent() {
        let (_directory, store) = state();
        let operation = "c".repeat(32);
        let path = store
            .root
            .join("journal")
            .join(&operation)
            .join("udp-settle.json");
        settle_after(&store, "mailroom", "pr-1", &operation);
        assert!(!path.exists());
        store::atomic(&store.root.join(LEDGER), b"{}", 0o600).unwrap();
        settle_after(&store, "mailroom", "pr-1", &operation);
        let value: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
        assert_eq!(value["kind"], "komizo.udp-settle");
        assert_eq!(value["outcome"], "not_settled");
        assert!(!value["context"].as_str().unwrap().is_empty());
    }

    #[test]
    fn only_a_publishing_service_has_connections_to_clear() {
        let (_directory, store) = state();
        let bindings = Bindings::from([(
            "realtime".into(),
            UdpBinding {
                service: "api".into(),
                container_port: 7000,
                host_port: 24100,
                public_addresses: vec!["203.0.113.10".into(), "203.0.113.11".into()],
            },
        )]);
        assert_eq!(
            targets(&bindings, "api").unwrap(),
            ["203.0.113.10:24100", "203.0.113.11:24100"]
                .map(|target| target.parse().unwrap())
                .into()
        );
        // An expired deadline would fail any use of the kernel interface.
        let expired = Instant::now();
        let record = installed("production", bindings);
        forget_flows(&record, "worker", expired).unwrap();
        preflight(&release(false), expired).unwrap();
        refused(
            preflight(&release(true), expired),
            "UDP ports require the host kernel's connection tracking interface",
        );
        refused(
            forget_flows(&record, "api", expired),
            "stale UDP connections of a published port were not cleared",
        );
        // A stop goes on, and its journal says what was left behind.
        let operation = "c".repeat(32);
        let journal = store.root.join("journal").join(&operation);
        forget_stopped_flows(&store, &record, "worker", &operation, Ok(()), expired);
        assert!(!journal.exists());
        forget_stopped_flows(&store, &record, "api", &operation, Ok(()), expired);
        let value: Value =
            serde_json::from_slice(&fs::read(journal.join("udp-tracking-api.json")).unwrap())
                .unwrap();
        assert_eq!(value["outcome"], "not_cleared");
        assert!(
            value["context"]
                .as_str()
                .unwrap()
                .starts_with("stale UDP connections of a published port were not cleared")
        );
    }

    #[test]
    fn owner_views_carry_the_mapping_only_when_there_is_one() {
        let (_directory, store) = state();
        let bindings = reserve(
            &store,
            &policy("mailroom", &[24100], None),
            &release(true),
            "production",
        )
        .unwrap();
        let mut value = json!({"instance":"production"});
        describe(&mut value, &Bindings::new());
        assert_eq!(value, json!({"instance":"production"}));
        describe(&mut value, &bindings);
        assert_eq!(
            value["udp"],
            json!({"realtime":{"service":"api","container_port":7000,"public_port":24100,"public_addresses":["203.0.113.10"]}})
        );
    }
}
