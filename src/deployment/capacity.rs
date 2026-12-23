use super::{
    controller::{Job, resource_lease},
    failure::{Failure, Pool, Reason},
    model::*,
    store::{Operation, Store, atomic, read_protected},
    validation::*,
};
use anyhow::{Result, anyhow, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs,
    path::Path,
    time::{Duration, Instant},
};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Capacity {
    pub kind: String,
    pub version: u32,
    pub physical_memory_bytes: u64,
    pub os_reserve_bytes: u64,
    pub physical_milli_cpus: u32,
    pub os_reserve_milli_cpus: u32,
    pub limits: Limits,
    pub production: Limits,
    pub previews: Limits,
    pub control: Infrastructure,
    pub proxy: Infrastructure,
    pub infrastructure_reserve_bytes: u64,
    pub startup_memory_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub startup_reserve_bytes: Option<u64>,
    pub disk_reserve_bytes: u64,
    pub max_instances: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Infrastructure {
    pub limits: Limits,
    pub controls: ResourceControls,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Allocation {
    pub application: String,
    pub instance: String,
    pub release_digest: String,
    pub limits: Limits,
    pub memory_reservation_bytes: u64,
    pub startup_memory_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub startup_operation_id: Option<String>,
    pub is_static: bool,
}

impl Capacity {
    pub fn validate(&self) -> Result<()> {
        self.limits.validate()?;
        self.production.validate()?;
        self.previews.validate()?;
        self.control.limits.validate()?;
        self.control.controls.validate(&self.control.limits)?;
        self.proxy.limits.validate()?;
        self.proxy.controls.validate(&self.proxy.limits)?;
        ensure!(
            self.kind == "komizo.capacity"
                && self.version == 1
                && self.os_reserve_bytes > 0
                && self.os_reserve_bytes < self.physical_memory_bytes
                && self.limits.memory_bytes <= self.physical_memory_bytes - self.os_reserve_bytes
                && self.os_reserve_milli_cpus > 0
                && self.os_reserve_milli_cpus < self.physical_milli_cpus
                && self.limits.milli_cpus <= self.physical_milli_cpus - self.os_reserve_milli_cpus
                && self.production.fits(&self.limits)
                && self.previews.fits(&self.limits)
                && self.control.limits.fits(&self.limits)
                && self.proxy.limits.fits(&self.limits)
                && self
                    .control
                    .controls
                    .memory_low_bytes
                    .checked_add(self.proxy.controls.memory_low_bytes)
                    .is_some_and(|n| n <= self.infrastructure_reserve_bytes)
                && self.infrastructure_reserve_bytes > 0
                && self.infrastructure_reserve_bytes < self.limits.memory_bytes
                && self.startup_memory_bytes < self.production.memory_bytes
                && self.startup_reserve() <= self.startup_memory_bytes
                && self.disk_reserve_bytes >= 256 << 20
                && (1..=256).contains(&self.max_instances),
            "invalid protected host capacity"
        );
        Ok(())
    }
    fn startup_reserve(&self) -> u64 {
        self.startup_reserve_bytes
            .unwrap_or(self.startup_memory_bytes)
    }

    pub fn measured(&self) -> Result<()> {
        self.validate()?;
        let meminfo = fs::read_to_string("/proc/meminfo")?;
        let memory = meminfo
            .lines()
            .find_map(|l| l.strip_prefix("MemTotal:"))
            .and_then(|v| v.split_whitespace().next())
            .and_then(|v| v.parse::<u64>().ok())
            .and_then(|v| v.checked_mul(1024))
            .ok_or_else(|| anyhow!("physical memory measurement unavailable"))?;
        // Physical host capacity is independent of this controller's cgroup
        // quota. available_parallelism deliberately observes that quota.
        let online = unsafe { libc::sysconf(libc::_SC_NPROCESSORS_ONLN) };
        ensure!(online > 0, "online CPU measurement unavailable");
        let cpus = u32::try_from(online)?
            .checked_mul(1000)
            .ok_or_else(|| anyhow!("physical CPU measurement overflow"))?;
        ensure!(
            self.physical_memory_bytes <= memory && self.physical_milli_cpus <= cpus,
            "protected allocation exceeds actual host capacity"
        );
        Ok(())
    }
    pub fn admit(
        &self,
        allocations: &BTreeMap<String, Allocation>,
        candidate: &Allocation,
    ) -> Result<()> {
        self.validate()?;
        let key = Store::instance_key(&candidate.application, &candidate.instance)?;
        ensure!(
            digest(&candidate.release_digest)
                && (candidate.memory_reservation_bytes > 0 || candidate.is_static)
                && candidate.memory_reservation_bytes <= candidate.limits.memory_bytes
                && candidate.startup_memory_bytes <= self.startup_memory_bytes,
            "candidate lacks a bounded protected reservation"
        );
        let mut production = 0u64;
        let mut previews = 0u64;
        let mut startup = 0u64;
        let mut count = 0u32;
        for (record_key, value) in allocations
            .iter()
            .filter(|(k, _)| *k != &key)
            .chain(std::iter::once((&key, candidate)))
        {
            ensure!(
                Store::instance_key(&value.application, &value.instance)? == *record_key
                    && digest(&value.release_digest)
                    && value
                        .startup_operation_id
                        .as_ref()
                        .is_none_or(|id| { value.startup_memory_bytes > 0 && hex(id, 32) }),
                "invalid retained capacity ownership"
            );
            let pool = if value.instance == "production" {
                &self.production
            } else {
                &self.previews
            };
            ensure!(
                value.limits.fits(pool)
                    && value.memory_reservation_bytes <= value.limits.memory_bytes,
                "instance exceeds its protected parent pool"
            );
            if value.instance == "production" {
                production = production
                    .checked_add(value.memory_reservation_bytes)
                    .ok_or_else(|| anyhow!("production reservation overflow"))?;
            } else {
                previews = previews
                    .checked_add(value.memory_reservation_bytes)
                    .ok_or_else(|| anyhow!("preview reservation overflow"))?;
            }
            startup = startup
                .checked_add(value.startup_memory_bytes)
                .ok_or_else(|| anyhow!("startup reservation overflow"))?;
            count += 1;
        }
        let startup_reserve = startup.max(self.startup_reserve());
        let total = production
            .checked_add(previews)
            .and_then(|n| n.checked_add(self.infrastructure_reserve_bytes))
            .and_then(|n| n.checked_add(startup_reserve));
        // The candidate's own share of each pool, the only figure its caller sees.
        let reservation = candidate.memory_reservation_bytes;
        let own_startup = candidate.startup_memory_bytes;
        let (own_production, own_previews) = if candidate.instance == "production" {
            (reservation, 0)
        } else {
            (0, reservation)
        };
        for (pool, own, required, available) in [
            (
                Pool::Instances,
                1,
                Some(u64::from(count)),
                u64::from(self.max_instances),
            ),
            (
                Pool::Production,
                own_production.saturating_add(own_startup),
                production.checked_add(startup_reserve),
                self.production.memory_bytes,
            ),
            (
                Pool::Previews,
                own_previews,
                Some(previews),
                self.previews.memory_bytes,
            ),
            (
                Pool::Startup,
                own_startup,
                Some(startup),
                self.startup_memory_bytes,
            ),
            (
                Pool::Host,
                reservation.saturating_add(own_startup),
                total,
                self.limits.memory_bytes,
            ),
        ] {
            ensure!(
                required.is_some_and(|n| n <= available),
                Failure::new(
                    Reason::Capacity {
                        pool,
                        own,
                        required: required.unwrap_or(u64::MAX),
                        available,
                    },
                    "host capacity refuses the complete reserved workload",
                )
            );
        }
        Ok(())
    }
}

pub fn read(path: &Path) -> Result<Capacity> {
    let capacity: Capacity = serde_json::from_value(crate::strict::value(
        &read_protected(path, 64 << 10)?,
        64 << 10,
    )?)?;
    capacity.validate()?;
    Ok(capacity)
}

type Allocations = BTreeMap<String, Allocation>;

fn allocations(store: &Store) -> Result<Allocations> {
    let path = store.root.join("allocations.json");
    if !path.try_exists()? {
        return Ok(BTreeMap::new());
    }
    Ok(serde_json::from_value(crate::strict::value(
        &read_protected(&path, 1 << 20)?,
        1 << 20,
    )?)?)
}

fn save_allocations(store: &Store, records: &Allocations) -> Result<()> {
    atomic(
        &store.root.join("allocations.json"),
        &serde_json::to_vec(records)?,
        0o600,
    )
}

fn candidate(
    policy: &Policy,
    document: &ReleaseDocument,
    job: &Job,
    startup: bool,
) -> Result<Allocation> {
    let instance = &job.request.instance;
    let is_static =
        document.release.workload.services.is_empty() && document.release.workload.jobs.is_empty();
    let (limits, controls) = if instance == "production" {
        (&policy.limits, &policy.controls)
    } else {
        let p = policy
            .previews
            .as_ref()
            .ok_or_else(|| anyhow!("preview allocation missing"))?;
        (&p.limits, &p.controls)
    };
    let memory_reservation_bytes = if is_static {
        0
    } else if policy.aggregate_mode == AggregateMode::Sum {
        limits.memory_bytes
    } else {
        controls.memory_low_bytes
    };
    let startup_memory_bytes = if startup && !is_static {
        policy.startup_memory_bytes
    } else {
        0
    };
    Ok(Allocation {
        application: policy.application.clone(),
        instance: instance.clone(),
        release_digest: document.digest.clone(),
        limits: limits.clone(),
        memory_reservation_bytes,
        startup_memory_bytes,
        startup_operation_id: (startup_memory_bytes > 0).then(|| job.operation_id.clone()),
        is_static,
    })
}

fn admit_when_settled(
    capacity: &Capacity,
    records: &Allocations,
    candidate: &Allocation,
) -> Result<()> {
    let mut settled = records.clone();
    for record in settled.values_mut() {
        record.clear_startup();
    }
    capacity.admit(&settled, candidate)
}

/// Static feasibility is checked before registry downloads or secret staging.
/// The startup reservation is taken separately, when the instance can activate.
pub fn preflight(
    store: &Store,
    capacity: &Capacity,
    policy: &Policy,
    document: &ReleaseDocument,
    job: &Job,
) -> Result<()> {
    let _guard = resource_lease(store, "platform", "capacity", job.deadline)?;
    admit_when_settled(
        capacity,
        &allocations(store)?,
        &candidate(policy, document, job, true)?,
    )
}

pub fn reserve(
    store: &Store,
    capacity: &Capacity,
    policy: &Policy,
    document: &ReleaseDocument,
    job: &Job,
    startup: bool,
) -> Result<()> {
    let candidate = candidate(policy, document, job, startup)?;
    let key = Store::instance_key(&candidate.application, &candidate.instance)?;
    loop {
        {
            let _guard = resource_lease(store, "platform", "capacity", job.deadline)?;
            let mut records = allocations(store)?;
            match capacity.admit(&records, &candidate) {
                Ok(()) => {
                    records.insert(key, candidate);
                    return save_allocations(store, &records);
                }
                Err(error) if !startup => return Err(error),
                Err(_) => admit_when_settled(capacity, &records, &candidate)?,
            }
        }
        let remaining = job.deadline.saturating_duration_since(Instant::now());
        ensure!(
            !remaining.is_zero(),
            Failure::new(
                Reason::DeadlineExceeded,
                "host startup capacity did not become available before the operation deadline",
            )
        );
        std::thread::sleep(remaining.min(Duration::from_millis(100)));
    }
}

impl Allocation {
    fn clear_startup(&mut self) {
        self.startup_memory_bytes = 0;
        self.startup_operation_id = None;
    }

    fn startup_belongs_to(&self, operation: &Operation, reconciled: bool) -> bool {
        self.startup_memory_bytes > 0
            && self.release_digest == operation.release_digest
            && match &self.startup_operation_id {
                Some(id) => id == &operation.operation_id,
                None => reconciled,
            }
    }
}

/// Release transient capacity after native quiescence. Older records without
/// an operation ID can only be cleared by a verified, same-release recovery.
pub fn release_startup(
    store: &Store,
    operation: &Operation,
    reconciled: bool,
    deadline: Instant,
) -> Result<()> {
    let _guard = resource_lease(store, "platform", "capacity", deadline)?;
    let mut records = allocations(store)?;
    let key = Store::instance_key(&operation.application, &operation.instance)?;
    if let Some(record) = records.get_mut(&key)
        && record.startup_belongs_to(operation, reconciled)
    {
        record.clear_startup();
        save_allocations(store, &records)?;
    }
    Ok(())
}

/// The reservation of one instance, to put back if its deployment fails.
pub fn allocation(store: &Store, application: &str, instance: &str) -> Result<Option<Allocation>> {
    Ok(allocations(store)?.remove(&Store::instance_key(application, instance)?))
}

/// Give an instance the reservation back that it had before a deployment.
/// The host admitted it before, and an application that ran is not refused
/// now. `startup` adds the memory that its services need to start.
pub fn put_back(
    store: &Store,
    application: &str,
    instance: &str,
    allocation: Option<&Allocation>,
    startup: Option<(u64, &str)>,
) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(5);
    let _guard = resource_lease(store, "platform", "capacity", deadline)?;
    let mut records = allocations(store)?;
    let key = Store::instance_key(application, instance)?;
    match allocation {
        None => {
            records.remove(&key);
        }
        Some(allocation) => {
            ensure!(
                allocation.application == application && allocation.instance == instance,
                "capacity reservation belongs to another instance"
            );
            let mut allocation = allocation.clone();
            allocation.clear_startup();
            if let Some((bytes, operation)) = startup.filter(|_| !allocation.is_static) {
                allocation.startup_memory_bytes = bytes;
                allocation.startup_operation_id = (bytes > 0).then(|| operation.to_owned());
            }
            records.insert(key, allocation);
        }
    }
    save_allocations(store, &records)
}

pub fn release(store: &Store, application: &str, instance: &str) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(5);
    let _guard = resource_lease(store, "platform", "capacity", deadline)?;
    let mut records = allocations(store)?;
    if records
        .remove(&Store::instance_key(application, instance)?)
        .is_some()
    {
        save_allocations(store, &records)?;
    }
    Ok(())
}

/// The policy-sized image allowance: what any image the policy admits could
/// need at either image measurement. `staging_requirement` never exceeds it.
pub fn image_disk_allowance(image_limit: u64) -> Option<u64> {
    // Staging keeps the compressed blobs and the OCI archive concurrently.
    // Import keeps an unpacked copy of the OCI archive and expands its layers.
    // Allow additional space for the archive headers and filesystem metadata.
    image_limit
        .checked_mul(2)?
        .checked_add((1 << 20).min(image_limit))
}

/// One filesystem block. Every staged file is charged in whole blocks.
pub const STAGING_BLOCK: u64 = 4 << 10;
/// Fixed image slack: the engine's storage keeps its own copies of the
/// manifest and configuration (at most 1 MiB each, as admitted) and rewrites
/// its image and layer indexes; tar headers, index and layout files of the
/// OCI archive take at most 136 KiB more. 4 MiB covers these with margin.
const IMAGE_SLACK: u64 = 4 << 20;
/// Per-layer image slack: the archive's and the engine's copies of each layer
/// file end on a partial block (2 blocks), and the engine's storage adds per
/// layer a layer directory, a content directory, a work directory, link and
/// lower files and a tar-split file (about 6 blocks): 8 blocks.
const IMAGE_LAYER_SLACK: u64 = 8 * STAGING_BLOCK;
/// Archive download slack: one partial block plus 1 MiB of filesystem margin.
const ARCHIVE_SLACK: u64 = (1 << 20) + STAGING_BLOCK;

/// A point at which artifact staging measures free disk space. Every size is
/// one Komizo has bounded or measured itself; see `staging_requirement`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Staging {
    /// Before any image blob is fetched. `raw` is the manifest's verified
    /// total (manifest, configuration and every listed layer), which is
    /// already no larger than the policy's image bound; `layers` is the
    /// number of listed layers.
    ImageFetch { raw: u64, layers: u64 },
    /// Before the engine imports the OCI archive, which is already on disk.
    /// `expanded` is the decompressed byte count of every listed layer;
    /// `unpacked` is their counted footprint once unpacked, or `u64::MAX`
    /// when a layer could not be counted.
    ImageImport {
        raw: u64,
        expanded: u64,
        unpacked: u64,
        layers: u64,
    },
    /// Before a static archive is fetched. `size` is its admitted size.
    ArchiveFetch { size: u64 },
    /// Before the downloaded archive is extracted to `assets` targets.
    /// `footprint` is the counted footprint of one extraction, or `u64::MAX`
    /// when the archive could not be counted.
    ArchiveExtract { footprint: u64, assets: u64 },
}

/// Bytes that must be free above the disk reserve at one staging measurement.
///
/// The free-space measurement already excludes whatever staging has written
/// so far, so each figure counts only what is written after it:
///
/// - `ImageFetch`: the compressed layer scratch and the OCI archive built
///   from it are both live before the scratch is removed: `2 × raw` plus
///   image slack.
/// - `ImageImport`: until the import ends the engine holds, all at once, an
///   untarred copy of the archive (`raw`), a pending copy of each blob while
///   it commits layers (`raw`), an uncompressed export of any layer it
///   already stores on another parent, which it then unpacks again (at most
///   `expanded`), and the unpacked layers (`unpacked`):
///   `2 × raw + expanded + unpacked` plus image slack.
/// - `ArchiveFetch`: the downloaded archive: `size` plus 1 MiB and a block.
/// - `ArchiveExtract`: one counted extraction per target, plus each target's
///   own directory.
///
/// Image slack is 4 MiB plus 32 KiB per layer (see `IMAGE_SLACK` and
/// `IMAGE_LAYER_SLACK`). Each figure is capped by what the policy-sized
/// check allowed at the same point (`image_disk_allowance` for images,
/// `size + max_asset_bytes` before an archive download and the
/// `max_asset_bytes` that left for extraction), so no figure is larger than
/// before. The extraction measurement itself is new: a host whose free space
/// is within a block of the old threshold, or fell during the download, is
/// refused there where the old flow went on to extract. `None` means the
/// policy bound itself overflows, as before.
pub fn staging_requirement(
    staging: Staging,
    max_image_bytes: u64,
    max_asset_bytes: u64,
) -> Option<u64> {
    let slack = |layers: u64| IMAGE_SLACK.saturating_add(IMAGE_LAYER_SLACK.saturating_mul(layers));
    let (needed, bound) = match staging {
        Staging::ImageFetch { raw, layers } => (
            raw.saturating_mul(2).saturating_add(slack(layers)),
            image_disk_allowance(max_image_bytes)?,
        ),
        Staging::ImageImport {
            raw,
            expanded,
            unpacked,
            layers,
        } => (
            raw.saturating_mul(2)
                .saturating_add(expanded)
                .saturating_add(unpacked)
                .saturating_add(slack(layers)),
            image_disk_allowance(max_image_bytes)?,
        ),
        Staging::ArchiveFetch { size } => (
            size.saturating_add(ARCHIVE_SLACK),
            size.checked_add(max_asset_bytes)?,
        ),
        Staging::ArchiveExtract { footprint, assets } => (
            footprint
                .saturating_add(STAGING_BLOCK)
                .saturating_mul(assets),
            max_asset_bytes,
        ),
    };
    Some(needed.min(bound))
}

/// The exact refusal `disk` returns when the measured free space is too small.
pub const DISK_REFUSAL: &str = "disk reserve refuses artifact staging";

pub fn disk(path: &Path, reserve: u64, staging: u64) -> Result<()> {
    let encoded = std::ffi::CString::new(path.as_os_str().as_encoded_bytes())?;
    let mut stat = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    ensure!(
        unsafe { libc::statvfs(encoded.as_ptr(), stat.as_mut_ptr()) } == 0,
        "disk capacity measurement unavailable"
    );
    let stat = unsafe { stat.assume_init() };
    let free = u128::from(stat.f_bavail) * u128::from(stat.f_frsize);
    let required = reserve.checked_add(staging);
    ensure!(
        required.is_some_and(|n| u128::from(n) <= free),
        Failure::new(
            Reason::DiskReserve {
                required_bytes: required.unwrap_or(u64::MAX),
                available_bytes: u64::try_from(free).unwrap_or(u64::MAX),
                artifact: None,
            },
            DISK_REFUSAL,
        )
    );
    Ok(())
}

pub fn verify_cgroup(root: &Path, limits: &Limits, controls: &ResourceControls) -> Result<()> {
    let number =
        |file: &str| -> Result<u64> { Ok(fs::read_to_string(root.join(file))?.trim().parse()?) };
    ensure!(
        number("memory.max")? == limits.memory_bytes
            && number("memory.swap.max")? == limits.memory_swap_bytes - limits.memory_bytes
            && number("pids.max")? == u64::from(limits.pids)
            && number("memory.low")? == controls.memory_low_bytes,
        "kernel memory, swap, reservation or PID enforcement differs from protected allocation"
    );
    if controls.memory_high_bytes > 0 {
        ensure!(
            number("memory.high")? == controls.memory_high_bytes,
            "kernel memory pressure control differs from policy"
        );
    }
    let cpu = fs::read_to_string(root.join("cpu.max"))?;
    let words = cpu.split_whitespace().collect::<Vec<_>>();
    ensure!(
        words.len() == 2,
        "kernel CPU enforcement evidence is ambiguous"
    );
    let quota = words[0].parse::<u64>()?;
    let period = words[1].parse::<u64>()?;
    ensure!(
        quota > 0
            && period > 0
            && u128::from(quota) * 1000 == u128::from(period) * u128::from(limits.milli_cpus),
        "kernel CPU enforcement exceeds protected quota"
    );
    if let Some(weight) = controls.cpu_weight {
        ensure!(
            number("cpu.weight")? == u64::from(weight),
            "kernel CPU weight differs from policy"
        );
    }
    if let Some(weight) = controls.io_weight {
        let observed = fs::read_to_string(root.join("io.weight"))?;
        ensure!(
            observed.split_whitespace().collect::<Vec<_>>() == ["default", &weight.to_string()],
            "kernel IO weight differs from policy"
        );
    }
    if !controls.io_max.is_empty() {
        let text = fs::read_to_string(root.join("io.max"))?;
        for rate in &controls.io_max {
            let fields = text
                .lines()
                .find_map(|line| line.strip_prefix(&format!("{} ", rate.device)))
                .ok_or_else(|| anyhow!("kernel IO device limit missing"))?
                .split_whitespace()
                .collect::<Vec<_>>();
            ensure!(
                fields.contains(&format!("rbps={}", rate.read_bytes_per_second).as_str())
                    && fields.contains(&format!("wbps={}", rate.write_bytes_per_second).as_str()),
                "kernel IO rate differs from protected policy"
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod return_tests {
    use super::*;

    #[test]
    fn a_return_puts_back_one_reservation_and_touches_no_other() {
        let directory = tempfile::tempdir().unwrap();
        let store = Store::new(directory.path().canonicalize().unwrap().join("state")).unwrap();
        let reservation = |application: &str, memory: u64, startup: u64| Allocation {
            application: application.into(),
            instance: "production".into(),
            release_digest: format!("sha256:{}", "a".repeat(64)),
            limits: Limits {
                memory_bytes: memory,
                memory_swap_bytes: memory,
                milli_cpus: 100,
                pids: 32,
            },
            memory_reservation_bytes: memory,
            startup_memory_bytes: startup,
            startup_operation_id: (startup > 0).then(|| "1".repeat(32)),
            is_static: false,
        };
        let key = |application: &str| Store::instance_key(application, "production").unwrap();
        let old = reservation("first", 100, 0);
        save_allocations(
            &store,
            &BTreeMap::from([
                (key("first"), reservation("first", 300, 50)),
                (key("second"), reservation("second", 200, 0)),
            ]),
        )
        .unwrap();
        let memory = |application: &str| {
            allocation(&store, application, "production")
                .unwrap()
                .map(|a| {
                    (
                        a.memory_reservation_bytes,
                        a.startup_memory_bytes,
                        a.startup_operation_id,
                    )
                })
        };
        let id = "2".repeat(32);
        put_back(&store, "first", "production", Some(&old), Some((40, &id))).unwrap();
        assert_eq!(memory("first"), Some((100, 40, Some(id))));
        put_back(&store, "first", "production", Some(&old), None).unwrap();
        assert_eq!(memory("first"), Some((100, 0, None)));
        assert!(put_back(&store, "second", "production", Some(&old), None).is_err());
        put_back(&store, "first", "production", None, None).unwrap();
        assert_eq!(memory("first"), None);
        assert_eq!(memory("second"), Some((200, 0, None)));
    }
}

#[cfg(test)]
mod staging_tests {
    use super::*;

    const MIB: u64 = 1 << 20;
    const GIB: u64 = 1 << 30;

    /// The policy-sized figure the previous check used at the same point.
    fn policy_sized(staging: Staging, image: u64, asset: u64) -> Option<u64> {
        match staging {
            Staging::ImageFetch { .. } | Staging::ImageImport { .. } => image_disk_allowance(image),
            Staging::ArchiveFetch { size } => size.checked_add(asset),
            Staging::ArchiveExtract { .. } => Some(asset),
        }
    }

    #[test]
    fn image_disk_allowance_counts_two_live_copies_and_metadata() {
        assert_eq!(image_disk_allowance(GIB), Some(2 * GIB + MIB));
        assert_eq!(image_disk_allowance(512), Some(1536));
        assert!(image_disk_allowance(u64::MAX / 2).is_none());
    }

    #[test]
    fn artifact_sized_requirement_is_never_stricter_than_the_policy_bound() {
        let values = [
            0,
            1,
            511,
            512,
            STAGING_BLOCK - 1,
            STAGING_BLOCK,
            STAGING_BLOCK + 1,
            MIB - 1,
            MIB,
            MIB + 1,
            64 * MIB,
            300_000_000,
            GIB - 1,
            GIB,
            8 * GIB,
            u64::MAX / 4,
            u64::MAX / 2,
            u64::MAX / 2 + 1,
            u64::MAX - 1,
            u64::MAX,
        ];
        let counts = [0, 1, 2, 128, 16384, u64::MAX];
        let mut cases = Vec::new();
        for &a in &values {
            cases.push(Staging::ArchiveFetch { size: a });
            for &n in &counts {
                cases.push(Staging::ImageFetch { raw: a, layers: n });
                cases.push(Staging::ArchiveExtract {
                    footprint: a,
                    assets: n,
                });
                for &b in &values {
                    for c in [0, MIB, GIB, u64::MAX] {
                        cases.push(Staging::ImageImport {
                            raw: a,
                            expanded: c,
                            unpacked: b,
                            layers: n,
                        });
                    }
                }
            }
        }
        for staging in cases {
            for &image in &values {
                for &asset in &values {
                    let old = policy_sized(staging, image, asset);
                    let new = staging_requirement(staging, image, asset);
                    assert_eq!(old.is_none(), new.is_none(), "{staging:?} {image} {asset}");
                    if let (Some(old), Some(new)) = (old, new) {
                        assert!(new <= old, "{staging:?} {image} {asset}: {new} > {old}");
                    }
                }
            }
        }
    }

    #[test]
    fn requirement_follows_the_artifact_not_the_cap() {
        let slack = |layers: u64| 4 * MIB + layers * 32 * 1024;
        // 100 MB compressed, 250 MB expanded, 260 MB unpacked, three layers,
        // 1 GiB image cap.
        let (raw, expanded, unpacked) = (100_000_000, 250_000_000, 260_000_000);
        assert_eq!(
            staging_requirement(Staging::ImageFetch { raw, layers: 3 }, GIB, MIB),
            Some(2 * raw + slack(3))
        );
        assert_eq!(
            staging_requirement(
                Staging::ImageImport {
                    raw,
                    expanded,
                    unpacked,
                    layers: 3
                },
                GIB,
                MIB
            ),
            Some(2 * raw + expanded + unpacked + slack(3))
        );
        // 300 MB compressed and 900 MB expanded: the import figure reaches
        // the policy-sized allowance and is clamped to it.
        assert_eq!(
            staging_requirement(
                Staging::ImageImport {
                    raw: 300_000_000,
                    expanded: 900_000_000,
                    unpacked: 900_000_000,
                    layers: 5
                },
                GIB,
                MIB
            ),
            image_disk_allowance(GIB)
        );
        // A 128-layer image keeps its 8 MiB of per-layer slack.
        assert_eq!(
            staging_requirement(
                Staging::ImageFetch {
                    raw: MIB,
                    layers: 128
                },
                GIB,
                MIB
            ),
            Some(2 * MIB + 4 * MIB + 128 * 8 * STAGING_BLOCK)
        );
        // An image at the cap, or one whose layers could not be counted,
        // needs exactly what the policy-sized check required.
        assert_eq!(
            staging_requirement(
                Staging::ImageFetch {
                    raw: GIB,
                    layers: 1
                },
                GIB,
                MIB
            ),
            image_disk_allowance(GIB)
        );
        assert_eq!(
            staging_requirement(
                Staging::ImageImport {
                    raw: 1,
                    expanded: 1,
                    unpacked: u64::MAX,
                    layers: 1
                },
                GIB,
                MIB
            ),
            image_disk_allowance(GIB)
        );
        // A zero-layer or tiny image still keeps its slack.
        assert_eq!(
            staging_requirement(
                Staging::ImageFetch {
                    raw: 600,
                    layers: 0
                },
                GIB,
                MIB
            ),
            Some(1200 + 4 * MIB)
        );
        assert_eq!(
            staging_requirement(
                Staging::ImageFetch {
                    raw: 600,
                    layers: 0
                },
                512,
                MIB
            ),
            Some(1536)
        );
        // Archives: the download plus slack, then every target's extraction.
        assert_eq!(
            staging_requirement(Staging::ArchiveFetch { size: 1000 }, GIB, 64 * MIB),
            Some(1000 + MIB + STAGING_BLOCK)
        );
        assert_eq!(
            staging_requirement(Staging::ArchiveFetch { size: 1000 }, GIB, 10),
            Some(1010)
        );
        assert_eq!(
            staging_requirement(
                Staging::ArchiveExtract {
                    footprint: 3 * STAGING_BLOCK,
                    assets: 2
                },
                GIB,
                64 * MIB
            ),
            Some(8 * STAGING_BLOCK)
        );
        assert_eq!(
            staging_requirement(
                Staging::ArchiveExtract {
                    footprint: u64::MAX,
                    assets: 1
                },
                GIB,
                64 * MIB
            ),
            Some(64 * MIB)
        );
        assert!(
            staging_requirement(Staging::ImageFetch { raw: 1, layers: 1 }, u64::MAX / 2, MIB)
                .is_none()
        );
    }
}
