//! The last full inspection of each healthy service, for the maintenance loop.
//!
//! An inspection needs a Podman program, and most of its content cannot change
//! while the same process runs. So the loop keeps the inspection of a healthy
//! service and proves in each round, from the kernel, that it still describes
//! the running container: the same payload and monitor process with the same
//! start time, their resource groups, the AppArmor profile, the limits, and
//! that the container is not paused. If one proof fails, the inspection is
//! gone and the loop asks Podman again.
//!
//! The loop proves this each second with few reads. A full pass of the service
//! proves all of it, also the program and the arguments of the monitor.
//!
//! What only Podman knows, such as a network address that somebody changed by
//! hand while the process kept running, is seen after at most `LONGEST`. Each
//! operation on an instance removes its inspections.
use super::{
    cgroups::{self, WorkloadKind},
    model::Limits,
    store::ContainerRecord,
    workload_guard::{self, Lifetimes},
};
use anyhow::Result;
use serde_json::Value;
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex, OnceLock},
    time::{Duration, Instant},
};

const LONGEST: Duration = Duration::from_secs(300);
/// Containers forget their inspection at different times within this span.
const SPREAD: u64 = 60;
/// A proof of the same round of the loop, which runs each second, is enough
/// for the routes.
const SAME_ROUND: Duration = Duration::from_millis(800);

/// Application, instance and service.
type Name = (String, String, String);

#[derive(Clone)]
struct Seen {
    id: String,
    limits: Limits,
    value: Arc<Value>,
    lifetimes: Lifetimes,
    until: Instant,
    /// The time of the last proof from the kernel.
    proven: Instant,
}

#[derive(Default)]
struct Inspections {
    seen: BTreeMap<Name, Seen>,
    /// When an operation last worked on an instance.
    operations: BTreeMap<(String, String), Instant>,
}

impl Inspections {
    fn get(&self, name: &Name, id: &str, limits: &Limits, now: Instant) -> Option<Seen> {
        self.seen
            .get(name)
            .filter(|seen| seen.id == id && seen.limits == *limits && now < seen.until)
            .cloned()
    }
    fn forget(&mut self, application: &str, instance: &str, now: Instant) {
        self.seen
            .retain(|(a, i, _), _| a != application || i != instance);
        // No inspection takes this long, so an older time decides nothing.
        self.operations
            .retain(|_, at| now.saturating_duration_since(*at) < LONGEST);
        self.operations
            .insert((application.to_owned(), instance.to_owned()), now);
    }
    /// Keep the time of a proof, or drop what has none. Another pass can have
    /// inspected the container in the meantime, and that one stays.
    fn conclude(&mut self, name: &Name, lifetimes: &Lifetimes, proven: Option<Instant>) {
        let Some(seen) = self
            .seen
            .get_mut(name)
            .filter(|seen| seen.lifetimes == *lifetimes)
        else {
            return;
        };
        match proven {
            Some(at) => seen.proven = seen.proven.max(at),
            None => {
                self.seen.remove(name);
            }
        }
    }
    /// An inspection that began before the end of an operation can describe
    /// what the operation changed.
    fn insert(&mut self, name: Name, seen: Seen, began: Instant) {
        if self
            .operations
            .get(&(name.0.clone(), name.1.clone()))
            .is_none_or(|at| *at < began)
        {
            self.seen.insert(name, seen);
        }
    }
}

fn inspections() -> &'static Mutex<Inspections> {
    static INSPECTIONS: OnceLock<Mutex<Inspections>> = OnceLock::new();
    INSPECTIONS.get_or_init(Mutex::default)
}

fn lifetime(id: &str) -> Duration {
    let offset = u64::from_str_radix(id.get(..4).unwrap_or(""), 16).unwrap_or(0) % SPREAD;
    LONGEST - Duration::from_secs(offset)
}

fn group(
    record: &ContainerRecord,
    (application, instance, service): (&str, &str, &str),
) -> Result<cgroups::Group> {
    cgroups::workload_group(
        application,
        instance,
        WorkloadKind::Service,
        service,
        &record.ownership,
    )
}

fn prove(
    value: &Value,
    record: &ContainerRecord,
    scope: (&str, &str, &str),
    limits: &Limits,
) -> Result<Option<Lifetimes>> {
    workload_guard::lifetimes(value, &group(record, scope)?, limits)
}

/// Keep a full inspection of a healthy service that began at `began`. Without
/// a complete proof nothing is kept, and the next round inspects again.
pub(super) fn remember(
    record: &ContainerRecord,
    scope: (&str, &str, &str),
    limits: &Limits,
    value: Value,
    began: Instant,
) {
    let proven = prove(&value, record, scope, limits).ok().flatten();
    let mut inspections = inspections().lock().unwrap_or_else(|e| e.into_inner());
    let name = (scope.0.to_owned(), scope.1.to_owned(), scope.2.to_owned());
    match proven {
        Some(lifetimes) => {
            let seen = Seen {
                id: record.id.clone(),
                limits: limits.clone(),
                value: Arc::new(value),
                lifetimes,
                until: began + lifetime(&record.id),
                proven: Instant::now(),
            };
            inspections.insert(name, seen, began);
        }
        None => {
            inspections.seen.remove(&name);
        }
    }
}

/// The kept inspection, if the kernel proves now that the same healthy
/// container still runs within the same limits.
pub(super) fn recall(
    record: &ContainerRecord,
    scope: (&str, &str, &str),
    limits: &Limits,
) -> Option<Arc<Value>> {
    recall_with(
        record,
        scope,
        limits,
        Duration::ZERO,
        |seen| matches!(prove(&seen.value, record, scope, limits), Ok(Some(now)) if now == seen.lifetimes),
    )
}

/// The same, with the few reads that a change of the running container cannot
/// pass.
pub(super) fn glance(
    record: &ContainerRecord,
    scope: (&str, &str, &str),
    limits: &Limits,
) -> Option<Arc<Value>> {
    glance_within(record, scope, limits, Duration::ZERO)
}

/// `glance`, or its answer if this round of the loop already has one.
pub(super) fn glance_in_round(
    record: &ContainerRecord,
    scope: (&str, &str, &str),
    limits: &Limits,
) -> Option<Arc<Value>> {
    glance_within(record, scope, limits, SAME_ROUND)
}

fn glance_within(
    record: &ContainerRecord,
    scope: (&str, &str, &str),
    limits: &Limits,
    age: Duration,
) -> Option<Arc<Value>> {
    recall_with(record, scope, limits, age, |seen| {
        group(record, scope)
            .and_then(|group| workload_guard::alive(&seen.value, &group, limits, &seen.lifetimes))
            .unwrap_or(false)
    })
}

fn recall_with(
    record: &ContainerRecord,
    scope: (&str, &str, &str),
    limits: &Limits,
    age: Duration,
    proof: impl FnOnce(&Seen) -> bool,
) -> Option<Arc<Value>> {
    let name = (scope.0.to_owned(), scope.1.to_owned(), scope.2.to_owned());
    let now = Instant::now();
    let seen = inspections()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&name, &record.id, limits, now)?;
    if now.saturating_duration_since(seen.proven) < age {
        return Some(seen.value);
    }
    let proven = proof(&seen);
    inspections()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .conclude(&name, &seen.lifetimes, proven.then_some(now));
    proven.then_some(seen.value)
}

/// The next round inspects this service again.
pub(super) fn drop_service((application, instance, service): (&str, &str, &str)) {
    inspections()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .seen
        .remove(&(application.into(), instance.into(), service.into()));
}

/// An operation works on this instance.
pub(super) fn forget(application: &str, instance: &str) {
    inspections()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .forget(application, instance, Instant::now());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seen(id: &str, until: Instant) -> Seen {
        Seen {
            id: id.into(),
            limits: limits(1),
            value: Arc::new(Value::Null),
            lifetimes: Lifetimes::for_test(7, 100),
            until,
            proven: until - LONGEST,
        }
    }
    fn limits(pids: u32) -> Limits {
        serde_json::from_value(serde_json::json!({"memory_bytes":1,"memory_swap_bytes":1,
            "milli_cpus":1,"pids":pids}))
        .unwrap()
    }
    fn name(instance: &str) -> Name {
        ("alpha".into(), instance.into(), "api".into())
    }

    #[test]
    fn an_inspection_counts_only_for_its_container_limits_and_time() {
        let now = Instant::now();
        let mut inspections = Inspections::default();
        inspections.insert(name("production"), seen("a", now + LONGEST), now);
        let get = |id, pids, at| {
            inspections
                .get(&name("production"), id, &limits(pids), at)
                .is_some()
        };
        assert!(get("a", 1, now));
        assert!(!get("b", 1, now));
        assert!(!get("a", 2, now));
        assert!(!get("a", 1, now + LONGEST));
        assert!(
            inspections
                .get(&name("pr-1"), "a", &limits(1), now)
                .is_none()
        );
    }

    #[test]
    fn an_operation_removes_what_was_seen_before_its_end() {
        let start = Instant::now();
        let second = Duration::from_secs(1);
        let mut inspections = Inspections::default();
        for instance in ["production", "pr-1"] {
            inspections.insert(name(instance), seen("a", start + LONGEST), start);
        }
        inspections.forget("alpha", "production", start + second);
        assert!(!inspections.seen.contains_key(&name("production")));
        assert!(inspections.seen.contains_key(&name("pr-1")));
        // A pass that asked Podman before the end of the operation comes late.
        inspections.insert(name("production"), seen("a", start + LONGEST), start);
        assert!(!inspections.seen.contains_key(&name("production")));
        inspections.insert(
            name("production"),
            seen("a", start + LONGEST),
            start + second * 2,
        );
        assert!(inspections.seen.contains_key(&name("production")));
    }

    #[test]
    fn a_failed_proof_removes_only_the_inspection_that_it_was_about() {
        let start = Instant::now();
        let later = start + Duration::from_secs(1);
        let mut inspections = Inspections::default();
        inspections.insert(name("production"), seen("a", start + LONGEST), start);
        let of = |start| Lifetimes::for_test(7, start);
        inspections.conclude(&name("production"), &of(100), Some(later));
        assert_eq!(inspections.seen[&name("production")].proven, later);
        // A slower proof does not move the time back.
        inspections.conclude(&name("production"), &of(100), Some(start));
        assert_eq!(inspections.seen[&name("production")].proven, later);
        // The same process ID with another start time is another process.
        inspections.conclude(&name("production"), &of(101), None);
        assert!(inspections.seen.contains_key(&name("production")));
        inspections.conclude(&name("production"), &of(100), None);
        assert!(inspections.seen.is_empty());
    }

    #[test]
    fn containers_are_inspected_again_at_different_times_within_five_minutes() {
        let times = ["0000", "0001", "003b", "ffff", ""].map(lifetime);
        assert!(
            times
                .iter()
                .all(|t| *t <= LONGEST && *t > LONGEST - Duration::from_secs(SPREAD))
        );
        assert_ne!(times[0], times[1]);
    }
}
