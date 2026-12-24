use super::{
    controller,
    engine::{Engine, normalize_id},
    jobs,
    model::*,
    store::{self, Installed, Store},
    system, units,
    validation::*,
};
use anyhow::{Result, anyhow, ensure};
use serde_json::{Value, json};
use std::{
    path::Path,
    time::{Duration, Instant},
};

pub const STATE: &str = "/var/lib/komizo";
pub const POLICIES: &str = "/etc/komizo/apps";

pub(crate) fn service_configuration(
    store: &Store,
    installed: &Installed,
    service: &str,
    record: &store::ContainerRecord,
) -> Result<units::ServiceConfig> {
    let path = units::config_path(&record.name)?;
    system::verify_unit(
        store,
        &path,
        &installed.application,
        &installed.instance,
        &record.unit_sha256,
    )?;
    let config = units::ServiceConfig::parse(&store::read_protected(&path, 1 << 20)?)?;
    ensure!(
        config.application == installed.application
            && config.instance == installed.instance
            && config.service == service
            && config.release_digest == installed.release_digest
            && config.release_digest == record.release_digest
            && config.ownership == record.ownership
            && config.container_name == record.name
            && config.image_id == record.config_digest,
        "protected service configuration escaped the installed creation record"
    );
    Ok(config)
}

pub fn owned(
    store: &Store,
    application: &str,
    instance: &str,
    service: &str,
    engine: &Engine,
) -> Result<(Installed, ReleaseDocument, Value)> {
    ensure!(
        name(application) && name(instance) && name(service),
        "invalid native service scope"
    );
    let installed = store
        .installed(application, instance)?
        .ok_or_else(|| anyhow!("application instance is not installed"))?;
    let document = store.release(&installed.release_digest)?;
    ensure!(
        document.release.workload.services.contains_key(service),
        "service is not part of the installed release"
    );
    let record = installed
        .resources
        .containers
        .get(service)
        .ok_or_else(|| anyhow!("service has no protected creation record"))?;
    service_configuration(store, &installed, service, record)?;
    let value = engine
        .owned_container(record, application, instance, service)?
        .ok_or_else(|| anyhow!("owned service is not present"))?;
    super::engine::workload_limits(
        &value,
        &super::cgroups::workload_group(
            application,
            instance,
            super::cgroups::WorkloadKind::Service,
            service,
            &record.ownership,
        )?,
        &document.release.workload.services[service].limits,
    )?;
    super::engine::service_mounts(&value, record, &document.release.workload.services[service])?;
    for mount in &document.release.workload.services[service].volumes {
        engine.owned_object(
            "volume",
            installed
                .resources
                .volumes
                .get(&mount.name)
                .ok_or_else(|| anyhow!("service retained volume record missing"))?,
        )?;
    }
    Ok((installed, document, value))
}

pub fn resource(application: &str, instance: &str, service: &str) -> Result<Value> {
    ensure!(
        unsafe { libc::geteuid() } == 0,
        "resource access requires the local owner identity"
    );
    let store = Store::new(Path::new(STATE).to_owned())?;
    let engine = Engine {
        deadline: Instant::now() + Duration::from_secs(20),
    };
    let (installed, document, value) = owned(&store, application, instance, service, &engine)?;
    let container = &document.release.workload.services[service];
    let Artifact::Image {
        reference,
        config_digest,
        ..
    } = &document.release.artifacts[&container.artifact]
    else {
        return Err(anyhow!("installed service has no image identity"));
    };
    ensure!(
        normalize_id(value["Image"].as_str().unwrap_or("")) == *config_digest,
        "live service image differs from installed release"
    );
    let volumes = document
        .release
        .workload
        .volumes
        .keys()
        .map(|logical| {
            let record = installed
                .resources
                .volumes
                .get(logical)
                .ok_or_else(|| anyhow!("declared volume binding missing"))?;
            // `owned` has just proved the volumes that the service mounts.
            if !container.volumes.iter().any(|mount| mount.name == *logical) {
                engine.owned_object("volume", record)?;
            }
            Ok((logical.clone(), serde_json::to_value(record)?))
        })
        .collect::<Result<serde_json::Map<_, _>>>()?;
    let release = crate::strict::value(&document.canonical, MAX_DOCUMENT_BYTES)?;
    Ok(
        json!({"kind":"komizo.resource","version":1,"application":application,"instance":instance,"service":service,"release_digest":document.digest,"container_id":value["Id"],"container_name":installed.resources.containers[service].name,"image_ref":reference,"image_config_digest":config_digest,"volumes":volumes,"deployment":{"release":release,"release_digest":document.digest,"provider":document.release.providers}}),
    )
}

pub fn guard(application: &str, instance: &str, service: &str) -> Result<()> {
    guard_with(application, instance, service, true)
}

/// Durable lifecycle/authority fences skip a native unit without entering its
/// failure restart loop. Transient service dependencies remain in the startup
/// guard, where supervision may retry them as their dependencies become ready.
pub fn fence(application: &str, instance: &str, service: &str) -> Result<()> {
    guard_with(application, instance, service, false)
}

fn guard_with(application: &str, instance: &str, service: &str, dependencies: bool) -> Result<()> {
    ensure!(
        unsafe { libc::geteuid() } == 0,
        "service guard requires protected owner execution"
    );
    super::bootstrap::dns_guard()?;
    super::bootstrap::dns_configuration_guard()?;
    super::bootstrap::apparmor_guard()?;
    let store = Store::new(Path::new(STATE).to_owned())?;
    let (policy, _) = controller::policy(Path::new(POLICIES), application)?;
    let installed = store
        .installed(application, instance)?
        .ok_or_else(|| anyhow!("service has no installed instance"))?;
    ensure!(
        installed.desired_running,
        "application instance is deliberately stopped"
    );
    let document = store.release(&installed.release_digest)?;
    policy.admit(&document.release, instance)?;
    super::udp::authorize(&policy, &document.release, &installed, Some(service))?;
    super::data::require(
        &store,
        &installed,
        &document,
        &Engine {
            deadline: Instant::now() + Duration::from_secs(20),
        },
    )?;
    let container = document
        .release
        .workload
        .services
        .get(service)
        .ok_or_else(|| anyhow!("service is not installed"))?;
    if container.needs.values().any(|c| *c == Condition::Completed) {
        ensure!(
            !store.unresolved(application, instance)?.iter().any(|op| {
                let blocks = if op.reconciliation_required {
                    super::unfinished::effect(&store, op, &installed)
                        != super::unfinished::Effect::None
                } else {
                    op.operation_id != installed.operation_id
                };
                // The failed deployment or its internal recovery can start this release again.
                blocks && !super::return_record::returning(&store, op, &installed).unwrap_or(false)
            }),
            "service restart is fenced by an unresolved data operation"
        );
    }
    let record = installed
        .resources
        .containers
        .get(service)
        .ok_or_else(|| anyhow!("service creation record missing"))?;
    service_configuration(&store, &installed, service, record)?;
    let engine = Engine {
        deadline: Instant::now() + Duration::from_secs(20),
    };
    engine.image(&record.config_digest, &record.config_digest)?;
    if engine.exists("container", &record.name)? {
        engine.owned_container(record, application, instance, service)?;
    }
    for (name, condition) in &container.needs {
        match condition {
            Condition::Completed => ensure!(
                jobs::completed(&store, &document, name, &installed)?,
                "required one-shot job has not completed"
            ),
            Condition::Started | Condition::Healthy => {
                if !dependencies {
                    continue;
                }
                let record = installed
                    .resources
                    .containers
                    .get(name)
                    .ok_or_else(|| anyhow!("dependency creation record missing"))?;
                let value = engine
                    .owned_container(record, application, instance, name)?
                    .ok_or_else(|| anyhow!("required service is absent"))?;
                ensure!(
                    value["State"]["Running"] == true
                        && (*condition != Condition::Healthy
                            || value["State"]["Health"]["Status"] == "healthy"),
                    "required service has not reached its admitted readiness condition"
                );
            }
        }
    }
    for snapshot in installed.secret_snapshots.values() {
        let body = store::read_protected(Path::new(&snapshot.path), 128 << 10)?;
        ensure!(
            document_digest(&body) == snapshot.sha256,
            "installed secret snapshot changed"
        );
    }
    for mount in &container.volumes {
        engine.owned_object("volume", &installed.resources.volumes[&mount.name])?;
    }
    Ok(())
}

pub fn health(application: &str, instance: &str, service: &str) -> Result<()> {
    ensure!(
        unsafe { libc::geteuid() } == 0,
        "health observation requires protected owner execution"
    );
    let store = Store::new(Path::new(STATE).to_owned())?;
    let namespace = units::namespace(application, instance)?;
    let lockkey = document_digest(service.as_bytes());
    let _guard = store.lock(
        &format!("probe-{}", &namespace[4..]),
        &format!("service-{}", &lockkey[7..27]),
    )?;
    let engine = Engine {
        deadline: Instant::now() + Duration::from_secs(320),
    };
    let (installed, document, value) = owned(&store, application, instance, service, &engine)?;
    ensure!(
        installed.desired_running && value["State"]["Running"] == true,
        "health service is not running"
    );
    let health = document.release.workload.services[service]
        .health
        .as_ref()
        .ok_or_else(|| anyhow!("service has no admitted healthcheck"))?;
    let started_at = value["State"]["StartedAt"]
        .as_str()
        .ok_or_else(|| anyhow!("service start time missing"))?;
    let started = chrono::DateTime::parse_from_rfc3339(started_at)?.timestamp();
    let now = controller::now()?;
    let interval = if now.saturating_sub(started) <= i64::from(health.start_period_seconds) {
        health
            .start_interval_seconds
            .unwrap_or(health.interval_seconds)
    } else {
        health.interval_seconds
    };
    let path = store
        .root
        .join("probes")
        .join(namespace)
        .join(format!("{service}.json"));
    let id = value["Id"]
        .as_str()
        .ok_or_else(|| anyhow!("service identity missing"))?;
    let previous = if path.try_exists()? {
        Some(crate::strict::value(
            &store::read_protected(&path, 4096)?,
            4096,
        )?)
    } else {
        None
    };
    if !super::native::probe_due(previous.as_ref(), id, started_at, now, interval)? {
        return Ok(());
    }
    let probe = Engine {
        deadline: Instant::now() + Duration::from_secs(u64::from(health.timeout_seconds) + 15),
    };
    let (policy, _) = controller::policy(Path::new(POLICIES), application)?;
    policy.admit(&document.release, instance)?;
    let allocation = if instance == "production" {
        &policy.limits
    } else {
        &policy
            .previews
            .as_ref()
            .ok_or_else(|| anyhow!("preview health allocation missing"))?
            .limits
    };
    let record = installed
        .resources
        .containers
        .get(service)
        .ok_or_else(|| anyhow!("health creation record missing"))?;
    let group =
        super::cgroups::service_probe_group(application, instance, service, &record.ownership)?;
    system::System {
        deadline: probe.deadline,
    }
    .prepare_group(&group, allocation, &Default::default())?;
    probe.health_in_group(id, &group)?;
    store::atomic(
        &path,
        &serde_json::to_vec(
            &json!({"kind":"komizo.probe","version":1,"container_id":id,"started_at":started_at,"checked_at":now}),
        )?,
        0o600,
    )
}

pub fn logs(application: &str, instance: &str, service: &str) -> Result<Value> {
    ensure!(
        unsafe { libc::geteuid() } == 0,
        "log access requires the owner identity"
    );
    ensure!(
        name(application) && name(instance) && name(service),
        "invalid log scope"
    );
    let store = Store::new(Path::new(STATE).into())?;
    let installed = store
        .installed(application, instance)?
        .ok_or_else(|| anyhow!("instance is not installed"))?;
    let document = store.release(&installed.release_digest)?;
    let deadline = Instant::now() + Duration::from_secs(20);
    let engine = Engine { deadline };
    let id = if document.release.workload.jobs.contains_key(service) {
        jobs::log_id(&store, &document, &installed, service, deadline)?
    } else {
        let record = installed
            .resources
            .containers
            .get(service)
            .ok_or_else(|| anyhow!("service has no protected creation record"))?;
        service_configuration(&store, &installed, service, record)?;
        engine
            .owned_container(record, application, instance, service)?
            .and_then(|value| value["Id"].as_str().map(str::to_owned))
            .unwrap_or_else(|| record.id.clone())
    };
    ensure!(
        hex(&id, 64),
        "log selection has no exact recorded container ID"
    );
    let (stdout, stderr) = engine.logs(&id, LOG_BYTES)?;
    let text = render_logs(&installed, &document, &stdout, &stderr)?;
    let text = log_tail(&text);
    Ok(
        json!({"kind":"komizo.logs","version":1,"application":application,"instance":instance,"service":service,"release_digest":installed.release_digest,"container_id":id,"text":text}),
    )
}

fn render_logs(
    installed: &Installed,
    document: &ReleaseDocument,
    stdout: &[u8],
    stderr: &[u8],
) -> Result<String> {
    // Redact each stream before combining it. Interleaving raw read chunks
    // could split a secret with bytes from the other stream.
    let render = |bytes: &[u8]| -> Result<String> {
        let first = bytes
            .iter()
            .position(|b| b & 0xc0 != 0x80)
            .unwrap_or(bytes.len());
        redact_all(
            installed,
            document,
            &String::from_utf8_lossy(&bytes[first..]),
            bytes.len() == LOG_BYTES,
        )
    };
    let mut text = render(stdout)?;
    if !stderr.is_empty() {
        if !text.is_empty() && !text.ends_with('\n') {
            text.push('\n');
        }
        text.push_str(&render(stderr)?);
    }
    Ok(text)
}

pub(crate) fn redact(
    installed: &Installed,
    document: &ReleaseDocument,
    text: &str,
) -> Result<String> {
    let mut text = redact_all(installed, document, text, false)?;
    if text.len() > LOG_BYTES {
        const MARKER: &str = "\n[truncated]";
        let mut end = LOG_BYTES - MARKER.len();
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
        text.push_str(MARKER);
    }
    Ok(text)
}

const LOG_BYTES: usize = 256 << 10;
const LOG_LINES: usize = 200;

fn log_tail(text: &str) -> &str {
    let lines = text
        .split_inclusive('\n')
        .rev()
        .take(LOG_LINES)
        .map(str::len)
        .sum::<usize>();
    let mut start = (text.len() - lines).max(text.len().saturating_sub(LOG_BYTES));
    while !text.is_char_boundary(start) {
        start += 1;
    }
    &text[start..]
}

fn redact_all(
    installed: &Installed,
    document: &ReleaseDocument,
    text: &str,
    truncated_prefix: bool,
) -> Result<String> {
    let mut values = std::collections::BTreeSet::new();
    installed_secret_values(installed, document, &mut values)?;
    redact_values(values, text, truncated_prefix, false)
}

/// Add one secret file's values: each assignment of an environment file, or
/// the whole body of an opaque secret. Returns how many values the file
/// holds, or `None` when its body is not text and so cannot be applied.
pub(crate) fn secret_file_values(
    body: &[u8],
    environment_file: bool,
    values: &mut std::collections::BTreeSet<String>,
) -> Option<usize> {
    let body = std::str::from_utf8(body).ok()?;
    let mut count = 0;
    if environment_file {
        for line in body.lines().filter(|l| !l.starts_with('#')) {
            if let Some((_, value)) = line.split_once('=')
                && !value.is_empty()
            {
                values.insert(value.to_owned());
                count += 1;
            }
        }
    } else if !body.is_empty() {
        values.insert(body.to_owned());
        count += 1;
    }
    Some(count)
}

/// Every value of the installed secret snapshots, each verified against its
/// recorded digest. Returns how many values were found, or `None` if any
/// snapshot is not text.
pub(crate) fn installed_secret_values(
    installed: &Installed,
    document: &ReleaseDocument,
    values: &mut std::collections::BTreeSet<String>,
) -> Result<Option<usize>> {
    let environment = document
        .release
        .workload
        .services
        .values()
        .chain(document.release.workload.jobs.values())
        .flat_map(|c| c.environment_files.iter())
        .collect::<std::collections::BTreeSet<_>>();
    // `None` once any snapshot cannot be turned into values; log observation
    // keeps its lenient behaviour, task evidence treats that as unavailable.
    let mut complete = Some(0);
    for (alias, snapshot) in &installed.secret_snapshots {
        let body = store::read_protected(Path::new(&snapshot.path), 128 << 10)?;
        ensure!(
            document_digest(&body) == snapshot.sha256,
            "installed secret identity changed during log observation"
        );
        let Some(added) = secret_file_values(&body, environment.contains(alias), values) else {
            complete = None;
            continue;
        };
        complete = complete.map(|count| count + added);
    }
    Ok(complete)
}

/// Most distinct secret values one redaction applies, and the longest
/// pattern they may form, measured as the values escaped for a regular
/// expression and joined by `|`. The engine needs neither; they bound one
/// redaction's work and memory, and task diagnostics report an inventory
/// past them as `too_many_values`.
pub(crate) const MAX_SECRET_VALUES: usize = 1024;
pub(crate) const MAX_PATTERN_BYTES: usize = 128 << 10;

/// Whether `values` fit one redaction's limits.
pub(crate) fn within_redaction_limits(values: &std::collections::BTreeSet<String>) -> bool {
    let pattern = values
        .iter()
        .map(|value| regex::escape(value).len())
        .sum::<usize>()
        + values.len().saturating_sub(1);
    values.len() <= MAX_SECRET_VALUES && pattern <= MAX_PATTERN_BYTES
}

/// Replace every value in `text`. `truncated_prefix` marks a discarded front
/// that may begin inside a secret; `truncated_suffix` marks an end that may
/// stop inside one, whose trailing prefix of at least `PARTIAL_SECRET_BYTES`
/// is redacted too.
pub(crate) fn redact_values(
    values: std::collections::BTreeSet<String>,
    text: &str,
    truncated_prefix: bool,
    truncated_suffix: bool,
) -> Result<String> {
    ensure!(
        within_redaction_limits(&values),
        "secret redaction inventory exceeds log observation bounds"
    );
    let values = values.into_iter().collect::<Vec<_>>();
    // Find any secret suffix exposed at the beginning of a truncated capture.
    // KMP keeps this linear in the bounded secret inventory, including repeated
    // characters; trying every suffix would be quadratic for large secrets.
    let prefix = if truncated_prefix {
        values
            .iter()
            .map(|s| secret_suffix_prefix(s, text))
            .max()
            .unwrap_or(0)
    } else {
        0
    };
    let text = if prefix == 0 {
        text.to_owned()
    } else {
        format!("[redacted]{}", &text[prefix..])
    };
    let mut text = replace_values(&text, &values)?;
    if truncated_suffix {
        let suffix = values
            .iter()
            .map(|s| secret_prefix_suffix(s, &text))
            .filter(|length| *length >= PARTIAL_SECRET_BYTES)
            .max()
            .unwrap_or(0);
        if suffix > 0 {
            // The match starts at a secret's first byte, a character boundary.
            text.truncate(text.len() - suffix);
            text.push_str("[redacted]");
        }
    }
    Ok(text)
}

/// The one redaction engine. Replace every listed value in one pass over the
/// original text, taking the longest value at the leftmost match. A
/// replacement is never searched again, so the output is at most
/// `"[redacted]".len()` times the input divided by the shortest value,
/// whatever the values. Empty values are ignored.
pub(super) fn replace_values(text: &str, values: &[String]) -> Result<String> {
    let values = values.iter().filter(|v| !v.is_empty()).collect::<Vec<_>>();
    if values.is_empty() {
        return Ok(text.to_owned());
    }
    let automaton = aho_corasick::AhoCorasick::builder()
        .match_kind(aho_corasick::MatchKind::LeftmostLongest)
        .build(&values)?;
    let mut redacted = String::with_capacity(text.len());
    let mut copied = 0;
    for found in automaton.find_iter(text) {
        redacted.push_str(&text[copied..found.start()]);
        redacted.push_str("[redacted]");
        copied = found.end();
    }
    redacted.push_str(&text[copied..]);
    Ok(redacted)
}

/// A capture cut inside a secret leaks at most this many bytes of its start.
/// Shorter trailing matches are ordinary text far more often than secrets.
pub(crate) const PARTIAL_SECRET_BYTES: usize = 4;

/// Longest prefix of `secret` that ends `text`, in time linear in both.
pub(super) fn secret_prefix_suffix(secret: &str, text: &str) -> usize {
    let reversed = |bytes: &[u8]| bytes.iter().rev().copied().collect::<Vec<_>>();
    let secret = reversed(secret.as_bytes());
    let text = reversed(text.as_bytes());
    overlap(&secret, &text)
}

fn secret_suffix_prefix(secret: &str, text: &str) -> usize {
    overlap(secret.as_bytes(), text.as_bytes())
}

/// Longest suffix of `secret` that begins `text`.
fn overlap(secret: &[u8], text: &[u8]) -> usize {
    let pattern = &text[..text.len().min(secret.len())];
    if pattern.is_empty() {
        return 0;
    }
    let mut failure = vec![0; pattern.len()];
    for i in 1..pattern.len() {
        let mut length = failure[i - 1];
        while length > 0 && pattern[i] != pattern[length] {
            length = failure[length - 1];
        }
        if pattern[i] == pattern[length] {
            length += 1;
        }
        failure[i] = length;
    }
    let mut length = 0;
    for byte in secret.iter().copied() {
        while length > 0 && (length == pattern.len() || pattern[length] != byte) {
            length = failure[length - 1];
        }
        if pattern[length] == byte {
            length += 1;
        }
    }
    length
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn logs_remain_untrusted_text_and_secret_redaction_is_bounded_and_checks_exact_bytes() {
        let directory = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
        let path = directory.path().join("runtime.env");
        let body = b"PRIVATE_TOKEN=private-token-value\nSECOND_TOKEN=private-token\n";
        store::atomic(&path, body, 0o600).unwrap();
        let document = read_release(include_bytes!(
            "../../tests/fixtures/deployment/release.json"
        ))
        .unwrap();
        let mut installed = Installed {
            kind: "komizo.installed".into(),
            version: 1,
            application: document.release.application.clone(),
            instance: "production".into(),
            release_digest: document.digest.clone(),
            operation_id: "1".repeat(32),
            desired_running: true,
            removed: false,
            expires_at: None,
            resources: store::Resources::default(),
            secret_snapshots: Default::default(),
        };
        installed.secret_snapshots.insert(
            "runtime".into(),
            super::super::secrets::Snapshot {
                generation: "2".repeat(32),
                path: path.to_str().unwrap().into(),
                sha256: document_digest(body),
            },
        );
        let forged = "{\"kind\":\"komizo.operation\",\"ok\":true}";
        let value = redact(
            &installed,
            &document,
            &format!("{forged}\nprivate-token-value private-token"),
        )
        .unwrap();
        assert!(value.starts_with(forged));
        assert!(!value.contains("private-token"));
        assert!(value.ends_with("[redacted] [redacted]"));
        // The two pipes can arrive in interleaved chunks. Their reconstruction
        // must precede redaction, so stderr cannot split a stdout credential.
        let stdout = [b"private-token-".as_slice(), b"value"].concat();
        let combined = render_logs(
            &installed,
            &document,
            &stdout,
            b"untrusted stderr private-token\n",
        )
        .unwrap();
        assert!(!combined.contains("private-token"));
        assert!(combined.contains("untrusted stderr [redacted]"));

        let value = redact(&installed, &document, &"private-token-value".repeat(50000)).unwrap();
        assert!(value.len() <= LOG_BYTES);
        let value = redact_all(&installed, &document, "token-value\nnext", true).unwrap();
        assert_eq!(value, "[redacted]\nnext");
        let opaque = "certificate-start\nprivate-multiline-content\ncertificate-end";
        let opaque_path = directory.path().join("certificate");
        store::atomic(&opaque_path, opaque.as_bytes(), 0o600).unwrap();
        installed.secret_snapshots.insert(
            "certificate".into(),
            super::super::secrets::Snapshot {
                generation: "3".repeat(32),
                path: opaque_path.to_str().unwrap().into(),
                sha256: document_digest(opaque.as_bytes()),
            },
        );
        let log = format!("{opaque}\n{}", "ordinary\n".repeat(199));
        let value = redact_all(&installed, &document, &log, false).unwrap();
        let value = log_tail(&value);
        assert_eq!(value.lines().count(), LOG_LINES);
        assert!(value.starts_with("[redacted]\n"));
        assert!(!value.contains("private-multiline-content"));
        store::atomic(&path, b"PRIVATE_TOKEN=changed\n", 0o600).unwrap();
        assert!(redact(&installed, &document, "anything").is_err());
    }

    #[test]
    fn rendered_log_tail_bounds_text_lines_bytes_and_utf8() {
        let text = (0..1000).map(|n| format!("line {n}\n")).collect::<String>();
        let tail = log_tail(&text);
        assert_eq!(tail.lines().count(), LOG_LINES);
        assert!(tail.starts_with("line 800\n"));
        assert!(tail.ends_with("line 999\n"));
        let huge = "🙂".repeat(LOG_BYTES);
        let tail = log_tail(&huge);
        assert!(tail.len() <= LOG_BYTES);
        assert!(tail.ends_with('🙂'));
        assert_eq!(log_tail(""), "");
        assert_eq!(log_tail("one\ntwo"), "one\ntwo");
    }

    #[test]
    fn a_capture_cut_inside_a_secret_redacts_its_exposed_part_at_either_end() {
        let values = || std::collections::BTreeSet::from(["private-token-value".to_owned()]);
        let redact =
            |text: &str, front: bool, end: bool| redact_values(values(), text, front, end).unwrap();
        assert_eq!(
            redact("token is private-token-val", false, true),
            "token is [redacted]"
        );
        assert_eq!(redact("token is priv", false, true), "token is [redacted]");
        // Below the minimum a trailing match is ordinary text.
        assert_eq!(redact("token is pri", false, true), "token is pri");
        // A true end of stream is not a cut.
        assert_eq!(
            redact("token is private-token-val", false, false),
            "token is private-token-val"
        );
        assert_eq!(
            redact("en-value and private-token", true, true),
            "[redacted] and [redacted]"
        );
        assert_eq!(redact("private-token-value", false, true), "[redacted]");
        assert_eq!(secret_prefix_suffix("abcabd", "xxabcab"), 5);
        assert_eq!(secret_prefix_suffix("secret", "no match"), 0);
        assert_eq!(secret_prefix_suffix("secret", "secret"), 6);
        assert_eq!(secret_prefix_suffix("🙂secret", "end 🙂sec"), "🙂sec".len());
    }

    #[test]
    fn truncated_capture_does_not_expose_a_secret_suffix() {
        assert_eq!(secret_suffix_prefix("credential-secret", "secret\nlog"), 6);
        assert_eq!(secret_suffix_prefix("credential-secret", "ordinary log"), 0);
        assert_eq!(secret_suffix_prefix("secret", "secret"), 6);
        assert_eq!(secret_suffix_prefix("secret", ""), 0);
        assert_eq!(
            secret_suffix_prefix("prefix\n🙂secret", "🙂secret\nend"),
            "🙂secret".len()
        );
        assert_eq!(
            secret_suffix_prefix(&"a".repeat(128 << 10), &"a".repeat(256 << 10)),
            128 << 10
        );
    }
}
