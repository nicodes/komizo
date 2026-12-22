use komizo::deployment::{
    Policy, canonical, cgroups::WorkloadKind, document_digest, read_release, store::*, udp, units,
};
use serde_json::{Value, json};
use std::{collections::BTreeMap, fs, process::Command};

const FIXTURE: &str = include_str!("fixtures/deployment/release.json");
/// Digests recorded before services could declare UDP ports.
const FIXTURE_DIGEST: &str =
    "sha256:8e9004a4d915771325d0cc4ca3f3fc121a92c27d058d95576c476ba1a8857251";
const FIXTURE_CONFIG_DIGEST: &str =
    "sha256:b33c6ac1e1bb34dfe40da5074680e71538fdf8236a4e0a47cee117add622a87f";

fn declared() -> Value {
    let mut value: Value = serde_json::from_str(FIXTURE).unwrap();
    value["workload"]["networks"]["backend"]["internal"] = json!(false);
    value["workload"]["services"]["api"]["udp"] = json!({"live-feed":{"container_port":7000}});
    value
}
fn read(value: &Value) -> anyhow::Result<komizo::deployment::ReleaseDocument> {
    read_release(&serde_json::to_vec(value)?)
}
fn policy_value() -> Value {
    json!({
        "kind":"komizo.policy","version":1,"application":"mailroom","authority":{"kind":"owner"},
        "artifact_prefixes":["ghcr.io/example/mailroom"],"hostnames":["mail.example","api.mail.example"],
        "limits":{"memory_bytes":268435456,"memory_swap_bytes":268435456,"milli_cpus":500,"pids":256},
        "secrets":{"runtime":{"path":"/etc/komizo/runtime.env","services":["api"],"environment_file":true,"generation":"1".repeat(32)}},
        "readiness":[{"url":"https://api.mail.example/readyz","status":200}],
        "previews":{
            "hostname_suffix":"preview.example","max_instances":2,"max_ttl_seconds":3600,
            "limits":{"memory_bytes":268435456,"memory_swap_bytes":268435456,"milli_cpus":500,"pids":256},
            "readiness":[{"url":"https://{instance}.preview.example/","status":200}],
            "secrets":{"runtime":{"path":"/var/lib/komizo/preview-secrets/mailroom/{instance}/runtime.env","services":["api"],"environment_file":true,"generation":"1".repeat(32)}}
        }
    })
}
fn grant(value: &mut Value) {
    value["udp"] = json!({"public_addresses":["203.0.113.10","203.0.113.11"],"ports":[24100]});
    value["previews"]["udp"] = json!({"public_addresses":["203.0.113.10"],"port_range":[24200,24201],"max_ports_per_preview":1});
}
fn policy(value: &Value) -> Policy {
    serde_json::from_value(value.clone()).unwrap()
}
fn refused<T>(result: anyhow::Result<T>, message: &str) {
    let error = format!("{:#}", result.err().expect(message));
    assert!(error.contains(message), "{error}");
}

#[test]
fn every_invalid_declaration_has_its_own_refusal() {
    let document = read(&declared()).unwrap();
    assert_ne!(document.digest, FIXTURE_DIGEST);
    let api = "/workload/services/api";
    for (path, change, message) in [
        (
            format!("{api}/udp"),
            json!({"a":{"container_port":7000},"b":{"container_port":7001}}),
            "only one UDP entry is supported per application",
        ),
        (
            format!("{api}/udp"),
            json!({"feed":{"container_port":1023}}),
            "UDP container port must be between 1024 and 65535",
        ),
        (
            format!("{api}/udp"),
            json!({"Feed":{"container_port":7000}}),
            "UDP entry names must match [a-z][a-z0-9-]{0,30}",
        ),
        (
            format!("{api}/udp"),
            json!({"g".repeat(32):{"container_port":7000}}),
            "UDP entry names must match",
        ),
        (
            "/workload/networks/backend/internal".into(),
            json!(true),
            "UDP service requires a network that is not internal",
        ),
        (
            format!("{api}/networks"),
            json!([]),
            "UDP service requires a network that is not internal",
        ),
        (
            format!("{api}/environment"),
            json!({"KOMIZO_UDP_LIVE_FEED_PUBLIC_PORT":"1"}),
            "environment names starting with KOMIZO_UDP_ are reserved",
        ),
    ] {
        let mut value = declared();
        *value.pointer_mut(&path).unwrap() = change;
        refused(read(&value), message);
    }
    // Internal networks may be added; a second way out may not.
    let mut value = declared();
    value["workload"]["networks"]["storage"] = json!({"internal":true});
    value["workload"]["services"]["api"]["networks"] = json!(["backend", "storage"]);
    read(&value).unwrap();
    value["workload"]["networks"]["storage"] = json!({"internal":false});
    refused(
        read(&value),
        "UDP service must join only one network that is not internal",
    );
    for field in ["host_port", "protocol"] {
        let mut value = declared();
        value["workload"]["services"]["api"]["udp"]["live-feed"][field] = json!(1);
        assert!(read(&value).is_err());
    }
    let mut value = declared();
    let mut job = value["workload"]["services"]["api"].clone();
    job["health"] = Value::Null;
    job["timeout_seconds"] = json!(30);
    value["workload"]["services"]["api"]["udp"] = json!({});
    value["workload"]["jobs"]["migrate"] = job;
    refused(read(&value), "jobs cannot declare UDP ports");
    // Two services share the single-entry limit; a reserved name binds jobs too.
    let mut value = declared();
    let mut second = value["workload"]["services"]["api"].clone();
    second["udp"] = json!({"other":{"container_port":7001}});
    value["workload"]["services"]["second"] = second;
    refused(read(&value), "only one UDP entry is supported");
    let job = &mut value["workload"]["services"]["second"];
    job["udp"] = json!({});
    job["health"] = Value::Null;
    job["timeout_seconds"] = json!(30);
    job["environment"] = json!({"KOMIZO_UDP_X":"1"});
    let job = job.clone();
    value["workload"]["services"]
        .as_object_mut()
        .unwrap()
        .remove("second");
    value["workload"]["jobs"]["migrate"] = job;
    refused(read(&value), "KOMIZO_UDP_ are reserved");
    // Without any UDP entry the same names stay valid, as in older releases.
    value["workload"]["services"]["api"]["udp"] = json!({});
    value["workload"]["services"]["api"]["environment"] = json!({"KOMIZO_UDP_Y":"1"});
    read(&value).unwrap();
}

#[test]
fn admission_requires_the_matching_grant_for_production_and_previews() {
    let release = read(&declared()).unwrap().release;
    let mut value = policy_value();
    refused(
        policy(&value).admit(&release, "production"),
        "release declares a UDP port that host policy does not grant",
    );
    refused(
        policy(&value).admit(&release, "pr-1"),
        "release declares a UDP port that preview policy does not grant",
    );
    grant(&mut value);
    policy(&value).admit(&release, "production").unwrap();
    // The same declaration on the preview's own hostnames.
    let preview = declared()
        .to_string()
        .replace("api.mail.example", "pr-1-api.preview.example")
        .replace("mail.example", "pr-1.preview.example");
    let preview = read_release(preview.as_bytes()).unwrap().release;
    policy(&value).admit(&preview, "pr-1").unwrap();
    let plain = read(&serde_json::from_str(FIXTURE).unwrap())
        .unwrap()
        .release;
    policy(&policy_value()).admit(&plain, "production").unwrap();
}

#[test]
fn a_backup_before_replacement_needs_the_installed_release_to_stay_admitted() {
    let release = read(&declared()).unwrap().release;
    let mut value = policy_value();
    grant(&mut value);
    value["backup"] = json!({"program":"/usr/local/libexec/backup","sha256":format!("sha256:{}", "a".repeat(64)),"timeout_seconds":60,"max_export_bytes":1024,"services":["api"]});
    let installed: Installed = serde_json::from_value(json!({
        "kind":"komizo.installed","version":1,"application":"mailroom","instance":"production",
        "release_digest":FIXTURE_DIGEST,"operation_id":"b".repeat(32),"desired_running":false,
        "removed":false,"expires_at":null,"secret_snapshots":{},
        "resources":{"containers":{},"networks":{},"volumes":{},"udp":binding("api")}
    }))
    .unwrap();
    udp::authorize_backup(&policy(&value), &release, &installed).unwrap();
    let remedy = "restore the previous grant until this start completes";
    let mut moved = value.clone();
    moved["udp"]["ports"] = json!([24101]);
    let mut removed = value;
    removed.as_object_mut().unwrap().remove("udp");
    for (policy_value, cause) in [
        (moved, "no longer granted"),
        (removed, "host policy does not grant"),
    ] {
        for message in [remedy, cause] {
            refused(
                udp::authorize_backup(&policy(&policy_value), &release, &installed),
                message,
            );
        }
    }
}

#[test]
fn invalid_grants_load_but_refuse_every_admission_and_review() {
    let plain = read(&serde_json::from_str(FIXTURE).unwrap())
        .unwrap()
        .release;
    // A host whose routed interface address is private may grant that address.
    let mut private = policy_value();
    grant(&mut private);
    private["udp"]["public_addresses"] = json!(["10.0.0.5"]);
    policy(&private).admit(&plain, "production").unwrap();
    let addresses = "UDP grants require one to four distinct canonical public addresses";
    let ports = "UDP grant requires one to sixteen distinct ports";
    let range = "preview UDP port range must be";
    for (path, change, message) in [
        ("/udp/public_addresses", json!([]), addresses),
        (
            "/udp/public_addresses",
            json!(["203.0.113.10", "203.0.113.10"]),
            addresses,
        ),
        ("/udp/public_addresses", json!(["0.0.0.0"]), addresses),
        ("/udp/public_addresses", json!(["127.0.0.1"]), addresses),
        ("/udp/public_addresses", json!(["224.0.0.1"]), addresses),
        (
            "/udp/public_addresses",
            json!(["255.255.255.255"]),
            addresses,
        ),
        ("/udp/public_addresses", json!(["203.0.113.010"]), addresses),
        ("/udp/public_addresses", json!(["mail.example"]), addresses),
        (
            "/udp/public_addresses",
            json!(["203.0.113.10", "2001:db8::10"]),
            "UDP grants support only IPv4 public addresses",
        ),
        (
            "/previews/udp/public_addresses",
            json!(["2001:db8::10"]),
            "UDP grants support only IPv4 public addresses",
        ),
        ("/udp/ports", json!([]), ports),
        ("/udp/ports", json!([24100, 24100]), ports),
        ("/udp/ports", json!([443]), ports),
        ("/previews/udp/port_range", json!([24201, 24200]), range),
        ("/previews/udp/port_range", json!([1000, 2000]), range),
        ("/previews/udp/port_range", json!([24200, 28296]), range),
        (
            "/previews/udp/max_ports_per_preview",
            json!(0),
            "preview UDP grant requires one to sixteen ports per preview",
        ),
        (
            "/udp/ports",
            json!([24201]),
            "production UDP port lies inside this policy's preview range",
        ),
    ] {
        let mut value = policy_value();
        grant(&mut value);
        policy(&value).admit(&plain, "production").unwrap();
        *value.pointer_mut(path).unwrap() = change;
        let policy = policy(&value);
        // Loading it is what stop, removal and status depend on.
        policy.validate().unwrap();
        // Even a release without UDP ports waits until the grant is right.
        refused(policy.admit(&plain, "production"), message);
        refused(udp::validate_policy_set(&[policy]), message);
    }
    let mut value = policy_value();
    grant(&mut value);
    value["udp"]["port"] = json!(24100);
    assert!(serde_json::from_value::<Policy>(value).is_err());
}

#[test]
fn policy_check_reviews_one_host_set_offline() {
    let directory = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
    let write = |file: &str, application: &str, port: u16, range: [u16; 2]| {
        let mut value = policy_value();
        value["application"] = json!(application);
        value["previews"]["secrets"] = json!({});
        grant(&mut value);
        value["udp"]["ports"] = json!([port]);
        value["previews"]["udp"]["port_range"] = json!(range);
        let path = directory.path().join(file);
        fs::write(&path, serde_json::to_vec(&value).unwrap()).unwrap();
        (path, document_digest(&canonical(&value).unwrap()))
    };
    let check = |paths: &[&std::path::Path]| {
        Command::new(env!("CARGO_BIN_EXE_komizo-box"))
            .args(["policy", "check"])
            .args(paths)
            .output()
            .unwrap()
    };
    let (first, first_digest) = write("a.json", "mailroom", 24100, [24200, 24201]);
    // Overlapping preview ranges are one shared pool.
    let (second, second_digest) = write("b.json", "archive", 24101, [24200, 24209]);
    let output = check(&[&first, &second]);
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    assert_eq!(text.lines().count(), 1);
    assert_eq!(
        serde_json::from_str::<Value>(&text).unwrap(),
        json!({"kind":"komizo.policy-set-validation","version":1,"ok":true,"policies":[
            {"application":"mailroom","policy_digest":first_digest},
            {"application":"archive","policy_digest":second_digest}
        ]})
    );
    let fails = |paths: &[&std::path::Path], message: &str| {
        let output = check(paths);
        assert!(!output.status.success() && output.stdout.is_empty());
        let error = String::from_utf8_lossy(&output.stderr).into_owned();
        assert!(error.contains(message), "{error}");
    };
    fails(&[&first, &first], "policy set repeats application mailroom");
    let (same, _) = write("c.json", "archive", 24100, [24300, 24301]);
    fails(
        &[&first, &same],
        "production UDP port 24100 is granted to both mailroom and archive",
    );
    let (inside, _) = write("d.json", "archive", 24101, [24090, 24100]);
    fails(
        &[&first, &inside],
        "production UDP port 24100 of mailroom lies inside the preview range of archive",
    );
    let (wrong, _) = write("e.json", "archive", 443, [24300, 24301]);
    fails(&[&first, &wrong], "UDP grant requires one to sixteen");
    fails(
        &[std::path::Path::new("--host"), &first],
        "policy check takes only policy files",
    );
    assert!(komizo::deployment::daemon::USAGE.contains("policy check POLICY..."));
}

fn config(
    document: &komizo::deployment::ReleaseDocument,
    udp: &udp::Bindings,
) -> units::ServiceConfig {
    let networks = BTreeMap::from([(
        "backend".into(),
        ObjectRecord {
            name: "kmz-owned-backend".into(),
            id: "1".repeat(64),
        },
    )]);
    let environment_files = BTreeMap::from([(
        "runtime".into(),
        "/var/lib/komizo/secrets/runtime.env".into(),
    )]);
    let bindings = units::Bindings {
        application: "mailroom",
        instance: "production",
        release_digest: &document.digest,
        ownership: &"e".repeat(32),
        networks: &networks,
        volumes: &BTreeMap::new(),
        environment_files: &environment_files,
        secrets: &BTreeMap::new(),
        ingress: None,
        udp,
    };
    // A job never receives the mapping, whatever its instance recorded.
    let job = units::options(
        WorkloadKind::Job,
        "api",
        &document.release.workload.services["api"],
        &bindings,
    )
    .unwrap();
    assert!(
        !job.iter()
            .any(|v| v == "--publish" || v.contains("KOMIZO_UDP_"))
    );
    units::service_config(document, "api", &bindings, true).unwrap()
}
fn binding(service: &str) -> udp::Bindings {
    BTreeMap::from([(
        "live-feed".into(),
        UdpBinding {
            service: service.into(),
            container_port: 7000,
            host_port: 24100,
            public_addresses: vec!["203.0.113.10".into(), "203.0.113.11".into()],
        },
    )])
}

#[test]
fn only_the_declaring_service_publishes_and_learns_its_exact_mapping() {
    let document = read(&declared()).unwrap();
    let mapped = config(&document, &binding("api")).options;
    let start = mapped.iter().position(|v| v == "--publish").unwrap();
    // Komizo's values follow the release's own literal environment.
    assert_eq!(mapped[start - 2], "--env");
    assert!(mapped[start - 1].starts_with("APP_REVISION="));
    assert_eq!(
        mapped[start..start + 10],
        [
            "--publish",
            "203.0.113.10:24100:7000/udp",
            "--publish",
            "203.0.113.11:24100:7000/udp",
            "--env",
            "KOMIZO_UDP_LIVE_FEED_CONTAINER_PORT=7000",
            "--env",
            "KOMIZO_UDP_LIVE_FEED_PUBLIC_PORT=24100",
            "--env",
            "KOMIZO_UDP_LIVE_FEED_PUBLIC_ADDRESSES=203.0.113.10,203.0.113.11",
        ]
    );
    assert_eq!(mapped.iter().filter(|v| *v == "--publish").count(), 2);
    assert_eq!(mapped[start + 10], "--env-file");
    // The rest of the vector is what the same service had without the entry.
    let mut plain = document.clone();
    plain
        .release
        .workload
        .services
        .get_mut("api")
        .unwrap()
        .udp
        .clear();
    let mut rest = mapped;
    rest.drain(start..start + 10);
    assert_eq!(rest, config(&plain, &binding("other")).options);
}

#[test]
fn applications_without_udp_keep_every_recorded_byte() {
    let document = read(&serde_json::from_str(FIXTURE).unwrap()).unwrap();
    assert_eq!(document.digest, FIXTURE_DIGEST);
    let typed = serde_json::to_string(&document.release).unwrap();
    assert!(!typed.contains("udp"));
    // Installed hosts compare stored service configurations byte for byte.
    let config = config(&document, &BTreeMap::new());
    assert_eq!(
        document_digest(&config.bytes().unwrap()),
        FIXTURE_CONFIG_DIGEST
    );
    let policy = policy(&policy_value());
    assert!(!serde_json::to_string(&policy).unwrap().contains("udp"));
    let old = format!(
        r#"{{"kind":"komizo.installed","version":1,"application":"mailroom","instance":"production","release_digest":"{FIXTURE_DIGEST}","operation_id":"{}","desired_running":true,"removed":false,"expires_at":null,"resources":{{"containers":{{}},"networks":{{"backend":{{"name":"kmz-owned","id":"1"}}}},"volumes":{{}}}},"secret_snapshots":{{}}}}"#,
        "b".repeat(32)
    );
    let record: Installed = serde_json::from_str(&old).unwrap();
    record.validate().unwrap();
    assert_eq!(serde_json::to_string(&record).unwrap(), old);
}
