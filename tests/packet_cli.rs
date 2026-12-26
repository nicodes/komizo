#![cfg(unix)]

use komizo::deployment::{VERSION, canonical, document_digest};
use serde_json::{Value, json};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Output};

const MANIFEST: &str = r#"
version = 1
application = "application.toml"
[files]
"static/web.tar.gz" = "site"
[repositories]
web = "ghcr.io/example/fixture"
[static_limits."static/web.tar.gz"]
max_bytes = 4096
max_file_bytes = 4096
max_files = 4
"#;

const APPLICATION: &str = r#"
kind = "komizo.application"
version = 1
application = "fixture"
[workload.assets.web]
artifact = "web"
serving = {}
[[workload.routes]]
host = "fixture.example"
path = "/"
target = { kind = "asset", name = "web" }
"#;

const VALIDATION: &str = "metadata/validation.json";

fn checkout(manifest: &str) -> tempfile::TempDir {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    fs::create_dir(root.join("site")).unwrap();
    fs::write(root.join("site/index.html"), "fixture payload\n").unwrap();
    fs::write(root.join("packet.toml"), manifest).unwrap();
    fs::write(root.join("application.toml"), APPLICATION).unwrap();
    git(root, &["init", "-q"]);
    git(
        root,
        &[
            "remote",
            "add",
            "origin",
            "https://github.com/example/fixture.git",
        ],
    );
    git(root, &["add", "packet.toml", "application.toml"]);
    git(
        root,
        &[
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=fixture@example.invalid",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-qm",
            "Add packet fixture",
        ],
    );
    for tool in ["gh", "komizo-box", "ssh"] {
        let path = root.join(tool);
        fs::write(
            &path,
            "#!/bin/sh\nprintf invoked > external-tool-called\nexit 1\n",
        )
        .unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }
    directory
}

fn success(output: Output) -> String {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

fn git(root: &Path, args: &[&str]) -> String {
    success(
        Command::new("git")
            .current_dir(root)
            .args(args)
            .output()
            .unwrap(),
    )
}

fn komizo(root: &Path, args: &[&str]) -> Output {
    let host_path = std::env::var_os("PATH").unwrap();
    let path = std::env::join_paths(
        std::iter::once(root.to_path_buf()).chain(std::env::split_paths(&host_path)),
    )
    .unwrap();
    Command::new(env!("CARGO_BIN_EXE_komizo"))
        .current_dir(root)
        .env("PATH", path)
        .env("GITHUB_ACTIONS", "true")
        .env("GITHUB_REPOSITORY", "example/fixture")
        .env("GITHUB_REPOSITORY_ID", "123")
        .args(args)
        .output()
        .unwrap()
}

fn fails(output: Output, message: &str) {
    assert!(!output.status.success());
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(error.contains(message), "{error}");
}

#[test]
fn packets_build_offline_and_local_release_commands_match_the_host() {
    let directory = checkout(MANIFEST);
    let root = directory.path();
    for output in ["first", "second"] {
        success(komizo(root, &["packet", "build", "packet.toml", output]));
    }
    for member in [
        "release.json",
        "inventory.json",
        VALIDATION,
        "static/web.tar.gz",
    ] {
        assert_eq!(
            fs::read(root.join("first").join(member)).unwrap(),
            fs::read(root.join("second").join(member)).unwrap()
        );
    }
    let release = fs::read(root.join("first/release.json")).unwrap();
    let digest = document_digest(&release);
    let validated = komizo::deployment::read_release(&release).unwrap();
    assert_eq!(validated.canonical, release);
    assert_eq!(validated.digest, digest);
    // The descriptor carries the declared workload verbatim, with no field the
    // application did not write.
    let built: Value = serde_json::from_slice(&release).unwrap();
    assert_eq!(
        serde_json::to_string(&built["workload"]).unwrap(),
        r#"{"assets":{"web":{"artifact":"web","serving":{}}},"routes":[{"host":"fixture.example","path":"/","target":{"kind":"asset","name":"web"}}]}"#
    );
    let receipt: Value =
        serde_json::from_slice(&fs::read(root.join("first").join(VALIDATION)).unwrap()).unwrap();
    assert_eq!(
        receipt,
        json!({"version": 1, "release_digest": digest,
                               "komizo": {"repository": "nicodes/komizo", "version": VERSION}})
    );
    let revision = git(root, &["rev-parse", "HEAD"]);
    assert_eq!(
        success(komizo(
            root,
            &["packet", "verify", "first", revision.trim()]
        ))
        .trim(),
        digest
    );
    assert!(!root.join("external-tool-called").exists());
    fs::write(root.join("upstreams.json"), "{}").unwrap();
    let assets = root.canonicalize().unwrap().join("site");
    let requests = [
        vec!["application", "validate", "application.toml"],
        vec!["release", "validate", "first/release.json"],
        vec![
            "release",
            "render",
            "first/release.json",
            "--assets-root",
            assets.to_str().unwrap(),
            "--upstreams",
            "upstreams.json",
            "--http",
        ],
    ];
    for request in requests {
        let host = success(
            Command::new(env!("CARGO_BIN_EXE_komizo-box"))
                .current_dir(root)
                .args(&request)
                .output()
                .unwrap(),
        );
        assert_eq!(success(komizo(root, &request)), host);
    }
    let help = success(komizo(root, &["--help"]));
    for command in ["application validate", "release validate", "release render"] {
        assert!(help.contains(command));
    }
}

#[test]
fn obsolete_renderer_pins_and_receipts_are_rejected() {
    let obsolete = checkout(&format!("{MANIFEST}\n[renderer]\ntag = 'v0.6.12'\n"));
    fails(
        komizo(obsolete.path(), &["packet", "build", "packet.toml", "out"]),
        "Remove the [renderer] pin",
    );
    assert!(!obsolete.path().join("out").exists());

    let directory = checkout(MANIFEST);
    let root = directory.path();
    success(komizo(root, &["packet", "build", "packet.toml", "out"]));
    let packet = root.join("out");
    let inventory = packet.join("inventory.json");
    let mut value: Value = serde_json::from_slice(&fs::read(&inventory).unwrap()).unwrap();
    let legacy = "metadata/renderer.json";
    let files = value["files"].as_object_mut().unwrap();
    let record = files.remove(VALIDATION).unwrap();
    files.insert(legacy.into(), record);
    fs::rename(packet.join(VALIDATION), packet.join(legacy)).unwrap();
    fs::write(inventory, canonical(&value).unwrap()).unwrap();
    let revision = git(root, &["rev-parse", "HEAD"]);
    fails(
        komizo(root, &["packet", "verify", "out", revision.trim()]),
        "Legacy renderer receipts",
    );
}

#[test]
fn a_resealed_packet_still_needs_a_valid_native_release() {
    let directory = checkout(MANIFEST);
    let root = directory.path();
    success(komizo(root, &["packet", "build", "packet.toml", "out"]));
    let packet = root.join("out");
    let inventory = packet.join("inventory.json");
    let mut files: Value = serde_json::from_slice(&fs::read(&inventory).unwrap()).unwrap();
    let mut release: Value =
        serde_json::from_slice(&fs::read(packet.join("release.json")).unwrap()).unwrap();
    release["workload"] = json!({});
    let bad_release = canonical(&release).unwrap();
    let new_digest = document_digest(&bad_release);
    let mut receipt: Value =
        serde_json::from_slice(&fs::read(packet.join(VALIDATION)).unwrap()).unwrap();
    receipt["release_digest"] = json!(new_digest);
    for (name, body) in [
        ("release.json", bad_release),
        (VALIDATION, canonical(&receipt).unwrap()),
    ] {
        files["files"][name]["size"] = json!(body.len());
        files["files"][name]["sha256"] = json!(&document_digest(&body)[7..]);
        fs::write(packet.join(name), body).unwrap();
    }
    fs::write(inventory, canonical(&files).unwrap()).unwrap();
    let revision = git(root, &["rev-parse", "HEAD"]);
    fails(
        komizo(root, &["packet", "verify", "out", revision.trim()]),
        "workload requires services or static assets",
    );
}

fn packet_report(output: Output, ok: bool) -> Value {
    assert_eq!(output.status.success(), ok);
    assert!(output.stderr.is_empty());
    let value: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["kind"], "komizo.packet");
    assert_eq!(value["version"], 1);
    assert_eq!(value["ok"], ok);
    value
}

#[test]
fn packet_preflight_reports_inputs_without_building_or_using_github() {
    let checkout = checkout(MANIFEST);
    let root = checkout.path();
    let index = fs::read(root.join(".git/index")).unwrap();
    let args = ["packet", "plan", "packet.toml", "packets/out"];
    let mut command = Command::new(env!("CARGO_BIN_EXE_komizo"));
    let path = std::env::join_paths(
        std::iter::once(root.to_owned())
            .chain(std::env::split_paths(&std::env::var_os("PATH").unwrap())),
    )
    .unwrap();
    let result = packet_report(
        command
            .current_dir(root)
            .env("PATH", path)
            .env_remove("GITHUB_ACTIONS")
            .args(args)
            .output()
            .unwrap(),
        true,
    );
    assert_eq!(
        result["result"]["source"]["repository_id_state"],
        "unresolved"
    );
    assert!(result["result"]["source"]["repository_id"].is_null());
    assert_eq!(result["result"]["state"], "inputs_present");
    assert_eq!(result["result"]["intent"]["kind"], "unscoped");
    assert_eq!(
        result["result"]["prerequisites"],
        json!({
            "repository_id_lookup": {"command": "gh", "network": "github_api"},
            "deferred_validation": ["payload_contents", "release_descriptor", "submodule_worktrees"]
        })
    );
    assert_eq!(
        result["result"]["members"][0]["state"],
        "present_unverified"
    );
    assert_eq!(
        result["result"]["next_argv"],
        json!([
            "komizo",
            "packet",
            "build",
            "packet.toml",
            "packets/out",
            "--format",
            "json"
        ])
    );
    assert_eq!(fs::read(root.join(".git/index")).unwrap(), index);
    assert!(!root.join("packets").exists());
    assert!(!root.join("external-tool-called").exists());

    fs::remove_dir_all(root.join("site")).unwrap();
    let result = packet_report(komizo(root, &args), true);
    assert_eq!(result["result"]["state"], "missing_inputs");
    assert_eq!(result["result"]["missing_inputs"], json!(["site"]));
    assert!(result["result"]["prerequisites"]["repository_id_lookup"].is_null());
    assert!(result["result"]["next_argv"].is_null());
    assert_eq!(fs::read(root.join(".git/index")).unwrap(), index);
    assert!(!root.join("packets").exists());
    assert!(!root.join("external-tool-called").exists());
}

#[test]
fn packet_manifest_diagnostics_are_safe_and_shared() {
    for (manifest, path, reason, next_step, position) in [
        (
            MANIFEST.to_owned(),
            "sample-absent.toml",
            "manifest_missing",
            "Select the path",
            None,
        ),
        (
            "# sample-input-marker\nversion = @\n".to_owned(),
            "packet.toml",
            "invalid_toml",
            "Fix the TOML syntax",
            Some((2, 11)),
        ),
        (
            format!("{MANIFEST}\n[renderer]\ntag = 'sample-input-marker'\n"),
            "packet.toml",
            "retired_renderer",
            "Remove the renderer setting",
            None,
        ),
        (
            format!("{MANIFEST}\nsample-input-marker = true\n"),
            "packet.toml",
            "manifest_invalid",
            "Check that the manifest",
            None,
        ),
    ] {
        let checkout = checkout(&manifest);
        let root = checkout.path();
        let index = fs::read(root.join(".git/index")).unwrap();
        let plan = packet_report(
            komizo(root, &["packet", "plan", path, "packets/out"]),
            false,
        );
        let build = packet_report(
            komizo(
                root,
                &["packet", "build", path, "packets/out", "--format", "json"],
            ),
            false,
        );
        let error = &plan["error"];
        assert_eq!(error, &build["error"]);
        assert_eq!(error["code"], "invalid_manifest");
        assert_eq!(error["reason"], reason);
        assert!(error["next_step"].as_str().unwrap().starts_with(next_step));
        if let Some((line, column)) = position {
            assert_eq!(error["line"], line);
            assert_eq!(error["column"], column);
        } else {
            assert!(error.get("line").is_none());
            assert!(error.get("column").is_none());
        }
        for private_value in [
            path,
            "packets/out",
            "sample-input-marker",
            "example/fixture",
        ] {
            assert!(!plan.to_string().contains(private_value), "{plan}");
        }
        assert_eq!(fs::read(root.join(".git/index")).unwrap(), index);
        assert!(!root.join("packets").exists());
        assert!(!root.join("external-tool-called").exists());
    }
}

#[test]
fn packet_preflight_reports_deferred_serving_policy_validation() {
    let checkout = checkout(&format!("{MANIFEST}\n[serving]\nweb = \"serving.json\"\n"));
    let result = packet_report(
        komizo(
            checkout.path(),
            &["packet", "plan", "packet.toml", "packets/out"],
        ),
        true,
    );
    assert_eq!(result["result"]["missing_inputs"], json!(["serving.json"]));
    assert_eq!(
        result["result"]["prerequisites"]["deferred_validation"],
        json!([
            "payload_contents",
            "release_descriptor",
            "submodule_worktrees",
            "serving_policy"
        ])
    );
}

#[test]
fn packet_preflight_ignores_stat_only_changes_without_running_a_git_filter() {
    let checkout = checkout(MANIFEST);
    let root = checkout.path();
    fs::write(root.join(".gitattributes"), "packet.toml filter=sentinel\n").unwrap();
    git(root, &["add", ".gitattributes"]);
    git(
        root,
        &[
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=fixture@example.invalid",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-qm",
            "Record fixture attributes",
        ],
    );
    git(
        root,
        &[
            "config",
            "filter.sentinel.clean",
            "touch filter-called; cat",
        ],
    );
    // The bytes still match HEAD after replacement. The generated input directory is untracked.
    fs::remove_file(root.join("packet.toml")).unwrap();
    fs::write(root.join("packet.toml"), MANIFEST).unwrap();
    fs::File::open(root.join("packet.toml"))
        .unwrap()
        .set_modified(std::time::UNIX_EPOCH)
        .unwrap();
    let marker = root.join("filter-called");
    let index = fs::read(root.join(".git/index")).unwrap();
    // Prove that ordinary Git status would run the sentinel for this fixture.
    git(
        root,
        &[
            "--no-optional-locks",
            "status",
            "--porcelain",
            "--untracked-files=no",
        ],
    );
    fs::remove_file(&marker).unwrap();

    let args = ["packet", "plan", "packet.toml", "out"];
    assert!(!marker.exists());
    let result = packet_report(komizo(root, &args), true);
    assert_eq!(result["result"]["state"], "inputs_present");
    assert_eq!(fs::read(root.join(".git/index")).unwrap(), index);
    assert!(!marker.exists());

    fs::write(
        root.join("application.toml"),
        format!("{APPLICATION}\n# changed\n"),
    )
    .unwrap();
    assert!(!marker.exists());
    let result = packet_report(komizo(root, &args), false);
    assert_eq!(result["error"]["code"], "invalid_checkout");
    assert!(!marker.exists());
    // Fixture staging may refresh unrelated entries, so keep its clean filter inert.
    git(
        root,
        &["-c", "filter.sentinel.clean=", "add", "application.toml"],
    );
    assert!(!marker.exists());
    let result = packet_report(komizo(root, &args), false);
    assert_eq!(result["error"]["code"], "invalid_checkout");
    assert!(!marker.exists());
}

#[test]
fn packet_preflight_refuses_unsafe_paths_and_reports_the_preview_instance() {
    let checkout = checkout(MANIFEST);
    let root = checkout.path();
    let result = packet_report(
        komizo(root, &["packet", "plan", "packet.toml", "../out"]),
        false,
    );
    assert_eq!(result["error"]["code"], "invalid_output");
    std::os::unix::fs::symlink("/outside", root.join("alias")).unwrap();
    let result = packet_report(
        komizo(root, &["packet", "plan", "packet.toml", "alias/out"]),
        false,
    );
    assert_eq!(result["error"]["code"], "invalid_output");

    fs::write(
        root.join("application.toml"),
        APPLICATION.replace("fixture.example", "{instance}.preview.example"),
    )
    .unwrap();
    git(root, &["add", "application.toml"]);
    git(
        root,
        &[
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=fixture@example.invalid",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-qm",
            "Record preview declaration",
        ],
    );
    let result = packet_report(
        komizo(
            root,
            &[
                "packet",
                "plan",
                "packet.toml",
                "out",
                "--preview-instance",
                "pr-42",
            ],
        ),
        true,
    );
    assert_eq!(
        result["result"]["intent"],
        json!({"kind": "preview", "preview_instance": "pr-42"})
    );
    assert!(
        result["result"]["next_argv"]
            .as_array()
            .unwrap()
            .contains(&json!("pr-42"))
    );
    assert!(!root.join("out").exists());
}

#[test]
fn packet_json_build_and_verify_report_exact_digests_and_safe_errors() {
    let checkout = checkout(MANIFEST);
    let root = checkout.path();
    let build = packet_report(
        komizo(
            root,
            &["packet", "build", "packet.toml", "out", "--format", "json"],
        ),
        true,
    );
    let revision = git(root, &["rev-parse", "HEAD"]);
    let args = [
        "packet",
        "verify",
        "out",
        revision.trim(),
        "--format",
        "json",
    ];
    let verify = packet_report(komizo(root, &args), true);
    for (field, file) in [
        ("release_digest", "release.json"),
        ("inventory_digest", "inventory.json"),
    ] {
        let digest = document_digest(&fs::read(root.join("out").join(file)).unwrap());
        assert_eq!(build["result"][field], digest);
        assert_eq!(verify["result"][field], digest);
    }
    assert_eq!(verify["result"]["source_revision"], revision.trim());
    fs::write(
        root.join("out/inventory.json"),
        "private diagnostic fixture",
    )
    .unwrap();
    let result = packet_report(komizo(root, &args), false);
    assert_eq!(result["error"]["code"], "verification_failed");
    assert!(!result.to_string().contains("private diagnostic fixture"));
    let result = packet_report(
        komizo(
            root,
            &["packet", "build", "packet.toml", "out", "--format", "json"],
        ),
        false,
    );
    assert_eq!(result["error"]["code"], "invalid_output");
    let result: Value = serde_json::from_str(&success(komizo(root, &["capabilities"]))).unwrap();
    assert_eq!(result["packet"]["plan"]["local_only"], true);
}

#[test]
fn application_validation_reads_the_udp_declaration() {
    let checkout = checkout(MANIFEST);
    let root = checkout.path();
    let declare = |port: u16| {
        fs::write(
            root.join("application.toml"),
            format!(
                "{APPLICATION}{}",
                format_args!(
                    r#"[workload.networks.public]
[workload.services.api]
artifact = "api"
user = "10001:10001"
networks = ["public"]
limits = {{ memory_bytes = 134217728, memory_swap_bytes = 134217728, milli_cpus = 250, pids = 128 }}
[workload.services.api.udp.realtime]
container_port = {port}
"#
                )
            ),
        )
        .unwrap();
        komizo(root, &["application", "validate", "application.toml"])
    };
    success(declare(7000));
    fails(
        declare(80),
        "UDP container port must be between 1024 and 65535",
    );
}
