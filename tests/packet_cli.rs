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
    for tool in ["gh", "komizo-box"] {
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
