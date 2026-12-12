//! Freeze a native Komizo release and its selected payloads before publication.
mod oci;
mod process_output;
mod regular_file;
mod serving;
mod static_files;

use komizo::deployment::{
    Artifact, VERSION, canonical as canonical_bytes, document_digest, read_release,
};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};
use std::process::Command;

fn parse_toml(path: &str, input: &str) -> Result<toml::Value> {
    toml::from_str(input).map_err(|err| format!("{path}: {err}").into())
}

fn checkout_path(root: &Path, name: &str) -> Result<PathBuf> {
    let path = Path::new(name);
    if name.is_empty()
        || name.contains(['\\', ':'])
        || name.chars().any(char::is_control)
        || !path
            .components()
            .all(|part| matches!(part, Component::Normal(_)))
        || path.components().any(
            |part| matches!(part, Component::Normal(name) if name.eq_ignore_ascii_case(".git")),
        )
    {
        return Err("Source and target paths must stay inside the checkout".into());
    }
    for parent in path
        .ancestors()
        .skip(1)
        .filter(|path| !path.as_os_str().is_empty())
    {
        match root.join(parent).symlink_metadata() {
            Ok(metadata) if metadata.is_dir() => {}
            Ok(_) => return Err("Checkout path parents must be regular directories".into()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(root.join(path))
}

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const DOCUMENT_BYTES: u64 = 4 << 20;
const STATIC_BYTES: u64 = 8 << 30;
const IMAGE_BYTES: u64 = 2 << 30;
const MEMBERS: usize = 96;
const VALIDATION_RECEIPT: &str = "metadata/validation.json";
const LEGACY_RENDERER_RECEIPT: &str = "metadata/renderer.json";
const KOMIZO_REPOSITORY: &str = "nicodes/komizo";
const RELEASE: &str = "release.json";
const INVENTORY: &str = "inventory.json";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    version: u32,
    application: String,
    files: BTreeMap<String, String>,
    repositories: BTreeMap<String, String>,
    #[serde(default)]
    static_limits: BTreeMap<String, static_files::Limits>,
    #[serde(default)]
    serving: BTreeMap<String, String>,
    stateful_contract: Option<String>,
    stateful_contract_source: Option<String>,
}

fn read_manifest(path: &str, bytes: &[u8]) -> Result<Manifest> {
    let document = parse_toml(path, std::str::from_utf8(bytes)?)?;
    if document.get("renderer").is_some() {
        return Err("Remove the [renderer] pin from the packet manifest. Komizo validates releases with its integrated renderer.".into());
    }
    Ok(document.try_into()?)
}

#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    sha256: String,
    size: u64,
    #[serde(rename = "type")]
    kind: Kind,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
enum Kind {
    Release,
    Image,
    Static,
    Metadata,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Inventory {
    files: BTreeMap<String, Entry>,
    version: u32,
}

pub(super) fn run(args: &[OsString]) -> Result<()> {
    match args {
        [command, manifest, destination, preview @ ..] if command == "build" => {
            let root = env::current_dir()?.canonicalize()?;
            let manifest = manifest.to_str().ok_or("Expected a UTF-8 manifest path")?;
            let destination = destination.to_str().ok_or("Expected a UTF-8 destination")?;
            let instance = match preview {
                [] => None,
                [flag, value] if flag == "--preview-instance" => {
                    let value = value.to_str().ok_or("Expected a UTF-8 preview instance")?;
                    if !Regex::new(r"^pr-[1-9][0-9]{0,9}$")?.is_match(value) {
                        return Err("Expected a preview instance like pr-123".into());
                    }
                    Some(value)
                }
                _ => return Err("Expected --preview-instance pr-N after the packet output".into()),
            };
            build(&root, manifest, destination, instance)?;
        }
        [command, directory, source] if command == "verify" => {
            let source = source.to_str().ok_or("Expected an exact source SHA")?;
            println!("{}", verify(Path::new(directory), source)?);
        }
        _ => {
            return Err(
                "Usage: komizo packet build MANIFEST OUTPUT [--preview-instance pr-N] | verify DIRECTORY SOURCE".into(),
            );
        }
    }
    Ok(())
}

fn build(
    root: &Path,
    manifest_path: &str,
    destination: &str,
    instance: Option<&str>,
) -> Result<()> {
    let revision = git(root, &["rev-parse", "HEAD"])?;
    let manifest_bytes = tracked_bytes(root, &revision, manifest_path, DOCUMENT_BYTES)?;
    let manifest = read_manifest(manifest_path, &manifest_bytes)?;
    if manifest.version != 1 || manifest.files.len() > MEMBERS - 2 {
        return Err("Expected a version 1 manifest with a bounded file list".into());
    }
    let source = source(root, &revision)?;
    let destination = checkout_path(root, destination)?;
    let parent = destination.parent().ok_or("Packet output needs a parent")?;
    if destination.symlink_metadata().is_ok() {
        return Err("Packet output already exists".into());
    }
    fs::create_dir_all(parent)?;
    let directory = tempfile::tempdir_in(parent)?;
    let path = directory.path();
    let mut files = BTreeMap::new();
    for (name, input) in &manifest.files {
        if matches!(
            name.as_str(),
            RELEASE | VALIDATION_RECEIPT | LEGACY_RENDERER_RECEIPT
        ) {
            return Err("Packet files cannot override generated records".into());
        }
        let kind = member_kind(name)?;
        let source = checkout_path(root, input)?;
        let target = path.join(name);
        fs::create_dir_all(target.parent().ok_or("Missing member parent")?)?;
        if kind == Kind::Static {
            let limits = manifest
                .static_limits
                .get(name)
                .ok_or("Missing static asset limits")?;
            static_files::package(&source, &target, limits)?;
        } else {
            copy(&source, &target, kind.limit())?;
        }
        files.insert(name.clone(), record(&target, kind)?);
    }
    let descriptor = descriptor(root, path, &manifest, &source, &files, instance)?;
    let release = read_release(&canonical_bytes(&descriptor)?)?;
    let release_path = path.join(RELEASE);
    // Keep the exact descriptor accepted by the host and the publication adapter.
    fs::write(&release_path, &release.canonical)?;
    fs::create_dir_all(path.join("metadata"))?;
    fs::write(
        path.join(VALIDATION_RECEIPT),
        canonical_bytes(&json!({
            "version": 1,
            "release_digest": release.digest,
            "komizo": {"repository": KOMIZO_REPOSITORY, "version": VERSION},
        }))?,
    )?;
    files.insert(RELEASE.to_owned(), record(&release_path, Kind::Release)?);
    files.insert(
        VALIDATION_RECEIPT.to_owned(),
        record(&path.join(VALIDATION_RECEIPT), Kind::Metadata)?,
    );
    fs::write(
        path.join(INVENTORY),
        serde_json::to_vec(&Inventory { files, version: 1 })?,
    )?;
    verify(path, &revision)?;
    require_clean_checkout(root, &revision)?;
    fs::rename(path, &destination)?;
    println!("{}", destination.display());
    Ok(())
}

fn verify(path: &Path, source: &str) -> Result<String> {
    if !hex(source, 40) || !path.symlink_metadata()?.is_dir() {
        return Err(
            "Packet verification requires an ordinary directory and exact source SHA".into(),
        );
    }
    let inventory_raw = read(&path.join(INVENTORY), DOCUMENT_BYTES)?;
    let inventory: Inventory = serde_json::from_slice(&inventory_raw)?;
    if inventory.files.contains_key(LEGACY_RENDERER_RECEIPT) {
        return Err("Legacy renderer receipts require the packet's original Komizo tools".into());
    }
    if inventory.version != 1
        || !(2..=MEMBERS).contains(&inventory.files.len())
        || ![RELEASE, VALIDATION_RECEIPT]
            .iter()
            .all(|name| inventory.files.contains_key(*name))
        || serde_json::to_vec(&inventory)? != inventory_raw
    {
        return Err("Packet inventory is missing records or has noncanonical data".into());
    }
    let mut actual = BTreeSet::new();
    list(path, "", &mut actual)?;
    let expected_members = inventory
        .files
        .keys()
        .cloned()
        .chain([INVENTORY.to_owned()])
        .collect();
    if actual != expected_members {
        return Err("Packet has undeclared or missing files".into());
    }
    for (name, entry) in &inventory.files {
        let kind = member_kind(name)?;
        if !hex(&entry.sha256, 64) || *entry != record(&path.join(name), kind)? {
            return Err(format!("Packet file differs from its inventory: {name}").into());
        }
    }
    let release_raw = read(
        &path.join(RELEASE),
        komizo::strict::RELEASE_MAX_BYTES as u64,
    )?;
    let document = read_release(&release_raw)?;
    let release = document.release;
    if release.source.revision != source || document.canonical != release_raw {
        return Err("Packet release has the wrong source or is not canonical".into());
    }
    verify_validation_receipt(path, &document.digest)?;

    let release_source = serde_json::to_value(&release.source)?;
    let mut expected_payloads = BTreeSet::new();
    for (name, artifact) in &release.artifacts {
        let (member, kind) = match artifact {
            Artifact::Image { .. } => (format!("images/{name}.oci.tar"), Kind::Image),
            Artifact::Archive { .. } => (format!("static/{name}.tar.gz"), Kind::Static),
        };
        if member_kind(&member)? != kind {
            return Err("Unexpected artifact member".into());
        }
        let entry = inventory
            .files
            .get(&member)
            .ok_or("Missing release artifact")?;
        match artifact {
            Artifact::Archive {
                digest, size_bytes, ..
            } => {
                if *digest != format!("sha256:{}", entry.sha256) || *size_bytes != entry.size {
                    return Err("Static archive differs from its release descriptor".into());
                }
            }
            Artifact::Image { reference, .. } => {
                let (repository, _) = reference
                    .split_once('@')
                    .ok_or("Image artifact needs a registry repository")?;
                let observed = oci::descriptor(&path.join(&member), repository, &release_source)?;
                if observed != serde_json::to_value(artifact)? {
                    return Err("OCI image differs from its release descriptor".into());
                }
            }
        }
        expected_payloads.insert(member);
    }
    let payloads = inventory
        .files
        .iter()
        .filter_map(|(name, entry)| {
            matches!(entry.kind, Kind::Image | Kind::Static).then_some(name.clone())
        })
        .collect();
    if expected_payloads != payloads {
        return Err("Packet payloads differ from the release artifact closure".into());
    }
    Ok(document.digest)
}

fn verify_validation_receipt(path: &Path, release_digest: &str) -> Result<()> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Validator {
        repository: String,
        version: String,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Validation {
        version: u32,
        release_digest: String,
        komizo: Validator,
    }

    let raw = read(&path.join(VALIDATION_RECEIPT), DOCUMENT_BYTES)?;
    let receipt: Validation = komizo::strict::decode(&raw, DOCUMENT_BYTES as usize)
        .map_err(|_| "Invalid Komizo validation receipt")?;
    if receipt.version != 1
        || receipt.release_digest != release_digest
        || receipt.komizo.repository != KOMIZO_REPOSITORY
        || receipt.komizo.version.trim().is_empty()
    {
        return Err(
            "Komizo validation receipt differs from the packet release or validator identity"
                .into(),
        );
    }
    Ok(())
}

fn source(root: &Path, revision: &str) -> Result<Value> {
    require_clean_checkout(root, revision)?;
    let origin = git(root, &["remote", "get-url", "origin"])?;
    let repository = origin
        .strip_prefix("https://github.com/")
        .or_else(|| origin.strip_prefix("git@github.com:"))
        .ok_or("Expected the GitHub origin repository")?;
    let repository = repository.strip_suffix(".git").unwrap_or(repository);
    if !Regex::new(r"^[A-Za-z0-9-]+/[A-Za-z0-9_][A-Za-z0-9_.-]*$")?.is_match(repository) {
        return Err("Invalid GitHub origin repository".into());
    }
    let id = if env::var("GITHUB_ACTIONS").as_deref() == Ok("true") {
        if env::var("GITHUB_REPOSITORY")? != repository {
            return Err("GitHub workflow repository differs from the checkout".into());
        }
        env::var("GITHUB_REPOSITORY_ID")?
    } else {
        process_output::command(Command::new("gh").args([
            "api",
            &format!("repos/{repository}"),
            "--jq",
            ".id",
        ]))?
    };
    if !Regex::new(r"^[1-9][0-9]{0,19}$")?.is_match(&id) {
        return Err("Expected a bounded numeric GitHub repository ID".into());
    }
    Ok(json!({"repository": repository, "repository_id": id, "revision": revision}))
}

fn require_clean_checkout(root: &Path, revision: &str) -> Result<()> {
    if !hex(revision, 40)
        || git(root, &["rev-parse", "HEAD"])? != revision
        || !git(root, &["status", "--porcelain", "--untracked-files=no"])?.is_empty()
    {
        return Err("Packet assembly requires an unchanged tracked source checkout".into());
    }
    Ok(())
}

fn git(root: &Path, args: &[&str]) -> Result<String> {
    process_output::command(Command::new("git").current_dir(root).args(args))
}

fn member_kind(name: &str) -> Result<Kind> {
    if name == RELEASE {
        return Ok(Kind::Release);
    }
    let (family, name) = name
        .split_once('/')
        .ok_or("Unexpected packet member path")?;
    let logical = Regex::new(r"^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$")?;
    match family {
        "images"
            if name
                .strip_suffix(".oci.tar")
                .is_some_and(|id| logical.is_match(id)) =>
        {
            Ok(Kind::Image)
        }
        "static"
            if name
                .strip_suffix(".tar.gz")
                .is_some_and(|id| logical.is_match(id)) =>
        {
            Ok(Kind::Static)
        }
        "metadata"
            if !name.contains("..") && Regex::new(r"^[a-z][a-z0-9_.-]{0,127}$")?.is_match(name) =>
        {
            Ok(Kind::Metadata)
        }
        _ => Err("Unexpected packet member path".into()),
    }
}

impl Kind {
    fn limit(self) -> u64 {
        match self {
            Self::Release | Self::Metadata => DOCUMENT_BYTES,
            Self::Image => IMAGE_BYTES,
            Self::Static => STATIC_BYTES,
        }
    }
}

fn list(path: &Path, prefix: &str, files: &mut BTreeSet<String>) -> Result<()> {
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| "Non-UTF-8 packet member")?;
        let kind = entry.file_type()?;
        if prefix.is_empty()
            && kind.is_dir()
            && matches!(name.as_str(), "metadata" | "images" | "static")
        {
            list(&entry.path(), &format!("{name}/"), files)?;
        } else if kind.is_file() && files.len() <= MEMBERS {
            files.insert(format!("{prefix}{name}"));
        } else {
            return Err("Packet contains a link, special file, or unexpected directory".into());
        }
    }
    Ok(())
}

fn read(path: &Path, limit: u64) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    regular(path, limit)?
        .take(limit + 1)
        .read_to_end(&mut data)?;
    if data.len() as u64 > limit {
        return Err("Packet input exceeds its byte limit".into());
    }
    Ok(data)
}

fn regular(path: &Path, limit: u64) -> Result<File> {
    Ok(regular_file::open(path, limit)?)
}

fn copy(source: &Path, target: &Path, limit: u64) -> Result<()> {
    let mut file = regular(source, limit)?;
    let before = file.metadata()?;
    let mut output = File::create_new(target)?;
    let size = io::copy(&mut (&mut file).take(limit + 1), &mut output)?;
    let after = file.metadata()?;
    if size != before.len()
        || size > limit
        || before.modified()? != after.modified()?
        || before.len() != after.len()
    {
        return Err("Packet input changed while copying".into());
    }
    output.sync_all()?;
    Ok(())
}

fn record(path: &Path, kind: Kind) -> Result<Entry> {
    let (sha256, size) = hash(path, kind.limit())?;
    Ok(Entry { sha256, size, kind })
}

fn hash(path: &Path, limit: u64) -> Result<(String, u64)> {
    let mut digest = Sha256::new();
    let file = regular(path, limit)?;
    let expected = file.metadata()?.len();
    let size = io::copy(&mut file.take(limit + 1), &mut digest)?;
    if size != expected || size > limit {
        return Err("Packet input changed while hashing".into());
    }
    Ok((format!("{:x}", digest.finalize()), size))
}

fn hex(value: &str, size: usize) -> bool {
    value.len() == size
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn descriptor(
    root: &Path,
    packet: &Path,
    manifest: &Manifest,
    source: &Value,
    files: &BTreeMap<String, Entry>,
    instance: Option<&str>,
) -> Result<Value> {
    let revision = source["revision"]
        .as_str()
        .ok_or("Missing source revision")?;
    let bytes = tracked_bytes(root, revision, &manifest.application, DOCUMENT_BYTES)?;
    let application = serde_json::to_value(parse_toml(
        &manifest.application,
        std::str::from_utf8(&bytes)?,
    )?)?;
    if application["kind"] != "komizo.application"
        || application["version"] != 1
        || application
            .as_object()
            .is_none_or(|fields| fields.len() != 4)
        || !application["application"].is_string()
        || !application["workload"].is_object()
    {
        return Err("Expected a native Komizo application declaration".into());
    }
    let mut workload = application["workload"].clone();
    if let Some(instance) = instance {
        instantiate_preview(&mut workload, instance)?;
    }
    let mut assets = BTreeSet::new();
    if let Some(records) = workload.get_mut("assets").and_then(Value::as_object_mut) {
        for record in records.values_mut() {
            let name = record["artifact"]
                .as_str()
                .ok_or("Missing workload asset identity")?;
            assets.insert(name.to_owned());
            if let Some(path) = manifest.serving.get(name) {
                let selected = checkout_path(root, path)?;
                let entry = git(
                    root,
                    &[
                        "--literal-pathspecs",
                        "ls-tree",
                        "--name-only",
                        revision,
                        "--",
                        path,
                    ],
                )?;
                record["serving"] = if entry.is_empty() {
                    let body = read(&selected, DOCUMENT_BYTES)?;
                    let generated: Value = serde_json::from_slice(&body)?;
                    let archive = format!("static/{name}.tar.gz");
                    if !files
                        .get(&archive)
                        .is_some_and(|entry| entry.kind == Kind::Static)
                    {
                        return Err(
                            "Generated serving metadata requires a static packet member".into()
                        );
                    }
                    let expected = serving::bind_inline_hashes(
                        record["serving"].clone(),
                        &packet.join(archive),
                    )?;
                    if expected != generated {
                        return Err("Generated serving metadata differs from the tracked policy and packaged scripts".into());
                    }
                    generated
                } else {
                    serde_json::from_slice(&tracked_bytes(root, revision, path, DOCUMENT_BYTES)?)?
                };
            }
        }
    }
    if manifest.serving.keys().any(|name| !assets.contains(name)) {
        return Err("Serving metadata refers to an undeclared asset".into());
    }
    if let Some(assertions) = workload.get_mut("readiness").and_then(Value::as_array_mut) {
        for assertion in assertions {
            if let Some(contains) = assertion.get("contains").and_then(Value::as_str) {
                assertion["contains"] = Value::String(contains.replace("{revision}", revision));
            }
        }
    }
    let owner = source["repository"]
        .as_str()
        .and_then(|value| value.split_once('/'))
        .ok_or("Missing GitHub repository owner")?
        .0
        .to_ascii_lowercase();
    let owner_prefix = format!("ghcr.io/{owner}/");
    let repository_pattern =
        Regex::new(r"^ghcr\.io/[a-z0-9-]+/[a-z0-9][a-z0-9_.-]*(?:/[a-z0-9][a-z0-9_.-]*)*$")?;
    let mut artifacts = BTreeMap::new();
    for (file, entry) in files {
        let name = match entry.kind {
            Kind::Image => &file[7..file.len() - 8],
            Kind::Static => &file[7..file.len() - 7],
            _ => continue,
        };
        let repository = manifest
            .repositories
            .get(name)
            .ok_or("Missing artifact registry repository")?;
        if !repository_pattern.is_match(repository) || !repository.starts_with(&owner_prefix) {
            return Err("Artifact registry repository is outside the source owner".into());
        }
        let artifact = if entry.kind == Kind::Static {
            static_descriptor(repository, entry)?
        } else {
            oci::descriptor(&packet.join(file), repository, source)?
        };
        if artifacts.insert(name, artifact).is_some() {
            return Err("Duplicate release artifact name".into());
        }
    }
    if artifacts.len() != manifest.repositories.len()
        || manifest.static_limits.keys().any(|name| {
            !files
                .get(name)
                .is_some_and(|entry| entry.kind == Kind::Static)
        })
    {
        return Err("Registry repositories or limits differ from the packet artifacts".into());
    }
    let mut release = json!({"kind": "komizo.release", "version": 1, "application": application["application"], "workload": workload, "source": source, "artifacts": artifacts});
    let declared_contract = manifest
        .stateful_contract_source
        .as_deref()
        .map(|path| stateful_contract(root, revision, path))
        .transpose()?;
    let generated_contract = manifest
        .stateful_contract
        .as_deref()
        .map(|path| -> Result<Value> {
            Ok(serde_json::from_slice(&read(
                &checkout_path(root, path)?,
                DOCUMENT_BYTES,
            )?)?)
        })
        .transpose()?;
    if let Some(contract) = generated_contract.as_ref() {
        if contract["source_revision"] != source["revision"] {
            return Err("Generated stateful contract must identify the exact packet source".into());
        }
        if declared_contract
            .as_ref()
            .is_some_and(|expected| expected != contract)
        {
            return Err("Generated stateful contract differs from its tracked declaration".into());
        }
    }
    if let Some(contract) = declared_contract.or(generated_contract) {
        release["stateful_contract"] = contract;
    }
    Ok(release)
}

fn stateful_contract(root: &Path, revision: &str, path: &str) -> Result<Value> {
    let bytes = tracked_bytes(root, revision, path, 32 << 10)?;
    let mut contract = serde_json::to_value(parse_toml(path, std::str::from_utf8(&bytes)?)?)?;
    if contract["version"] != 1
        || contract.get("source_revision").is_some()
        || contract["recovery_action"] != "forward_only"
    {
        return Err("Tracked stateful contract must be version 1 and forward-only".into());
    }
    let steps = contract["migrations"]
        .as_array_mut()
        .filter(|steps| (1..=128).contains(&steps.len()))
        .ok_or("Tracked stateful contract needs between 1 and 128 migrations")?;
    for step in steps {
        let fields = step.as_object_mut().ok_or("Expected a migration table")?;
        let path = fields
            .remove("source_path")
            .ok_or("Missing tracked migration source")?;
        let path = path.as_str().ok_or("Expected a migration path")?;
        let content = tracked_bytes(root, revision, path, DOCUMENT_BYTES)?;
        let digest = format!("{:x}", Sha256::digest(content));
        if fields.get("sha256").and_then(Value::as_str) != Some(digest.as_str()) {
            return Err(
                format!("Migration source differs from its declared digest: {path}").into(),
            );
        }
    }
    contract["source_revision"] = json!(revision);
    Ok(contract)
}

fn tracked_bytes(root: &Path, revision: &str, path: &str, limit: u64) -> Result<Vec<u8>> {
    let checkout_file = checkout_path(root, path)?;
    git(
        root,
        &[
            "--literal-pathspecs",
            "ls-files",
            "--error-unmatch",
            "--",
            path,
        ],
    )?;
    let object = format!("{revision}:{path}");
    let size = git(root, &["cat-file", "-s", &object])?.parse::<u64>()?;
    if size > limit {
        return Err("Tracked packet input exceeds its byte limit".into());
    }
    let output = Command::new("git")
        .current_dir(root)
        .args(["cat-file", "blob", &object])
        .output()?;
    if !output.status.success() || output.stdout != read(&checkout_file, limit)? {
        return Err(format!("Packet input differs from its tracked source: {path}").into());
    }
    Ok(output.stdout)
}

fn instantiate_preview(workload: &mut Value, instance: &str) -> Result<()> {
    let routes = workload
        .get_mut("routes")
        .and_then(Value::as_array_mut)
        .filter(|routes| !routes.is_empty())
        .ok_or("A preview packet requires declared HTTP routes")?;
    let mut hosts = BTreeSet::new();
    for route in routes {
        let host = preview_host(
            route["host"]
                .as_str()
                .ok_or("Missing preview route hostname")?,
            instance,
        )?;
        hosts.insert(host.clone());
        route["host"] = Value::String(host);
    }
    if let Some(probes) = workload.get_mut("readiness").and_then(Value::as_array_mut) {
        for probe in probes {
            let url = probe["url"]
                .as_str()
                .ok_or("Missing preview readiness URL")?;
            let url = url
                .strip_prefix("https://")
                .ok_or("Preview readiness requires an HTTPS URL")?;
            let (host, path) = url.split_once('/').unwrap_or((url, ""));
            let host = preview_host(host, instance)?;
            if !hosts.contains(&host) {
                return Err("Preview readiness hostname differs from its declared routes".into());
            }
            probe["url"] = Value::String(format!("https://{host}/{path}"));
        }
    }
    if let Some(services) = workload.get_mut("services").and_then(Value::as_object_mut) {
        for service in services.values_mut() {
            let Some(environment) = service
                .get_mut("environment")
                .and_then(Value::as_object_mut)
            else {
                continue;
            };
            for value in environment.values_mut() {
                let Some(origins) = value.as_str().filter(|origins| {
                    origins
                        .split(',')
                        .any(|origin| origin.trim().starts_with("https://{instance}"))
                }) else {
                    continue;
                };
                let mut rendered = Vec::new();
                for origin in origins.split(',').map(str::trim) {
                    let template = origin
                        .strip_prefix("https://")
                        .ok_or("Preview service origins require HTTPS")?;
                    let host = preview_host(template, instance)?;
                    if !hosts.contains(&host) {
                        return Err(
                            "Preview service origin differs from its declared routes".into()
                        );
                    }
                    rendered.push(format!("https://{host}"));
                }
                *value = Value::String(rendered.join(","));
            }
        }
    }
    Ok(())
}

fn preview_host(template: &str, instance: &str) -> Result<String> {
    let suffix = template.strip_prefix("{instance}").ok_or(
        "Preview route and readiness hostnames must start with the authored {instance} placeholder",
    )?;
    let hostname = suffix
        .strip_prefix("-api.")
        .or_else(|| suffix.strip_prefix('.'))
        .ok_or("Preview hostnames require an application or API hostname suffix")?;
    if hostname.len() > 200
        || !Regex::new(
            r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$",
        )?
        .is_match(hostname)
    {
        return Err("Preview requires a bounded DNS hostname suffix".into());
    }
    Ok(format!("{instance}{suffix}"))
}

fn static_descriptor(repository: &str, entry: &Entry) -> Result<Value> {
    const MEDIA: &str = "application/vnd.komizo.static.v1.tar+gzip";
    let digest = format!("sha256:{}", entry.sha256);
    let manifest = json!({"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "artifactType": "application/vnd.komizo.static.v1",
        "config": {"mediaType": "application/vnd.oci.empty.v1+json", "digest": document_digest(b"{}"), "size": 2},
        "layers": [{"mediaType": MEDIA, "digest": digest, "size": entry.size}]});
    let reference = format!(
        "{repository}@{}",
        document_digest(&canonical_bytes(&manifest)?)
    );
    Ok(
        json!({"kind": "archive", "reference": reference, "digest": digest, "size_bytes": entry.size, "media_type": MEDIA}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packet_objects_have_stable_nested_key_order() {
        let input = json!({"z": [{"y":1,"a":2}], "a":3});
        assert_eq!(
            canonical_bytes(&input).unwrap(),
            br#"{"a":3,"z":[{"a":2,"y":1}]}"#
        );
    }

    #[test]
    fn stateful_contract_requires_committed_migration_bytes() {
        let checkout = tempfile::tempdir().unwrap();
        let root = checkout.path();
        git(root, &["init", "--quiet"]).unwrap();
        let sql = b"SELECT 1;\n";
        fs::write(root.join("initial.sql"), sql).unwrap();
        let expected = format!("{:x}", Sha256::digest(sql));
        fs::write(
            root.join("stateful.toml"),
            format!(
                "version = 1\nrecovery_action = 'forward_only'\n[[migrations]]\n\
                 identity = 'initial'\nsource_path = 'initial.sql'\nsha256 = '{expected}'\n"
            ),
        )
        .unwrap();
        git(root, &["add", "--", "initial.sql", "stateful.toml"]).unwrap();
        git(
            root,
            &[
                "-c",
                "user.name=Fixture",
                "-c",
                "user.email=fixture@example.invalid",
                "commit",
                "--quiet",
                "-m",
                "Record migration",
            ],
        )
        .unwrap();
        let revision = git(root, &["rev-parse", "HEAD"]).unwrap();
        let contract = stateful_contract(root, &revision, "stateful.toml").unwrap();
        assert_eq!(contract["source_revision"], revision);
        assert_eq!(contract["migrations"][0]["sha256"], expected);
        assert!(contract["migrations"][0].get("source_path").is_none());
        fs::write(root.join("initial.sql"), b"SELECT 2;\n").unwrap();
        assert!(stateful_contract(root, &revision, "stateful.toml").is_err());
    }

    #[test]
    fn r_preview_routes_bind_readiness_and_service_origins_to_the_instance() {
        let declared = json!({
            "routes": [
                {"host": "{instance}.preview.example", "path": "/"},
                {"host": "{instance}-api.preview.example", "path": "/"},
            ],
            "readiness": [
                {"url": "https://{instance}.preview.example/", "status": 200},
                {"url": "https://{instance}-api.preview.example/readyz", "contains": "{revision}"},
            ],
            "services": {"api": {"environment": {
                "VALUE": "{instance}",
                "APP_ORIGIN": "https://{instance}.preview.example",
                "ALLOWED_ORIGINS": "https://{instance}.preview.example, https://{instance}-api.preview.example",
                "ISSUER": "https://auth.example",
            }}},
        });
        let mut workload = declared.clone();
        instantiate_preview(&mut workload, "pr-42").unwrap();
        assert_eq!(workload["routes"][0]["host"], "pr-42.preview.example");
        assert_eq!(workload["routes"][1]["host"], "pr-42-api.preview.example");
        assert_eq!(
            workload["readiness"][1]["url"],
            "https://pr-42-api.preview.example/readyz"
        );
        assert_eq!(workload["readiness"][1]["contains"], "{revision}");
        assert_eq!(
            workload["services"]["api"]["environment"],
            json!({
                "VALUE": "{instance}",
                "APP_ORIGIN": "https://pr-42.preview.example",
                "ALLOWED_ORIGINS": "https://pr-42.preview.example,https://pr-42-api.preview.example",
                "ISSUER": "https://auth.example",
            })
        );

        let mut outside_routes = declared.clone();
        outside_routes["readiness"][0]["url"] = json!("https://{instance}.other.example/");
        assert!(instantiate_preview(&mut outside_routes, "pr-42").is_err());
        for origin in [
            "https://{instance}.other.example",
            "https://{instance}.preview.example/extra",
            "https://{instance}.preview.example,https://{instance}.other.example",
            "https://production.example,https://{instance}.preview.example",
            "https://{instance}.preview.example,http://{instance}-api.preview.example",
            "https://{instance}.preview.example,",
        ] {
            let mut invalid = declared.clone();
            invalid["services"]["api"]["environment"]["APP_ORIGIN"] = json!(origin);
            assert!(instantiate_preview(&mut invalid, "pr-42").is_err());
        }
        let mut literal = declared.clone();
        literal["routes"][0]["host"] = json!("production.preview.example");
        assert!(instantiate_preview(&mut literal, "pr-42").is_err());
        let mut credentials = declared;
        credentials["routes"][0]["host"] = json!("{instance}.preview.example@other.example");
        assert!(instantiate_preview(&mut credentials, "pr-42").is_err());
    }

    #[test]
    fn delivery_packet_rejects_changed_members_and_stale_source() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path();
        let revision = "a".repeat(40);
        fs::create_dir(path.join("static")).unwrap();
        fs::create_dir(path.join("metadata")).unwrap();
        fs::write(path.join("static/web.tar.gz"), b"test artifact bytes").unwrap();
        let payload = record(&path.join("static/web.tar.gz"), Kind::Static).unwrap();
        let archive = static_descriptor("ghcr.io/example/test-web", &payload).unwrap();
        let release = json!({"kind":"komizo.release", "version":1,
            "source":{"repository":"example/test", "repository_id":"123", "revision":revision},
            "application":"test", "workload":{"assets":{"web":{"artifact":"web","serving":{}}},
                "routes":[{"host":"fixture.example","path":"/","target":{"kind":"asset","name":"web"}}]},
            "artifacts":{"web":archive}});
        let raw = canonical_bytes(&release).unwrap();
        let digest = document_digest(&raw);
        fs::write(path.join(RELEASE), raw).unwrap();
        fs::write(
            path.join(VALIDATION_RECEIPT),
            canonical_bytes(&json!({
                "version": 1,
                "release_digest": digest,
                "komizo": {"repository": KOMIZO_REPOSITORY, "version": VERSION},
            }))
            .unwrap(),
        )
        .unwrap();
        let inventory = Inventory {
            version: 1,
            files: BTreeMap::from([
                (
                    RELEASE.to_owned(),
                    record(&path.join(RELEASE), Kind::Release).unwrap(),
                ),
                (
                    VALIDATION_RECEIPT.to_owned(),
                    record(&path.join(VALIDATION_RECEIPT), Kind::Metadata).unwrap(),
                ),
                ("static/web.tar.gz".to_owned(), payload),
            ]),
        };
        fs::write(
            path.join(INVENTORY),
            serde_json::to_vec(&inventory).unwrap(),
        )
        .unwrap();
        assert_eq!(verify(path, &revision).unwrap(), digest);
        assert!(
            verify(path, &"b".repeat(40))
                .unwrap_err()
                .to_string()
                .contains("wrong source")
        );
        fs::write(path.join("metadata/extra.json"), "{}").unwrap();
        assert!(
            verify(path, &revision)
                .unwrap_err()
                .to_string()
                .contains("undeclared")
        );
        fs::remove_file(path.join("metadata/extra.json")).unwrap();
        fs::write(path.join("static/web.tar.gz"), b"edited artifact bytes").unwrap();
        assert!(
            verify(path, &revision)
                .unwrap_err()
                .to_string()
                .contains("differs from its inventory")
        );
    }
}
