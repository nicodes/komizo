//! Select and authenticate a released Komizo workload validator.
use super::{Result, hash, hex};
use semver::Version;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

const REPOSITORY: &str = "nicodes/komizo";
const SIGNER: &str = "nicodes/komizo/.github/workflows/release.yml";
const MAX_BINARY: u64 = 32 << 20;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Pin {
    tag: String,
    source: String,
    sha256: BTreeMap<String, String>,
}

#[derive(Serialize)]
pub(super) struct Receipt {
    repository: &'static str,
    tag: String,
    source: String,
    asset: String,
    sha256: String,
}

pub(super) struct Binary {
    _directory: tempfile::TempDir,
    path: PathBuf,
    pub(super) receipt: Receipt,
}

impl Binary {
    pub(super) fn path(&self) -> &Path {
        &self.path
    }
}

pub(super) fn fetch(pin: &Pin) -> Result<Binary> {
    let tag = pin
        .tag
        .strip_prefix('v')
        .ok_or("Renderer needs a release tag")?;
    let version = Version::parse(tag)?;
    if !version.pre.is_empty() || !version.build.is_empty() || !hex(&pin.source, 40) {
        return Err("Expected a stable renderer tag and an exact source SHA".into());
    }
    let arch = match (std::env::consts::OS, std::env::consts::ARCH) {
        ("linux", "x86_64") => "x86_64",
        ("linux", "aarch64") => "arm64",
        _ => return Err("Released Komizo renderers require Linux x86_64 or arm64".into()),
    };
    let expected = pin
        .sha256
        .get(arch)
        .filter(|digest| hex(digest, 64))
        .ok_or("Renderer manifest needs an exact SHA-256 for this architecture")?;
    let asset = format!("komizo-box_Linux_{arch}");
    let directory = tempfile::tempdir()?;
    command(
        Command::new("gh")
            .args([
                "release",
                "download",
                &pin.tag,
                "--repo",
                REPOSITORY,
                "--pattern",
                &asset,
                "--dir",
            ])
            .arg(directory.path()),
    )?;
    let path = directory.path().join(&asset);
    let (digest, _) = hash(&path, MAX_BINARY)?;
    if &digest != expected {
        return Err("Renderer executable checksum differs from its pin".into());
    }
    command(
        Command::new("gh")
            .args(["attestation", "verify"])
            .arg(&path)
            .args([
                "--repo",
                REPOSITORY,
                "--signer-workflow",
                SIGNER,
                "--source-ref",
                "refs/heads/main",
                "--source-digest",
                &pin.source,
                "--deny-self-hosted-runners",
            ]),
    )?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o500))?;
    }
    let actual_version = command(renderer(&path).arg("version"))?;
    if actual_version != tag {
        return Err("Renderer executable reports a version different from its pin".into());
    }
    Ok(Binary {
        _directory: directory,
        path,
        receipt: Receipt {
            repository: REPOSITORY,
            tag: pin.tag.clone(),
            source: pin.source.clone(),
            asset,
            sha256: digest,
        },
    })
}

pub(super) fn validate(binary: &Path, path: &Path, expected: &str) -> Result<()> {
    let output = command(renderer(binary).args(["release", "validate"]).arg(path))?;
    let receipt: Value = serde_json::from_str(&output)?;
    if receipt["ok"] != true || receipt["release_digest"] != expected {
        return Err("Komizo renderer did not accept the exact release descriptor".into());
    }
    Ok(())
}

fn renderer(path: &Path) -> Command {
    let mut command = Command::new(path);
    command.env_clear();
    for name in ["PATH", "SystemRoot", "TEMP", "TMP", "TMPDIR"] {
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }
    command
}

pub(super) fn command(command: &mut Command) -> Result<String> {
    super::process_output::bounded(
        command.env("GH_PROMPT_DISABLED", "1"),
        Duration::from_secs(90),
    )
}
