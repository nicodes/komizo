//! Read an OCI image layout without extracting or running any image contents.
use super::{IMAGE_BYTES, Result, document_digest, hex, regular};
use flate2::read::MultiGzDecoder;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;
use std::time::{Duration, Instant};

const MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
const CONFIG: &str = "application/vnd.oci.image.config.v1+json";
const TAR: &str = "application/vnd.oci.image.layer.v1.tar";
const GZIP: &str = "application/vnd.oci.image.layer.v1.tar+gzip";
const MAX_JSON: u64 = 1 << 20;
const MAX_EXPANDED: u64 = 16 << 30;
const MAX_LAYERS: usize = 128;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Blob {
    media_type: String,
    digest: String,
    size: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ImageManifest {
    schema_version: u32,
    media_type: String,
    config: Blob,
    layers: Vec<Blob>,
}

struct Member {
    start: u64,
    size: u64,
}

struct Archive {
    file: File,
    files: BTreeMap<String, Member>,
    seen: BTreeSet<String>,
    deadline: Instant,
}

pub(super) fn descriptor(path: &Path, repository: &str, source: &Value) -> Result<Value> {
    let mut image = Archive::open(path)?;
    if image.document("oci-layout")? != json!({"imageLayoutVersion": "1.0.0"}) {
        return Err("Unsupported OCI image layout".into());
    }
    let index = image.document("index.json")?;
    let descriptors = index["manifests"]
        .as_array()
        .filter(|entries| entries.len() == 1)
        .ok_or("OCI image index must select one manifest")?;
    if index["schemaVersion"] != 2 {
        return Err("OCI image index requires schema version 2".into());
    }
    let manifest_blob: Blob = serde_json::from_value(descriptors[0].clone())?;
    let manifest: ImageManifest =
        serde_json::from_value(image.small_blob(&manifest_blob, MANIFEST)?)?;
    if manifest.schema_version != 2
        || manifest.media_type != MANIFEST
        || manifest.layers.len() > MAX_LAYERS
    {
        return Err("Unsupported OCI image manifest".into());
    }
    let config = image.small_blob(&manifest.config, CONFIG)?;
    let platform = match (config["os"].as_str(), config["architecture"].as_str()) {
        (Some("linux"), Some("amd64")) => "linux/amd64",
        (Some("linux"), Some("arm64")) => "linux/arm64",
        _ => return Err("OCI image must target Linux amd64 or arm64".into()),
    };
    let repository_url = format!(
        "https://github.com/{}",
        source["repository"]
            .as_str()
            .ok_or("Missing source repository")?
    );
    let labels = &config["config"]["Labels"];
    if labels["org.opencontainers.image.revision"] != source["revision"]
        || labels["org.opencontainers.image.source"] != repository_url
        || config["rootfs"]["type"] != "layers"
    {
        return Err("OCI configuration does not bind the exact release source".into());
    }
    let diff_ids = config["rootfs"]["diff_ids"]
        .as_array()
        .filter(|ids| ids.len() == manifest.layers.len())
        .ok_or("OCI rootfs and manifest layers disagree")?;
    let mut remaining = MAX_EXPANDED;
    for (blob, diff_id) in manifest.layers.iter().zip(diff_ids) {
        image.layer(
            blob,
            diff_id.as_str().ok_or("Invalid OCI layer identity")?,
            &mut remaining,
        )?;
    }
    if image.seen.len() != image.files.len() {
        return Err("OCI archive contains payload outside the manifest closure".into());
    }
    Ok(
        json!({"kind": "image", "reference": format!("{repository}@{}", manifest_blob.digest),
        "digest": manifest_blob.digest, "config_digest": manifest.config.digest, "platform": platform}),
    )
}

impl Archive {
    fn open(path: &Path) -> Result<Self> {
        let file = regular(path, IMAGE_BYTES)?;
        let deadline = Instant::now() + Duration::from_secs(600);
        let mut archive = tar::Archive::new(file);
        let mut files = BTreeMap::new();
        let mut paths = BTreeSet::new();
        for entry in archive.entries_with_seek()? {
            check_deadline(deadline)?;
            let entry = entry?;
            let name = std::str::from_utf8(&entry.path_bytes())?
                .trim_start_matches("./")
                .trim_end_matches('/')
                .to_owned();
            let kind = entry.header().entry_type();
            if kind.is_dir() && matches!(name.as_str(), "" | ".") {
                continue;
            }
            let hash = name
                .strip_prefix("blobs/sha256/")
                .is_some_and(|part| hex(part, 64));
            let valid_file =
                kind.is_file() && (hash || matches!(name.as_str(), "index.json" | "oci-layout"));
            let valid_directory = kind.is_dir()
                && entry.size() == 0
                && matches!(name.as_str(), "blobs" | "blobs/sha256");
            if !(valid_file || valid_directory)
                || !paths.insert(name.clone())
                || paths.len() > MAX_LAYERS + 8
            {
                return Err("OCI archive has unsafe, repeated, or unexpected entries".into());
            }
            if valid_file {
                files.insert(
                    name,
                    Member {
                        start: entry.raw_file_position(),
                        size: entry.size(),
                    },
                );
            }
        }
        Ok(Self {
            file: archive.into_inner(),
            files,
            seen: BTreeSet::new(),
            deadline,
        })
    }

    fn document(&mut self, name: &str) -> Result<Value> {
        let member = self.files.get(name).ok_or("Missing OCI layout document")?;
        if !(1..=MAX_JSON).contains(&member.size) {
            return Err("OCI layout document exceeds its bound".into());
        }
        self.file.seek(SeekFrom::Start(member.start))?;
        let mut bytes = vec![0; usize::try_from(member.size)?];
        self.file.read_exact(&mut bytes)?;
        self.seen.insert(name.to_owned());
        Ok(serde_json::from_slice(&bytes)?)
    }

    fn locate(&mut self, blob: &Blob) -> Result<&Member> {
        let digest = blob
            .digest
            .strip_prefix("sha256:")
            .filter(|value| hex(value, 64))
            .ok_or("OCI blob needs an exact SHA-256 digest")?;
        let name = format!("blobs/sha256/{digest}");
        let member = self
            .files
            .get(&name)
            .filter(|member| member.size == blob.size)
            .ok_or("OCI blob is absent or has the wrong size")?;
        self.file.seek(SeekFrom::Start(member.start))?;
        self.seen.insert(name);
        Ok(member)
    }

    fn small_blob(&mut self, blob: &Blob, media: &str) -> Result<Value> {
        if blob.media_type != media || !(1..=MAX_JSON).contains(&blob.size) {
            return Err("OCI blob has an invalid media type or size".into());
        }
        self.locate(blob)?;
        let mut bytes = vec![0; usize::try_from(blob.size)?];
        self.file.read_exact(&mut bytes)?;
        if document_digest(&bytes) != blob.digest {
            return Err("OCI metadata blob digest mismatch".into());
        }
        Ok(serde_json::from_slice(&bytes)?)
    }

    fn layer(&mut self, blob: &Blob, diff_id: &str, remaining: &mut u64) -> Result<()> {
        if !matches!(blob.media_type.as_str(), TAR | GZIP) {
            return Err("Unsupported OCI layer media type".into());
        }
        self.locate(blob)?;
        let size = blob.size;
        let start = self.file.stream_position()?;
        let (compressed, actual_size) = digest((&mut self.file).take(size), self.deadline, size)?;
        if compressed != blob.digest || size != actual_size {
            return Err("OCI layer digest or length differs from its manifest".into());
        }
        self.file.seek(SeekFrom::Start(start))?;
        let bytes = (&mut self.file).take(size);
        let (uncompressed, size) = if blob.media_type == GZIP {
            digest(MultiGzDecoder::new(bytes), self.deadline, *remaining)?
        } else {
            (compressed, size)
        };
        if uncompressed != diff_id || size > *remaining {
            return Err("OCI layer differs from its uncompressed rootfs identity or bounds".into());
        }
        *remaining -= size;
        Ok(())
    }
}

fn check_deadline(deadline: Instant) -> Result<()> {
    if Instant::now() > deadline {
        return Err("OCI archive validation exceeded its deadline".into());
    }
    Ok(())
}

fn digest(mut input: impl Read, deadline: Instant, max_bytes: u64) -> Result<(String, u64)> {
    let mut digest = Sha256::new();
    let mut total = 0;
    let mut buffer = vec![0; 1 << 16];
    loop {
        check_deadline(deadline)?;
        let length = match input.read(&mut buffer) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            result => result?,
        };
        if length == 0 {
            break;
        }
        total += length as u64;
        if total > max_bytes {
            return Err("OCI layer exceeds its permitted expansion".into());
        }
        digest.update(&buffer[..length]);
    }
    Ok((format!("sha256:{}", hex::encode(digest.finalize())), total))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delivery_oci_layout_binds_layers_to_the_source() {
        let source = json!({"repository":"example/gate", "revision":"a".repeat(40)});
        let layer = b"test bytes for an uncompressed layer";
        let layer_digest = document_digest(layer);
        let configuration = serde_json::to_vec(&json!({"os":"linux", "architecture":"amd64",
            "config":{"Labels":{"org.opencontainers.image.revision":source["revision"],
                "org.opencontainers.image.source":format!("https://github.com/{}", source["repository"].as_str().unwrap())}},
            "rootfs":{"type":"layers","diff_ids":[layer_digest]}}))
        .unwrap();
        let config_digest = document_digest(&configuration);
        let manifest = serde_json::to_vec(&json!({"schemaVersion":2,"mediaType":MANIFEST,
            "config":{"mediaType":CONFIG,"digest":config_digest,"size":configuration.len()},
            "layers":[{"mediaType":TAR,"digest":layer_digest,"size":layer.len()}]}))
        .unwrap();
        let manifest_digest = document_digest(&manifest);
        let index = serde_json::to_vec(&json!({"schemaVersion":2,"manifests":[
            {"mediaType":MANIFEST,"digest":manifest_digest,"size":manifest.len()}]}))
        .unwrap();
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("image.oci.tar");
        let mut archive = tar::Builder::new(File::create(&path).unwrap());
        for (name, bytes) in [
            ("index.json".to_owned(), index.as_slice()),
            (
                "oci-layout".to_owned(),
                br#"{"imageLayoutVersion":"1.0.0"}"#,
            ),
            (
                format!("blobs/sha256/{}", &config_digest[7..]),
                configuration.as_slice(),
            ),
            (
                format!("blobs/sha256/{}", &manifest_digest[7..]),
                manifest.as_slice(),
            ),
            (
                format!("blobs/sha256/{}", &layer_digest[7..]),
                layer.as_slice(),
            ),
        ] {
            let mut header = tar::Header::new_ustar();
            header.set_size(bytes.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            archive.append_data(&mut header, name, bytes).unwrap();
        }
        archive.into_inner().unwrap().sync_all().unwrap();
        let reference = "ghcr.io/example/gate-image";
        let record = descriptor(&path, reference, &source).unwrap();
        assert_eq!(
            record["reference"],
            format!("{reference}@{manifest_digest}")
        );
        assert_eq!(record["config_digest"], config_digest);
        assert_eq!(record["platform"], "linux/amd64");
        let wrong_source = json!({"repository":"example/gate", "revision":"b".repeat(40)});
        assert!(descriptor(&path, reference, &wrong_source).is_err());
    }
}
