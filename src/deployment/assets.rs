use super::{model::*, store::protected_directory, validation::*};
use anyhow::{Result, anyhow, ensure};
use flate2::bufread::GzDecoder;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fs::{self, File, OpenOptions},
    io::{BufRead, BufReader, Read, Write},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Component, Path},
    time::Instant,
};

pub fn verify_file(path: &Path, expected: &str, size: u64) -> Result<()> {
    ensure!(digest(expected), "invalid expected artifact digest");
    let mut file = File::open(path)?;
    ensure!(
        file.metadata()?.is_file() && file.metadata()?.len() == size,
        "artifact size differs from admitted bytes"
    );
    let mut hash = Sha256::new();
    let mut buffer = [0u8; 65536];
    let mut seen = 0u64;
    loop {
        let n = file.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        seen = seen
            .checked_add(n as u64)
            .ok_or_else(|| anyhow!("artifact length overflow"))?;
        ensure!(seen <= size, "artifact grew during verification");
        hash.update(&buffer[..n]);
    }
    ensure!(
        seen == size && finish_digest(hash) == expected,
        "artifact bytes differ from admitted digest"
    );
    Ok(())
}

/// Fails reads once the staging deadline has passed.
struct Deadline<R> {
    source: R,
    deadline: Instant,
}
impl<R: Read> Read for Deadline<R> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        if Instant::now() >= self.deadline {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "staging deadline exceeded",
            ));
        }
        self.source.read(buffer)
    }
}

/// Count, without unpacking, the disk space a tar stream takes once unpacked.
///
/// Every header in the stream is read; member content is skipped. Each member
/// of any type (file, directory, link, device, FIFO, sparse file) is charged
/// one block for its inode and directory entry, its content rounded up to
/// whole blocks, and one block for each parent directory it implies that the
/// previous member's path did not already contain. A sparse member is charged
/// for its stored bytes. GNU long-name and PAX extension headers are read (at
/// most 64 KiB each) to learn the real path and are not charged; their bytes
/// still count towards `max_content`. All headers count towards `max_headers`.
///
/// Returns `None` when the stream cannot be counted exactly enough: a header
/// fails to parse or its checksum, the stream ends early, a PAX header
/// overrides a member's size (raw parsing would then disagree with the
/// engine's), extension data exceeds 64 KiB, more than `max_headers` headers or
/// more than `max_content` content bytes are declared, the count overflows, or
/// `deadline` passes. Callers then fall back to the policy bound. Reading stops
/// at the end-of-archive marker; anything after it is the caller's to read.
/// Memory is bounded by one header, one extension and one path.
pub fn tar_footprint<R: Read>(
    source: R,
    deadline: Instant,
    max_headers: u64,
    max_content: u64,
) -> Option<u64> {
    const BLOCK: u64 = super::capacity::STAGING_BLOCK;
    let mut archive = tar::Archive::new(Deadline { source, deadline });
    let mut total = 0u64;
    let mut headers = 0u64;
    let mut content = 0u64;
    let mut previous = Vec::<Vec<u8>>::new();
    let mut named = None::<Vec<u8>>;
    for entry in archive.entries().ok()?.raw(true) {
        let mut entry = entry.ok()?;
        let size = entry.size();
        headers += 1;
        content = content.checked_add(size)?;
        if headers > max_headers || content > max_content {
            return None;
        }
        let kind = entry.header().entry_type();
        if kind.is_gnu_longname() || kind.is_pax_local_extensions() {
            if size > 64 << 10 {
                return None;
            }
            let mut data = Vec::new();
            entry.read_to_end(&mut data).ok()?;
            if kind.is_gnu_longname() {
                while data.last() == Some(&0) {
                    data.pop();
                }
                named = Some(data);
            } else {
                for extension in tar::PaxExtensions::new(&data) {
                    let extension = extension.ok()?;
                    match extension.key_bytes() {
                        b"size" => return None,
                        b"path" => named = Some(extension.value_bytes().to_vec()),
                        _ => {}
                    }
                }
            }
            continue;
        }
        if kind.is_gnu_longlink() || kind.is_pax_global_extensions() {
            continue;
        }
        let path = named
            .take()
            .unwrap_or_else(|| entry.path_bytes().into_owned());
        let parts = path
            .split(|byte| *byte == b'/')
            .filter(|part| !part.is_empty() && *part != b".")
            .map(<[u8]>::to_vec)
            .collect::<Vec<_>>();
        let shared = previous
            .iter()
            .zip(&parts)
            .take_while(|(a, b)| a == b)
            .count();
        let implied = parts.len().saturating_sub(1).saturating_sub(shared) as u64;
        total = total
            .checked_add(BLOCK.checked_mul(implied.checked_add(1)?)?)?
            .checked_add(size.div_ceil(BLOCK).checked_mul(BLOCK)?)?;
        previous = parts;
    }
    (Instant::now() < deadline).then_some(total)
}

/// The counted footprint of one extraction of a verified static archive, or
/// `None` when it cannot be counted within the bounds `extract` enforces.
pub fn footprint(path: &Path, policy: &Policy, deadline: Instant) -> Result<Option<u64>> {
    let decoder = GzDecoder::new(BufReader::new(File::open(path)?));
    let counted = tar_footprint(decoder, deadline, 16384, policy.max_asset_bytes);
    ensure!(Instant::now() < deadline, "staging deadline exceeded");
    Ok(counted)
}

/// Extract into a newly owned staging directory. No archive-selected host path,
/// link, device, mode, timestamp or identity is applied to the host filesystem.
pub fn extract(path: &Path, target: &Path, policy: &Policy) -> Result<()> {
    ensure!(
        !target.try_exists()?,
        "static staging target already exists"
    );
    protected_directory(
        target
            .parent()
            .ok_or_else(|| anyhow!("missing staging parent"))?,
    )?;
    fs::create_dir(target)?;
    fs::set_permissions(target, fs::Permissions::from_mode(0o700))?;
    let result = (|| -> Result<()> {
        let mut decoder = GzDecoder::new(BufReader::new(File::open(path)?));
        let mut total = 0u64;
        let mut files = 0u32;
        let mut names = BTreeSet::new();
        {
            let mut archive = tar::Archive::new(&mut decoder);
            for entry in archive.entries()?.raw(true) {
                let mut entry = entry?;
                let raw = entry.path_bytes();
                let raw = std::str::from_utf8(&raw)?;
                let name = raw.trim_end_matches('/');
                ensure!(
                    !name.is_empty()
                        && name.len() <= 1024
                        && !name.starts_with('/')
                        && !name.contains(['\\', '\0'])
                        && Path::new(name)
                            .components()
                            .all(|c| matches!(c, Component::Normal(_)))
                        && !name.contains("//")
                        && names.insert(name.to_owned())
                        && names.len() <= 16384,
                    "unsafe or duplicate static archive path"
                );
                let kind = entry.header().entry_type();
                ensure!(
                    kind.is_file() || kind.is_dir(),
                    "static archive may contain only regular files and directories"
                );
                let size = entry.size();
                ensure!(
                    size <= policy.max_asset_file_bytes && (!kind.is_dir() || size == 0),
                    "static file exceeds its admitted bound"
                );
                total = total
                    .checked_add(size)
                    .ok_or_else(|| anyhow!("static size overflow"))?;
                ensure!(
                    total <= policy.max_asset_bytes,
                    "expanded static payload exceeds its admitted bound"
                );
                let destination = target.join(name);
                if kind.is_dir() {
                    fs::create_dir_all(&destination)?;
                    continue;
                }
                files += 1;
                fs::create_dir_all(destination.parent().unwrap())?;
                let mut file = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o644)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                    .open(&destination)?;
                file.set_permissions(fs::Permissions::from_mode(0o444))?;
                let copied = std::io::copy(&mut entry, &mut file)?;
                ensure!(copied == size, "incomplete static archive member");
                file.flush()?;
                file.sync_all()?;
            }
        }
        // A tar stream may have block padding; it may not hide another payload.
        let mut padding = [0u8; 8192];
        let mut padding_bytes = 0usize;
        loop {
            let n = decoder.read(&mut padding)?;
            if n == 0 {
                break;
            }
            padding_bytes += n;
            ensure!(
                padding_bytes <= 1 << 20 && padding[..n].iter().all(|b| *b == 0),
                "unexpected data after static archive"
            );
        }
        ensure!(
            decoder.into_inner().fill_buf()?.is_empty() && files > 0,
            "static artifact has trailing compressed data or no files"
        );
        fn seal(path: &Path) -> Result<()> {
            for item in fs::read_dir(path)? {
                let item = item?;
                if item.file_type()?.is_dir() {
                    seal(&item.path())?;
                }
            }
            fs::set_permissions(path, fs::Permissions::from_mode(0o755))?;
            File::open(path)?.sync_all()?;
            Ok(())
        }
        seal(target)?;
        Ok(())
    })();
    if result.is_err() {
        fs::remove_dir_all(target)?;
    }
    result
}

#[cfg(test)]
mod footprint_tests {
    use super::*;
    use std::{io::Cursor, time::Duration};

    const BLOCK: u64 = super::super::capacity::STAGING_BLOCK;

    fn later() -> Instant {
        Instant::now() + Duration::from_secs(10)
    }
    fn header(kind: tar::EntryType, size: u64) -> tar::Header {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(kind);
        header.set_size(size);
        header.set_mode(0o644);
        header
    }
    fn member(archive: &mut tar::Builder<Vec<u8>>, name: &str, body: &[u8]) {
        let mut header = header(tar::EntryType::Regular, body.len() as u64);
        archive.append_data(&mut header, name, body).unwrap();
    }
    fn directory(archive: &mut tar::Builder<Vec<u8>>, name: &str) {
        let mut header = header(tar::EntryType::Directory, 0);
        archive
            .append_data(&mut header, name, std::io::empty())
            .unwrap();
    }
    fn pax(archive: &mut tar::Builder<Vec<u8>>, records: &[(&str, &str)]) {
        let mut body = Vec::new();
        for (key, value) in records {
            // A PAX record's length counts its own decimal digits.
            let line = format!(" {key}={value}\n");
            let mut length = line.len();
            while length != line.len() + length.to_string().len() {
                length = line.len() + length.to_string().len();
            }
            body.extend(format!("{length}{line}").as_bytes());
        }
        let mut header = header(tar::EntryType::XHeader, body.len() as u64);
        archive
            .append_data(&mut header, "PaxHeaders/x", body.as_slice())
            .unwrap();
    }
    fn count(bytes: &[u8]) -> Option<u64> {
        tar_footprint(Cursor::new(bytes), later(), u64::MAX, u64::MAX)
    }

    #[test]
    fn members_content_blocks_and_implied_directories_are_counted() {
        let mut archive = tar::Builder::new(Vec::new());
        directory(&mut archive, "www/");
        member(&mut archive, "www/index.html", &[b'x'; 5000]);
        member(&mut archive, "www/a/b/c.txt", b"x");
        member(&mut archive, "www/a/b/d.txt", b"");
        let mut link = header(tar::EntryType::Symlink, 0);
        archive
            .append_link(&mut link, "www/link", "index.html")
            .unwrap();
        let mut hard = header(tar::EntryType::Link, 0);
        archive
            .append_link(&mut hard, "www/hard", "www/index.html")
            .unwrap();
        let bytes = archive.into_inner().unwrap();
        // www/; index.html (1 + 2 blocks); c.txt (implies a and b, 1 + 1);
        // d.txt (1); link (1); hard (1).
        assert_eq!(count(&bytes), Some(BLOCK * (1 + 3 + 4 + 1 + 1 + 1)));
    }

    #[test]
    fn long_names_drive_directory_counting_and_extensions_are_not_members() {
        let long = format!("{}/deep/file", "d".repeat(150));
        let mut archive = tar::Builder::new(Vec::new());
        member(&mut archive, &long, b"x");
        member(
            &mut archive,
            &format!("{}/deep/other", "d".repeat(150)),
            b"x",
        );
        let bytes = archive.into_inner().unwrap();
        // Two implied directories, then two members with one content block.
        assert_eq!(count(&bytes), Some(BLOCK * (2 + 2 + 2)));
        let mut archive = tar::Builder::new(Vec::new());
        pax(&mut archive, &[("path", "a/b/file")]);
        member(&mut archive, "ignored", b"x");
        let bytes = archive.into_inner().unwrap();
        assert_eq!(count(&bytes), Some(BLOCK * (2 + 1 + 1)));
    }

    #[test]
    fn streams_that_cannot_be_counted_exactly_fall_back() {
        let mut archive = tar::Builder::new(Vec::new());
        pax(&mut archive, &[("size", "1")]);
        member(&mut archive, "file", b"");
        assert_eq!(count(&archive.into_inner().unwrap()), None, "pax size");
        let mut archive = tar::Builder::new(Vec::new());
        member(&mut archive, "file", &[b'x'; 2000]);
        let bytes = archive.into_inner().unwrap();
        assert_eq!(count(&bytes[..1024]), None, "truncated");
        let mut changed = bytes.clone();
        changed[0] ^= 1;
        assert_eq!(count(&changed), None, "checksum");
        assert_eq!(count(b"not a tar stream"), None, "short");
        assert_eq!(
            tar_footprint(Cursor::new(&bytes), later(), 0, u64::MAX),
            None,
            "headers"
        );
        assert_eq!(
            tar_footprint(Cursor::new(&bytes), later(), 1, 1999),
            None,
            "content"
        );
        assert_eq!(
            tar_footprint(Cursor::new(&bytes), Instant::now(), 1, 2000),
            None,
            "deadline"
        );
        assert_eq!(
            tar_footprint(Cursor::new(&bytes), later(), 1, 2000),
            Some(2 * BLOCK)
        );
        let mut archive = tar::Builder::new(Vec::new());
        let mut big = header(tar::EntryType::XHeader, (64 << 10) + 1);
        archive
            .append_data(&mut big, "PaxHeaders/x", &vec![b'a'; (64 << 10) + 1][..])
            .unwrap();
        member(&mut archive, "file", b"");
        assert_eq!(count(&archive.into_inner().unwrap()), None, "extension");
    }

    #[test]
    fn counting_stops_at_the_end_marker_and_empty_streams_are_empty() {
        let mut archive = tar::Builder::new(Vec::new());
        member(&mut archive, "file", b"x");
        let mut bytes = archive.into_inner().unwrap();
        let end = bytes.len();
        bytes.extend(b"trailing payload");
        let mut source = Cursor::new(&bytes);
        assert_eq!(
            tar_footprint(&mut source, later(), u64::MAX, u64::MAX),
            Some(2 * BLOCK)
        );
        assert_eq!(source.position(), end as u64 - 512);
        assert_eq!(count(&[0; 1024]), Some(0));
        assert_eq!(count(&[]), Some(0));
    }

    #[test]
    fn archive_footprint_counts_the_compressed_payload_within_policy() {
        let mut archive = tar::Builder::new(Vec::new());
        member(&mut archive, "index.html", b"hello");
        let tar = archive.into_inner().unwrap();
        let mut stream = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        stream.write_all(&tar).unwrap();
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("payload.tar.gz");
        fs::write(&path, stream.finish().unwrap()).unwrap();
        let mut policy: Policy = serde_json::from_value(serde_json::json!({"kind":"komizo.policy","version":1,
            "application":"example","authority":{"kind":"owner"},
            "artifact_prefixes":["ghcr.io/example/app"],"hostnames":["app.example"],
            "limits":{"memory_bytes":1048576,"memory_swap_bytes":1048576,"milli_cpus":100,"pids":32}}))
        .unwrap();
        assert_eq!(footprint(&path, &policy, later()).unwrap(), Some(2 * BLOCK));
        policy.max_asset_bytes = 4;
        assert_eq!(footprint(&path, &policy, later()).unwrap(), None);
        assert!(footprint(&path, &policy, Instant::now()).is_err());
    }
}
