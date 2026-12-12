use super::{Result, STATIC_BYTES, regular};
use flate2::{Compression, GzBuilder};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::fs::{self, File, Metadata};
use std::io::Read;
use std::path::{Path, PathBuf};

const MAX_FILES: usize = 20000;
const MAX_DEPTH: usize = 64;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Limits {
    max_bytes: u64,
    max_file_bytes: u64,
    max_files: usize,
}

pub(super) fn package(source: &Path, destination: &Path, limits: &Limits) -> Result<()> {
    if !source.symlink_metadata()?.is_dir()
        || destination.starts_with(source)
        || !(1..=MAX_FILES).contains(&limits.max_files)
        || !(1..=STATIC_BYTES).contains(&limits.max_bytes)
        || !(1..=limits.max_bytes).contains(&limits.max_file_bytes)
    {
        return Err("Static source, output, or transport limits are invalid".into());
    }
    let mut size = 0;
    let mut files = BTreeMap::new();
    collect(source, source, 0, limits, &mut size, &mut files)?;
    if files.is_empty() {
        return Err("Static source has no files".into());
    }
    let output = File::create_new(destination)?;
    let compressed = GzBuilder::new().mtime(0).write(output, Compression::fast());
    let mut archive = tar::Builder::new(compressed);
    for (name, info) in &files {
        let mut file = regular(&source.join(name), limits.max_file_bytes)?;
        if !same(info, &file.metadata()?)? {
            return Err("Static file changed before packaging".into());
        }
        let mut header = tar::Header::new_ustar();
        header.set_path(name)?;
        header.set_size(info.len());
        header.set_mode(0o644);
        header.set_mtime(0);
        header.set_uid(0);
        header.set_gid(0);
        header.set_cksum();
        archive.append(&header, (&mut file).take(info.len()))?;
        if !same(info, &file.metadata()?)? {
            return Err("Static file changed during packaging".into());
        }
    }
    archive.into_inner()?.finish()?.sync_all()?;
    let mut actual = BTreeMap::new();
    collect(source, source, 0, limits, &mut 0, &mut actual)?;
    if actual.len() != files.len() {
        return Err("Static source membership changed during packaging".into());
    }
    for (name, info) in &files {
        if !same(
            info,
            actual.get(name).ok_or("Static source file disappeared")?,
        )? {
            return Err("Static source changed during packaging".into());
        }
    }
    Ok(())
}

fn collect(
    root: &Path,
    directory: &Path,
    depth: usize,
    limits: &Limits,
    size: &mut u64,
    files: &mut BTreeMap<PathBuf, Metadata>,
) -> Result<()> {
    if depth > MAX_DEPTH {
        return Err("Static source exceeds its directory depth limit".into());
    }
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let path = entry.path();
        let name = path.strip_prefix(root)?;
        let text = name.to_str().ok_or("Static file path is not UTF-8")?;
        if text.len() > 1024 || text.chars().any(|ch| ch.is_control() || ch == '\\') {
            return Err("Static file name is unsafe or too long".into());
        }
        let metadata = path.symlink_metadata()?;
        if metadata.is_dir() {
            collect(root, &path, depth + 1, limits, size, files)?;
        } else {
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if metadata.mode() & 0o7000 != 0 || metadata.nlink() != 1 {
                    return Err("Static source contains a hardlink or privileged file mode".into());
                }
            }
            if !metadata.is_file()
                || metadata.len() > limits.max_file_bytes
                || metadata.len() > limits.max_bytes - *size
                || files.len() >= limits.max_files
            {
                return Err(
                    "Static source contains unsupported files or exceeds its limits".into(),
                );
            }
            *size += metadata.len();
            files.insert(name.to_owned(), metadata);
        }
    }
    Ok(())
}

fn same(old: &Metadata, new: &Metadata) -> Result<bool> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (old.dev(), old.ino(), old.ctime(), old.ctime_nsec())
            != (new.dev(), new.ino(), new.ctime(), new.ctime_nsec())
        {
            return Ok(false);
        }
    }
    Ok(new.is_file() && old.len() == new.len() && old.modified()? == new.modified()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delivery_static_archive_is_ordered_and_deterministic() {
        let work = tempfile::tempdir().unwrap();
        let input = work.path().join("input");
        fs::create_dir_all(input.join("assets")).unwrap();
        fs::write(input.join("index.html"), b"<h1>Fixture</h1>").unwrap();
        fs::write(input.join("assets/app.js"), b"console.log('fixture');").unwrap();
        let limits = Limits {
            max_bytes: 4096,
            max_file_bytes: 512,
            max_files: 2,
        };
        let one = work.path().join("first.tar.gz");
        let two = work.path().join("second.tar.gz");
        package(&input, &one, &limits).unwrap();
        package(&input, &two, &limits).unwrap();
        assert_eq!(fs::read(&one).unwrap(), fs::read(&two).unwrap());
        let gz = flate2::read::GzDecoder::new(File::open(&one).unwrap());
        let mut archive = tar::Archive::new(gz);
        let entries = archive
            .entries()
            .unwrap()
            .map(|entry| {
                let entry = entry.unwrap();
                assert_eq!(entry.header().mode().unwrap(), 0o644);
                assert_eq!(entry.header().mtime().unwrap(), 0);
                entry.path().unwrap().into_owned()
            })
            .collect::<Vec<_>>();
        assert_eq!(
            entries,
            [PathBuf::from("assets/app.js"), PathBuf::from("index.html")]
        );
        let tight = Limits {
            max_files: 1,
            ..limits
        };
        assert!(package(&input, &work.path().join("too-many.tar.gz"), &tight).is_err());
    }
}
