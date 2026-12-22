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

/// What `tar_footprint` learned about a tar stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Footprint {
    /// Disk space the stream takes once unpacked, counted from headers that
    /// both tar readers involved read identically.
    Counted(u64),
    /// The stream could not be counted exactly enough; use the policy bound.
    Uncounted,
    /// The stream carries a sparse member: an old GNU sparse (`S`) entry or
    /// `GNU.sparse.*` PAX records. Its logical size is not in the stream.
    Sparse,
}
impl Footprint {
    pub fn bytes(self) -> Option<u64> {
        match self {
            Footprint::Counted(bytes) => Some(bytes),
            _ => None,
        }
    }
}

/// The largest GNU long-name or PAX extension the engine's reader accepts.
const TAR_SPECIAL_MAX: i64 = 1 << 20;
const TAR_BLOCK: usize = 512;
/// Bytes charged per tar header on top of its blocks, reasoned from
/// filesystem and engine behaviour rather than measured: a member's entry in
/// its parent directory takes up to 264 bytes (an 8-byte header and a name of
/// up to 255 bytes, rounded to 4), and the engine's per-layer tar-split file
/// records every raw header (512 bytes, compressed to roughly 200 or fewer).
pub const TAR_HEADER_METADATA: u64 = 512;

/// Read until `buffer` is full or the source ends; returns the bytes read.
fn fill<R: Read>(source: &mut R, buffer: &mut [u8]) -> std::io::Result<usize> {
    let mut filled = 0;
    while filled < buffer.len() {
        match source.read(&mut buffer[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(filled)
}
/// Discard exactly `amount` bytes; false when the stream ends or fails first.
fn discard<R: Read>(source: &mut R, mut amount: u64) -> bool {
    let mut buffer = [0u8; 32768];
    while amount > 0 {
        let size = amount.min(buffer.len() as u64) as usize;
        if !matches!(fill(source, &mut buffer[..size]), Ok(n) if n == size) {
            return false;
        }
        amount -= size as u64;
    }
    true
}
fn padded(size: u64) -> Option<u64> {
    size.checked_next_multiple_of(TAR_BLOCK as u64)
}
fn c_string(field: &[u8]) -> &[u8] {
    field.split(|byte| *byte == 0).next().unwrap_or_default()
}
/// Go `archive/tar` octal parsing: trim spaces and NULs at both ends, stop at
/// the first NUL, parse base 8. The value may wrap negative, as in Go.
fn go_octal(field: &[u8]) -> Option<i64> {
    let start = field.iter().position(|b| !matches!(b, b' ' | 0));
    let Some(start) = start else { return Some(0) };
    let end = field.iter().rposition(|b| !matches!(b, b' ' | 0)).unwrap() + 1;
    let digits = c_string(&field[start..end]);
    if digits.is_empty() || !digits.iter().all(|b| (b'0'..=b'7').contains(b)) {
        return None;
    }
    let mut value = 0u64;
    for digit in digits {
        value = value.checked_mul(8)?.checked_add(u64::from(digit - b'0'))?;
    }
    Some(value as i64)
}
/// Go `archive/tar` numeric parsing: base-256 when the high bit is set.
fn go_numeric(field: &[u8]) -> Option<i64> {
    let Some(first) = field.first() else {
        return Some(0);
    };
    if first & 0x80 == 0 {
        return go_octal(field);
    }
    let invert = if first & 0x40 != 0 { 0xff } else { 0 };
    let mut value = 0u64;
    for (index, byte) in field.iter().enumerate() {
        let mut byte = byte ^ invert;
        if index == 0 {
            byte &= 0x7f;
        }
        if value >> 56 > 0 {
            return None;
        }
        value = value << 8 | u64::from(byte);
    }
    if value >> 63 > 0 {
        return None;
    }
    Some(if invert == 0xff {
        !(value as i64)
    } else {
        value as i64
    })
}
/// One header block as the engine's reader (Go `archive/tar`) sees it, and
/// whether Komizo's own reader (`tar` raw mode) reads the same name and
/// checksum from it. `None` where the engine's reader refuses the block.
struct TarHeader {
    kind: u8,
    name: Vec<u8>,
    size: i64,
    agreed: bool,
}
fn tar_header(block: &[u8; TAR_BLOCK]) -> Option<TarHeader> {
    let stored = go_octal(&block[148..156])?;
    let (mut unsigned, mut signed) = (0i64, 0i64);
    for (index, byte) in block.iter().enumerate() {
        let byte = if (148..156).contains(&index) {
            b' '
        } else {
            *byte
        };
        unsigned += i64::from(byte);
        signed += i64::from(byte as i8);
    }
    if stored != unsigned && stored != signed {
        return None;
    }
    let (magic, version, trailer) = (&block[257..263], &block[263..265], &block[508..512]);
    let ustar = magic == b"ustar\0" && trailer != b"tar\0";
    let star = magic == b"ustar\0" && trailer == b"tar\0";
    let gnu = magic == b"ustar " && version == b" \0";
    let size = go_numeric(&block[124..136])?;
    for field in [
        &block[100..108],
        &block[108..116],
        &block[116..124],
        &block[136..148],
    ] {
        go_numeric(field)?;
    }
    let mut name = c_string(&block[..100]).to_vec();
    let mut fallback = false;
    if ustar || star || gnu {
        go_numeric(&block[329..337])?;
        go_numeric(&block[337..345])?;
    }
    let prefix = if ustar {
        c_string(&block[345..500])
    } else if star {
        go_numeric(&block[476..488])?;
        go_numeric(&block[488..500])?;
        c_string(&block[345..476])
    } else if gnu {
        // Go reads a GNU header whose times do not parse as a pre-Go 1.8
        // header with a USTAR prefix.
        fallback = [&block[345..357], &block[357..369]]
            .iter()
            .any(|field| field[0] != 0 && go_numeric(field).is_none());
        let prefix = c_string(&block[345..500]);
        if fallback && prefix.is_ascii() {
            prefix
        } else {
            &[]
        }
    } else {
        &[]
    };
    if !prefix.is_empty() {
        name = [prefix, b"/", &name].concat();
    }
    let raw = tar::Header::from_byte_slice(block);
    let agreed = (ustar || (gnu && !fallback))
        && stored == unsigned
        && raw.cksum().ok() == u32::try_from(unsigned).ok()
        && *raw.path_bytes() == *name;
    Some(TarHeader {
        kind: block[156],
        name,
        size,
        agreed,
    })
}
/// Go `archive/tar` PAX record parsing (`%d %s=%s\n`); `None` where Go
/// refuses the extension.
fn pax_records(mut data: &[u8]) -> Option<Vec<(&[u8], &[u8])>> {
    let mut records = Vec::new();
    while !data.is_empty() {
        let space = data.iter().position(|byte| *byte == b' ')?;
        let length = std::str::from_utf8(&data[..space])
            .ok()?
            .parse::<i64>()
            .ok()?;
        if length < 5 || length as u64 > data.len() as u64 || length as usize <= space + 1 {
            return None;
        }
        let record = &data[space + 1..length as usize];
        let (body, newline) = record.split_at(record.len() - 1);
        if newline != b"\n" {
            return None;
        }
        let equals = body.iter().position(|byte| *byte == b'=')?;
        records.push((&body[..equals], &body[equals + 1..]));
        data = &data[length as usize..];
    }
    Some(records)
}

/// Count, without unpacking, the disk space a tar stream takes once unpacked.
///
/// Headers are read as the container engine's reader (Go `archive/tar`)
/// reads them: two zero blocks (or one before the end) end the stream; PAX
/// `x` records and GNU long names apply to the next member; `g` records apply
/// to none; a `'\0'` member named with a trailing `/` is a directory; link,
/// symlink, device, directory and FIFO members carry no content whatever
/// their size field says. Content is skipped, never held.
///
/// Each member is charged one 4 KiB block for its inode, its file content
/// and any `SCHILY.xattr.*` values rounded up to whole blocks, and one block
/// for each parent directory it implies that the previous member's path did
/// not already contain. Every header is also charged `TAR_HEADER_METADATA`.
///
/// The count is `Uncounted` (callers fall back to the policy bound) unless
/// every header is also read identically by Komizo's own raw reader, which
/// skips each member's size field: a header-only member with a nonzero size,
/// a `'\0'` or regular member named with a trailing `/`, a PAX `size`
/// override, a header whose name, size or checksum the two readers decode
/// differently, a STAR, V7 or pre-Go 1.8 GNU header, a member type the
/// engine's storage does not unpack, a stream the engine's reader refuses,
/// more than `max_headers` headers, more than `max_content` content bytes,
/// overflow, or the `deadline` all decline the count. A declined count never
/// stops the scan where the engine's reader would keep reading: the stream is
/// read on as the engine reads it, so a sparse member anywhere the engine
/// would reach yields `Sparse`. Scanning stops early only where the engine's
/// reader fails too, at the deadline, or at a bound only static archives set.
/// Memory is bounded by one block, one pending PAX extension and one GNU long
/// name (at most 1 MiB each), and the current and previous member names (at
/// most 1 MiB each); path components are compared in place.
pub fn tar_footprint<R: Read>(
    source: R,
    deadline: Instant,
    max_headers: u64,
    max_content: u64,
) -> Footprint {
    const BLOCK: u64 = super::capacity::STAGING_BLOCK;
    let mut source = Deadline { source, deadline };
    let mut block = [0u8; TAR_BLOCK];
    let (mut total, mut headers, mut content) = (0u64, 0u64, 0u64);
    let mut agreed = true;
    let mut previous = Vec::<u8>::new();
    let mut extension = None::<Vec<u8>>;
    let mut long_name = None::<Vec<u8>>;
    let blocks = |size: u64| size.saturating_add(BLOCK - 1) / BLOCK * BLOCK;
    let components = |name: &[u8]| {
        name.split(|byte| *byte == b'/')
            .filter(|part| !part.is_empty() && *part != b".")
            .count()
    };
    loop {
        match fill(&mut source, &mut block) {
            Ok(0) => break,
            Ok(TAR_BLOCK) => {}
            // A partial block: the engine's reader fails too. A read error is
            // the deadline or a broken stream, which fail the caller as well.
            _ => return Footprint::Uncounted,
        }
        if block.iter().all(|byte| *byte == 0) {
            match fill(&mut source, &mut block) {
                Ok(0) => break,
                Ok(TAR_BLOCK) if block.iter().all(|byte| *byte == 0) => break,
                // A zero block followed by data or a partial block: the
                // engine's reader refuses the stream.
                _ => return Footprint::Uncounted,
            }
        }
        let Some(header) = tar_header(&block) else {
            // The engine's reader refuses this header.
            return Footprint::Uncounted;
        };
        headers += 1;
        agreed &= header.agreed;
        total = total.saturating_add(TAR_HEADER_METADATA);
        let raw_size = tar::Header::from_byte_slice(&block).entry_size().ok();
        if headers > max_headers {
            // Only static archives set this bound, and `extract` refuses an
            // archive beyond it; images pass `u64::MAX`.
            return Footprint::Uncounted;
        }
        if matches!(header.kind, b'x' | b'g' | b'L' | b'K') {
            if !(0..=TAR_SPECIAL_MAX).contains(&header.size) {
                // A negative size or an extension over 1 MiB: the engine's
                // reader refuses it.
                return Footprint::Uncounted;
            }
            let size = header.size as u64;
            agreed &= raw_size == Some(size);
            content = content.saturating_add(size);
            if content > max_content {
                // Only static archives set this bound, and `extract` refuses
                // an archive beyond it; images pass `u64::MAX`.
                return Footprint::Uncounted;
            }
            let mut data = vec![0u8; size as usize];
            if !matches!(fill(&mut source, &mut data), Ok(n) if n == data.len())
                || !discard(&mut source, padded(size).unwrap() - size)
            {
                // Missing extension data: the engine's reader fails too.
                return Footprint::Uncounted;
            }
            match header.kind {
                b'L' => long_name = Some(c_string(&data).to_vec()),
                b'K' => {}
                kind => {
                    let Some(records) = pax_records(&data) else {
                        // A malformed PAX record: the engine's reader refuses.
                        return Footprint::Uncounted;
                    };
                    if records
                        .iter()
                        .any(|(key, _)| key.starts_with(b"GNU.sparse."))
                    {
                        return Footprint::Sparse;
                    }
                    if kind == b'g' {
                        // Go returns a global header as its own entry, which
                        // the engine's storage ignores; pending names lapse.
                        extension = None;
                        long_name = None;
                    } else {
                        extension = Some(data);
                    }
                }
            }
            continue;
        }
        let (mut name, mut size, mut xattrs) = (header.name, header.size, 0u64);
        if let Some(data) = extension.take() {
            // Go keeps the last value of a repeated key and ignores empty ones.
            for (key, value) in pax_records(&data).unwrap_or_default() {
                if value.is_empty() {
                    continue;
                }
                match key {
                    b"path" => name = value.to_vec(),
                    b"size" => {
                        agreed = false;
                        let Some(value) = std::str::from_utf8(value)
                            .ok()
                            .and_then(|value| value.parse::<i64>().ok())
                        else {
                            // An unparsable PAX size: the engine's reader
                            // refuses the member.
                            return Footprint::Uncounted;
                        };
                        size = value;
                    }
                    _ if key.starts_with(b"SCHILY.xattr.") => {
                        xattrs = xattrs.saturating_add(value.len() as u64)
                    }
                    _ => {}
                }
            }
        }
        if let Some(long) = long_name.take().filter(|long| !long.is_empty()) {
            name = long;
        }
        let mut kind = header.kind;
        if matches!(kind, 0 | b'0') && name.ends_with(b"/") {
            agreed = false;
        }
        if kind == 0 {
            kind = if name.ends_with(b"/") { b'5' } else { b'0' };
        }
        if kind == b'S' {
            return Footprint::Sparse;
        }
        let physical = match kind {
            b'1'..=b'6' => 0,
            b'0' => size,
            // Any other type is read by the engine's reader like a regular
            // member. Its storage skips whiteout-named members and `.` before
            // it refuses an unknown type, and the stream goes on, so decline
            // the count but keep reading as the engine reads.
            _ => {
                agreed = false;
                size
            }
        };
        let Ok(physical) = u64::try_from(physical) else {
            // A negative size: the engine's reader refuses the member.
            return Footprint::Uncounted;
        };
        agreed &= raw_size == Some(physical);
        content = content.saturating_add(physical);
        if content > max_content {
            // Only static archives set this bound, and `extract` refuses an
            // archive beyond it; images pass `u64::MAX`.
            return Footprint::Uncounted;
        }
        let shared = previous
            .split(|byte| *byte == b'/')
            .filter(|part| !part.is_empty() && *part != b".")
            .zip(
                name.split(|byte| *byte == b'/')
                    .filter(|part| !part.is_empty() && *part != b"."),
            )
            .take_while(|(a, b)| a == b)
            .count();
        let implied = components(&name).saturating_sub(1).saturating_sub(shared) as u64;
        total = total
            .saturating_add(BLOCK.saturating_mul(implied.saturating_add(1)))
            .saturating_add(blocks(physical))
            .saturating_add(blocks(xattrs));
        if total == u64::MAX {
            agreed = false;
        }
        previous = name;
        if !padded(physical).is_some_and(|amount| discard(&mut source, amount)) {
            // Missing member data: the engine's reader fails too.
            return Footprint::Uncounted;
        }
    }
    if agreed && Instant::now() < deadline {
        Footprint::Counted(total)
    } else {
        Footprint::Uncounted
    }
}

/// The counted footprint of one extraction of a verified static archive, or
/// `None` when it cannot be counted within the bounds `extract` enforces.
pub fn footprint(path: &Path, policy: &Policy, deadline: Instant) -> Result<Option<u64>> {
    let decoder = GzDecoder::new(BufReader::new(File::open(path)?));
    let counted = tar_footprint(decoder, deadline, 16384, policy.max_asset_bytes);
    ensure!(Instant::now() < deadline, "staging deadline exceeded");
    Ok(counted.bytes())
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
    const META: u64 = TAR_HEADER_METADATA;
    const END: [u8; 1024] = [0; 1024];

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
    fn records(records: &[(&str, &str)]) -> Vec<u8> {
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
        body
    }
    fn extension(archive: &mut tar::Builder<Vec<u8>>, kind: tar::EntryType, body: &[u8]) {
        let mut header = header(kind, body.len() as u64);
        archive
            .append_data(&mut header, "PaxHeaders/x", body)
            .unwrap();
    }
    /// One raw GNU header block with exactly this name and a valid unsigned
    /// checksum.
    fn raw(name: &str, kind: u8, size: u64) -> [u8; 512] {
        let header = header(tar::EntryType::new(kind), size);
        let mut block = *header.as_bytes();
        block[..100].fill(0);
        block[..name.len()].copy_from_slice(name.as_bytes());
        reseal(&mut block);
        block
    }
    fn reseal(block: &mut [u8; 512]) {
        block[148..156].fill(b' ');
        let sum: u32 = block.iter().map(|byte| u32::from(*byte)).sum();
        block[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    }
    fn hidden_directories(count: usize) -> Vec<u8> {
        (0..count)
            .flat_map(|index| raw(&format!("root/d{index:04}/"), b'5', 0))
            .collect()
    }
    fn stream(parts: &[&[u8]]) -> Vec<u8> {
        let mut bytes = parts.concat();
        bytes.extend(END);
        bytes
    }
    fn count(bytes: &[u8]) -> Footprint {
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
        assert_eq!(
            count(&bytes),
            Footprint::Counted(BLOCK * (1 + 3 + 4 + 1 + 1 + 1) + 6 * META)
        );
        // Plain directories are one block each.
        let plain = stream(&[&raw("root/", b'5', 0), &hidden_directories(64)]);
        assert_eq!(count(&plain), Footprint::Counted(65 * (BLOCK + META)));
    }

    #[test]
    fn long_names_pax_paths_and_extended_attributes_are_applied_like_the_engine() {
        let long = format!("{}/deep/file", "d".repeat(150));
        let mut archive = tar::Builder::new(Vec::new());
        member(&mut archive, &long, b"x");
        member(
            &mut archive,
            &format!("{}/deep/other", "d".repeat(150)),
            b"x",
        );
        let bytes = archive.into_inner().unwrap();
        // Two implied directories, then two members with one content block;
        // each member has a long-name header.
        assert_eq!(
            count(&bytes),
            Footprint::Counted(BLOCK * (2 + 2 + 2) + 4 * META)
        );
        let mut archive = tar::Builder::new(Vec::new());
        extension(
            &mut archive,
            tar::EntryType::XHeader,
            &records(&[
                ("path", "a/b/file"),
                ("SCHILY.xattr.user.note", &"v".repeat(5000)),
            ]),
        );
        member(&mut archive, "ignored", b"x");
        let bytes = archive.into_inner().unwrap();
        // Two implied directories, the member, its content and two blocks
        // of extended attributes.
        assert_eq!(
            count(&bytes),
            Footprint::Counted(BLOCK * (2 + 1 + 1 + 2) + 2 * META)
        );
        // A global header applies to no member, and pending names lapse.
        let mut archive = tar::Builder::new(Vec::new());
        extension(
            &mut archive,
            tar::EntryType::XHeader,
            &records(&[("path", "a/b/c")]),
        );
        extension(
            &mut archive,
            tar::EntryType::XGlobalHeader,
            &records(&[("path", "x/y/z")]),
        );
        member(&mut archive, "file", b"x");
        assert_eq!(
            count(&archive.into_inner().unwrap()),
            Footprint::Counted(2 * BLOCK + 3 * META)
        );
    }

    #[test]
    fn header_only_members_with_a_size_cannot_hide_members_from_the_count() {
        let hidden = hidden_directories(64);
        for kind in [b'1', b'2', b'3', b'4', b'5', b'6'] {
            let bytes = stream(&[&raw("root/entry", kind, hidden.len() as u64), &hidden]);
            assert_eq!(count(&bytes), Footprint::Uncounted, "{}", kind as char);
            // The engine reads the hidden bytes as headers; a sparse member
            // among them is still found.
            let sparse = stream(&[&raw("root/entry", kind, 512), &raw("root/hidden", b'S', 0)]);
            assert_eq!(count(&sparse), Footprint::Sparse, "{}", kind as char);
        }
        // A '\0' member named with a trailing slash is a directory to the
        // engine and a sized file to Komizo's own reader.
        for size in [hidden.len() as u64, 0] {
            let mut block = raw("root/", b'0', size);
            block[156] = 0;
            reseal(&mut block);
            let bytes = if size == 0 {
                stream(&[&block])
            } else {
                stream(&[&block, &hidden])
            };
            assert_eq!(count(&bytes), Footprint::Uncounted, "{size}");
        }
        let bytes = stream(&[&raw("root/", b'0', 0)]);
        assert_eq!(count(&bytes), Footprint::Uncounted, "regular with slash");
    }

    #[test]
    fn sparse_members_are_reported_wherever_the_engine_would_read_them() {
        let mut body = b"1\n10737418239\n1\n".to_vec();
        body.resize(512, 0);
        body.push(b'x');
        let mut archive = tar::Builder::new(Vec::new());
        extension(
            &mut archive,
            tar::EntryType::XHeader,
            &records(&[
                ("GNU.sparse.major", "1"),
                ("GNU.sparse.minor", "0"),
                ("GNU.sparse.name", "root/bomb"),
                ("GNU.sparse.realsize", "10737418240"),
            ]),
        );
        member(&mut archive, "root/GNUSparseFile.0/bomb", &body);
        assert_eq!(count(&archive.into_inner().unwrap()), Footprint::Sparse);
        let bytes = stream(&[&raw("root/old", b'S', 0)]);
        assert_eq!(count(&bytes), Footprint::Sparse);
        let mut archive = tar::Builder::new(Vec::new());
        extension(
            &mut archive,
            tar::EntryType::XGlobalHeader,
            &records(&[("GNU.sparse.realsize", "1")]),
        );
        assert_eq!(count(&archive.into_inner().unwrap()), Footprint::Sparse);
    }

    /// A PAX 1.0 sparse member declaring 10 GiB, without an end marker.
    fn pax_sparse_member() -> Vec<u8> {
        let mut body = b"1\n10737418239\n1\n".to_vec();
        body.resize(512, 0);
        body.push(b'x');
        let mut archive = tar::Builder::new(Vec::new());
        extension(
            &mut archive,
            tar::EntryType::XHeader,
            &records(&[
                ("GNU.sparse.major", "1"),
                ("GNU.sparse.minor", "0"),
                ("GNU.sparse.name", "a/bomb"),
                ("GNU.sparse.realsize", "10737418240"),
            ]),
        );
        member(&mut archive, "a/GNUSparseFile.0/bomb", &body);
        let bytes = archive.into_inner().unwrap();
        bytes[..bytes.len() - END.len()].to_vec()
    }

    #[test]
    fn members_the_engine_skips_cannot_hide_a_later_sparse_member() {
        let sparse = pax_sparse_member();
        // Whiteout-named members of any type are handled by the engine's
        // whiteout converter before its type check, and unpacking goes on.
        for kind in [b'7', b'V', b'D'] {
            let bytes = stream(&[&raw("a/", b'5', 0), &raw("a/.wh.x", kind, 0), &sparse]);
            assert_eq!(count(&bytes), Footprint::Sparse, "{}", kind as char);
        }
        // A member named `.` is skipped by the engine, whatever its type.
        for kind in [b'5', b'7'] {
            let bytes = stream(&[&raw(".", kind, 0), &sparse]);
            assert_eq!(count(&bytes), Footprint::Sparse, "{}", kind as char);
        }
        // An unknown type's data is skipped exactly as the engine's reader
        // skips it, so the header after it is still read.
        let mut data = vec![b'h'; 600];
        data.resize(1024, 0);
        let bytes = stream(&[&raw("a/.wh.y", b'7', 600), &data, &raw("a/old", b'S', 0)]);
        assert_eq!(count(&bytes), Footprint::Sparse);
        // Without a sparse member the count is still declined.
        let bytes = stream(&[&raw("a/", b'5', 0), &raw("a/.wh.x", b'7', 0)]);
        assert_eq!(count(&bytes), Footprint::Uncounted);
    }

    #[test]
    fn member_types_the_engine_does_not_unpack_decline() {
        for kind in [b'7', b'D', b'V', b'M', b'N', b'Z'] {
            let bytes = stream(&[&raw("root/entry", kind, 0)]);
            assert_eq!(count(&bytes), Footprint::Uncounted, "{}", kind as char);
        }
    }

    #[test]
    fn headers_the_two_readers_decode_differently_decline() {
        let plain = raw("file", b'0', 0);
        assert_eq!(count(&stream(&[&plain])), Footprint::Counted(BLOCK + META));
        // PAX size override.
        let mut archive = tar::Builder::new(Vec::new());
        extension(
            &mut archive,
            tar::EntryType::XHeader,
            &records(&[("size", "0")]),
        );
        member(&mut archive, "file", b"");
        assert_eq!(count(&archive.into_inner().unwrap()), Footprint::Uncounted);
        // Base-256 size that only the engine's reader decodes in full.
        let mut block = plain;
        block[124..136].copy_from_slice(&[0x80, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 5]);
        reseal(&mut block);
        assert_eq!(count(&stream(&[&block])), Footprint::Uncounted, "base-256");
        // A size field with a leading NUL.
        let mut block = plain;
        block[124..136].copy_from_slice(b"\x0000000000000");
        reseal(&mut block);
        assert_eq!(
            count(&stream(&[&block])),
            Footprint::Uncounted,
            "leading NUL"
        );
        // A checksum only the signed sum matches.
        let mut block = plain;
        block[20] = 0xc3;
        block[148..156].fill(b' ');
        let signed: i64 = block.iter().map(|byte| i64::from(*byte as i8)).sum();
        block[148..156].copy_from_slice(format!("{signed:06o}\0 ").as_bytes());
        assert_eq!(count(&stream(&[&block])), Footprint::Uncounted, "signed");
        // STAR, V7, and a USTAR prefix Komizo's reader ignores.
        let mut star = *tar::Header::new_ustar().as_bytes();
        star[..9].copy_from_slice(b"root/file");
        star[156] = b'0';
        star[100..108].copy_from_slice(b"0000644\0");
        star[124..136].copy_from_slice(b"00000000000\0");
        let mut ustar = star;
        reseal(&mut ustar);
        assert_eq!(
            count(&stream(&[&ustar])),
            Footprint::Counted(2 * BLOCK + META)
        );
        star[508..512].copy_from_slice(b"tar\0");
        reseal(&mut star);
        assert_eq!(count(&stream(&[&star])), Footprint::Uncounted, "star");
        let mut v7 = ustar;
        v7[257..265].fill(0);
        reseal(&mut v7);
        assert_eq!(count(&stream(&[&v7])), Footprint::Uncounted, "v7");
        let mut prefixed = ustar;
        prefixed[263..265].copy_from_slice(b"  ");
        prefixed[345..349].copy_from_slice(b"base");
        reseal(&mut prefixed);
        assert_eq!(count(&stream(&[&prefixed])), Footprint::Uncounted, "prefix");
        // A GNU header whose times do not parse is read with a prefix.
        let mut fallback = plain;
        fallback[345..349].copy_from_slice(b"base");
        reseal(&mut fallback);
        assert_eq!(
            count(&stream(&[&fallback])),
            Footprint::Uncounted,
            "fallback"
        );
    }

    #[test]
    fn streams_the_engine_refuses_or_bounds_are_exceeded_decline() {
        let mut archive = tar::Builder::new(Vec::new());
        member(&mut archive, "file", &[b'x'; 2000]);
        let bytes = archive.into_inner().unwrap();
        assert_eq!(count(&bytes[..1024]), Footprint::Uncounted, "truncated");
        let mut changed = bytes.clone();
        changed[0] ^= 1;
        assert_eq!(count(&changed), Footprint::Uncounted, "checksum");
        assert_eq!(count(b"not a tar stream"), Footprint::Uncounted, "short");
        let zero_then_data = [&[0u8; 512][..], &raw("file", b'0', 0)].concat();
        assert_eq!(count(&zero_then_data), Footprint::Uncounted, "zero block");
        let tar = |max_headers, max_content, deadline| {
            tar_footprint(Cursor::new(&bytes), deadline, max_headers, max_content)
        };
        assert_eq!(tar(0, u64::MAX, later()), Footprint::Uncounted, "headers");
        assert_eq!(tar(1, 1999, later()), Footprint::Uncounted, "content");
        assert_eq!(
            tar(1, 2000, Instant::now()),
            Footprint::Uncounted,
            "deadline"
        );
        assert_eq!(tar(1, 2000, later()), Footprint::Counted(2 * BLOCK + META));
        // The engine reads extensions of up to 1 MiB.
        let mut archive = tar::Builder::new(Vec::new());
        let name = records(&[("path", &"n".repeat(70 << 10))]);
        extension(&mut archive, tar::EntryType::XHeader, &name);
        member(&mut archive, "file", b"");
        assert_eq!(
            count(&archive.into_inner().unwrap()),
            Footprint::Counted(BLOCK + 2 * META)
        );
        let mut archive = tar::Builder::new(Vec::new());
        extension(
            &mut archive,
            tar::EntryType::XHeader,
            &vec![b'a'; (1 << 20) + 1],
        );
        member(&mut archive, "file", b"");
        assert_eq!(count(&archive.into_inner().unwrap()), Footprint::Uncounted);
    }

    #[test]
    fn counting_reads_through_the_end_marker_only() {
        let mut archive = tar::Builder::new(Vec::new());
        member(&mut archive, "file", b"x");
        let mut bytes = archive.into_inner().unwrap();
        let end = bytes.len();
        bytes.extend(b"trailing payload");
        let mut source = Cursor::new(&bytes);
        assert_eq!(
            tar_footprint(&mut source, later(), u64::MAX, u64::MAX),
            Footprint::Counted(2 * BLOCK + META)
        );
        assert_eq!(source.position(), end as u64);
        assert_eq!(count(&[0; 1024]), Footprint::Counted(0));
        assert_eq!(count(&[0; 512]), Footprint::Counted(0));
        assert_eq!(count(&[]), Footprint::Counted(0));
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
        assert_eq!(
            footprint(&path, &policy, later()).unwrap(),
            Some(2 * BLOCK + META)
        );
        policy.max_asset_bytes = 4;
        assert_eq!(footprint(&path, &policy, later()).unwrap(), None);
        assert!(footprint(&path, &policy, Instant::now()).is_err());
    }
}
