use super::{
    failure,
    model::MAX_DOCUMENT_BYTES,
    store::{protected_directory, read_protected},
};
use anyhow::{Result, anyhow, ensure};
use std::{
    fs::{self, OpenOptions},
    io::{Read, Write},
    net::Shutdown,
    os::{
        fd::AsRawFd,
        unix::{
            fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt},
            net::{UnixListener, UnixStream},
        },
    },
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

pub const SOCKET: &str = "/run/komizo/control.sock";

#[cfg(target_os = "linux")]
pub fn peer_uid(stream: &UnixStream) -> Result<u32> {
    let mut credentials = libc::ucred {
        pid: 0,
        uid: u32::MAX,
        gid: u32::MAX,
    };
    let mut size = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let status = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut credentials as *mut libc::ucred).cast(),
            &mut size,
        )
    };
    ensure!(
        status == 0 && size as usize == std::mem::size_of::<libc::ucred>(),
        "kernel peer identity is unavailable"
    );
    Ok(credentials.uid)
}
#[cfg(not(target_os = "linux"))]
pub fn peer_uid(_: &UnixStream) -> Result<u32> {
    Err(anyhow!(
        "host submission requires Linux kernel peer credentials"
    ))
}

pub fn submit(
    input: &mut dyn Read,
    output: &mut dyn Write,
    diagnostics: &mut dyn Write,
) -> Result<()> {
    let mut body = Vec::new();
    input
        .take(MAX_DOCUMENT_BYTES as u64 + 1)
        .read_to_end(&mut body)?;
    ensure!(
        body.len() <= MAX_DOCUMENT_BYTES && !body.is_empty(),
        "submission exceeds its document bound"
    );
    let metadata = fs::symlink_metadata(SOCKET)?;
    ensure!(
        metadata.file_type().is_socket() && metadata.uid() == 0 && metadata.mode() & 0o007 == 0,
        "submission socket is not protected"
    );
    let mut stream = UnixStream::connect(SOCKET)?;
    stream.set_read_timeout(Some(Duration::from_secs(1560)))?;
    stream.set_write_timeout(Some(Duration::from_secs(15)))?;
    stream.write_all(&body)?;
    stream.shutdown(Shutdown::Write)?;
    relay(&mut stream, output, diagnostics)
}

fn line(stream: &mut dyn Read) -> Result<Vec<u8>> {
    let mut header = Vec::new();
    loop {
        let mut byte = [0u8; 1];
        let n = stream.read(&mut byte)?;
        ensure!(
            n == 1 && header.len() < MAX_DOCUMENT_BYTES,
            "invalid daemon response framing"
        );
        if byte[0] == b'\n' {
            return Ok(header);
        }
        header.push(byte[0]);
    }
}

/// Copy one daemon response to stdout. The daemon may send one diagnostic
/// line first; it goes to `diagnostics`, so stdout is the same with or
/// without it.
fn relay(stream: &mut dyn Read, output: &mut dyn Write, diagnostics: &mut dyn Write) -> Result<()> {
    let mut header = line(stream)?;
    let mut value = crate::strict::value(&header, MAX_DOCUMENT_BYTES)?;
    if value["kind"] == "komizo.diagnostic" {
        ensure!(failure::is_diagnostic(&header), "invalid daemon diagnostic");
        // The diagnostic is advisory: losing it must never lose the receipt.
        let _ = diagnostics
            .write_all(&header)
            .and_then(|()| diagnostics.write_all(b"\n"))
            .and_then(|()| diagnostics.flush());
        header = line(stream)?;
        value = crate::strict::value(&header, MAX_DOCUMENT_BYTES)?;
        ensure!(
            value["kind"] != "komizo.diagnostic",
            "invalid daemon response framing"
        );
    }
    output.write_all(&header)?;
    output.write_all(b"\n")?;
    // Exports can exceed the JSON response bound. A small typed first line
    // controls exactly how many following bytes the bridge may copy.
    if value["kind"] == "komizo.export" {
        let size = value["size_bytes"]
            .as_u64()
            .filter(|n| *n <= 64u64 << 30)
            .ok_or_else(|| anyhow!("export size is invalid"))?;
        let count = std::io::copy(&mut (&mut *stream).take(size), output)?;
        ensure!(count == size, "export ended before its declared size");
    }
    let mut tail = [0u8; 1];
    ensure!(
        stream.read(&mut tail)? == 0,
        "daemon response has unexpected trailing bytes"
    );
    ensure!(value["kind"] != "komizo.error", "host refused submission");
    Ok(())
}

pub type Completion = Box<dyn FnOnce(&mut UnixStream) -> Result<()> + Send>;

pub fn serve(
    socket: &Path,
    gid: u32,
    handler: impl Fn(Vec<u8>, u32) -> Result<Completion> + Send + Sync + 'static,
    ready: impl FnOnce() -> Result<()>,
) -> Result<()> {
    ensure!(
        unsafe { libc::geteuid() } == 0 && socket == Path::new(SOCKET),
        "daemon requires the fixed protected root socket"
    );
    let parent = socket.parent().unwrap();
    protected_directory(parent)?;
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(parent.join("daemon.lock"))?;
    ensure!(
        unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0,
        "another root daemon holds the socket lease"
    );
    fs::set_permissions(parent, fs::Permissions::from_mode(0o750))?;
    let parent_c = std::ffi::CString::new(parent.as_os_str().as_encoded_bytes())?;
    ensure!(
        unsafe { libc::chown(parent_c.as_ptr(), 0, gid) } == 0,
        "cannot assign submission directory group"
    );
    if let Ok(metadata) = fs::symlink_metadata(socket) {
        ensure!(
            metadata.file_type().is_socket() && metadata.uid() == 0,
            "refusing unsafe socket replacement"
        );
        fs::remove_file(socket)?;
    }
    let listener = UnixListener::bind(socket)?;
    let socket_c = std::ffi::CString::new(socket.as_os_str().as_encoded_bytes())?;
    ensure!(
        unsafe { libc::chown(socket_c.as_ptr(), 0, gid) } == 0,
        "cannot assign submission socket group"
    );
    fs::set_permissions(socket, fs::Permissions::from_mode(0o660))?;
    ready()?;
    let handler = Arc::new(handler);
    let active = Arc::new(AtomicUsize::new(0));
    let readers = Arc::new(AtomicUsize::new(0));
    for incoming in listener.incoming() {
        let mut stream = incoming?;
        if active.fetch_add(1, Ordering::AcqRel) >= 32 {
            active.fetch_sub(1, Ordering::AcqRel);
            continue;
        }
        let handler = handler.clone();
        let active = active.clone();
        let readers = readers.clone();
        std::thread::spawn(move || {
            struct Permit(Arc<AtomicUsize>);
            impl Drop for Permit {
                fn drop(&mut self) {
                    self.0.fetch_sub(1, Ordering::AcqRel);
                }
            }
            let _permit = Permit(active);
            let result = (|| -> Result<()> {
                ensure!(
                    readers.fetch_add(1, Ordering::AcqRel) < 4 || {
                        readers.fetch_sub(1, Ordering::AcqRel);
                        false
                    },
                    "host admission readers are busy"
                );
                let reader_permit = Permit(readers);
                let uid = peer_uid(&stream)?;
                stream.set_read_timeout(Some(Duration::from_secs(10)))?;
                stream.set_write_timeout(Some(Duration::from_secs(30)))?;
                let mut body = Vec::new();
                (&mut stream)
                    .take(MAX_DOCUMENT_BYTES as u64 + 1)
                    .read_to_end(&mut body)?;
                ensure!(
                    !body.is_empty() && body.len() <= MAX_DOCUMENT_BYTES,
                    "invalid submission document bound"
                );
                let completion = handler(body, uid)?;
                drop(reader_permit);
                completion(&mut stream)
            })();
            if let Err(error) = result {
                // Only an authenticated refusal carries a diagnostic; the
                // refusal frame itself never changes.
                if let Some(diagnostic) = error.downcast_ref::<failure::Diagnostic>() {
                    let _ = diagnostic.write(&mut stream);
                }
                let _ = stream.write_all(
                    b"{\"kind\":\"komizo.error\",\"version\":1,\"code\":\"request_refused\"}\n",
                );
            }
        });
    }
    drop(lock);
    Ok(())
}

pub fn submission_gid(path: &Path) -> Result<u32> {
    let body = read_protected(path, 4096)?;
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Config {
        kind: String,
        version: u32,
        submission_gid: u32,
    }
    let config: Config = serde_json::from_value(crate::strict::value(&body, 4096)?)?;
    ensure!(
        config.kind == "komizo.controller" && config.version == 1 && config.submission_gid > 0,
        "invalid protected controller configuration"
    );
    Ok(config.submission_gid)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::deployment::failure::{Diagnostic, Reason};

    fn relayed(response: &[u8]) -> (Result<()>, Vec<u8>, Vec<u8>) {
        let (mut output, mut diagnostics) = (Vec::new(), Vec::new());
        let result = relay(&mut &response[..], &mut output, &mut diagnostics);
        (result, output, diagnostics)
    }

    fn with_line(line: &Diagnostic, frame: &[u8]) -> Vec<u8> {
        let mut response = Vec::new();
        line.write(&mut response).unwrap();
        response.extend_from_slice(frame);
        response
    }

    #[test]
    fn diagnostic_line_reaches_stderr_and_leaves_stdout_identical() {
        let line = Diagnostic::failure(&"a".repeat(32), "staging", &Reason::DeadlineExceeded);
        let refusal = b"{\"kind\":\"komizo.error\",\"version\":1,\"code\":\"request_refused\"}\n";
        let receipt = b"{\"kind\":\"komizo.operation\",\"ok\":false}\n";
        let mut export = b"{\"kind\":\"komizo.export\",\"size_bytes\":3}\n".to_vec();
        export.extend_from_slice(b"abc");
        for frame in [&refusal[..], &receipt[..], &export[..]] {
            let (plain, plain_output, plain_diagnostics) = relayed(frame);
            let (diagnosed, output, diagnostics) = relayed(&with_line(&line, frame));
            assert_eq!(plain.is_ok(), diagnosed.is_ok());
            assert_eq!(output, plain_output);
            assert_eq!(output, frame);
            assert!(plain_diagnostics.is_empty());
            let mut expected = line.line().to_vec();
            expected.push(b'\n');
            assert_eq!(diagnostics, expected);
        }
        assert!(relayed(refusal).0.is_err());
        assert!(relayed(receipt).0.is_ok());
    }

    #[test]
    fn a_failing_diagnostic_writer_never_loses_the_receipt() {
        struct Broken;
        impl Write for Broken {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::ErrorKind::BrokenPipe.into())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Err(std::io::ErrorKind::BrokenPipe.into())
            }
        }
        let line = Diagnostic::failure(&"a".repeat(32), "jobs", &Reason::Unclassified);
        let receipt = b"{\"kind\":\"komizo.operation\",\"ok\":false}\n";
        let mut output = Vec::new();
        relay(
            &mut &with_line(&line, receipt)[..],
            &mut output,
            &mut Broken,
        )
        .unwrap();
        assert_eq!(output, receipt);
    }

    /// The submit before diagnostics read one line and required end of stream
    /// after it. Daemon and submit are one installed binary, so a new daemon
    /// behind an old submit only occurs while the binary is being swapped,
    /// which the upgrade procedure does with the controller stopped.
    #[test]
    fn a_submit_without_diagnostic_support_rejects_the_line() {
        fn previous(stream: &mut dyn Read, output: &mut dyn Write) -> Result<()> {
            let header = line(stream)?;
            let value = crate::strict::value(&header, MAX_DOCUMENT_BYTES)?;
            output.write_all(&header)?;
            output.write_all(b"\n")?;
            let mut tail = [0u8; 1];
            ensure!(
                stream.read(&mut tail)? == 0,
                "daemon response has unexpected trailing bytes"
            );
            ensure!(value["kind"] != "komizo.error", "host refused submission");
            Ok(())
        }
        let receipt = b"{\"kind\":\"komizo.operation\",\"ok\":false}\n";
        assert!(previous(&mut &receipt[..], &mut Vec::new()).is_ok());
        let line = Diagnostic::failure(&"a".repeat(32), "jobs", &Reason::Unclassified);
        let error = previous(&mut &with_line(&line, receipt)[..], &mut Vec::new()).unwrap_err();
        assert_eq!(
            error.to_string(),
            "daemon response has unexpected trailing bytes"
        );
    }

    /// `komizo-box` prints a failed submit as one `{error:#}` line on the
    /// same stderr as the diagnostic. It must never look like a JSON line.
    #[test]
    fn submit_errors_print_as_one_line_that_is_not_json() {
        let line = Diagnostic::refusal(&Reason::ActiveOperation);
        let refusal = b"{\"kind\":\"komizo.error\",\"version\":1,\"code\":\"request_refused\"}\n";
        let mut nested = b"{\"kind\":\"x\",\"a\":".to_vec();
        nested.extend(std::iter::repeat_n(b'[', 64));
        nested.push(b'\n');
        for response in [
            with_line(&line, refusal),
            with_line(&line, &with_line(&line, refusal)),
            b"{\"kind\":\"komizo.diagnostic\",\"secret\":\"PRIVATE\"}\n".to_vec(),
            b"{\"kind\":\"a\",\"kind\":\"b\"}\n".to_vec(),
            b"{\"kind\":\"komizo.operation\"}\n{\"x\":1}\n".to_vec(),
            b"{not json PRIVATE}\n".to_vec(),
            nested,
            b"{\"kind\":\"komizo.export\",\"size_bytes\":9}\nabc".to_vec(),
            Vec::new(),
        ] {
            let error = relay(&mut &response[..], &mut Vec::new(), &mut Vec::new()).unwrap_err();
            let printed = format!("komizo-box: {error:#}");
            assert!(
                !printed.contains('\n') && !printed.contains('{'),
                "{printed}"
            );
            assert!(!printed.contains("PRIVATE"), "{printed}");
        }
    }

    #[test]
    fn malformed_or_repeated_diagnostics_are_framing_errors() {
        let line = Diagnostic::refusal(&Reason::ActiveOperation);
        let receipt = b"{\"kind\":\"komizo.operation\",\"ok\":true}\n";
        let twice = with_line(&line, &with_line(&line, receipt));
        assert!(relayed(&twice).0.is_err());
        let mut oversized = b"{\"kind\":\"komizo.diagnostic\",\"version\":1,\"pad\":\"".to_vec();
        oversized.extend_from_slice("x".repeat(failure::MAX_DIAGNOSTIC_BYTES).as_bytes());
        oversized.extend_from_slice(b"\"}\n");
        oversized.extend_from_slice(receipt);
        let (result, output, diagnostics) = relayed(&oversized);
        assert!(result.is_err() && output.is_empty() && diagnostics.is_empty());
        let mut alone = Vec::new();
        line.write(&mut alone).unwrap();
        assert!(relayed(&alone).0.is_err());
    }
}
