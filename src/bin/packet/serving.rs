use super::{Result, STATIC_BYTES, regular};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use flate2::read::GzDecoder;
use regex::Regex;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::io::Read;
use std::path::Path;

const PLACEHOLDER: &str = "__APP_SCRIPT_HASHES__";
const HEADER: &str = "/headers/Content-Security-Policy";
const MAX_HTML: u64 = 8 << 20;
const MAX_TOTAL_HTML: u64 = 64 << 20;

pub(super) fn bind_inline_hashes(mut serving: Value, archive: &Path) -> Result<Value> {
    let policy = serving
        .pointer(HEADER)
        .and_then(Value::as_str)
        .filter(|value| value.matches(PLACEHOLDER).count() == 1)
        .ok_or("Generated serving metadata needs a tracked CSP with one inline hash placeholder")?;
    let script = Regex::new(r"(?is)<script([^>]*)>(.*?)</script>")?;
    let external = Regex::new(r"(?i)\bsrc\s*=")?;
    let mut hashes = BTreeSet::new();
    let mut remaining = MAX_TOTAL_HTML;
    let mut static_files = tar::Archive::new(GzDecoder::new(regular(archive, STATIC_BYTES)?));
    for member in static_files.entries()? {
        let member = member?;
        if member.path()?.extension().and_then(|value| value.to_str()) != Some("html") {
            continue;
        }
        let size = member.size();
        if size > MAX_HTML || size > remaining || !member.header().entry_type().is_file() {
            return Err("Static HTML exceeds the serving metadata limits".into());
        }
        remaining -= size;
        let mut contents = String::new();
        member.take(size).read_to_string(&mut contents)?;
        // The build's text export uses universal newlines before hashing scripts.
        let contents = contents.replace("\r\n", "\n").replace('\r', "\n");
        for captures in script.captures_iter(&contents) {
            if !captures[2].is_empty() && !external.is_match(&captures[1]) {
                let digest = STANDARD.encode(Sha256::digest(captures[2].as_bytes()));
                hashes.insert(format!("'sha256-{digest}'"));
            }
        }
    }
    if hashes.is_empty() {
        return Err("The static packet member has no inline scripts to bind".into());
    }
    let expanded = policy.replace(
        PLACEHOLDER,
        &hashes.into_iter().collect::<Vec<_>>().join(" "),
    );
    *serving.pointer_mut(HEADER).ok_or("Missing serving CSP")? = Value::String(expanded);
    Ok(serving)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::fs::{File, write};

    #[test]
    fn generated_serving_preserves_the_policy_and_hashes_only_packaged_inline_scripts() {
        let temporary = tempfile::tempdir().unwrap();
        let archive = temporary.path().join("static.tar.gz");
        let mut tar = tar::Builder::new(flate2::write::GzEncoder::new(
            File::create(&archive).unwrap(),
            flate2::Compression::fast(),
        ));
        let html = b"<script src='external.js'></script><script>window.ready=true;</script>";
        let mut header = tar::Header::new_ustar();
        header.set_size(html.len() as u64);
        header.set_mode(0o644);
        tar.append_data(&mut header, "index.html", html.as_slice())
            .unwrap();
        tar.into_inner().unwrap().finish().unwrap();
        let declared = json!({"fallbacks": ["/index.html"], "headers": {
            "X-Frame-Options": "DENY",
            "Content-Security-Policy": "script-src 'self' __APP_SCRIPT_HASHES__; object-src 'none'",
        }});
        let hash = STANDARD.encode(Sha256::digest(b"window.ready=true;"));
        let serving = bind_inline_hashes(declared.clone(), &archive).unwrap();
        assert_eq!(serving["fallbacks"], declared["fallbacks"]);
        assert_eq!(serving["headers"]["X-Frame-Options"], "DENY");
        assert_eq!(
            serving.pointer(HEADER).unwrap(),
            &format!("script-src 'self' 'sha256-{hash}'; object-src 'none'")
        );
        assert!(bind_inline_hashes(serving, &archive).is_err());
        write(&archive, b"not an archive").unwrap();
        assert!(bind_inline_hashes(declared, &archive).is_err());
    }
}
