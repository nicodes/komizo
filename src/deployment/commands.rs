use super::{model::*, render, validation::*};
use anyhow::{Result, anyhow, ensure};
use std::{
    collections::BTreeMap,
    fs::OpenOptions,
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
};

pub(super) fn read_document(path: &str, maximum: usize) -> Result<Vec<u8>> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)?;
    let before = file.metadata()?;
    ensure!(
        before.is_file() && before.len() <= maximum as u64,
        "selected document is not a bounded ordinary file"
    );
    let mut body = Vec::new();
    (&mut file)
        .take(maximum as u64 + 1)
        .read_to_end(&mut body)?;
    let after = file.metadata()?;
    ensure!(
        body.len() <= maximum
            && body.len() as u64 == before.len()
            && (
                before.dev(),
                before.ino(),
                before.len(),
                before.mtime(),
                before.mtime_nsec(),
                before.ctime(),
                before.ctime_nsec()
            ) == (
                after.dev(),
                after.ino(),
                after.len(),
                after.mtime(),
                after.mtime_nsec(),
                after.ctime(),
                after.ctime_nsec()
            ),
        "selected document changed or exceeds bounds"
    );
    Ok(body)
}

/// Name the document whose JSON syntax failed. serde's syntax messages carry
/// only a position, never document text.
fn json(value: Result<serde_json::Value>, document: &str) -> Result<serde_json::Value> {
    value.map_err(|error| match error.downcast_ref::<serde_json::Error>() {
        Some(syntax) => anyhow!("selected {document} is not valid JSON: {syntax}"),
        None => error,
    })
}

/// A key written by the document's author is printed only when it cannot
/// break the line, forge output or carry an arbitrary value.
fn key(key: &str) -> &str {
    if (1..=64).contains(&key.len())
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
    {
        key
    } else {
        "<key>"
    }
}

fn field_path(path: &serde_path_to_error::Path) -> String {
    use serde_path_to_error::Segment;
    let mut out = String::new();
    for segment in path {
        match segment {
            Segment::Seq { index } => out.push_str(&format!("[{index}]")),
            Segment::Map { key: name } | Segment::Enum { variant: name } => {
                if !out.is_empty() {
                    out.push('.');
                }
                out.push_str(key(name));
            }
            Segment::Unknown => {
                if !out.is_empty() {
                    out.push('.');
                }
                out.push('?');
            }
        }
    }
    if out.is_empty() { ".".into() } else { out }
}

/// Decode an owner-supplied document, naming the field that does not fit.
/// The refusal is one line of printable ASCII and never repeats a value.
fn typed<T: serde::de::DeserializeOwned>(value: serde_json::Value, document: &str) -> Result<T> {
    serde_path_to_error::deserialize(value).map_err(|error| {
        let message = format!(
            "selected {document} has invalid schema or field types: field {}: {}",
            field_path(error.path()),
            schema_reason(&error.inner().to_string())
        );
        anyhow!(
            "{}",
            message
                .chars()
                .map(|c| if c == ' ' || c.is_ascii_graphic() {
                    c
                } else {
                    '?'
                })
                .collect::<String>()
        )
    })
}

/// Keep serde's expectation, which names only schema items, and drop the
/// rejected value or key it quotes unless that key is safe to print.
fn schema_reason(message: &str) -> String {
    for kind in ["invalid type", "invalid value", "unknown variant"] {
        if message.starts_with(kind) {
            // The expectation follows the quoted value, so split at the last
            // separator in case the value itself contains one.
            return match message.rsplit_once(", expected ") {
                Some((_, expected)) => format!("{kind}, expected {expected}"),
                None => kind.into(),
            };
        }
    }
    if let Some(rest) = message.strip_prefix("unknown field `") {
        return match unknown_field(rest) {
            Some((name, ending)) => format!("unknown field `{}{ending}", key(name)),
            None => "unknown field".into(),
        };
    }
    if let Some(name) = message
        .strip_prefix("duplicate field `")
        .and_then(|rest| rest.strip_suffix('`'))
    {
        return format!("duplicate field `{}`", key(name));
    }
    if message.starts_with("missing field `") || message.starts_with("invalid length ") {
        message.into()
    } else {
        "invalid content".into()
    }
}

/// Split serde's unknown field message after its opening backtick into the
/// author's key and serde's fixed ending, anchored at the end of the message.
/// Every listed name must itself be a safe key, so the separator before the
/// list is the last one in the message, and anything a key adds before it
/// stays inside the key, which is then printed only if safe.
fn unknown_field(rest: &str) -> Option<(&str, &str)> {
    const NONE: &str = "`, there are no fields";
    const EXPECTED: &str = "`, expected ";
    if let Some(name) = rest.strip_suffix(NONE) {
        return Some((name, NONE));
    }
    let split = rest.rfind(EXPECTED)?;
    let list = &rest[split + EXPECTED.len()..];
    let quoted = |name: &str| {
        name.strip_prefix('`')
            .and_then(|name| name.strip_suffix('`'))
            .is_some_and(|name| !name.contains('`') && key(name) == name)
    };
    let listed = match list.strip_prefix("one of ") {
        Some(names) => {
            let names: Vec<_> = names.split(", ").collect();
            names.len() > 2 && names.into_iter().all(quoted)
        }
        None => match list.split_once(" or ") {
            Some((first, second)) => quoted(first) && quoted(second),
            None => quoted(list),
        },
    };
    listed.then(|| (&rest[..split], &rest[split..]))
}

fn release(body: &[u8]) -> Result<ReleaseDocument> {
    typed::<Release>(
        json(bounded_value(body, MAX_DOCUMENT_BYTES), "release")?,
        "release",
    )?;
    read_release(body)
}

fn policy(args: &[String], out: &mut dyn Write) -> Result<()> {
    ensure!(
        args.len() == 4 || (args.len() == 6 && args[4] == "--instance"),
        "policy validation requires POLICY RELEASE and optional --instance INST"
    );
    let instance = if args.len() == 6 {
        &args[5]
    } else {
        "production"
    };
    ensure!(
        instance == "production"
            || instance.strip_prefix("pr-").is_some_and(|number| number
                .parse::<u64>()
                .is_ok_and(|value| value > 0 && value.to_string() == number)),
        "invalid policy validation instance"
    );
    let raw = json(
        crate::strict::value(
            &read_document(&args[2], MAX_DOCUMENT_BYTES)?,
            MAX_DOCUMENT_BYTES,
        ),
        "policy",
    )?;
    let policy: Policy = typed(raw.clone(), "policy")?;
    let release = release(&read_document(&args[3], MAX_DOCUMENT_BYTES)?)?;
    policy.admit(&release.release, instance)?;
    serde_json::to_writer(
        &mut *out,
        &serde_json::json!({"kind":"komizo.policy-validation","version":1,"ok":true,"application":policy.application,"instance":instance,"policy_digest":document_digest(&canonical(&raw)?),"release_digest":release.digest}),
    )?;
    out.write_all(b"\n")?;
    Ok(())
}

/// Validate explicit policy files alone and as one host's complete set.
fn policy_set(args: &[String], out: &mut dyn Write) -> Result<()> {
    ensure!(
        args.iter().all(|path| !path.starts_with("--")),
        "policy check takes only policy files"
    );
    let mut policies = Vec::new();
    let mut summary = Vec::new();
    for path in args {
        let raw = json(
            crate::strict::value(
                &read_document(path, MAX_DOCUMENT_BYTES)?,
                MAX_DOCUMENT_BYTES,
            ),
            "policy",
        )?;
        let policy: Policy = typed(raw.clone(), "policy")?;
        policy.validate()?;
        summary.push(serde_json::json!({"application":policy.application,"policy_digest":document_digest(&canonical(&raw)?)}));
        policies.push(policy);
    }
    super::udp::validate_policy_set(&policies)?;
    serde_json::to_writer(
        &mut *out,
        &serde_json::json!({"kind":"komizo.policy-set-validation","version":1,"ok":true,"policies":summary}),
    )?;
    out.write_all(b"\n")?;
    Ok(())
}

pub fn offline(args: &[String], out: &mut dyn Write) -> Result<()> {
    ensure!(
        args.len() >= 3,
        "expected release validate|render FILE or application validate FILE"
    );
    if args[0] == "policy" && args[1] == "check" {
        return policy_set(&args[2..], out);
    }
    if args[0] == "policy" {
        ensure!(args[1] == "validate", "unsupported offline policy command");
        return policy(args, out);
    }
    ensure!(
        ["release", "application"].contains(&args[0].as_str()),
        "unsupported offline command"
    );
    let body = read_document(&args[2], MAX_DOCUMENT_BYTES)?;
    match (args[0].as_str(), args[1].as_str()) {
        ("application", "validate") => {
            ensure!(args.len() == 3, "unexpected validation arguments");
            let application: Application = if args[2].ends_with(".toml") {
                toml::from_str(std::str::from_utf8(&body)?)?
            } else {
                typed(
                    json(
                        crate::strict::value(&body, MAX_DOCUMENT_BYTES),
                        "application",
                    )?,
                    "application",
                )?
            };
            ensure!(
                application.kind == "komizo.application"
                    && application.version == 1
                    && name(&application.application),
                "invalid application identity"
            );
            application.workload.validate()?;
            writeln!(out, "{{\"ok\":true}}")?;
        }
        ("release", "validate") => {
            ensure!(args.len() == 3, "unexpected validation arguments");
            let document = release(&body)?;
            writeln!(
                out,
                "{{\"ok\":true,\"release_digest\":\"{}\"}}",
                document.digest
            )?;
        }
        ("release", "render") => {
            let document = release(&body)?;
            let mut root = None;
            let mut upstreams = BTreeMap::new();
            let mut http = false;
            let mut i = 3;
            while i < args.len() {
                match args[i].as_str() {
                    "--assets-root" | "--upstreams" => {
                        let value = args
                            .get(i + 1)
                            .ok_or_else(|| anyhow!("missing render argument"))?;
                        if args[i] == "--assets-root" {
                            ensure!(root.is_none(), "duplicate assets root");
                            root = Some(value.clone());
                        } else {
                            upstreams = typed(
                                json(
                                    crate::strict::value(
                                        &read_document(value, 64 << 10)?,
                                        64 << 10,
                                    ),
                                    "upstreams",
                                )?,
                                "upstreams",
                            )?;
                        }
                        i += 2;
                    }
                    "--http" => {
                        ensure!(!http, "duplicate HTTP fixture flag");
                        http = true;
                        i += 1;
                    }
                    _ => return Err(anyhow!("unknown render argument")),
                }
            }
            out.write_all(
                render::caddy(
                    &document,
                    root.as_deref()
                        .ok_or_else(|| anyhow!("render requires --assets-root"))?,
                    &upstreams,
                    http,
                )?
                .as_bytes(),
            )?;
        }
        _ => return Err(anyhow!("unsupported offline command")),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};
    use std::{fs, io::Cursor, os::unix::fs::symlink};

    fn selected() -> (tempfile::TempDir, Vec<String>, Value) {
        let directory = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
        let value = json!({
            "kind":"komizo.policy","version":1,"application":"mailroom","authority":{"kind":"owner"},
            "artifact_prefixes":["ghcr.io/example/mailroom"],"hostnames":["mail.example","api.mail.example"],
            "limits":{"memory_bytes":268435456,"memory_swap_bytes":268435456,"milli_cpus":500,"pids":256},
            "secrets":{"runtime":{"path":"/not-present/offline-only.env","services":["api"],"environment_file":true,"generation":"1".repeat(32)}},
            "readiness":[{"url":"https://api.mail.example/readyz","status":200,"revision_field":"revision"}]
        });
        let policy = directory.path().join("policy.json");
        let release = directory.path().join("release.json");
        fs::write(&policy, serde_json::to_vec(&value).unwrap()).unwrap();
        fs::write(
            &release,
            include_bytes!("../../tests/fixtures/deployment/release.json"),
        )
        .unwrap();
        (
            directory,
            vec![
                "policy".into(),
                "validate".into(),
                policy.display().to_string(),
                release.display().to_string(),
            ],
            value,
        )
    }

    #[test]
    fn offline_policy_review_binds_both_identities_without_reading_secret_references() {
        let (_directory, args, value) = selected();
        let mut output = Vec::new();
        super::super::daemon::run(&args, &mut Cursor::new([]), &mut output).unwrap();
        let observed: Value = serde_json::from_slice(&output).unwrap();
        assert_eq!(observed["kind"], "komizo.policy-validation");
        assert_eq!(observed["application"], "mailroom");
        assert_eq!(observed["instance"], "production");
        assert_eq!(
            observed["policy_digest"],
            document_digest(&canonical(&value).unwrap())
        );
        assert_eq!(
            observed["release_digest"],
            read_release(&fs::read(&args[3]).unwrap()).unwrap().digest
        );
        assert_eq!(observed["ok"], true);
        assert!(
            !String::from_utf8(output)
                .unwrap()
                .contains("offline-only.env")
        );
        assert!(super::super::daemon::USAGE.contains("policy validate POLICY RELEASE"));
    }

    #[test]
    fn offline_policy_review_refuses_unsafe_inputs_and_invalid_workload_constraints() {
        let (directory, args, mut value) = selected();
        let mut output = Vec::new();
        value["limits"]["memory_bytes"] = json!(16 << 20);
        fs::write(&args[2], serde_json::to_vec(&value).unwrap()).unwrap();
        assert!(
            offline(&args, &mut output)
                .unwrap_err()
                .to_string()
                .contains("service exceeds")
        );
        assert!(output.is_empty());
        let link = directory.path().join("linked.json");
        symlink(&args[2], &link).unwrap();
        let mut linked = args.clone();
        linked[2] = link.display().to_string();
        assert!(offline(&linked, &mut output).is_err());
        fs::write(&args[2], vec![b' '; MAX_DOCUMENT_BYTES + 1]).unwrap();
        assert!(
            offline(&args, &mut output)
                .unwrap_err()
                .to_string()
                .contains("bounded ordinary")
        );
        let marker = "private-value-not-a-version";
        value["version"] = json!(marker);
        fs::write(&args[2], serde_json::to_vec(&value).unwrap()).unwrap();
        let error = offline(&args, &mut output).unwrap_err().to_string();
        assert!(error.contains("schema or field types") && !error.contains(marker));
        fs::write(&args[2], b"{\"version\":1,\"version\":1}").unwrap();
        assert!(offline(&args, &mut output).is_err());
        assert!(output.is_empty());
    }

    #[test]
    fn offline_schema_refusals_name_the_field_without_repeating_values() {
        let (_directory, args, value) = selected();
        let marker = "private-value-not-a-limit";
        let refusal = |change: &dyn Fn(&mut Value)| {
            let mut changed = value.clone();
            change(&mut changed);
            fs::write(&args[2], serde_json::to_vec(&changed).unwrap()).unwrap();
            let mut output = Vec::new();
            let error = offline(&args, &mut output).unwrap_err().to_string();
            assert!(output.is_empty());
            let check = vec!["policy".into(), "check".into(), args[2].clone()];
            assert_eq!(offline(&check, &mut output).unwrap_err().to_string(), error);
            assert!(!error.contains(marker), "{error}");
            error
        };
        assert_eq!(
            refusal(&|policy| policy["limits"]["pids"] = json!(marker)),
            "selected policy has invalid schema or field types: field limits.pids: invalid type, expected u32"
        );
        assert_eq!(
            refusal(&|policy| policy["limits"]["swap"] = json!(marker)),
            "selected policy has invalid schema or field types: field limits.swap: unknown field `swap`, expected one of `memory_bytes`, `memory_swap_bytes`, `milli_cpus`, `pids`"
        );
        assert_eq!(
            refusal(&|policy| {
                policy["limits"].as_object_mut().unwrap().remove("pids");
            }),
            "selected policy has invalid schema or field types: field limits: missing field `pids`"
        );
        let unknown = refusal(&|policy| policy["authority"]["kind"] = json!(marker));
        assert!(
            unknown.starts_with(
                "selected policy has invalid schema or field types: field authority.kind: unknown variant, expected "
            ),
            "{unknown}"
        );
        let indexed = refusal(&|policy| policy["hostnames"][1] = json!(7));
        assert!(
            indexed.contains("field hostnames[1]: invalid type, expected "),
            "{indexed}"
        );

        fs::write(&args[2], serde_json::to_vec(&value).unwrap()).unwrap();
        let mut release: Value = serde_json::from_slice(include_bytes!(
            "../../tests/fixtures/deployment/release.json"
        ))
        .unwrap();
        release["source"]["revision"] = json!(7);
        fs::write(&args[3], serde_json::to_vec(&release).unwrap()).unwrap();
        let expected = "selected release has invalid schema or field types: field source.revision: invalid type, expected a string";
        let mut output = Vec::new();
        assert_eq!(
            offline(&args, &mut output).unwrap_err().to_string(),
            expected
        );
        let validate = vec!["release".into(), "validate".into(), args[3].clone()];
        assert_eq!(
            offline(&validate, &mut output).unwrap_err().to_string(),
            expected
        );
        fs::write(&args[3], b"{").unwrap();
        let syntax = format!("{:#}", offline(&args, &mut output).unwrap_err());
        assert!(
            syntax.starts_with("selected release is not valid JSON: "),
            "{syntax}"
        );
        fs::write(&args[2], b"{").unwrap();
        let syntax = format!("{:#}", offline(&args, &mut output).unwrap_err());
        assert!(
            syntax.starts_with("selected policy is not valid JSON: "),
            "{syntax}"
        );
        assert!(output.is_empty());
    }

    /// Format as the binary does, then require one line of printable ASCII.
    fn printed(error: anyhow::Error) -> String {
        let printed = format!("{error:#}");
        assert!(
            printed.bytes().all(|b| b == b' ' || b.is_ascii_graphic()),
            "{printed:?}"
        );
        printed
    }

    #[test]
    fn author_keys_are_printed_only_when_safe() {
        let (directory, args, value) = selected();
        let release_value: Value = serde_json::from_slice(include_bytes!(
            "../../tests/fixtures/deployment/release.json"
        ))
        .unwrap();
        let fields = "expected one of `memory_bytes`, `memory_swap_bytes`, `milli_cpus`, `pids`";
        let long = "k".repeat(65);
        for hostile in [
            "a\n::error::forged\u{1b}[31mRED",
            "a\nkomizo-box: forged line",
            "password=SECRETVALUE",
            long.as_str(),
        ] {
            let check = |error: anyhow::Error, expected: &str| {
                let printed = printed(error);
                assert_eq!(printed, expected);
                for forged in [
                    "::error::",
                    "forged",
                    "SECRETVALUE",
                    "kkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkk",
                ] {
                    assert!(!printed.contains(forged), "{printed}");
                }
            };
            for unknown in [true, false] {
                let mut policy = value.clone();
                let expected = if unknown {
                    policy["limits"][hostile] = json!(1);
                    format!(
                        "selected policy has invalid schema or field types: field limits.<key>: unknown field `<key>`, {fields}"
                    )
                } else {
                    policy["secrets"][hostile] = json!(7);
                    "selected policy has invalid schema or field types: field secrets.<key>: invalid type, expected struct SecretGrant".into()
                };
                fs::write(&args[2], serde_json::to_vec(&policy).unwrap()).unwrap();
                let mut output = Vec::new();
                check(offline(&args, &mut output).unwrap_err(), &expected);
                let set = vec!["policy".into(), "check".into(), args[2].clone()];
                check(offline(&set, &mut output).unwrap_err(), &expected);
                assert!(output.is_empty());
            }
            fs::write(&args[2], serde_json::to_vec(&value).unwrap()).unwrap();

            let mut release = release_value.clone();
            release[hostile] = json!(1);
            let path = directory.path().join("hostile-release.json");
            fs::write(&path, serde_json::to_vec(&release).unwrap()).unwrap();
            let validate = vec![
                "release".into(),
                "validate".into(),
                path.display().to_string(),
            ];
            let error = offline(&validate, &mut Vec::new()).unwrap_err();
            let printed = printed(error);
            assert!(
                printed.starts_with("selected release has invalid schema or field types: field <key>: unknown field `<key>`, expected one of `kind`, "),
                "{printed}"
            );
            let mut release = release_value.clone();
            release["workload"]["services"]["api"]["environment"][hostile] = json!(7);
            fs::write(&path, serde_json::to_vec(&release).unwrap()).unwrap();
            check(
                offline(&validate, &mut Vec::new()).unwrap_err(),
                "selected release has invalid schema or field types: field workload.services.api.environment.<key>: invalid type, expected a string",
            );
        }

        let safe = "k".repeat(64);
        let mut policy = value.clone();
        policy["limits"][&safe] = json!(1);
        fs::write(&args[2], serde_json::to_vec(&policy).unwrap()).unwrap();
        assert_eq!(
            printed(offline(&args, &mut Vec::new()).unwrap_err()),
            format!(
                "selected policy has invalid schema or field types: field limits.{safe}: unknown field `{safe}`, {fields}"
            )
        );
    }

    #[test]
    fn tagged_enum_fields_are_named_at_their_enum() {
        // serde_path_to_error cannot see inside internally tagged enums, so
        // the path stops at the enum. A deeper path would be an improvement.
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("release.json");
        let validate = vec![
            "release".into(),
            "validate".into(),
            path.display().to_string(),
        ];
        let fixture: Value = serde_json::from_slice(include_bytes!(
            "../../tests/fixtures/deployment/release.json"
        ))
        .unwrap();
        let mut release = fixture.clone();
        release["artifacts"]["api"]["digest"] = json!(7);
        fs::write(&path, serde_json::to_vec(&release).unwrap()).unwrap();
        let error = printed(offline(&validate, &mut Vec::new()).unwrap_err());
        assert!(
            error.starts_with(
                "selected release has invalid schema or field types: field artifacts.api: "
            ),
            "{error}"
        );
        // An unknown key inside the enum cannot borrow the enum's key to
        // smuggle text past the key filter.
        let mut release = fixture.clone();
        release["workload"]["routes"][0]["target"]["target` token=hunter2"] = json!(1);
        fs::write(&path, serde_json::to_vec(&release).unwrap()).unwrap();
        assert_eq!(
            printed(offline(&validate, &mut Vec::new()).unwrap_err()),
            "selected release has invalid schema or field types: field workload.routes[0].target: unknown field `<key>`, expected `name`"
        );
        let mut release = fixture.clone();
        release["artifacts"]["api"]["api` password=hunter2 \n::error::x"] = json!(1);
        fs::write(&path, serde_json::to_vec(&release).unwrap()).unwrap();
        let error = printed(offline(&validate, &mut Vec::new()).unwrap_err());
        assert!(
            error.starts_with(
                "selected release has invalid schema or field types: field artifacts.api: unknown field `<key>`, expected one of `"
            ) && !error.contains("hunter2")
                && !error.contains("::error::"),
            "{error}"
        );
        let mut release = fixture;
        release["workload"]["routes"][1]["target"]["port"] = json!("8080");
        fs::write(&path, serde_json::to_vec(&release).unwrap()).unwrap();
        let error = printed(offline(&validate, &mut Vec::new()).unwrap_err());
        assert!(
            error.starts_with(
                "selected release has invalid schema or field types: field workload.routes[1].target: "
            ),
            "{error}"
        );
    }

    #[test]
    fn render_and_application_refusals_name_their_document() {
        let directory = tempfile::tempdir().unwrap();
        let fixture: Value = serde_json::from_slice(include_bytes!(
            "../../tests/fixtures/deployment/release.json"
        ))
        .unwrap();
        let release = directory.path().join("release.json");
        let upstreams = directory.path().join("upstreams.json");
        let render = vec![
            "release".into(),
            "render".into(),
            release.display().to_string(),
            "--assets-root".into(),
            "/srv/assets".into(),
            "--upstreams".into(),
            upstreams.display().to_string(),
        ];
        let refuse = |args: &[String]| {
            let mut output = Vec::new();
            let error = printed(offline(args, &mut output).unwrap_err());
            assert!(output.is_empty());
            error
        };
        fs::write(&release, serde_json::to_vec(&fixture).unwrap()).unwrap();
        fs::write(&upstreams, br#"{"api":7}"#).unwrap();
        assert_eq!(
            refuse(&render),
            "selected upstreams has invalid schema or field types: field api: invalid type, expected a string"
        );
        fs::write(&upstreams, b"{").unwrap();
        let error = refuse(&render);
        assert!(
            error.starts_with("selected upstreams is not valid JSON: "),
            "{error}"
        );
        let mut broken = fixture.clone();
        broken["source"]["revision"] = json!(7);
        fs::write(&release, serde_json::to_vec(&broken).unwrap()).unwrap();
        assert_eq!(
            refuse(&render),
            "selected release has invalid schema or field types: field source.revision: invalid type, expected a string"
        );

        let application = directory.path().join("application.json");
        let validate = vec![
            "application".into(),
            "validate".into(),
            application.display().to_string(),
        ];
        let mut document = json!({
            "kind":"komizo.application","version":1,"application":"mailroom",
            "workload":fixture["workload"]
        });
        fs::write(&application, serde_json::to_vec(&document).unwrap()).unwrap();
        offline(&validate, &mut Vec::new()).unwrap();
        document["version"] = json!("one");
        fs::write(&application, serde_json::to_vec(&document).unwrap()).unwrap();
        assert_eq!(
            refuse(&validate),
            "selected application has invalid schema or field types: field version: invalid type, expected u32"
        );
        fs::write(&application, b"[").unwrap();
        let error = refuse(&validate);
        assert!(
            error.starts_with("selected application is not valid JSON: "),
            "{error}"
        );
    }

    #[test]
    fn schema_reasons_keep_expectations_and_drop_quoted_values() {
        assert_eq!(
            schema_reason("invalid type: string \"a, expected b\", expected u64"),
            "invalid type, expected u64"
        );
        assert_eq!(
            schema_reason("invalid value: integer `7`, expected a digest"),
            "invalid value, expected a digest"
        );
        assert_eq!(
            schema_reason("unknown variant `private`, there are no variants"),
            "unknown variant"
        );
        assert_eq!(
            schema_reason("missing field `kind`"),
            "missing field `kind`"
        );
        assert_eq!(schema_reason("private custom message"), "invalid content");
        assert_eq!(
            schema_reason("duplicate field `a b`"),
            "duplicate field `<key>`"
        );
        assert_eq!(
            schema_reason("duplicate field `a` b`"),
            "duplicate field `<key>`"
        );
        for (message, reason) in [
            // Each of serde's fixed endings, with a safe and an unsafe key.
            (
                "unknown field `a`, there are no fields",
                "unknown field `a`, there are no fields",
            ),
            (
                "unknown field `a\nb`, there are no fields",
                "unknown field `<key>`, there are no fields",
            ),
            (
                "unknown field `a`, expected `name`",
                "unknown field `a`, expected `name`",
            ),
            (
                "unknown field `a`, expected `name` or `port`",
                "unknown field `a`, expected `name` or `port`",
            ),
            (
                "unknown field `a`, expected one of `kind`, `name`, `port`",
                "unknown field `a`, expected one of `kind`, `name`, `port`",
            ),
            (
                "unknown field `a=b`, expected one of `kind`, `name`, `port`",
                "unknown field `<key>`, expected one of `kind`, `name`, `port`",
            ),
            // A key that starts with a safe key and a backtick.
            (
                "unknown field `target` token=hunter2`, expected `name`",
                "unknown field `<key>`, expected `name`",
            ),
            (
                "unknown field `api` password=hunter2 \n::error::x`, expected one of `kind`, `name`, `port`",
                "unknown field `<key>`, expected one of `kind`, `name`, `port`",
            ),
            // A key that contains serde's ending text.
            (
                "unknown field `a`, expected `b`, expected `name`",
                "unknown field `<key>`, expected `name`",
            ),
            (
                "unknown field `a`, there are no fields`, expected `name`",
                "unknown field `<key>`, expected `name`",
            ),
            (
                "unknown field `a`, expected `name` token=hunter2`, there are no fields",
                "unknown field `<key>`, there are no fields",
            ),
            // Anything that is not exactly one of serde's forms.
            ("unknown field `a`, expected `x=y`", "unknown field"),
            ("unknown field `a`, expected `name` token", "unknown field"),
            (
                "unknown field `a`, expected one of `name`, `port`",
                "unknown field",
            ),
            ("unknown field `a`", "unknown field"),
        ] {
            assert_eq!(schema_reason(message), reason, "{message}");
        }
    }

    #[test]
    fn policy_dispatch_cannot_select_a_host_effect_or_noncanonical_instance() {
        let (_directory, args, _) = selected();
        for extra in [
            vec!["--host", "example.test"],
            vec!["--instance", "pr-01"],
            vec!["--instance", "production", "--instance", "production"],
        ] {
            let mut invalid = args.clone();
            invalid.extend(extra.into_iter().map(str::to_owned));
            let mut output = Vec::new();
            assert!(
                super::super::daemon::run(&invalid, &mut Cursor::new([]), &mut output).is_err()
            );
            assert!(output.is_empty());
        }
        let mut unknown = args;
        unknown[1] = "install".into();
        assert!(
            offline(&unknown, &mut Vec::new())
                .unwrap_err()
                .to_string()
                .contains("unsupported offline policy")
        );
    }
}
