//! Owner client. SSH authenticates the owner; the host still admits typed scope.
use super::{controller, explain, model::*, store, validation::*};
use anyhow::{Result, anyhow, ensure};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    io::Write,
    process::Command,
    time::{Duration, Instant},
};

pub const USAGE: &str = "komizo -- native owner client\n\n  komizo packet plan MANIFEST OUTPUT [--preview-instance pr-N]\n  komizo packet build MANIFEST OUTPUT [--preview-instance pr-N] [--format json]\n  komizo packet verify DIRECTORY SOURCE [--format json]\n  komizo application validate FILE\n  komizo release validate FILE\n  komizo release render FILE --assets-root DIR [--upstreams FILE] [--http]\n  komizo status --host HOST [--identity PATH]\n  komizo inspect|start|stop|restart|backup --host HOST --application APP [--instance production]\n  komizo recover --host HOST --application APP --operation OPERATION_ID [--write-evidence FILE|--evidence FILE]\n  komizo logs --host HOST --application APP --service SERVICE_OR_JOB\n  komizo operations --host HOST [--application APP] [--unresolved|--failed]\n  komizo operation show OPERATION_ID --host HOST [--stderr]\n  komizo request --host HOST --file REQUEST.json\n  komizo capabilities\n  komizo version\n\nRestart applies the current resource limits to the same installed release.\nSSH uses the owner's root identity and strict known-host verification.\n";

fn options(args: &[String]) -> Result<BTreeMap<&str, &str>> {
    ensure!(
        args.len().is_multiple_of(2),
        "each owner option needs a value"
    );
    let mut result = BTreeMap::new();
    for pair in args.chunks_exact(2) {
        ensure!(
            [
                "--host",
                "--identity",
                "--application",
                "--instance",
                "--file",
                "--service",
                "--operation",
                "--release",
                "--evidence",
                "--write-evidence"
            ]
            .contains(&pair[0].as_str())
                && !pair[1].is_empty()
                && safe_text(&pair[1], 4096)
                && result.insert(pair[0].as_str(), pair[1].as_str()).is_none(),
            "invalid or duplicate owner option"
        );
    }
    Ok(result)
}
fn exchange(
    host: &str,
    identity: Option<&str>,
    command: &str,
    body: Option<&[u8]>,
) -> Result<Vec<u8>> {
    ensure!(
        hostname(host) || host.parse::<std::net::IpAddr>().is_ok(),
        "owner host must be a literal hostname or address"
    );
    ensure!(
        ["komizo-box submit", "komizo-box status"].contains(&command)
            || evidence_transport(command)
            || {
                let words = command.split(' ').collect::<Vec<_>>();
                words.len() == 8
                    && words[0..3] == ["komizo-box", "logs", "--application"]
                    && words[4] == "--instance"
                    && words[6] == "--service"
                    && [words[3], words[5], words[7]]
                        .iter()
                        .all(|value| name(value))
            },
        "invalid fixed owner transport operation"
    );
    let mut process = Command::new("ssh");
    process.args([
        "-T",
        "-o",
        "BatchMode=yes",
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        "ConnectTimeout=10",
        "-o",
        "ForwardAgent=no",
        "-o",
        "ClearAllForwardings=yes",
    ]);
    if let Some(identity) = identity {
        process.args(["-i", identity]);
    }
    process.arg(format!("root@{host}")).arg(command);
    let context = crate::runtime::signal_context();
    let output = crate::process::capture(
        &mut process,
        body,
        MAX_DOCUMENT_BYTES,
        Instant::now() + Duration::from_secs(1560),
        || context.check().is_err(),
    )?;
    // The host's typed reason, whether or not it confirmed the admission.
    let mut line = Vec::new();
    let _ = super::failure::relay(&output.stderr, &mut line);
    let _ = std::io::stderr().write_all(&line);
    if let Ok(value) = bounded_value(&line, super::failure::MAX_DIAGNOSTIC_BYTES + 1)
        && let Some(text) = explain::diagnostic(&value, &explain::Access { host, identity })
    {
        eprintln!("{text}");
    }
    ensure!(
        output.status.success(),
        "owner transport did not confirm admission; inspect the proposed operation before retrying"
    );
    bounded_value(&output.stdout, MAX_DOCUMENT_BYTES)?;
    Ok(output.stdout)
}
fn request(application: &str, instance: &str, action: &str, release: &str) -> Result<Value> {
    ensure!(name(application) && name(instance), "invalid owner scope");
    let now = controller::now()?;
    Ok(
        json!({"kind":"komizo.request","version":1,"authority":"owner","application":application,"instance":instance,"action":action,"release_digest":release,"nonce":store::identity()?,"issued_at":now,"expires_at":now+120,"timeout_seconds":1500}),
    )
}
/// Fixed read-only evidence commands; every word is a checked identity.
fn evidence_transport(command: &str) -> bool {
    let words = command.split(' ').map(str::to_owned).collect::<Vec<_>>();
    match words.as_slice() {
        [program, mode, rest @ ..] if program == "komizo-box" && mode == "operation" => {
            super::evidence::show_arguments(rest).is_ok()
        }
        [program, mode, rest @ ..] if program == "komizo-box" && mode == "operations" => {
            super::evidence::selection(rest).is_ok()
        }
        _ => false,
    }
}
/// The fixed host command for an owner evidence request, and the SSH
/// options that remain.
fn evidence_command(action: &str, flags: &[String]) -> Result<(String, Vec<String>)> {
    let flag = |flag: &String| ["--unresolved", "--failed", "--stderr"].contains(&flag.as_str());
    let (switches, pairs): (Vec<String>, Vec<String>) = flags.iter().cloned().partition(flag);
    let mut words = if action == "operation" {
        ensure!(
            pairs.len() >= 2 && pairs[0] == "show",
            "operation requires show and an exact operation identity"
        );
        let mut words = vec!["show".to_owned(), pairs[1].clone()];
        words.extend(switches);
        super::evidence::show_arguments(&words)?;
        words
    } else {
        let options = options(&pairs)?;
        let mut words = Vec::new();
        if let Some(application) = options.get("--application") {
            words.extend(["--application".to_owned(), (*application).to_owned()]);
        }
        words.extend(switches);
        super::evidence::selection(&words)?;
        words
    };
    let rest = if action == "operation" {
        pairs[2..].to_vec()
    } else {
        pairs
            .chunks(2)
            .filter(|pair| pair[0] != "--application")
            .flatten()
            .cloned()
            .collect()
    };
    words.insert(0, action.to_owned());
    words.insert(0, "komizo-box".to_owned());
    Ok((words.join(" "), rest))
}
type Exchange<'a> = &'a mut dyn FnMut(&str, Option<&str>, &str) -> Result<Vec<u8>>;
fn evidence(
    action: &str,
    flags: &[String],
    output: &mut dyn Write,
    transport: Exchange<'_>,
) -> Result<()> {
    let (command, rest) = evidence_command(action, flags)?;
    let options = options(&rest)?;
    ensure!(
        options
            .keys()
            .all(|key| ["--host", "--identity"].contains(key)),
        "invalid operation evidence options"
    );
    let host = *options
        .get("--host")
        .ok_or_else(|| anyhow!("owner host is required"))?;
    let result = transport(host, options.get("--identity").copied(), &command)?;
    output.write_all(&result)?;
    let value = bounded_value(&result, MAX_DOCUMENT_BYTES)?;
    ensure!(
        value["kind"] != "komizo.error",
        "host did not return operation evidence"
    );
    if value["repair"].is_object() {
        let identity = options.get("--identity").copied();
        let access = explain::Access { host, identity };
        eprint!("{}", explain::repair(&value["repair"], &access));
    }
    Ok(())
}

/// `recover`: read what the operation needs, then write the evidence file or
/// send the request. Nothing is sent that the host is known to refuse.
fn recover(flags: &[String], output: &mut dyn Write, transport: Submit<'_>) -> Result<()> {
    let options = options(flags)?;
    let required = |key: &str| {
        options
            .get(key)
            .copied()
            .ok_or_else(|| anyhow!("recover requires {key}"))
    };
    ensure!(
        options.keys().all(|key| [
            "--host",
            "--identity",
            "--application",
            "--instance",
            "--operation",
            "--evidence",
            "--write-evidence"
        ]
        .contains(key))
            && !(options.contains_key("--evidence") && options.contains_key("--write-evidence")),
        "recover accepts --application, --instance, --operation and one of --write-evidence or --evidence"
    );
    let (host, application) = (required("--host")?, required("--application")?);
    let instance = options.get("--instance").copied().unwrap_or("production");
    let id = required("--operation")?;
    ensure!(
        name(application) && name(instance) && hex(id, 32),
        "invalid recovery scope"
    );
    let identity = options.get("--identity").copied();
    let access = explain::Access { host, identity };
    let command = format!("komizo-box operation show {id}");
    let shown = bounded_value(
        &transport(host, identity, &command, None)?,
        MAX_DOCUMENT_BYTES,
    )?;
    ensure!(
        shown["kind"] == "komizo.operation-evidence"
            && shown["operation"]["application"] == application
            && shown["operation"]["instance"] == instance,
        "operation {id} does not belong to {application} {instance}"
    );
    ensure!(
        shown.get("repair").is_some(),
        "Komizo Core on this host cannot tell what the operation needs; upgrade Core first"
    );
    let repair = &shown["repair"];
    if repair.is_null() {
        ensure!(
            shown["unresolved"] == false,
            "the host cannot read what the operation needs; run: {}",
            access.show(id)
        );
        return Err(anyhow!("operation {id} needs no recovery"));
    }
    let target = repair["operation_id"].as_str().unwrap_or("");
    if target != id {
        eprint!("{}", explain::repair(repair, &access));
        return Err(anyhow!("recover operation {target} instead"));
    }
    if let Some(path) = options.get("--write-evidence") {
        let statement = explain::evidence(&shown)?;
        let mut body = serde_json::to_vec_pretty(&statement)?;
        body.push(b'\n');
        let mut file = std::os::unix::fs::OpenOptionsExt::mode(
            std::fs::OpenOptions::new().write(true).create_new(true),
            0o600,
        )
        .open(path)
        .map_err(|error| anyhow!("cannot create {path}: {}", error.kind()))?;
        file.write_all(&body)?;
        serde_json::to_writer(
            &mut *output,
            &json!({"kind":"komizo.evidence-file","version":1,"path":path,"operation_id":id,
                "jobs":statement.jobs}),
        )?;
        output.write_all(b"\n")?;
        eprintln!(
            "Look at the data, and write in the field \"found\" of {path} what is there. Then run:\n    {} --evidence {path}",
            access.recover(repair)
        );
        return Ok(());
    }
    let step = repair["step"].as_str().unwrap_or("");
    let statement = match options.get("--evidence") {
        Some(path) => {
            let body = super::commands::read_document(path, RecoveryStatement::MAXIMUM)?;
            let statement: RecoveryStatement =
                serde_json::from_value(bounded_value(&body, RecoveryStatement::MAXIMUM)?)
                    .map_err(|_| anyhow!("{path} is not a recovery evidence file"))?;
            statement.validate()?;
            let mut expected = explain::evidence(&shown)?;
            expected.found.clone_from(&statement.found);
            expected.created_at = statement.created_at;
            ensure!(
                expected == statement,
                "{path} differs from the jobs on this host; write a new evidence file"
            );
            Some(statement)
        }
        None => None,
    };
    if step != "recover" && !(step == "evidence" && statement.is_some()) {
        eprint!("{}", explain::repair(repair, &access));
        return Err(anyhow!("this operation cannot be recovered yet; see above"));
    }
    let release = repair["release_digest"]
        .as_str()
        .filter(|value| digest(value))
        .ok_or_else(|| anyhow!("the host returned no release for this recovery"))?;
    let mut request = request(application, instance, "recover", release)?;
    request["operation"] = json!(id);
    if let Some(statement) = &statement {
        request["recovery_statement"] = json!(statement);
    }
    let proposed = store::operation_identity(&serde_json::from_value(request.clone())?)?;
    let result = transport(
        host,
        identity,
        "komizo-box submit",
        Some(&canonical(&request)?),
    )
    .map_err(|_| {
        anyhow!("admission is unconfirmed; inspect proposed operation {proposed} before retrying")
    })?;
    output.write_all(&result)?;
    let value = bounded_value(&result, MAX_DOCUMENT_BYTES)?;
    if value["kind"] != "komizo.operation" || value["ok"] != true {
        return Err(anyhow!(
            "the recovery did not end; see why:\n    {}",
            access.show(&proposed)
        ));
    }
    eprintln!("The operation {id} is recovered.");
    eprint!("{}", explain::after(repair, &access));
    Ok(())
}
type Submit<'a> = &'a mut dyn FnMut(&str, Option<&str>, &str, Option<&[u8]>) -> Result<Vec<u8>>;

/// After a failure that needs the owner, ask the host what to do. The answer is
/// only text for a person, so a problem here changes nothing.
fn explain_failure(value: &Value, host: &str, identity: Option<&str>, transport: Submit<'_>) {
    let Some(id) = value["operation_id"]
        .as_str()
        .filter(|id| hex(id, 32) && value["reconciliation_required"] == true)
    else {
        return;
    };
    let access = explain::Access { host, identity };
    let command = format!("komizo-box operation show {id}");
    let shown = transport(host, identity, &command, None)
        .and_then(|body| bounded_value(&body, MAX_DOCUMENT_BYTES));
    match shown {
        Ok(shown) if shown["repair"].is_object() => {
            eprint!("{}", explain::repair(&shown["repair"], &access));
        }
        _ => eprintln!("Ask what to do:\n    {}", access.show(id)),
    }
}
pub fn run(args: &[String], output: &mut dyn Write) -> Result<()> {
    let Some((action, flags)) = args.split_first() else {
        return Err(anyhow!("owner command required"));
    };
    if action == "version" {
        ensure!(flags.is_empty(), "version takes no options");
        writeln!(output, "komizo {}", super::VERSION)?;
        return Ok(());
    }
    if action == "capabilities" {
        ensure!(flags.is_empty(), "capabilities takes no options");
        serde_json::to_writer(
            &mut *output,
            &json!({"kind":"komizo.capabilities","version":1,"host":{"os":"alpine","version":"3.24","engine":"podman","rootful":true},"commands":{"status":"read","inspect":"read","logs":"read","request":"typed","start":"effect","stop":"effect","restart":"effect","backup":"effect","recover":"effect","operation":"read","operations":"read"},
                "packet":{"result_version":1,"plan":{"default_format":"json","local_only":true,"reports_prerequisites":true},"build":{"default_format":"text","formats":["text","json"]},"verify":{"default_format":"text","formats":["text","json"]}},
                "application":{"validate":{"local_only":true}},
                "release":{"validate":{"local_only":true},"render":{"local_only":true}}}),
        )?;
        output.write_all(b"\n")?;
        return Ok(());
    }
    if ["operation", "operations"].contains(&action.as_str()) {
        return evidence(action, flags, output, &mut |host, identity, command| {
            exchange(host, identity, command, None)
        });
    }
    if action == "recover" {
        return recover(flags, output, &mut exchange);
    }
    ensure!(
        [
            "status", "request", "inspect", "start", "stop", "restart", "backup", "logs"
        ]
        .contains(&action.as_str()),
        "unsupported native owner command {action:?}; run komizo --help for the commands"
    );
    let options = options(flags)?;
    let host = *options
        .get("--host")
        .ok_or_else(|| anyhow!("owner host is required"))?;
    let identity = options.get("--identity").copied();
    let mut mutation = !["status", "inspect", "logs"].contains(&action.as_str());
    let result = if action == "status" {
        ensure!(
            !options.contains_key("--file")
                && !options.contains_key("--application")
                && !options.contains_key("--instance")
                && !options.contains_key("--service")
                && !options.contains_key("--operation")
                && !options.contains_key("--release"),
            "status does not take application options"
        );
        exchange(host, identity, "komizo-box status", None)?
    } else if action == "request" {
        ensure!(
            options
                .keys()
                .all(|key| ["--host", "--identity", "--file"].contains(key)),
            "request scope belongs inside the authenticated body"
        );
        let path = *options
            .get("--file")
            .ok_or_else(|| anyhow!("request file required"))?;
        let bytes = std::fs::read(path)?;
        let value = bounded_value(&bytes, MAX_DOCUMENT_BYTES)?;
        let request: Request = serde_json::from_value(value.clone())?;
        mutation = request.action != "inspect";
        ensure!(
            request.action != "export",
            "use the verified encrypted-backup export client for binary exports"
        );
        let proposed = store::operation_identity(&request)?;
        let body = canonical(&value)?;
        exchange(host, identity, "komizo-box submit", Some(&body)).map_err(|_| {
            anyhow!(
                "admission is unconfirmed; inspect proposed operation {proposed} before retrying"
            )
        })?
    } else if action == "logs" {
        ensure!(
            options.keys().all(|key| [
                "--host",
                "--identity",
                "--application",
                "--instance",
                "--service"
            ]
            .contains(key)),
            "invalid log options"
        );
        let application = *options
            .get("--application")
            .ok_or_else(|| anyhow!("log application required"))?;
        let instance = options.get("--instance").copied().unwrap_or("production");
        let service = *options
            .get("--service")
            .ok_or_else(|| anyhow!("log service required"))?;
        ensure!(
            [application, instance, service].iter().all(|n| name(n)),
            "invalid log scope"
        );
        exchange(
            host,
            identity,
            &format!(
                "komizo-box logs --application {application} --instance {instance} --service {service}"
            ),
            None,
        )?
    } else {
        ensure!(
            !["--file", "--service", "--evidence", "--write-evidence"]
                .iter()
                .any(|key| options.contains_key(key)),
            "owner action does not take a file"
        );
        let application = *options
            .get("--application")
            .ok_or_else(|| anyhow!("application is required"))?;
        let instance = options.get("--instance").copied().unwrap_or("production");
        let mut inspect = request(application, instance, "inspect", "current")?;
        if let Some(id) = options.get("--operation") {
            ensure!(
                action == "inspect" && hex(id, 32),
                "operation selector requires inspection"
            );
            let release = *options
                .get("--release")
                .ok_or_else(|| anyhow!("operation inspection needs its exact release digest"))?;
            ensure!(digest(release), "invalid inspected release digest");
            inspect["operation"] = json!(id);
            inspect["release_digest"] = json!(release);
        } else {
            ensure!(
                !options.contains_key("--release"),
                "release selector requires an operation identity"
            );
        }
        let observed = exchange(
            host,
            identity,
            "komizo-box submit",
            Some(&canonical(&inspect)?),
        )?;
        if action == "inspect" {
            observed
        } else {
            let value = bounded_value(&observed, MAX_DOCUMENT_BYTES)?;
            let target = if action == "start" && value.get("prepared").is_some() {
                "prepared"
            } else {
                "installed"
            };
            let release = value[target]["release_digest"]
                .as_str()
                .ok_or_else(|| anyhow!("instance is not installed"))?;
            let request = request(application, instance, action, release)?;
            let proposed = store::operation_identity(&serde_json::from_value(request.clone())?)?;
            exchange(host,identity,"komizo-box submit",Some(&canonical(&request)?)).map_err(|_|anyhow!("admission is unconfirmed; inspect proposed operation {proposed} before retrying"))?
        }
    };
    output.write_all(&result)?;
    let value = bounded_value(&result, MAX_DOCUMENT_BYTES)?;
    ensure!(
        value["kind"] != "komizo.error",
        "host did not confirm an accepted result; inspect the proposed operation before retrying"
    );
    if mutation && value["kind"] == "komizo.operation" && value["ok"] != true {
        explain_failure(&value, host, identity, &mut exchange);
    }
    ensure!(
        !mutation || value["kind"] != "komizo.operation" || value["ok"] == true,
        "operation did not reach an accepted state; inspect its recorded operation identity"
    );
    Ok(())
}

fn bounded_text(path: &std::path::Path) -> Option<String> {
    use std::io::Read;
    let file = std::fs::File::open(path).ok()?;
    let mut bytes = Vec::new();
    file.take((64 << 10) + 1).read_to_end(&mut bytes).ok()?;
    if bytes.len() > 64 << 10 {
        return None;
    }
    String::from_utf8(bytes).ok()
}
fn cgroup_resources(root: &std::path::Path) -> Value {
    let number =
        |file: &str| bounded_text(&root.join(file)).and_then(|s| s.trim().parse::<u64>().ok());
    let cpu = bounded_text(&root.join("cpu.stat"));
    let stat = |name: &str| {
        cpu.as_ref().and_then(|s| {
            s.lines().find_map(|line| {
                let (key, value) = line.split_once(' ')?;
                (key == name).then(|| value.parse::<u64>().ok()).flatten()
            })
        })
    };
    json!({"memory_current_bytes":number("memory.current"),"memory_max_bytes":number("memory.max"),"memory_swap_current_bytes":number("memory.swap.current"),"memory_swap_max_bytes":number("memory.swap.max"),"cpu_usage_usec":stat("usage_usec"),"cpu_throttled_usec":stat("throttled_usec"),"pids_current":number("pids.current"),"pids_max":number("pids.max"),"cpu_quota":bounded_text(&root.join("cpu.max")).map(|s|s.trim().to_owned()),"memory_pressure":bounded_text(&root.join("memory.pressure")),"io_pressure":bounded_text(&root.join("io.pressure"))})
}
fn physical_resources() -> Value {
    let meminfo = bounded_text(std::path::Path::new("/proc/meminfo"));
    let number = |name: &str| {
        meminfo.as_ref().and_then(|s| {
            s.lines().find_map(|line| {
                let (key, value) = line.split_once(':')?;
                if key != name {
                    return None;
                }
                value
                    .split_whitespace()
                    .next()?
                    .parse::<u64>()
                    .ok()?
                    .checked_mul(1024)
            })
        })
    };
    json!({"memory_total_bytes":number("MemTotal"),"memory_available_bytes":number("MemAvailable"),"swap_total_bytes":number("SwapTotal"),"swap_free_bytes":number("SwapFree")})
}
fn storage_resources() -> Result<Value> {
    let path = std::ffi::CString::new("/var/lib/containers/storage")?;
    let mut stat = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    ensure!(
        unsafe { libc::statvfs(path.as_ptr(), stat.as_mut_ptr()) } == 0,
        "native storage observation unavailable"
    );
    let stat = unsafe { stat.assume_init() };
    Ok(
        json!({"total_bytes":u128::from(stat.f_blocks)*u128::from(stat.f_frsize),"free_bytes":u128::from(stat.f_bavail)*u128::from(stat.f_frsize),"total_inodes":stat.f_files,"free_inodes":stat.f_favail}),
    )
}

// The latest maintenance outcome is advisory and never fails an inventory.
fn maintenance(store: &store::Store, installed: &store::Installed, service: &str) -> Value {
    super::maintenance_state::read(
        store,
        &installed.application,
        &installed.instance,
        service,
        installed.desired_running && !installed.removed,
    )
}

pub fn status() -> Result<Value> {
    ensure!(
        unsafe { libc::geteuid() } == 0,
        "host inventory requires the owner identity"
    );
    let store = store::Store::new(std::path::Path::new(super::observation::STATE).into())?;
    let deadline = Instant::now() + Duration::from_secs(20);
    let engine = super::engine::Engine { deadline };
    let mut instances = Vec::new();
    for observed in super::proxy::instances(&store)? {
        ensure!(
            Instant::now() < deadline,
            "host observation deadline expired"
        );
        let (installed, prepared) = store.view(&observed.application, &observed.instance)?;
        let installed = installed.ok_or_else(|| anyhow!("instance changed during observation"))?;
        let document = store.release(&installed.release_digest)?;
        let group = super::cgroups::instance_group(&installed.application, &installed.instance)?;
        let resources = cgroup_resources(&group.path());
        let mut services = BTreeMap::new();
        ensure!(
            installed.resources.containers.keys().all(|name| document
                .release
                .workload
                .services
                .contains_key(name)),
            "protected service record escaped the installed descriptor"
        );
        for (name, container) in &document.release.workload.services {
            let Some(record) = installed.resources.containers.get(name) else {
                let physical = format!(
                    "{}-{name}",
                    super::units::namespace(&installed.application, &installed.instance)?
                );
                ensure!(
                    !engine.exists("container", &physical)?,
                    "unrecorded service requires owner reconciliation"
                );
                services.insert(
                    name,
                    json!({"container_id":null,"state":"absent","health":null,"resources":null,"maintenance":maintenance(&store,&installed,name)}),
                );
                continue;
            };
            super::observation::service_configuration(&store, &installed, name, record)?;
            let value = engine.owned_container(
                record,
                &installed.application,
                &installed.instance,
                name,
            )?;
            if let Some(value) = &value {
                super::engine::workload_limits(
                    value,
                    &super::cgroups::workload_group(
                        &installed.application,
                        &installed.instance,
                        super::cgroups::WorkloadKind::Service,
                        name,
                        &record.ownership,
                    )?,
                    &container.limits,
                )?;
                super::engine::service_mounts(value, record, container)?;
            }
            let mut service_resources = None;
            if let Some(value) = &value
                && let Some(pid) = value["State"]["Pid"]
                    .as_u64()
                    .filter(|pid| *pid > 0 && *pid <= i32::MAX as u64)
                && let Some(cgroup) = bounded_text(std::path::Path::new(&format!(
                    "/proc/{pid}/cgroup"
                )))
                .and_then(|body| {
                    body.lines()
                        .find_map(|line| line.strip_prefix("0::").map(str::to_owned))
                })
            {
                ensure!(absolute(&cgroup), "service cgroup observation is invalid");
                let path =
                    std::path::Path::new("/sys/fs/cgroup").join(cgroup.trim_start_matches('/'));
                ensure!(
                    path.starts_with(group.path()) && path != group.path(),
                    "service process escaped its owned instance allocation"
                );
                service_resources = Some(cgroup_resources(&path));
            }
            services.insert(name,json!({"container_id":value.as_ref().map(|v|&v["Id"]),"state":value.as_ref().map(|v|&v["State"]["Status"]),"health":value.as_ref().and_then(|v|v["State"]["Health"]["Status"].as_str()),"resources":service_resources,"maintenance":maintenance(&store,&installed,name)}));
        }
        for record in installed.resources.networks.values() {
            engine.owned_object("network", record)?;
        }
        for record in installed.resources.volumes.values() {
            engine.owned_object("volume", record)?;
        }
        let mut operations = Vec::new();
        for id in store
            .history(&installed.application, &installed.instance)?
            .into_iter()
            .rev()
        {
            let operation = store.operation(&id)?;
            ensure!(
                operation.application == installed.application
                    && operation.instance == installed.instance,
                "operation history escaped its instance"
            );
            let mut value = serde_json::to_value(operation)?;
            let journal = store.root.join("journal").join(&id);
            let admission = journal.join("admission.json");
            if admission.try_exists()? {
                let record = bounded_value(&store::read_protected(&admission, 16384)?, 16384)?;
                value["action"] = record["action"].clone();
                value["admitted_at"] = record["evidence"]["admitted_at"].clone();
            }
            let failure = journal.join("failure.json");
            if failure.try_exists()? {
                value["failure"] = bounded_value(&store::read_protected(&failure, 16384)?, 16384)?;
            }
            operations.push(value);
        }
        let unresolved = store.unresolved(&installed.application, &installed.instance)?;
        let prepared=prepared.map(|record|->Result<Value>{let source=store.release(&record.release_digest)?.release.source;Ok(json!({"release_digest":record.release_digest,"operation_id":record.operation_id,"source":source}))}).transpose()?;
        let start = prepared
            .as_ref()
            .map_or(installed.release_digest.as_str(), |p| {
                p["release_digest"].as_str().unwrap()
            });
        let actions = if installed.removed {
            json!({})
        } else {
            json!({"start":{"release_digest":start},"stop":{"release_digest":installed.release_digest},"restart":{"release_digest":installed.release_digest},"backup":{"release_digest":installed.release_digest}})
        };
        let mut actions = actions;
        if installed.instance != "production" {
            actions.as_object_mut().unwrap().remove("backup");
        }
        let generations = installed
            .secret_snapshots
            .iter()
            .map(|(alias, snapshot)| (alias, &snapshot.generation))
            .collect::<BTreeMap<_, _>>();
        // A policy that cannot be used must not hide the other applications.
        let present = super::present_policy::observe(&store, &document, &installed);
        let effects = unresolved
            .iter()
            .map(|operation| {
                (
                    operation,
                    super::unfinished::effect(&store, operation, &installed),
                )
            })
            .collect::<Vec<_>>();
        let eligible = super::native::maintenance_eligible(
            &installed,
            &store.operation(&installed.operation_id)?,
            effects
                .iter()
                .any(|(_, effect)| *effect != super::unfinished::Effect::None),
            controller::now()?,
        );
        let maintained =
            super::present_policy::maintenance(&installed, &effects, eligible, &present);
        let available = present
            .policy
            .as_ref()
            .and_then(|policy| super::secrets::grants(policy, &installed.instance).ok())
            .into_iter()
            .flatten()
            .map(|(alias, grant)| (alias, &grant.generation))
            .collect::<BTreeMap<_, _>>();
        let mut instance = json!({"application":installed.application,"instance":installed.instance,"release_digest":installed.release_digest,"source":document.release.source,"routes":document.release.workload.routes.iter().map(|r|json!({"host":r.host,"path":r.path})).collect::<Vec<_>>(),"desired_running":installed.desired_running,"removed":installed.removed,"expires_at":installed.expires_at,"operation_id":installed.operation_id,"prepared":prepared,"actions":actions,"services":services,"log_targets":document.release.workload.services.keys().chain(document.release.workload.jobs.keys()).collect::<Vec<_>>(),"resources":resources,"volumes":installed.resources.volumes,"secret_generations":generations,"available_secret_generations":available,"maintenance":maintained,"unresolved_operations":unresolved,"operations":operations});
        super::udp::describe(&mut instance, &installed.resources.udp);
        instances.push(instance);
    }
    let observed_at = controller::now()?;
    // An unreadable operation record must not hide the rest of the status.
    let backups = super::retention::backup_exports::totals(&store, observed_at).ok();
    Ok(
        json!({"kind":"komizo.status","version":1,"observed_at":observed_at,"host":{"boot_id":bounded_text(std::path::Path::new("/proc/sys/kernel/random/boot_id")).map(|s|s.trim().to_owned()),"resources":physical_resources(),"storage":storage_resources()?,"controller_resources":cgroup_resources(&super::cgroups::pool_group(super::cgroups::Pool::Control).path()),"proxy_resources":cgroup_resources(&super::cgroups::pool_group(super::cgroups::Pool::Proxy).path())},"instances":instances,"backups":backups}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    fn args(values: &[&str]) -> Vec<String> {
        values.iter().map(|s| (*s).into()).collect()
    }
    #[test]
    fn invalid_owner_commands_refuse_before_any_transport_or_effect() {
        for values in [
            vec![
                "start",
                "--host",
                "-oProxyCommand=sh",
                "--application",
                "mailroom",
            ],
            vec![
                "start",
                "--host",
                "example.invalid",
                "--application",
                "../../host",
            ],
            vec![
                "start",
                "--host",
                "example.invalid",
                "--application",
                "mailroom",
                "--port",
                "22",
            ],
            vec![
                "inspect",
                "--host",
                "example.invalid",
                "--application",
                "mailroom",
                "--operation",
                "bad",
            ],
            vec!["capabilities", "--host", "example.invalid"],
            vec!["exec", "--host", "example.invalid"],
            vec!["ui", "--host", "example.invalid"],
        ] {
            assert!(run(&args(&values), &mut Vec::new()).is_err());
        }
        assert!(exchange("example.invalid", None, "komizo-box status; id", None).is_err());
    }
    #[test]
    fn evidence_commands_cross_only_their_fixed_checked_transport() {
        let id = "a".repeat(32);
        for command in [
            format!("komizo-box operation show {id}"),
            format!("komizo-box operation show {id} --stderr"),
            "komizo-box operations".into(),
            "komizo-box operations --failed".into(),
            "komizo-box operations --application mailroom --unresolved".into(),
        ] {
            assert!(evidence_transport(&command), "{command}");
        }
        for command in [
            "komizo-box operation show bad".to_owned(),
            format!("komizo-box operation show {id} extra"),
            format!("komizo-box operation show {id} --stderr --stderr"),
            "komizo-box operations --stderr".into(),
            "komizo-box operations --failed --unresolved".into(),
            "komizo-box operations --application ../host".into(),
            "komizo-box operations --application mailroom;id".into(),
            "komizo-box operations  --failed".into(),
        ] {
            assert!(!evidence_transport(&command), "{command}");
        }
        for values in [
            vec!["operation", "show", "bad", "--host", "example.invalid"],
            vec!["operation", "list", &id, "--host", "example.invalid"],
            vec![
                "operation",
                "show",
                &id,
                "--host",
                "example.invalid",
                "--application",
                "mailroom",
            ],
            vec!["operation", "show", &id],
            vec![
                "operations",
                "--host",
                "example.invalid",
                "--failed",
                "--unresolved",
            ],
            vec![
                "operations",
                "--host",
                "example.invalid",
                "--service",
                "api",
            ],
            vec![
                "operations",
                "--host",
                "example.invalid",
                "--application",
                "../x",
            ],
            vec!["operations", "--failed"],
        ] {
            assert!(run(&args(&values), &mut Vec::new()).is_err(), "{values:?}");
        }
    }
    #[test]
    fn evidence_commands_relay_the_host_answer_with_and_without_text() {
        let id = "b".repeat(32);
        for (values, expected) in [
            (
                vec!["operation", "show", &id, "--host", "example.invalid"],
                format!("komizo-box operation show {id}"),
            ),
            (
                vec![
                    "operation",
                    "show",
                    &id,
                    "--stderr",
                    "--host",
                    "example.invalid",
                    "--identity",
                    "/k",
                ],
                format!("komizo-box operation show {id} --stderr"),
            ),
            (
                vec![
                    "operations",
                    "--failed",
                    "--host",
                    "example.invalid",
                    "--application",
                    "mailroom",
                ],
                "komizo-box operations --application mailroom --failed".into(),
            ),
            (
                vec!["operations", "--host", "example.invalid"],
                "komizo-box operations".into(),
            ),
        ] {
            let mut seen = Vec::new();
            let mut output = Vec::new();
            let flags = args(&values[1..]);
            evidence(
                values[0],
                &flags,
                &mut output,
                &mut |host, identity, command| {
                    assert!(evidence_transport(command), "{command}");
                    seen.push((
                        host.to_owned(),
                        identity.map(str::to_owned),
                        command.to_owned(),
                    ));
                    Ok(b"{\"kind\":\"komizo.operations\"}\n".to_vec())
                },
            )
            .unwrap();
            assert_eq!(seen.len(), 1);
            assert_eq!(seen[0].0, "example.invalid");
            assert_eq!(seen[0].2, expected);
            assert_eq!(output, b"{\"kind\":\"komizo.operations\"}\n");
        }
        let flags = args(&["show", &id, "--host", "example.invalid"]);
        let refused = evidence("operation", &flags, &mut Vec::new(), &mut |_, _, _| {
            Ok(b"{\"kind\":\"komizo.error\"}\n".to_vec())
        });
        assert!(refused.is_err());
        let flags = args(&[
            "show",
            &id,
            "--stderr",
            "--failed",
            "--host",
            "example.invalid",
        ]);
        assert!(
            evidence(
                "operation",
                &flags,
                &mut Vec::new(),
                &mut |_, _, _| unreachable!()
            )
            .is_err()
        );
        let flags = args(&["--stderr", "--host", "example.invalid"]);
        assert!(
            evidence(
                "operations",
                &flags,
                &mut Vec::new(),
                &mut |_, _, _| unreachable!()
            )
            .is_err()
        );
    }
    #[test]
    fn capabilities_are_finite_and_do_not_imply_remote_acceptance() {
        let mut output = Vec::new();
        run(&args(&["capabilities"]), &mut output).unwrap();
        let value = bounded_value(&output, 16384).unwrap();
        assert_eq!(value["kind"], "komizo.capabilities");
        assert!(value["commands"].get("ui").is_none());
        assert_eq!(value["packet"]["plan"]["reports_prerequisites"], true);
        assert_eq!(value["application"]["validate"]["local_only"], true);
        assert_eq!(value["release"]["validate"]["local_only"], true);
        assert_eq!(value["release"]["render"]["local_only"], true);
        assert!(value.get("ready").is_none());
    }

    const OPERATION: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    fn shown(step: &str) -> Value {
        json!({"kind":"komizo.operation-evidence","version":1,"observed_at":100,"unresolved":true,
            "operation":{"application":"mailroom","instance":"production"},
            "repair":{"operation_id":OPERATION,"application":"mailroom","instance":"production",
                "action":"deploy","release_digest":format!("sha256:{}", "b".repeat(64)),
                "held":"job_failed","unproven":false,"working":null,"step":step,"then":"deploy",
                "jobs":if step == "evidence" { json!([{"job":"migrate",
                    "identity":format!("sha256:{}", "c".repeat(64)),
                    "container_id":"d".repeat(64),"end":"no_exit_code","exit_code":null}]) }
                    else { json!([]) }}})
    }
    /// Run `recover` against a host that shows this, and return what it was sent.
    fn recovered(shown: &Value, more: &[&str]) -> (Result<()>, Option<Value>) {
        let mut flags = args(&["--host", "server.example", "--application", "mailroom"]);
        flags.extend(args(&["--operation", OPERATION]));
        flags.extend(args(more));
        let mut sent = None;
        let result = recover(&flags, &mut Vec::new(), &mut |host, _, command, body| {
            assert_eq!(host, "server.example");
            match body {
                None => {
                    assert_eq!(command, format!("komizo-box operation show {OPERATION}"));
                    Ok(serde_json::to_vec(shown).unwrap())
                }
                Some(body) => {
                    assert_eq!(command, "komizo-box submit");
                    let request: Value = serde_json::from_slice(body).unwrap();
                    sent = Some(request);
                    Ok(br#"{"kind":"komizo.operation","ok":true}"#.to_vec())
                }
            }
        });
        (result, sent)
    }

    #[test]
    fn recover_sends_the_exact_operation_and_release() {
        let shown = shown("recover");
        let (result, sent) = recovered(&shown, &[]);
        result.unwrap();
        let sent = sent.unwrap();
        assert_eq!(sent["action"], "recover");
        assert_eq!(sent["operation"], OPERATION);
        assert_eq!(sent["release_digest"], shown["repair"]["release_digest"]);
        assert!(sent.get("recovery_statement").is_none());
    }

    #[test]
    fn recover_sends_nothing_that_the_host_would_refuse() {
        let mut other = shown("recover");
        other["operation"]["application"] = json!("other");
        let mut old = shown("recover");
        old.as_object_mut().unwrap().remove("repair");
        let mut solved = shown("recover");
        solved["repair"] = Value::Null;
        solved["unresolved"] = json!(false);
        let mut redirected = shown("recover");
        redirected["repair"]["operation_id"] = json!("f".repeat(32));
        for (value, words) in [
            (shown("evidence"), "cannot be recovered yet"),
            (shown("stop"), "cannot be recovered yet"),
            (shown("wait"), "cannot be recovered yet"),
            (other, "does not belong"),
            (old, "upgrade Core first"),
            (solved, "needs no recovery"),
            (redirected, "instead"),
        ] {
            let (result, sent) = recovered(&value, &[]);
            let error = result.unwrap_err().to_string();
            assert!(error.contains(words), "{error}");
            assert!(sent.is_none());
        }
    }

    #[test]
    fn the_evidence_file_is_written_completed_and_sent() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("evidence.json");
        let path = path.to_str().unwrap();
        let shown = shown("evidence");
        let (result, sent) = recovered(&shown, &["--write-evidence", path]);
        result.unwrap();
        assert!(sent.is_none());
        let mode = std::os::unix::fs::PermissionsExt::mode(
            &std::fs::metadata(path).unwrap().permissions(),
        );
        assert_eq!(mode & 0o777, 0o600);
        // It never overwrites what an owner wrote.
        assert!(recovered(&shown, &["--write-evidence", path]).0.is_err());

        // The owner did not write yet what is in the data.
        let (result, sent) = recovered(&shown, &["--evidence", path]);
        assert!(result.unwrap_err().to_string().contains("found"));
        assert!(sent.is_none());

        let mut value: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        value["found"] = json!("The new column exists. All rows are there.");
        std::fs::write(path, serde_json::to_vec(&value).unwrap()).unwrap();
        let (result, sent) = recovered(&shown, &["--evidence", path]);
        result.unwrap();
        assert_eq!(sent.unwrap()["recovery_statement"], value);

        value["jobs"][0]["end"] = json!("failed");
        value["jobs"][0]["exit_code"] = json!(1);
        std::fs::write(path, serde_json::to_vec(&value).unwrap()).unwrap();
        let (result, sent) = recovered(&shown, &["--evidence", path]);
        assert!(result.unwrap_err().to_string().contains("differs"));
        assert!(sent.is_none());
    }
}
