use anyhow::{Result, bail, ensure};
use std::{
    ffi::{OsStr, OsString},
    io::Write,
};

const COMMANDS: &[(&str, &str, &str)] = &[
    (
        "packet plan",
        " MANIFEST OUTPUT [--preview-instance pr-N] [--format json]",
        "Check the inputs for a delivery packet locally. This command writes no packet or output files.\n\
         JSON manifest errors give a reason and next step, with a syntax location when available.",
    ),
    (
        "packet build",
        " MANIFEST OUTPUT [--preview-instance pr-N] [--format json]",
        "Build a delivery packet from a clean, committed checkout.\n\
         Use --format json for the same manifest diagnostics as packet plan.",
    ),
    (
        "packet verify",
        " DIRECTORY SOURCE [--format json]",
        "Verify a packet directory against the exact source commit SHA.",
    ),
    (
        "application validate",
        " FILE",
        "Validate a local application declaration.",
    ),
    (
        "release validate",
        " FILE",
        "Validate a local release descriptor and show its digest.",
    ),
    (
        "release render",
        " FILE --assets-root DIR [--upstreams FILE] [--http]",
        "Render the Caddy configuration from a local release descriptor.",
    ),
    (
        "status",
        " --host HOST [--identity PATH]",
        "Show host status.",
    ),
    (
        "inspect",
        " --host HOST --application APP [--instance INSTANCE] [--identity PATH]\n    [--operation OPERATION_ID --release RELEASE_DIGEST]",
        "Inspect an application instance. If you select an operation, supply both its exact ID and its release digest.",
    ),
    (
        "start",
        " --host HOST --application APP [--instance INSTANCE] [--identity PATH]",
        "Start the application instance.",
    ),
    (
        "stop",
        " --host HOST --application APP [--instance INSTANCE] [--identity PATH]",
        "Stop the application instance.",
    ),
    (
        "restart",
        " --host HOST --application APP [--instance INSTANCE] [--identity PATH]",
        "Restart the same installed release with the current resource limits.",
    ),
    (
        "backup",
        " --host HOST --application APP [--instance INSTANCE] [--identity PATH]",
        "Run a logical backup for a production instance.",
    ),
    (
        "recover",
        " --host HOST --application APP --operation OPERATION_ID [--instance INSTANCE] [--identity PATH]\n    [--write-evidence FILE | --evidence FILE]",
        "Recover a held operation, write an evidence form, or supply completed evidence.",
    ),
    (
        "logs",
        " --host HOST --application APP --service SERVICE_OR_JOB [--instance INSTANCE] [--identity PATH]",
        "Show logs for a service or job.",
    ),
    (
        "operations",
        " --host HOST [--identity PATH] [--application APP] [--unresolved | --failed]",
        "List operations, newest first.",
    ),
    (
        "operation show",
        " OPERATION_ID --host HOST [--identity PATH] [--stderr]",
        "Show evidence for an exact operation ID. Use --stderr to include stored, redacted diagnostic text.",
    ),
    (
        "request",
        " --host HOST --file REQUEST.json [--identity PATH]",
        "Submit a typed owner request from a local file.",
    ),
    (
        "capabilities",
        "",
        "Show the client's machine-readable capabilities.",
    ),
    (
        "version",
        "",
        "Show the client version. Aliases: --version, -V.",
    ),
    (
        "help",
        " [COMMAND [SUBCOMMAND]]",
        "Show usage without reading inputs or connecting to a host.",
    ),
];

fn help_flag(arg: &OsStr) -> bool {
    arg == "--help" || arg == "-h"
}

/// Resolve help before interpreting operands or calling a command handler.
pub(super) fn requested(args: &[OsString], out: &mut dyn Write) -> Result<bool> {
    if args.is_empty() {
        root(out)?;
    } else if args[0] == "help" {
        match &args[1..] {
            [] => root(out)?,
            [arg] if help_flag(arg) => topic(&args[..1], out)?,
            path => topic(path, out)?,
        }
    } else if let Some(index) = args.iter().position(|arg| help_flag(arg)) {
        if index == 0 {
            ensure!(args.len() == 1, "run komizo help COMMAND for command usage");
            root(out)?;
        } else {
            let group = COMMANDS.iter().any(|(command, _, _)| {
                command
                    .split_once(' ')
                    .is_some_and(|(parent, _)| args[0] == parent)
            });
            let depth = if group && index > 1 { 2 } else { 1 };
            topic(&args[..depth], out)?;
        }
    } else {
        return Ok(false);
    }
    Ok(true)
}

fn root(out: &mut dyn Write) -> Result<()> {
    writeln!(out, "komizo -- native owner client\n\nUsage:")?;
    for (command, operands, _) in COMMANDS {
        writeln!(out, "  komizo {command}{operands}")?;
    }
    writeln!(
        out,
        "\nUse --help or -h after a command, or run komizo help COMMAND [SUBCOMMAND].\n\
         Use --version or -V to show the version.\n\
         INSTANCE defaults to production. SSH uses the owner's root identity and strict known-host verification."
    )?;
    Ok(())
}

fn topic(path: &[OsString], out: &mut dyn Write) -> Result<()> {
    for (command, operands, description) in COMMANDS {
        if command
            .split(' ')
            .map(OsStr::new)
            .eq(path.iter().map(OsString::as_os_str))
        {
            writeln!(out, "Usage: komizo {command}{operands}\n\n{description}")?;
            if operands.contains("--instance INSTANCE") {
                writeln!(out, "INSTANCE defaults to production.")?;
            }
            return Ok(());
        }
    }
    if let [parent] = path {
        let mut subcommands = COMMANDS
            .iter()
            .filter(|(command, _, _)| {
                command
                    .split_once(' ')
                    .is_some_and(|(group, _)| parent == group)
            })
            .peekable();
        if subcommands.peek().is_some() {
            writeln!(out, "Usage:")?;
            for (command, operands, _) in subcommands {
                writeln!(out, "  komizo {command}{operands}")?;
            }
            return Ok(());
        }
    }
    bail!("unknown help topic; run komizo --help for the commands")
}
