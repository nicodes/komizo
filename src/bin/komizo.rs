#[path = "komizo/help.rs"]
mod help;
mod packet;

use std::{ffi::OsString, io::Write};

fn main() {
    let arguments = std::env::args_os().skip(1).collect::<Vec<_>>();
    if let Err(error) = run(&arguments, &mut std::io::stdout()) {
        eprintln!("komizo: {error}");
        std::process::exit(1);
    }
}

fn run(arguments: &[OsString], output: &mut dyn Write) -> anyhow::Result<()> {
    if help::requested(arguments, output)? {
        return Ok(());
    }
    if arguments[0] == "packet" {
        return packet::run(&arguments[1..]).map_err(|error| anyhow::anyhow!("{error}"));
    }
    let mut args = arguments
        .iter()
        .map(|arg| {
            arg.to_str()
                .map(str::to_owned)
                .ok_or_else(|| anyhow::anyhow!("command arguments must be UTF-8"))
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    if matches!(args[0].as_str(), "--version" | "-V") {
        args[0] = "version".to_owned();
    }
    if matches!(args[0].as_str(), "release" | "application") {
        komizo::deployment::commands::offline(&args, output)
    } else {
        komizo::deployment::operator::run(&args, output)
    }
}
