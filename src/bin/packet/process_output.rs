use std::io::{Read, Seek};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const LIMIT: u64 = 1 << 20;

pub(super) fn command(command: &mut Command) -> Result<String, Box<dyn std::error::Error>> {
    bounded(
        command.env("GH_PROMPT_DISABLED", "1"),
        Duration::from_secs(90),
    )
}

fn bounded(command: &mut Command, timeout: Duration) -> Result<String, Box<dyn std::error::Error>> {
    let mut stdout = tempfile::tempfile()?;
    let mut stderr = tempfile::tempfile()?;
    let mut child = command
        .stdin(Stdio::null())
        .stdout(stdout.try_clone()?)
        .stderr(stderr.try_clone()?)
        .spawn()?;
    let deadline = Instant::now() + timeout;
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if Instant::now() >= deadline
            || stdout.metadata()?.len() > LIMIT
            || stderr.metadata()?.len() > LIMIT
        {
            let _ = child.kill();
            child.wait()?;
            return Err("Command exceeded its deadline or output bound".into());
        }
        thread::sleep(Duration::from_millis(20));
    };
    if stdout.metadata()?.len() > LIMIT || stderr.metadata()?.len() > LIMIT {
        return Err("Command output exceeded its byte limit".into());
    }
    if !status.success() {
        stderr.rewind()?;
        let mut bytes = Vec::new();
        stderr.take(2048).read_to_end(&mut bytes)?;
        let diagnostics: String = String::from_utf8_lossy(&bytes)
            .trim()
            .chars()
            .take(500)
            .collect();
        return Err(format!(
            "{} exited with {status}: {diagnostics}",
            command.get_program().to_string_lossy()
        )
        .into());
    }
    stdout.rewind()?;
    let mut output = String::new();
    stdout.take(LIMIT + 1).read_to_string(&mut output)?;
    if output.len() as u64 > LIMIT {
        return Err("Command output exceeded its byte limit".into());
    }
    Ok(output.trim().to_owned())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn command_timeout_and_failure_are_reported() {
        let error = bounded(
            Command::new("sh").args(["-c", "exec sleep 10"]),
            Duration::from_millis(50),
        )
        .unwrap_err();
        assert!(error.to_string().contains("deadline"));
        let error = bounded(
            Command::new("sh").args(["-c", "printf 'failed fixture' >&2; exit 7"]),
            Duration::from_secs(2),
        )
        .unwrap_err();
        assert!(error.to_string().contains("failed fixture"));
    }
}
