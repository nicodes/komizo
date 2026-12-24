//! Named points where a test build of Core fails or stops. A release does not
//! contain them: without the `fault-injection` feature `point` does nothing,
//! and `tests/fault_injection.rs` checks the program itself.
use anyhow::Result;

#[cfg(not(feature = "fault-injection"))]
#[inline(always)]
pub(crate) fn point(_name: &str) -> Result<()> {
    Ok(())
}

/// One line per fault in `/run/komizo-fault`: `<point> <fail|stop|reset> [<skip>]`.
/// The first `skip` arrivals at the point pass. A fault is used one time.
#[cfg(feature = "fault-injection")]
pub(crate) fn point(name: &str) -> Result<()> {
    const PLAN: &str = "/run/komizo-fault";
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _lock = LOCK.lock();
    let Ok(plan) = std::fs::read_to_string(PLAN) else {
        return Ok(());
    };
    let mut selected = None;
    let mut rest = Vec::new();
    for line in plan.lines() {
        let words = line.split_whitespace().collect::<Vec<_>>();
        if selected.is_some() || words.first() != Some(&name) || words.len() < 2 {
            rest.push(line.to_owned());
            continue;
        }
        let skip = words.get(2).and_then(|n| n.parse().ok()).unwrap_or(0_u32);
        if skip == 0 {
            selected = Some(words[1].to_owned());
        } else {
            rest.push(format!("{name} {} {}", words[1], skip - 1));
            selected = Some("pass".into());
        }
    }
    if selected.is_some() {
        std::fs::write(PLAN, rest.join("\n"))?;
    }
    match selected.as_deref() {
        Some("fail") => anyhow::bail!("KOMIZO-FAULT-INJECTION failed at {name}"),
        // The kernel ends the controller as an ended host would: no cleanup.
        Some("stop") => std::process::abort(),
        // The whole host ends the same way. What was not synced is lost.
        Some("reset") => {
            std::fs::write("/proc/sysrq-trigger", "b")?;
            loop {
                std::thread::park();
            }
        }
        _ => Ok(()),
    }
}
