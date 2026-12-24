//! What a person reads about an operation that needs its owner.
//!
//! The host sends codes, names and numbers. This makes the text and the exact
//! commands, because only the client knows how its owner calls the host.
use super::{model::*, validation::*};
use anyhow::{Result, anyhow, ensure};
use serde_json::{Value, json};
use std::fmt::Write;

/// The delivery action reads the same file.
const TEXTS: &str = include_str!("../../actions/scripts/explanations.json");

fn text(group: &str, code: &str) -> Option<String> {
    let texts: Value = serde_json::from_str(TEXTS).ok()?;
    texts[group][code].as_str().map(str::to_owned)
}

/// How the owner reaches the host.
pub struct Access<'a> {
    pub host: &'a str,
    pub identity: Option<&'a str>,
}

/// One word of a command line, quoted if a shell would change it.
fn word(value: &str) -> String {
    if !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/._-:@+,".contains(&b))
    {
        value.into()
    } else {
        format!("'{}'", value.replace('\'', "'\\''"))
    }
}

impl Access<'_> {
    fn end(&self) -> String {
        let mut end = format!(" --host {}", word(self.host));
        if let Some(identity) = self.identity {
            let _ = write!(end, " --identity {}", word(identity));
        }
        end
    }
    pub fn show(&self, operation: &str) -> String {
        format!("komizo operation show {operation}{}", self.end())
    }
    fn action(&self, action: &str, repair: &Value) -> String {
        let mut command = format!(
            "komizo {action}{} --application {}",
            self.end(),
            repair["application"].as_str().unwrap_or("APP")
        );
        if let Some(instance) = repair["instance"].as_str().filter(|i| *i != "production") {
            let _ = write!(command, " --instance {instance}");
        }
        command
    }
    pub fn recover(&self, repair: &Value) -> String {
        format!(
            "{} --operation {}",
            self.action("recover", repair),
            repair["operation_id"].as_str().unwrap_or("ID")
        )
    }
}

fn file(repair: &Value) -> String {
    format!(
        "recovery-{}.json",
        repair["operation_id"]
            .as_str()
            .filter(|id| hex(id, 32))
            .map_or("evidence", |id| &id[..12])
    )
}

fn jobs(repair: &Value) -> impl Iterator<Item = JobEnd> + '_ {
    repair["jobs"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|job| serde_json::from_value(job.clone()).ok())
}

fn job_text(job: &JobEnd) -> String {
    match (job.end, job.exit_code) {
        (JobOutcome::Failed, Some(code)) => {
            format!("The job \"{}\" ended with exit code {code}.", job.job)
        }
        (JobOutcome::Running, _) => format!("The job \"{}\" still runs.", job.job),
        _ => format!(
            "The job \"{}\" started and has no exit code: a time limit or a stop of the host ended it.",
            job.job
        ),
    }
}

/// The state, the reason and the commands that work now. A line with a command
/// starts with four spaces.
pub fn repair(repair: &Value, access: &Access<'_>) -> String {
    let field = |key: &str| repair[key].as_str().unwrap_or("");
    let subject = format!("{} {}", field("application"), field("instance"));
    let mut out = String::new();
    let mut line = |text: String| {
        out.push_str(&text);
        out.push('\n');
    };
    let step = field("step");
    if let Some(code) = repair["held"].as_str() {
        line(if step == "stop" {
            format!(
                "{subject} is held, but it is not certain that all its containers are stopped. Its data is kept."
            )
        } else {
            format!("{subject} is held: all its containers are stopped, and its data is kept.")
        });
        let reason = text("held", code).unwrap_or_else(|| code.into());
        line(format!(
            "Reason: {reason} ({code}{}).",
            if repair["unproven"] == true {
                ", Komizo could not observe it"
            } else {
                ""
            }
        ));
    } else {
        line(format!(
            "The operation {} ({}) on {subject} has no proven end. Komizo admits no deployment until its owner recovers it.",
            field("operation_id"),
            field("action")
        ));
    }
    for job in jobs(repair) {
        line(job_text(&job));
    }
    line("What to do:".into());
    let recover = access.recover(repair);
    match step {
        "wait" => {
            line(match repair["working"].as_str() {
                Some(id) => format!(
                    "  Komizo works on this instance in the operation {id}. Wait, and ask again:"
                ),
                None => "  Wait until the job ends at its time limit, and ask again:".into(),
            });
            line(format!("    {}", access.show(field("operation_id"))));
            return out;
        }
        "stop" => {
            line("  Stop the instance, and ask again:".into());
            line(format!("    {}", access.action("stop", repair)));
            line(format!("    {}", access.show(field("operation_id"))));
            return out;
        }
        "evidence" => {
            let logs = repair["logs"].as_array().into_iter().flatten();
            let logs: Vec<_> = logs.filter_map(Value::as_str).collect();
            if logs.is_empty() {
                line("  1. The container of the job is gone, and its log with it.".into());
            } else {
                line("  1. Read what the job wrote:".into());
            }
            for job in logs {
                line(format!(
                    "    {} --service {job}",
                    access.action("logs", repair)
                ));
            }
            line("  2. Look at the data. Then write the evidence file, and say in its field \"found\" what is in the data:".into());
            line(format!("    {recover} --write-evidence {}", file(repair)));
            line("  3. Send the evidence. Komizo then never runs this job again:".into());
            line(format!("    {recover} --evidence {}", file(repair)));
        }
        _ => {
            line("  Recover the instance:".into());
            line(format!("    {recover}"));
        }
    }
    out.push_str(&after(repair, access));
    out
}

/// What brings the application back after the recovery.
pub fn after(repair: &Value, access: &Access<'_>) -> String {
    let start = access.action("start", repair);
    let deploy = if repair["deployment_activates"] == true {
        "The deployment starts the instance. Run `komizo stop` first to keep it stopped.\n".into()
    } else if repair["running"] == true {
        let stop = access.action("stop", repair);
        format!(
            "Stop the instance first:\n    {stop}\n  The deployment then only prepares the release. Start it after the deployment:\n    {start}\n"
        )
    } else {
        format!(
            "The instance is stopped, so the deployment only prepares the release. Then start it:\n    {start}\n"
        )
    };
    match repair["then"].as_str().unwrap_or("") {
        then @ ("start_previous" | "start_installed") => {
            let release = if then == "start_previous" {
                "old release again. It is still installed:"
            } else {
                "installed release again:"
            };
            format!(
                "  Then repair the cause, and start the {release}\n    {start}\n  Or deploy a corrected release. {deploy}"
            )
        }
        "deploy" => {
            let changed = jobs(repair)
                .map(|job| format!("\"{}\"", job.job))
                .collect::<Vec<_>>();
            let what = if changed.is_empty() {
                "Then deploy a release.".into()
            } else {
                format!(
                    "Then deploy a corrected release. The job {} must be different in it: change its image, its command, its settings or its secret.",
                    changed.join(" and ")
                )
            };
            format!("  {what} {deploy}")
        }
        _ => String::new(),
    }
}

/// For the diagnostic line of the host: a sentence, or a command to run next.
pub fn diagnostic(value: &Value, access: &Access<'_>) -> Option<String> {
    let facts = &value["facts"];
    match value["reason"].as_str()? {
        "instance_needs_reconciliation" => {
            let id = facts["operation_id"].as_str().filter(|id| hex(id, 32))?;
            Some(format!(
                "The operation {id} on this instance needs its owner first. Ask what to do:\n    {}",
                access.show(id)
            ))
        }
        code => {
            let job = facts["job"].as_str().filter(|job| name(job))?;
            Some(text("failure", code)?.replace("{job}", job))
        }
    }
}

/// The file that the owner completes. It has only names, identities and exit
/// codes from the records of the host: no setting, command or secret.
pub fn evidence(shown: &Value) -> Result<RecoveryStatement> {
    let repair = &shown["repair"];
    ensure!(
        repair["step"] == "evidence",
        "this operation needs no evidence"
    );
    serde_json::from_value(json!({"kind":"komizo.recovery-evidence","version":2,
        "application":repair["application"],"instance":repair["instance"],
        "operation_id":repair["operation_id"],"release_digest":repair["release_digest"],
        "jobs":repair["jobs"],"found":"","created_at":shown["observed_at"]}))
    .map_err(|_| anyhow!("the host returned an incomplete description of this operation"))
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(in crate::deployment) fn sample(step: &str, then: &str, jobs: Value) -> Value {
        json!({"operation_id":"a".repeat(32),"application":"mailroom","instance":"production",
            "action":"deploy","release_digest":format!("sha256:{}", "b".repeat(64)),
            "held":"job_failed","unproven":false,"working":null,"step":step,"then":then,"jobs":jobs,
            "logs":["migrate"],"running":false})
    }
    pub(in crate::deployment) fn job(end: &str, code: Value) -> Value {
        json!([{"job":"migrate","identity":format!("sha256:{}", "c".repeat(64)),
            "container_id":"d".repeat(64),"end":end,"exit_code":code}])
    }
    const ACCESS: Access<'_> = Access {
        host: "server.example",
        identity: None,
    };
    fn commands(text: &str) -> Vec<&str> {
        text.lines()
            .filter_map(|line| line.strip_prefix("    komizo "))
            .collect()
    }

    #[test]
    fn each_state_says_why_and_which_commands_work() {
        let id = "a".repeat(32);
        let scope = "--host server.example --application mailroom";
        let recover = format!("recover {scope} --operation {id}");
        let start = format!("start {scope}");
        let show = format!("operation show {id} --host server.example");
        for (value, words, expected) in [
            (
                sample("evidence", "deploy", job("failed", json!(7))),
                "ended with exit code 7",
                vec![
                    format!("logs {scope} --service migrate"),
                    format!("{recover} --write-evidence recovery-aaaaaaaaaaaa.json"),
                    format!("{recover} --evidence recovery-aaaaaaaaaaaa.json"),
                    start.clone(),
                ],
            ),
            (
                sample("recover", "start_previous", json!([])),
                "start the old release again",
                vec![recover.clone(), start.clone(), start.clone()],
            ),
            (
                sample("recover", "start_installed", json!([])),
                "start the installed release again",
                vec![recover.clone(), start.clone(), start.clone()],
            ),
            (
                sample("recover", "nothing", json!([])),
                "Recover the instance",
                vec![recover.clone()],
            ),
            (
                sample("stop", "deploy", json!([])),
                "it is not certain that all its containers are stopped",
                vec![format!("stop {scope}"), show.clone()],
            ),
            (
                sample("wait", "deploy", json!([])),
                "Wait",
                vec![show.clone()],
            ),
        ] {
            let text = repair(&value, &ACCESS);
            assert!(text.contains(words), "{text}");
            assert_eq!(commands(&text), expected, "{text}");
        }
    }

    #[test]
    fn a_job_without_an_exit_code_never_gets_a_number() {
        let value = sample("evidence", "deploy", job("no_exit_code", Value::Null));
        let text = repair(&value, &ACCESS);
        assert!(text.contains("has no exit code"), "{text}");
        assert!(!text.contains("255"), "{text}");
    }

    #[test]
    fn a_job_whose_container_is_gone_has_no_log_to_read() {
        let mut value = sample("evidence", "deploy", job("no_exit_code", Value::Null));
        value["logs"] = json!([]);
        let text = repair(&value, &ACCESS);
        assert!(!text.contains("komizo logs"), "{text}");
        assert!(text.contains("container of the job is gone"), "{text}");
    }

    #[test]
    fn a_running_instance_is_stopped_before_its_corrected_release() {
        let mut value = sample("recover", "start_installed", json!([]));
        value["held"] = Value::Null;
        value["running"] = json!(true);
        let text = repair(&value, &ACCESS);
        let commands = commands(&text);
        assert!(commands[0].starts_with("recover "), "{text}");
        assert!(commands[1].starts_with("start "), "{text}");
        assert!(commands[2].starts_with("stop "), "{text}");
        assert!(commands[3].starts_with("start "), "{text}");
    }

    #[test]
    fn a_corrected_deployment_activates_after_owner_recovery() {
        let mut value = sample("recover", "deploy", json!([]));
        value["deployment_activates"] = json!(true);
        let text = repair(&value, &ACCESS);
        assert!(
            text.contains("The deployment starts the instance."),
            "{text}"
        );
        assert_eq!(
            commands(&text),
            [ACCESS.recover(&value).trim_start_matches("komizo ")],
            "{text}"
        );
    }

    #[test]
    fn commands_name_the_preview_and_quote_the_identity() {
        let mut value = sample("recover", "nothing", json!([]));
        value["instance"] = json!("pr-7");
        let access = Access {
            host: "server.example",
            identity: Some("/home/owner/my key"),
        };
        assert_eq!(
            access.recover(&value),
            format!(
                "komizo recover --host server.example --identity '/home/owner/my key' --application mailroom --instance pr-7 --operation {}",
                "a".repeat(32)
            )
        );
    }

    #[test]
    fn every_reason_of_a_held_instance_has_a_sentence() {
        for code in [
            "previous_not_running",
            "new_release_not_stopped",
            "job_failed",
            "job_uncertain",
            "data_service_started",
            "data_may_have_changed",
            "backup_missing",
            "policy_refuses",
            "files_missing",
            "deadline_exceeded",
            "installed_changed",
            "return_failed",
        ] {
            assert!(text("held", code).is_some(), "{code}");
        }
        let line = json!({"reason":"job_must_change","facts":{"job":"migrate"}});
        let text = diagnostic(&line, &ACCESS).unwrap();
        assert!(text.contains("\"migrate\"") && text.contains("Correct the job"));
        let line = json!({"reason":"instance_needs_reconciliation",
            "facts":{"operation_id":"a".repeat(32)}});
        assert_eq!(commands(&diagnostic(&line, &ACCESS).unwrap()).len(), 1);
        assert_eq!(
            diagnostic(&json!({"reason":"startup","facts":{}}), &ACCESS),
            None
        );
    }
}
