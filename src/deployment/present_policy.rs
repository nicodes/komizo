//! Whether the policy that is on the host now still admits an installed release.
//!
//! An owner can change a policy, or a secret that it names, at any time. The
//! installed release keeps its limits and its secret copies until the next
//! deployment. Until then its maintenance goes on only while the present
//! policy passes the same checks as before a start.
use super::{
    controller,
    model::*,
    observation, proxy,
    store::{self, Installed, Operation, Store},
    udp,
    unfinished::Effect,
    validation::*,
};
use anyhow::{Context, Result, anyhow, ensure};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    path::Path,
    sync::{Mutex, OnceLock},
};

/// Marks an error that only a change of the policy, or a deployment, repairs.
#[derive(Clone, Copy, Debug)]
pub(super) enum Refused {
    Unusable,
    NotAdmitted,
}
impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Unusable => "the policy file cannot be used; repair it",
            Self::NotAdmitted => {
                "the present policy refuses the installed release; change the policy or deploy"
            }
        })
    }
}

pub(super) fn read(policies: &Path, application: &str) -> Result<(Policy, String)> {
    controller::policy(policies, application).context(Refused::Unusable)
}

/// The protected admission of the operation that installed the release, and
/// the digest of the policy that it names.
pub(super) fn admission(store: &Store, installed: &Installed) -> Result<(Vec<u8>, String)> {
    let body = store::read_protected(
        &store
            .root
            .join("journal")
            .join(&installed.operation_id)
            .join("admission.json"),
        MAX_DOCUMENT_BYTES,
    )?;
    let value = crate::strict::value(&body, MAX_DOCUMENT_BYTES)?;
    let admitted = value["policy_digest"].as_str().unwrap_or("").to_owned();
    ensure!(
        value["kind"] == "komizo.admission"
            && value["version"] == 1
            && value["operation_id"] == installed.operation_id
            && digest(&admitted),
        "installed release has no exact admission"
    );
    Ok((body, admitted))
}

/// What a start requires of the present policy.
pub(super) fn admits(
    policy: &Policy,
    document: &ReleaseDocument,
    installed: &Installed,
) -> Result<()> {
    policy.admit(&document.release, &installed.instance)?;
    beyond_policy(policy, document, installed, proxy::check_routes)
}

/// The part that also depends on the host's proxy policy and the recorded ports.
fn beyond_policy(
    policy: &Policy,
    document: &ReleaseDocument,
    installed: &Installed,
    routes: impl FnOnce(&Release) -> Result<()>,
) -> Result<()> {
    routes(&document.release)?;
    udp::authorize(policy, &document.release, installed, None)
}

/// For the maintenance loop. The policy that installed the release admitted it
/// already. Another policy must pass every check again.
pub(super) fn require(
    policy: &Policy,
    present: &str,
    admitted: &str,
    document: &ReleaseDocument,
    installed: &Installed,
) -> Result<()> {
    require_with(
        policy,
        (present, admitted),
        document,
        installed,
        proxy::check_routes,
        || policy.admit(&document.release, &installed.instance),
    )
}

fn require_with(
    policy: &Policy,
    (present, admitted): (&str, &str),
    document: &ReleaseDocument,
    installed: &Installed,
    routes: impl FnOnce(&Release) -> Result<()>,
    admit: impl FnOnce() -> Result<()>,
) -> Result<()> {
    if present == admitted {
        return Ok(());
    }
    remembered(present, document, installed, admit)
        .and_then(|()| beyond_policy(policy, document, installed, routes))
        .context(Refused::NotAdmitted)
}

/// `Policy::admit` depends only on the two documents and the instance, so its
/// answer holds as long as their digests do. The loop asks many times.
struct Answer {
    policy: String,
    release: String,
    refusal: Option<String>,
}
const MAX_ANSWERS: usize = 1024;

fn remembered(
    present: &str,
    document: &ReleaseDocument,
    installed: &Installed,
    admit: impl FnOnce() -> Result<()>,
) -> Result<()> {
    static ANSWERS: OnceLock<Mutex<BTreeMap<String, Answer>>> = OnceLock::new();
    let key = Store::instance_key(&installed.application, &installed.instance)?;
    let mut answers = ANSWERS
        .get_or_init(Mutex::default)
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if !answers
        .get(&key)
        .is_some_and(|a| a.policy == present && a.release == document.digest)
    {
        if answers.len() >= MAX_ANSWERS {
            answers.clear();
        }
        let refusal = admit().err().map(|error| format!("{error:#}"));
        answers.insert(
            key.clone(),
            Answer {
                policy: present.to_owned(),
                release: document.digest.clone(),
                refusal,
            },
        );
    }
    match &answers[&key].refusal {
        None => Ok(()),
        Some(reason) => Err(anyhow!(reason.clone())),
    }
}

/// What `status` found out about the policy of one instance.
pub(super) struct Present {
    /// Absent if the file cannot be used.
    pub policy: Option<Policy>,
    /// Absent if there is nothing to compare.
    pub changed: Option<bool>,
    pub refusal: Option<String>,
}

pub(super) fn observe(store: &Store, document: &ReleaseDocument, installed: &Installed) -> Present {
    observe_with(
        Path::new(observation::POLICIES),
        store,
        document,
        installed,
        proxy::check_routes,
    )
}

fn observe_with(
    policies: &Path,
    store: &Store,
    document: &ReleaseDocument,
    installed: &Installed,
    routes: impl FnOnce(&Release) -> Result<()>,
) -> Present {
    let text = |error: anyhow::Error| super::maintenance_state::bounded(&format!("{error:#}"));
    let (policy, present) = match read(policies, &installed.application) {
        Ok(read) => read,
        Err(error) => {
            return Present {
                policy: None,
                changed: None,
                refusal: Some(text(error)),
            };
        }
    };
    let refusal = policy
        .admit(&document.release, &installed.instance)
        .and_then(|()| beyond_policy(&policy, document, installed, routes))
        .context(Refused::NotAdmitted)
        .err()
        .map(text);
    Present {
        policy: Some(policy),
        changed: admission(store, installed)
            .ok()
            .map(|(_, admitted)| admitted != present),
        refusal,
    }
}

/// Whether Core checks and restarts the services of an instance, and
/// everything that prevents it. `eligible` is the answer of the loop itself.
pub(super) fn maintenance(
    installed: &Installed,
    unresolved: &[(&Operation, Effect)],
    eligible: bool,
    present: &Present,
) -> Value {
    let mut blocked = Vec::new();
    if installed.removed || !installed.desired_running {
        blocked.push(json!({"code":"stopped","reason":"the instance is stopped or removed"}));
    }
    for (operation, effect) in unresolved {
        let (code, reason) = match effect {
            Effect::None => continue,
            Effect::ProgramCanRun => (
                "needs_reconciliation",
                "the program of an unfinished backup can still run; an owner must recover the operation",
            ),
            Effect::Unknown if operation.reconciliation_required => (
                "needs_reconciliation",
                "Komizo cannot prove what the operation changed; an owner must recover the operation",
            ),
            Effect::Unknown => ("operation_running", "the operation has not ended"),
        };
        blocked.push(json!({"code":code,"reason":reason,"operation_id":operation.operation_id}));
    }
    if let Some(reason) = &present.refusal {
        blocked.push(json!({"code":"policy_refuses","reason":reason}));
    }
    if !eligible && blocked.is_empty() {
        blocked.push(json!({"code":"not_ready","reason":"the instance expired, or its installed operation is not ready"}));
    }
    let summary = if blocked.is_empty() {
        "Komizo checks the services and starts a stopped one again"
    } else {
        "Komizo checks no service, and a service that stops stays down"
    };
    json!({"active":blocked.is_empty(),"summary":summary,"policy_changed":present.changed,"blocked":blocked})
}

#[cfg(test)]
mod tests {
    use super::super::store::Resources;
    use super::*;
    use std::{cell::Cell, fs, os::unix::fs::PermissionsExt};

    struct Fixture {
        _directory: tempfile::TempDir,
        policies: std::path::PathBuf,
        store: Store,
        document: ReleaseDocument,
        installed: Installed,
        admitted: Value,
    }

    /// An installed release and the policy that admitted it. The remembered
    /// answers are shared by all tests, so each test has its own preview.
    fn fixture(instance: &str) -> Fixture {
        let directory = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
        let policies = directory.path().join("apps");
        fs::create_dir(&policies).unwrap();
        fs::set_permissions(&policies, fs::Permissions::from_mode(0o700)).unwrap();
        let store = Store::new(directory.path().join("state")).unwrap();
        let document = read_release(include_bytes!(
            "../../tests/fixtures/deployment/release.json"
        ))
        .unwrap();
        let installed = Installed {
            kind: "komizo.installed".into(),
            version: 1,
            application: "mailroom".into(),
            instance: instance.into(),
            release_digest: document.digest.clone(),
            operation_id: "a".repeat(32),
            desired_running: true,
            removed: false,
            expires_at: None,
            resources: Resources::default(),
            secret_snapshots: BTreeMap::new(),
        };
        let admitted = json!({
            "kind":"komizo.policy","version":1,"application":"mailroom","authority":{"kind":"owner"},
            "artifact_prefixes":["ghcr.io/example/mailroom"],"hostnames":["mail.example","api.mail.example"],
            "limits":{"memory_bytes":268435456,"memory_swap_bytes":268435456,"milli_cpus":500,"pids":256},
            "secrets":{"runtime":{"path":"/not-present/runtime.env","services":["api"],"environment_file":true,"generation":"1".repeat(32)}},
            "readiness":[{"url":"https://api.mail.example/readyz","status":200}],
            "backup":{"program":"/usr/local/bin/capture","sha256":format!("sha256:{}", "5".repeat(64)),
                "timeout_seconds":600,"max_export_bytes":1048576,"services":["api"]}
        });
        let fixture = Fixture {
            _directory: directory,
            policies,
            store,
            document,
            installed,
            admitted,
        };
        let digest = fixture.write(&fixture.admitted).1;
        store::atomic(
            &fixture
                .store
                .root
                .join("journal")
                .join(&fixture.installed.operation_id)
                .join("admission.json"),
            &serde_json::to_vec(&json!({"kind":"komizo.admission","version":1,
                "operation_id":fixture.installed.operation_id,"policy_digest":digest}))
            .unwrap(),
            0o600,
        )
        .unwrap();
        fixture
    }
    impl Fixture {
        fn write(&self, policy: &Value) -> (Policy, String) {
            store::atomic(
                &self.policies.join("mailroom.json"),
                &serde_json::to_vec(policy).unwrap(),
                0o600,
            )
            .unwrap();
            read(&self.policies, "mailroom").unwrap()
        }
        fn changed(&self, change: impl FnOnce(&mut Value)) -> (Policy, String) {
            let mut policy = self.admitted.clone();
            change(&mut policy);
            self.write(&policy)
        }
        fn maintain(&self, (policy, present): &(Policy, String)) -> Result<()> {
            let (_, admitted) = admission(&self.store, &self.installed).unwrap();
            require_with(
                policy,
                (present, &admitted),
                &self.document,
                &self.installed,
                |_| Ok(()),
                || policy.admit(&self.document.release, &self.installed.instance),
            )
        }
        fn status(&self) -> (Option<bool>, Option<String>) {
            let present = observe_with(
                &self.policies,
                &self.store,
                &self.document,
                &self.installed,
                |_| Ok(()),
            );
            (present.changed, present.refusal)
        }
    }

    #[test]
    fn maintenance_goes_on_while_a_changed_policy_still_admits_the_release() {
        let f = fixture("production");
        assert_eq!(f.status(), (Some(false), None));
        type Change = fn(&mut Value);
        let admitted: [Change; 5] = [
            |p| p["backup"]["timeout_seconds"] = json!(1200),
            |p| p["secrets"]["runtime"]["generation"] = json!("2".repeat(32)),
            |p| p["limits"]["memory_bytes"] = json!(536870912),
            |p| p["hostnames"] = json!(["mail.example", "api.mail.example", "new.example"]),
            |p| p["operation_timeout_seconds"] = json!(1200),
        ];
        for (index, change) in admitted.into_iter().enumerate() {
            let mut policy = f.admitted.clone();
            change(&mut policy);
            // Swap includes memory, so both grow together.
            policy["limits"]["memory_swap_bytes"] = policy["limits"]["memory_bytes"].clone();
            f.maintain(&f.write(&policy)).unwrap();
            assert_eq!(f.status(), (Some(true), None), "{index}");
        }
        let refused: [(Change, &str); 5] = [
            (
                |p| p["hostnames"] = json!(["api.mail.example"]),
                "route is outside admitted hostnames",
            ),
            (
                |p| {
                    p.as_object_mut().unwrap().remove("secrets");
                },
                "unknown secret reference",
            ),
            (
                |p| p["artifact_prefixes"] = json!(["ghcr.io/example/other"]),
                "outside the application's admitted family",
            ),
            (
                |p| {
                    p["limits"] = json!({"memory_bytes":1048576,"memory_swap_bytes":1048576,
                        "milli_cpus":500,"pids":256})
                },
                "service exceeds its instance allocation",
            ),
            (
                |p| {
                    p["authority"] = json!({"kind":"github","repository":"example/other","repository_id":"9",
                        "workflows":{"deploy":["example/other/.github/workflows/deploy.yml@refs/heads/main"]},
                        "reference":"refs/heads/main","environment":"production"})
                },
                "source repository or revision differs from host authority",
            ),
        ];
        for (change, expected) in refused {
            let error = f.maintain(&f.changed(change)).unwrap_err();
            assert!(error.downcast_ref::<Refused>().is_some());
            assert!(format!("{error:#}").contains(expected), "{error:#}");
            let (changed, refusal) = f.status();
            assert_eq!(changed, Some(true));
            assert!(refusal.unwrap().contains(expected));
        }
        // The policy that admitted the release needs no second check.
        f.maintain(&f.write(&f.admitted)).unwrap();
    }

    #[test]
    fn an_unusable_policy_stops_maintenance_and_is_named() {
        let f = fixture("production");
        store::atomic(&f.policies.join("mailroom.json"), b"{", 0o600).unwrap();
        let error = read(&f.policies, "mailroom").unwrap_err();
        assert!(error.downcast_ref::<Refused>().is_some());
        let (changed, refusal) = f.status();
        assert_eq!(changed, None);
        assert!(
            refusal
                .unwrap()
                .starts_with("the policy file cannot be used")
        );
    }

    #[test]
    fn status_names_everything_that_prevents_maintenance() {
        let mut f = fixture("production");
        let operation = |id: &str, phase: &str| -> Operation {
            serde_json::from_value(json!({"kind":"komizo.operation","version":1,
                "operation_id":id.repeat(32),"application":"mailroom","instance":"production",
                "release_digest":f.document.digest,"phase":phase,"ok":false,
                "reconciliation_required":phase == "needs_reconciliation"}))
            .unwrap()
        };
        let (held, live) = (
            operation("b", "needs_reconciliation"),
            operation("c", "jobs"),
        );
        let present = |refusal: Option<&str>| Present {
            policy: None,
            changed: Some(true),
            refusal: refusal.map(str::to_owned),
        };
        let codes = |value: &Value| {
            assert_eq!(value["active"], value["blocked"] == json!([]));
            value["blocked"]
                .as_array()
                .unwrap()
                .iter()
                .map(|b| b["code"].as_str().unwrap().to_owned())
                .collect::<Vec<_>>()
        };
        assert_eq!(
            maintenance(&f.installed, &[], true, &present(None)),
            json!({"active":true,"summary":"Komizo checks the services and starts a stopped one again",
                "policy_changed":true,"blocked":[]})
        );
        // An unfinished backup changed nothing.
        let backup = maintenance(&f.installed, &[(&held, Effect::None)], true, &present(None));
        assert_eq!(backup["active"], true);
        let both = maintenance(
            &f.installed,
            &[(&held, Effect::Unknown), (&live, Effect::Unknown)],
            false,
            &present(Some("why")),
        );
        assert_eq!(
            codes(&both),
            [
                "needs_reconciliation",
                "operation_running",
                "policy_refuses"
            ]
        );
        assert_eq!(both["blocked"][0]["operation_id"], "b".repeat(32));
        assert_eq!(both["blocked"][2]["reason"], "why");
        assert_eq!(
            both["summary"],
            "Komizo checks no service, and a service that stops stays down"
        );
        let program = maintenance(
            &f.installed,
            &[(&held, Effect::ProgramCanRun)],
            false,
            &present(None),
        );
        assert_eq!(codes(&program), ["needs_reconciliation"]);
        // The loop has the last word, also for a reason that nobody named.
        let unnamed = maintenance(&f.installed, &[], false, &present(None));
        assert_eq!(codes(&unnamed), ["not_ready"]);
        f.installed.desired_running = false;
        let stopped = maintenance(&f.installed, &[], false, &present(None));
        assert_eq!(codes(&stopped), ["stopped"]);
    }

    #[test]
    fn an_admission_of_another_operation_is_no_authority() {
        let mut f = fixture("production");
        let path = f
            .store
            .root
            .join("journal")
            .join("a".repeat(32))
            .join("admission.json");
        let original: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        for (key, value) in [
            ("operation_id", json!("b".repeat(32))),
            ("kind", json!("komizo.other")),
            ("policy_digest", json!("")),
            ("policy_digest", Value::Null),
        ] {
            let mut forged = original.clone();
            forged[key] = value;
            store::atomic(&path, &serde_json::to_vec(&forged).unwrap(), 0o600).unwrap();
            assert!(admission(&f.store, &f.installed).is_err(), "{key}");
            assert_eq!(f.status().0, None);
        }
        f.installed.operation_id = "c".repeat(32);
        assert!(admission(&f.store, &f.installed).is_err());
    }

    #[test]
    fn the_full_check_runs_one_time_for_each_policy_and_release() {
        let mut f = fixture("pr-7");
        let checks = Cell::new(0);
        let ask = |f: &Fixture, present: &str, fails: bool, routes: bool| {
            require_with(
                &f.write(&f.admitted).0,
                (present, "admitted"),
                &f.document,
                &f.installed,
                |_| {
                    ensure!(routes, "reserved host name");
                    Ok(())
                },
                || {
                    checks.set(checks.get() + 1);
                    ensure!(!fails, "refused");
                    Ok(())
                },
            )
        };
        ask(&f, "admitted", true, false).unwrap();
        assert_eq!(checks.get(), 0);
        ask(&f, "second", false, true).unwrap();
        ask(&f, "second", false, true).unwrap();
        assert_eq!(checks.get(), 1);
        // The proxy policy of the host is not remembered.
        assert!(ask(&f, "second", false, false).is_err());
        ask(&f, "second", false, true).unwrap();
        assert_eq!(checks.get(), 1);
        // A refusal is remembered too, and another policy ends it.
        for _ in 0..2 {
            let error = ask(&f, "third", true, true).unwrap_err();
            assert!(format!("{error:#}").ends_with("refused"));
        }
        assert_eq!(checks.get(), 2);
        ask(&f, "fourth", false, true).unwrap();
        assert_eq!(checks.get(), 3);
        // Another release under the same policy is another question.
        f.document.digest = format!("sha256:{}", "e".repeat(64));
        assert!(ask(&f, "fourth", true, true).is_err());
        assert_eq!(checks.get(), 4);
        // So is another instance.
        f.installed.instance = "pr-8".into();
        ask(&f, "fourth", false, true).unwrap();
        assert_eq!(checks.get(), 5);
    }
}
