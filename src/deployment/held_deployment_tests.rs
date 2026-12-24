use super::{super::return_record::Goal, super::return_record::Return, *};
use anyhow::anyhow;
use serde_json::Value;

const PROVEN: [&str; 14] = [
    "installed",
    "others",
    "stopped",
    "helpers",
    "production",
    "owner",
    "jobs",
    "correction",
    "contract",
    "migrations",
    "policy",
    "topology",
    "program",
    "services",
];

/// Every fact holds, unless a test says otherwise. The held operation has data
/// and one job that failed.
struct Fake {
    jobs: Vec<JobEnd>,
    correction: Correction,
    contract: bool,
    production: bool,
    owner: bool,
    services: Vec<DataService>,
    refused: Option<&'static str>,
    erroring: Option<&'static str>,
    expire_at: Option<usize>,
    checks: std::cell::Cell<usize>,
    calls: Vec<&'static str>,
}
impl Default for Fake {
    fn default() -> Self {
        Self {
            jobs: vec![JobEnd::Failed],
            correction: Correction::New,
            contract: true,
            production: true,
            owner: false,
            services: vec![RAN],
            refused: None,
            erroring: None,
            expire_at: None,
            checks: Default::default(),
            calls: vec![],
        }
    }
}
const RAN: DataService = DataService {
    started: true,
    unchanged: false,
};
const SAME: DataService = DataService {
    started: false,
    unchanged: true,
};
const NEVER_RAN: DataService = DataService {
    started: false,
    unchanged: false,
};
impl Fake {
    fn fact<T>(&mut self, name: &'static str, value: T) -> Result<T> {
        self.calls.push(name);
        if self.erroring == Some(name) {
            return Err(anyhow!("cannot observe"));
        }
        Ok(value)
    }
    fn holds(&mut self, name: &'static str) -> Result<bool> {
        self.fact(name, self.refused != Some(name))
    }
}
impl Facts for Fake {
    fn expired(&self) -> bool {
        let checks = self.checks.get() + 1;
        self.checks.set(checks);
        self.expire_at.is_some_and(|at| checks >= at)
    }
    fn installed_belongs(&mut self) -> Result<bool> {
        self.holds("installed")
    }
    fn others_changed_nothing(&mut self) -> Result<bool> {
        self.holds("others")
    }
    fn stopped(&mut self) -> Result<bool> {
        self.holds("stopped")
    }
    fn helpers_gone(&mut self) -> Result<bool> {
        self.holds("helpers")
    }
    fn owner_recovered(&mut self) -> Result<bool> {
        self.fact("owner", self.owner)
    }
    fn jobs(&mut self) -> Result<Vec<JobEnd>> {
        self.fact("jobs", self.jobs.clone())
    }
    fn correction(&mut self) -> Result<Correction> {
        self.fact("correction", self.correction)
    }
    fn contract(&mut self) -> Result<bool> {
        self.fact("contract", self.contract)
    }
    fn names_migrations(&mut self) -> Result<bool> {
        self.holds("migrations")
    }
    fn policy_admits(&mut self) -> Result<bool> {
        self.holds("policy")
    }
    fn topology_equal(&mut self) -> Result<bool> {
        self.holds("topology")
    }
    fn production_data(&mut self) -> Result<bool> {
        self.fact("production", self.production)
    }
    fn backup_program(&mut self) -> Result<bool> {
        self.holds("program")
    }
    fn data_services(&mut self) -> Result<Vec<DataService>> {
        self.fact("services", self.services.clone())
    }
}

fn verdict(mut fake: Fake) -> Verdict {
    decide(&mut fake)
}

#[test]
fn a_proven_repair_makes_a_backup_only_of_production_data() {
    let mut fake = Fake::default();
    assert_eq!(decide(&mut fake), Verdict::Repair { backup: true });
    assert_eq!(fake.calls, PROVEN);
    let mut fake = Fake {
        production: false,
        services: vec![NEVER_RAN],
        ..Fake::default()
    };
    assert_eq!(decide(&mut fake), Verdict::Repair { backup: false });
    assert!(!fake.calls.contains(&"program"));
}

#[test]
fn each_fact_that_does_not_hold_is_its_own_refusal() {
    for (fact, refusal) in [
        ("installed", Refusal::InstalledChanged),
        ("others", Refusal::AnotherOperation),
        ("stopped", Refusal::NotStopped),
        ("helpers", Refusal::HelperRemains),
        ("migrations", Refusal::MigrationsMissing),
        ("policy", Refusal::PolicyRefuses),
        ("topology", Refusal::TopologyChanged),
        ("program", Refusal::BackupProgramMissing),
    ] {
        let mut fake = Fake {
            refused: Some(fact),
            ..Fake::default()
        };
        assert_eq!(decide(&mut fake), refused(refusal), "{fact}");
        assert_eq!(fake.calls.last(), Some(&fact), "no fact after a refusal");
    }
}

#[test]
fn a_fact_that_cannot_be_observed_is_a_refusal() {
    for fact in &PROVEN {
        let mut fake = Fake {
            erroring: Some(fact),
            ..Fake::default()
        };
        assert!(
            matches!(decide(&mut fake), Verdict::Refused { unproven: true, .. }),
            "{fact}"
        );
        assert_eq!(fake.calls.last(), Some(fact));
    }
}

#[test]
fn a_deadline_that_passes_at_any_moment_is_a_refusal() {
    let mut proven = Fake::default();
    decide(&mut proven);
    // Before each fact, and once after the last one.
    assert_eq!(proven.checks.get(), proven.calls.len() + 1);
    for at in 1..=proven.checks.get() {
        assert_eq!(
            verdict(Fake {
                expire_at: Some(at),
                ..Fake::default()
            }),
            refused(Refusal::DeadlineExceeded),
            "{at}"
        );
    }
}

#[test]
fn a_job_without_a_proven_exit_needs_its_owner() {
    for jobs in [
        vec![JobEnd::Unproven],
        vec![JobEnd::Completed, JobEnd::Unproven, JobEnd::NeverStarted],
    ] {
        assert_eq!(
            verdict(Fake {
                jobs,
                ..Fake::default()
            }),
            refused(Refusal::JobUncertain)
        );
    }
}

#[test]
fn a_failed_job_must_be_there_and_must_be_new() {
    for (correction, refusal) in [
        (Correction::Same, Refusal::JobUnchanged),
        (Correction::Missing, Refusal::JobMissing),
    ] {
        // Also if it failed before the held operation.
        for jobs in [vec![JobEnd::Failed], vec![]] {
            assert_eq!(
                verdict(Fake {
                    correction,
                    jobs,
                    ..Fake::default()
                }),
                refused(refusal)
            );
        }
    }
}

#[test]
fn a_job_that_ran_on_production_data_needs_a_contract() {
    let without = |jobs: Vec<JobEnd>, production| {
        verdict(Fake {
            contract: false,
            refused: Some("migrations"),
            jobs,
            production,
            ..Fake::default()
        })
    };
    assert_eq!(
        without(vec![JobEnd::Failed], true),
        refused(Refusal::ContractMissing)
    );
    // Also after a job that passed: nothing says that the corrected release
    // knows what it did.
    assert_eq!(
        without(vec![JobEnd::NeverStarted, JobEnd::Completed], true),
        refused(Refusal::ContractMissing)
    );
    assert_eq!(
        without(vec![JobEnd::Failed], false),
        Verdict::Repair { backup: false }
    );
    assert_eq!(
        without(vec![JobEnd::NeverStarted], true),
        Verdict::Repair { backup: true }
    );
}

#[test]
fn a_data_service_starts_for_the_backup_only_if_the_data_knows_it() {
    for (services, expected) in [
        (vec![RAN, SAME], Verdict::Repair { backup: true }),
        (vec![NEVER_RAN], refused(Refusal::DataServiceNeverRan)),
        (vec![RAN, NEVER_RAN], refused(Refusal::DataServiceNeverRan)),
    ] {
        assert_eq!(
            verdict(Fake {
                services,
                ..Fake::default()
            }),
            expected
        );
    }
}

#[test]
fn an_owner_recovery_decides_the_jobs_and_nothing_else() {
    let recovered = |refused| Fake {
        owner: true,
        jobs: vec![JobEnd::Unproven],
        correction: Correction::Same,
        contract: false,
        refused,
        ..Fake::default()
    };
    assert_eq!(verdict(recovered(None)), Verdict::Repair { backup: true });
    for (fact, refusal) in [
        ("stopped", Refusal::NotStopped),
        ("helpers", Refusal::HelperRemains),
        ("topology", Refusal::TopologyChanged),
        ("program", Refusal::BackupProgramMissing),
    ] {
        assert_eq!(verdict(recovered(Some(fact))), refused(refusal));
    }
}

// ----- what the store says -----

struct Host {
    _directory: tempfile::TempDir,
    store: Store,
}

fn id(n: char) -> String {
    n.to_string().repeat(32)
}

fn release(change: impl FnOnce(&mut Value)) -> ReleaseDocument {
    let mut release: Value =
        serde_json::from_str(include_str!("../../tests/fixtures/deployment/release.json")).unwrap();
    let mut job = release["workload"]["services"]["api"].clone();
    job.as_object_mut().unwrap().remove("health");
    job["command"] = json!(["/app/server", "migrate"]);
    job["timeout_seconds"] = json!(30);
    release["workload"]["jobs"]["migrate"] = job;
    change(&mut release);
    read_release(&serde_json::to_vec(&release).unwrap()).unwrap()
}

/// The same release, built from another commit.
fn commit(release: &mut Value, n: char) {
    let revision = n.to_string().repeat(40);
    release["source"]["revision"] = json!(revision);
    for kind in ["services", "jobs"] {
        for container in release["workload"][kind]
            .as_object_mut()
            .unwrap()
            .values_mut()
        {
            container["environment"]["APP_REVISION"] = json!(revision);
        }
    }
    if release["stateful_contract"].is_object() {
        release["stateful_contract"]["source_revision"] = json!(revision);
    }
}

fn image(release: &mut Value, n: char) {
    release["artifacts"]["api"]["config_digest"] =
        json!(format!("sha256:{}", n.to_string().repeat(64)));
}

fn contract(release: &mut Value, migrations: &[(&str, char)]) {
    let revision = release["source"]["revision"].clone();
    release["stateful_contract"] = json!({"version":1,"source_revision":revision,
        "schema":{"minimum":1,"maximum":1,"write":1},"data_revision":"data-1",
        "credential_revision":"credential-1","recovery_action":"forward_only",
        "migrations":migrations.iter().map(|(name, n)| json!({"identity":name,
            "sha256":n.to_string().repeat(64)})).collect::<Vec<_>>()});
}

impl Host {
    fn new() -> Self {
        let directory = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
        let store = Store::new(directory.path().join("state")).unwrap();
        Self {
            _directory: directory,
            store,
        }
    }
    fn installed(&self, n: char, document: &ReleaseDocument) -> Installed {
        self.store.save_release(document).unwrap();
        serde_json::from_value(json!({"kind":"komizo.installed","version":1,
            "application":"mailroom","instance":"production","release_digest":document.digest,
            "operation_id":id(n),"desired_running":false,"removed":false,"expires_at":null,
            "resources":{"networks":{},"volumes":{},"containers":{}},"secret_snapshots":{}}))
        .unwrap()
    }
    fn journal(&self, n: char, name: &str, value: Value) {
        let path = self.store.root.join("journal").join(id(n)).join(name);
        store::atomic(&path, &serde_json::to_vec(&value).unwrap(), 0o600).unwrap();
    }
    /// An operation as its admission and its end leave it.
    fn operation(
        &self,
        n: char,
        (action, phase): (&str, &str),
        document: &ReleaseDocument,
        before: Option<&Installed>,
    ) -> Operation {
        self.store.save_release(document).unwrap();
        self.journal(
            n,
            "admission.json",
            json!({"kind":"komizo.admission","version":1,"operation_id":id(n),"action":action}),
        );
        if let Some(before) = before {
            self.journal(n, "previous.json", serde_json::to_value(before).unwrap());
        }
        let operation = Operation {
            kind: "komizo.operation".into(),
            version: 1,
            operation_id: id(n),
            application: "mailroom".into(),
            instance: "production".into(),
            release_digest: document.digest.clone(),
            phase: phase.into(),
            ok: phase == "ready",
            previous_release_digest: before.map(|before| before.release_digest.clone()),
            reconciliation_required: phase == "needs_reconciliation",
            backup: None,
        };
        self.store.create_operation(&operation).unwrap();
        operation
    }
    fn held(&self, n: char, document: &ReleaseDocument, before: Option<&Installed>) -> Operation {
        let operation = self.operation(n, ("deploy", "needs_reconciliation"), document, before);
        let goal = before.map_or(Goal::Nothing, |_| Goal::PreviousRelease);
        Return::planned(&operation, goal, before)
            .held(&self.store, "job_failed", false)
            .unwrap();
        operation
    }
    /// `by` resolves `n`, as an owner or as a repair of Core.
    fn resolve(&self, n: char, by: char, internal: bool, document: &ReleaseDocument) {
        self.operation(by, ("recover", "ready"), document, None);
        self.journal(
            by,
            "admission.json",
            json!({"kind":"komizo.admission","version":1,"operation_id":id(by),
                "action":"recover","internal":internal,"target_operation":id(n)}),
        );
        store::atomic(
            &self
                .store
                .root
                .join("reconciliations")
                .join(format!("{}.json", id(n))),
            &serde_json::to_vec(&json!({"resolved_by":id(by)})).unwrap(),
            0o600,
        )
        .unwrap();
    }
    fn receipt(&self, n: char, job: &str, document: &ReleaseDocument, exit: i32) {
        let namespace = super::super::units::namespace("mailroom", "production").unwrap();
        let receipt: jobs::Receipt = serde_json::from_value(json!({"kind":"komizo.job","version":1,
            "application":"mailroom","instance":"production",
            "identity":format!("sha256:{}", n.to_string().repeat(64)),"job":job,
            "operation_id":id(n),"release_digest":document.digest,
            "container_name":format!("{namespace}-job-{}", n.to_string().repeat(20)),"container_id":n.to_string().repeat(64),
            "ownership":id(n),"native_timeout_seconds":30,
            "phase":if exit == 0 {"completed"} else {"failed"},"exit_code":exit}))
        .unwrap();
        jobs::save(&self.store, &receipt).unwrap();
    }
    fn names(&self, held: &Operation) -> Vec<String> {
        let mut names = failed_jobs(&self.store, held)
            .unwrap()
            .into_iter()
            .map(|receipt| receipt.operation_id[..1].to_owned())
            .collect::<Vec<_>>();
        names.sort();
        names
    }
}

type Change<'a> = &'a dyn Fn(&Host, &Installed);

fn which(operation: Option<Operation>) -> Option<char> {
    operation.map(|operation| operation.operation_id.chars().next().unwrap())
}

#[test]
fn an_instance_is_held_until_its_record_changes_or_an_owner_stops_it() {
    let host = Host::new();
    let store = &host.store;
    let (old, new) = (release(|_| {}), release(|r| commit(r, 'b')));
    let running = host.installed('1', &old);
    host.operation('1', ("deploy", "ready"), &old, None);
    host.held('2', &new, Some(&running));
    let installed = host.installed('2', &new);
    assert_eq!(which(held(store, &installed).unwrap()), Some('2'));
    // The return failed, and the release before is installed.
    assert_eq!(which(held(store, &running).unwrap()), Some('2'));

    // A recovery does not end it, by an owner or by a repair.
    host.resolve('2', '3', false, &new);
    assert_eq!(which(held(store, &installed).unwrap()), Some('2'));

    // Another release, a start, a removal, another instance.
    let started = host.installed('4', &new);
    assert_eq!(which(held(store, &started).unwrap()), None);
    let mut other = installed.clone();
    other.removed = true;
    assert_eq!(which(held(store, &other).unwrap()), None);
    let mut other = installed.clone();
    other.instance = "preview".into();
    assert_eq!(which(held(store, &other).unwrap()), None);

    end(store, &installed).unwrap();
    assert_eq!(which(held(store, &installed).unwrap()), None);
}

#[test]
fn an_operation_without_a_held_end_does_not_hold() {
    let host = Host::new();
    let new = release(|_| {});
    let installed = host.installed('2', &new);
    let operation = host.operation('2', ("deploy", "needs_reconciliation"), &new, None);
    assert_eq!(which(held(&host.store, &installed).unwrap()), None);
    let mut record = Return::planned(&operation, Goal::Nothing, None);
    for state in [State::Planned, State::Stopping, State::Returned] {
        record.enter(&host.store, state).unwrap();
        assert_eq!(which(held(&host.store, &installed).unwrap()), None);
    }
    // A record that cannot be read is an error, never an answer.
    host.journal('2', "return.json", json!({"kind":"komizo.return"}));
    held(&host.store, &installed).unwrap_err();
}

#[test]
fn the_latest_operation_holds_and_a_stop_ends_all_of_them() {
    let host = Host::new();
    let store = &host.store;
    let (first, second) = (release(|_| {}), release(|r| commit(r, 'b')));
    host.held('2', &first, None);
    let installed = host.installed('2', &first);
    host.resolve('2', '3', true, &first);
    // The repaired deployment failed before it replaced the record.
    host.held('4', &second, Some(&installed));
    assert_eq!(which(held(store, &installed).unwrap()), Some('4'));
    end(store, &installed).unwrap();
    for n in ['2', '4'] {
        assert!(return_record::owner_ended(store, &id(n)).unwrap());
    }
    assert_eq!(which(held(store, &installed).unwrap()), None);
}

#[test]
fn only_a_deployment_that_changed_nothing_may_wait_beside_the_held_one() {
    let (old, new) = (release(|_| {}), release(|r| commit(r, 'b')));
    let setup = |change: Change| {
        let host = Host::new();
        let operation = host.held('2', &old, None);
        let installed = host.installed('2', &old);
        change(&host, &installed);
        waiting(&host.store, &installed, &operation, &[&id('8'), &id('9')])
            .unwrap()
            .map(|waiting| {
                waiting
                    .into_iter()
                    .map(|w| which(Some(w)).unwrap())
                    .collect()
            })
    };
    let interrupted = ("deploy", "needs_reconciliation");
    assert_eq!(setup(&|_, _| {}), Some(vec![]));
    assert_eq!(
        setup(&|host, installed| {
            host.operation('4', interrupted, &new, Some(installed));
            // The deployment and the repair that ask.
            host.operation('8', ("deploy", "admitted"), &new, Some(installed));
            host.operation('9', ("recover", "admitted"), &new, Some(installed));
        }),
        Some(vec!['4'])
    );
    let refused: [Change; 6] = [
        // Still running.
        &|host, installed| {
            host.operation('4', ("deploy", "staging"), &new, Some(installed));
        },
        &|host, installed| {
            host.operation(
                '4',
                ("start", "needs_reconciliation"),
                &new,
                Some(installed),
            );
        },
        // It had a plan, so it can have changed the instance.
        &|host, installed| {
            let operation = host.operation('4', interrupted, &new, Some(installed));
            Return::planned(&operation, Goal::PreviousRelease, Some(installed))
                .enter(&host.store, State::Planned)
                .unwrap();
        },
        &|host, _| {
            host.operation('4', interrupted, &new, None);
        },
        // Admitted for another record.
        &|host, installed| {
            let mut other = installed.clone();
            other.operation_id = id('7');
            host.operation('4', interrupted, &new, Some(&other));
        },
        &|host, installed| {
            let mut other = installed.clone();
            other.release_digest = new.digest.clone();
            host.operation('4', interrupted, &new, Some(&other));
        },
    ];
    for (number, change) in refused.into_iter().enumerate() {
        assert_eq!(setup(change), None::<Vec<char>>, "{number}");
    }
}

#[test]
fn failed_jobs_count_since_the_last_ready_release() {
    let host = Host::new();
    let document = release(|_| {});
    // 1 failed long ago, 2 was ready, then 3 and 4 failed in a row.
    host.held('1', &document, None);
    host.receipt('1', "migrate", &document, 7);
    host.resolve('1', 'a', true, &document);
    host.operation(
        '2',
        ("deploy", "ready"),
        &document,
        Some(&host.installed('1', &document)),
    );
    host.held('3', &document, Some(&host.installed('2', &document)));
    host.receipt('3', "migrate", &document, 7);
    host.resolve('3', 'b', true, &document);
    let last = host.held('4', &document, Some(&host.installed('3', &document)));
    host.receipt('4', "migrate", &document, 1);
    assert_eq!(host.names(&last), ["3", "4"]);
    // A job that passed is not a failed job.
    host.receipt('4', "migrate", &document, 0);
    assert_eq!(host.names(&last), ["3"]);
}

#[test]
fn an_owner_recovery_ends_the_history_of_failed_jobs() {
    let host = Host::new();
    let document = release(|_| {});
    host.held('3', &document, None);
    host.receipt('3', "migrate", &document, 7);
    host.resolve('3', 'b', false, &document);
    let last = host.held('4', &document, Some(&host.installed('3', &document)));
    host.receipt('4', "migrate", &document, 7);
    assert_eq!(host.names(&last), ["4"]);
    assert!(!owner_recovered(&host.store, &last).unwrap());
    host.resolve('4', 'c', true, &document);
    assert!(!owner_recovered(&host.store, &last).unwrap());
    host.resolve('4', 'd', false, &document);
    assert!(owner_recovered(&host.store, &last).unwrap());
    assert_eq!(host.names(&last), [""; 0]);
}

#[test]
fn a_history_that_cannot_be_read_is_an_error() {
    let host = Host::new();
    let document = release(|_| {});
    // It names itself, and it names an operation that is not there.
    for before in ['4', '7'] {
        let last = host.held('4', &document, Some(&host.installed(before, &document)));
        failed_jobs(&host.store, &last).unwrap_err();
        std::fs::remove_file(
            host.store
                .root
                .join("operations")
                .join(format!("{}.json", id('4'))),
        )
        .unwrap();
    }
}

#[test]
fn a_job_is_new_only_with_another_image_or_other_settings() {
    let failed = release(|r| contract(r, &[("one", '1')]));
    let judge = |change: &dyn Fn(&mut Value)| {
        let host = Host::new();
        host.store.save_release(&failed).unwrap();
        host.receipt('2', "migrate", &failed, 7);
        let receipts = jobs::receipts(&host.store, "mailroom", "production").unwrap();
        let corrected = release(|r| {
            contract(r, &[("one", '1')]);
            change(r);
        });
        correction(&host.store, &receipts, &corrected).unwrap()
    };
    let job = |r: &mut Value| r["workload"]["jobs"]["migrate"].take();
    let unchanged: [&dyn Fn(&mut Value); 5] = [
        &|_| {},
        // The same image from another commit.
        &|r| commit(r, 'b'),
        // Another manifest of the same image.
        &|r| {
            let digest = format!("sha256:{}", "7".repeat(64));
            r["artifacts"]["api"]["digest"] = json!(digest);
            r["artifacts"]["api"]["reference"] =
                json!(format!("ghcr.io/example/mailroom-api@{digest}"));
        },
        // Another name for the image, and another order of the start.
        &|r| {
            let image = r["artifacts"]["api"].clone();
            r["artifacts"]["migrator"] = image;
            r["workload"]["jobs"]["migrate"]["artifact"] = json!("migrator");
            r["workload"]["jobs"]["migrate"]["needs"] = json!({"api":"started"});
        },
        // Only renamed.
        &|r| {
            let value = job(r);
            r["workload"]["jobs"] = json!({"upgrade":value});
        },
    ];
    for (number, change) in unchanged.into_iter().enumerate() {
        assert_eq!(judge(change), Correction::Same, "{number}");
    }
    let new: [&dyn Fn(&mut Value); 4] = [
        &|r| image(r, '8'),
        &|r| r["workload"]["jobs"]["migrate"]["command"] = json!(["/app/server", "migrate", "2"]),
        &|r| r["workload"]["jobs"]["migrate"]["timeout_seconds"] = json!(60),
        &|r| r["workload"]["jobs"]["migrate"]["environment"]["MODE"] = json!("safe"),
    ];
    for (number, change) in new.into_iter().enumerate() {
        assert_eq!(judge(change), Correction::New, "{number}");
    }
    assert_eq!(
        judge(&|r| r["workload"]["jobs"] = json!({})),
        Correction::Missing
    );
    assert_eq!(
        judge(&|r| {
            image(r, '8');
            let value = job(r);
            r["workload"]["jobs"] = json!({"upgrade":value});
        }),
        Correction::Missing
    );
}

#[test]
fn a_commit_inside_a_longer_text_does_not_make_a_job_new() {
    let host = Host::new();
    let with = |n: char, text: &dyn Fn(&str) -> String| {
        release(|r| {
            commit(r, n);
            let job = &mut r["workload"]["jobs"]["migrate"];
            job["environment"]["BUILD"] = json!(text(&n.to_string().repeat(40)));
            job["command"] = json!(["/app/server", "migrate", text(&n.to_string().repeat(40))]);
        })
    };
    let texts: [&dyn Fn(&str) -> String; 4] = [
        &|commit| commit.to_owned(),
        &|commit| format!("mailroom-{commit}-release"),
        &|commit| format!("v1.2.3+{}", &commit[..7]),
        &|commit| format!("{}/{commit}", &commit[..12]),
    ];
    for (number, text) in texts.into_iter().enumerate() {
        let failed = with('a', text);
        host.store.save_release(&failed).unwrap();
        host.receipt('2', "migrate", &failed, 7);
        let receipts = jobs::receipts(&host.store, "mailroom", "production").unwrap();
        let judge =
            |document: &ReleaseDocument| correction(&host.store, &receipts, document).unwrap();
        assert_eq!(judge(&with('b', text)), Correction::Same, "{number}");
        let other = with('b', &|commit| format!("{} safe", text(commit)));
        assert_eq!(judge(&other), Correction::New, "{number}");
    }
}

#[test]
fn only_the_unfinished_repairs_of_this_operation_are_listed_in_order() {
    let host = Host::new();
    let document = release(|_| {});
    let operation = host.held('2', &document, None);
    for (n, target, phase, at) in [
        ('5', '2', "failed", 30),
        ('6', '2', "failed", 20),
        ('7', '2', "ready", 10),
        ('8', '3', "failed", 10),
        ('9', '2', "jobs", 40),
    ] {
        host.operation(n, ("recover", phase), &document, None);
        host.journal(
            n,
            "admission.json",
            json!({"kind":"komizo.admission","version":1,"operation_id":id(n),
                "action":"recover","internal":true,"target_operation":id(target),
                "evidence":{"authority":"controller","admitted_at":at}}),
        );
    }
    // A recovery by an owner is not a repair.
    host.operation('a', ("recover", "failed"), &document, None);
    let found = unfinished_repairs(&host.store, &operation).unwrap();
    let names = found.into_iter().map(|o| which(Some(o)).unwrap());
    assert_eq!(names.collect::<Vec<_>>(), ['6', '5']);
}

#[test]
fn each_failed_job_must_be_new_and_not_only_the_last_one() {
    let host = Host::new();
    let first = release(|_| {});
    let second = release(|r| image(r, '8'));
    for (n, document) in [('2', &first), ('3', &second)] {
        host.store.save_release(document).unwrap();
        host.receipt(n, "migrate", document, 7);
    }
    let receipts = jobs::receipts(&host.store, "mailroom", "production").unwrap();
    let judge = |document: &ReleaseDocument| correction(&host.store, &receipts, document).unwrap();
    // Back to the code that failed first.
    assert_eq!(judge(&release(|r| commit(r, 'b'))), Correction::Same);
    assert_eq!(judge(&second), Correction::Same);
    assert_eq!(judge(&release(|r| image(r, '9'))), Correction::New);
    // No job failed.
    assert_eq!(
        correction(&host.store, &[], &first).unwrap(),
        Correction::New
    );
}

#[test]
fn a_corrected_release_names_each_migration_of_the_installed_one() {
    let with = |migrations: &[(&str, char)]| release(|r| contract(r, migrations));
    let installed = with(&[("one", '1'), ("two", '2')]);
    // The correction can be in the migration that failed, or in a new one.
    assert!(names_migrations(&installed, &installed));
    assert!(names_migrations(
        &installed,
        &with(&[("one", '1'), ("two", '3')])
    ));
    assert!(names_migrations(
        &installed,
        &with(&[("one", '1'), ("two", '2'), ("three", '3')])
    ));
    // The release from before the failed migration, or no contract.
    assert!(!names_migrations(&installed, &with(&[("one", '1')])));
    assert!(!names_migrations(&installed, &release(|_| {})));
    assert!(names_migrations(&release(|_| {}), &release(|_| {})));
}
