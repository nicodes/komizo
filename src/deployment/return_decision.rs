//! Whether the previous release may run again after a failed deployment.
//!
//! The previous release returns only when every fact below is proven, in
//! order. A fact that does not hold, or that cannot be observed, ends as
//! `Held`: the new release stays stopped, all data is kept and the owner
//! decides. The host gathers the facts and performs the effects; tests drive
//! the same decision over fakes.
use anyhow::Result;

/// What a return restores.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Goal {
    /// The release that was running before the deployment runs again.
    PreviousRelease,
    /// The instance was stopped with a prepared release, and stays so.
    PreparedRelease,
    /// The instance had no release: only the new containers are stopped.
    Nothing,
}

/// Where one job of the failed operation ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum JobEnd {
    /// The engine proves that the container never started.
    NeverStarted,
    /// The receipt says that the job exited with status zero.
    Completed,
    /// The receipt says that the job ran and did not succeed.
    Failed,
    /// Anything else, such as a job that reached its deadline.
    Uncertain,
}

/// One service of the new release.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Service {
    pub(super) started: bool,
    /// The previous release runs this service with the same image, settings
    /// and secrets.
    pub(super) unchanged: bool,
    /// It mounts at least one volume that it can write to.
    pub(super) writes_volume: bool,
    /// The backup policy names it as a service that holds the data.
    pub(super) holds_data: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Backup {
    /// A preview, or an instance without volumes.
    NotNeeded,
    /// The backup that was proven before the stop is still the current one,
    /// and its export is complete.
    Valid,
    Missing,
}

/// Why the previous release does not run again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Reason {
    PreviousNotRunning,
    NewReleaseNotStopped,
    JobFailed,
    JobUncertain,
    /// A service that holds the data started with a new image or settings.
    DataServiceStarted,
    /// A job or service that can change data ran, and the two data contracts
    /// do not say that the previous release accepts the result.
    DataMayHaveChanged,
    BackupMissing,
    PolicyRefuses,
    FilesMissing,
    DeadlineExceeded,
}

impl Reason {
    pub(super) fn code(self) -> &'static str {
        match self {
            Self::PreviousNotRunning => "previous_not_running",
            Self::NewReleaseNotStopped => "new_release_not_stopped",
            Self::JobFailed => "job_failed",
            Self::JobUncertain => "job_uncertain",
            Self::DataServiceStarted => "data_service_started",
            Self::DataMayHaveChanged => "data_may_have_changed",
            Self::BackupMissing => "backup_missing",
            Self::PolicyRefuses => "policy_refuses",
            Self::FilesMissing => "files_missing",
            Self::DeadlineExceeded => "deadline_exceeded",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Verdict {
    Return,
    /// `unproven` when the fact could not be observed, rather than observed
    /// as false.
    Held {
        reason: Reason,
        unproven: bool,
    },
}

/// The facts a return relies on. Each method only observes. An error is never
/// a reason to skip a fact.
pub(super) trait Facts {
    fn expired(&self) -> bool;
    /// The record journalled at admission says that a release was running.
    fn previous_was_running(&mut self) -> Result<bool>;
    /// Every container this operation created has exited, by its recorded
    /// identity, and its control group is empty.
    fn new_release_stopped(&mut self) -> Result<bool>;
    /// Every job receipt that names this operation.
    fn jobs(&mut self) -> Result<Vec<JobEnd>>;
    fn services(&mut self) -> Result<Vec<Service>>;
    /// The current policy has a backup program.
    fn backup_policy(&mut self) -> Result<bool>;
    /// Either release has a volume or a data contract.
    fn keeps_data(&mut self) -> Result<bool>;
    /// Both releases have a data contract, with equal migrations, schema,
    /// data revision and credential revision.
    fn contracts_equal(&mut self) -> Result<bool>;
    fn backup(&mut self) -> Result<Backup>;
    /// The current policy still admits the previous release.
    fn policy_admits(&mut self) -> Result<bool>;
    /// Images, public files and secret copies of the previous release are
    /// present with their recorded digests.
    fn previous_files_present(&mut self) -> Result<bool>;
}

pub(super) fn decide(facts: &mut impl Facts, goal: Goal) -> Verdict {
    match prove(facts, goal) {
        Ok(()) => Verdict::Return,
        Err(held) => held,
    }
}

fn prove(facts: &mut impl Facts, goal: Goal) -> Result<(), Verdict> {
    let stopped = observe(facts, Reason::NewReleaseNotStopped, |f| {
        f.new_release_stopped()
    })?;
    require(stopped, Reason::NewReleaseNotStopped)?;

    let jobs = observe(facts, Reason::JobUncertain, |f| f.jobs())?;
    require(!jobs.contains(&JobEnd::Uncertain), Reason::JobUncertain)?;
    require(!jobs.contains(&JobEnd::Failed), Reason::JobFailed)?;
    // A job is started to change something, also when the release declares no
    // volume and no contract.
    let mut writer = jobs.contains(&JobEnd::Completed);

    let services = observe(facts, Reason::DataMayHaveChanged, |f| f.services())?;
    let backup_policy = observe(facts, Reason::DataServiceStarted, |f| f.backup_policy())?;
    let keeps_data = observe(facts, Reason::DataMayHaveChanged, |f| f.keeps_data())?;
    for service in services.iter().filter(|s| s.started && !s.unchanged) {
        // Without a backup policy nobody told Komizo which service holds the
        // data, so each one that can write to a volume may be it.
        let data_service = service.holds_data || (service.writes_volume && !backup_policy);
        require(!data_service, Reason::DataServiceStarted)?;
        // A service without a volume still reaches the database over the
        // network, for example to change its schema when it starts.
        writer |= keeps_data || service.writes_volume;
    }
    if writer {
        // A first release has no predecessor that could accept the result.
        require(goal != Goal::Nothing, Reason::DataMayHaveChanged)?;
        let equal = observe(facts, Reason::DataMayHaveChanged, |f| f.contracts_equal())?;
        require(equal, Reason::DataMayHaveChanged)?;
    }
    if goal != Goal::Nothing {
        let backup = observe(facts, Reason::BackupMissing, |f| f.backup())?;
        require(backup != Backup::Missing, Reason::BackupMissing)?;
    }
    if goal == Goal::PreviousRelease {
        let admitted = observe(facts, Reason::PolicyRefuses, |f| f.policy_admits())?;
        require(admitted, Reason::PolicyRefuses)?;
        let present = observe(facts, Reason::FilesMissing, |f| f.previous_files_present())?;
        require(present, Reason::FilesMissing)?;
        // Last: after the repair of a held instance nothing can return, and the
        // facts above say what an owner must know about the data.
        let running = observe(facts, Reason::PreviousNotRunning, |f| {
            f.previous_was_running()
        })?;
        require(running, Reason::PreviousNotRunning)?;
    }
    // A fact that was observed after the deadline was not proven in time.
    require(!facts.expired(), Reason::DeadlineExceeded)
}

fn require(holds: bool, reason: Reason) -> Result<(), Verdict> {
    if holds {
        return Ok(());
    }
    Err(Verdict::Held {
        reason,
        unproven: false,
    })
}

fn observe<F: Facts, T>(
    facts: &mut F,
    reason: Reason,
    fact: impl FnOnce(&mut F) -> Result<T>,
) -> Result<T, Verdict> {
    require(!facts.expired(), Reason::DeadlineExceeded)?;
    fact(facts).map_err(|_| Verdict::Held {
        reason,
        unproven: true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::anyhow;

    const FACTS: [&str; 10] = [
        "stopped",
        "jobs",
        "services",
        "policy",
        "data",
        "contracts",
        "backup",
        "admits",
        "files",
        "previous",
    ];
    const OLD: Service = Service {
        started: true,
        unchanged: true,
        writes_volume: false,
        holds_data: false,
    };
    /// A started service with a new image and no volume.
    const API: Service = Service {
        unchanged: false,
        ..OLD
    };

    /// Every fact holds and nothing that can change data ran, unless a test
    /// says otherwise.
    struct Fake {
        jobs: Vec<JobEnd>,
        services: Vec<Service>,
        backup_policy: bool,
        keeps_data: bool,
        contracts_equal: bool,
        backup: Backup,
        refused: Option<&'static str>,
        erroring: Option<&'static str>,
        expire_at: Option<usize>,
        checks: std::cell::Cell<usize>,
        calls: Vec<&'static str>,
    }
    impl Default for Fake {
        fn default() -> Self {
            Self {
                jobs: vec![],
                services: vec![],
                backup_policy: true,
                keeps_data: true,
                contracts_equal: false,
                backup: Backup::Valid,
                refused: None,
                erroring: None,
                expire_at: None,
                checks: Default::default(),
                calls: vec![],
            }
        }
    }
    impl Fake {
        fn fact<T>(&mut self, name: &'static str, value: T) -> Result<T> {
            self.calls.push(name);
            if self.erroring == Some(name) {
                return Err(anyhow!("cannot observe"));
            }
            Ok(value)
        }
        fn holds(&self, name: &str) -> bool {
            self.refused != Some(name)
        }
    }
    impl Facts for Fake {
        fn expired(&self) -> bool {
            let checks = self.checks.get() + 1;
            self.checks.set(checks);
            self.expire_at.is_some_and(|at| checks >= at)
        }
        fn previous_was_running(&mut self) -> Result<bool> {
            self.fact("previous", self.holds("previous"))
        }
        fn new_release_stopped(&mut self) -> Result<bool> {
            self.fact("stopped", self.holds("stopped"))
        }
        fn jobs(&mut self) -> Result<Vec<JobEnd>> {
            self.fact("jobs", self.jobs.clone())
        }
        fn services(&mut self) -> Result<Vec<Service>> {
            self.fact("services", self.services.clone())
        }
        fn backup_policy(&mut self) -> Result<bool> {
            self.fact("policy", self.backup_policy)
        }
        fn keeps_data(&mut self) -> Result<bool> {
            self.fact("data", self.keeps_data)
        }
        fn contracts_equal(&mut self) -> Result<bool> {
            self.fact("contracts", self.contracts_equal)
        }
        fn backup(&mut self) -> Result<Backup> {
            self.fact("backup", self.backup)
        }
        fn policy_admits(&mut self) -> Result<bool> {
            self.fact("admits", self.holds("admits"))
        }
        fn previous_files_present(&mut self) -> Result<bool> {
            self.fact("files", self.holds("files"))
        }
    }

    fn held(reason: Reason) -> Verdict {
        Verdict::Held {
            reason,
            unproven: false,
        }
    }
    fn previous(mut fake: Fake) -> Verdict {
        decide(&mut fake, Goal::PreviousRelease)
    }

    #[test]
    fn a_failure_before_any_writer_returns_without_equal_contracts() {
        // The network, volume or service creation failed, or a job was
        // created and never started.
        for jobs in [vec![], vec![JobEnd::NeverStarted]] {
            let fake = Fake {
                jobs,
                services: vec![OLD],
                ..Fake::default()
            };
            assert_eq!(previous(fake), Verdict::Return);
        }
    }

    #[test]
    fn a_failed_or_uncertain_job_is_held_even_with_equal_contracts() {
        for (end, reason) in [
            (JobEnd::Failed, Reason::JobFailed),
            (JobEnd::Uncertain, Reason::JobUncertain),
        ] {
            for goal in [Goal::PreviousRelease, Goal::PreparedRelease, Goal::Nothing] {
                for keeps_data in [false, true] {
                    let mut fake = Fake {
                        jobs: vec![JobEnd::Completed, end],
                        contracts_equal: true,
                        keeps_data,
                        ..Fake::default()
                    };
                    assert_eq!(decide(&mut fake, goal), held(reason));
                }
            }
        }
        let fake = Fake {
            jobs: vec![JobEnd::Failed, JobEnd::Uncertain],
            ..Fake::default()
        };
        assert_eq!(previous(fake), held(Reason::JobUncertain));
    }

    #[test]
    fn a_completed_job_needs_equal_contracts_also_without_volumes() {
        for keeps_data in [false, true] {
            for contracts_equal in [false, true] {
                let fake = Fake {
                    jobs: vec![JobEnd::Completed],
                    keeps_data,
                    contracts_equal,
                    ..Fake::default()
                };
                let expected = if contracts_equal {
                    Verdict::Return
                } else {
                    held(Reason::DataMayHaveChanged)
                };
                assert_eq!(previous(fake), expected);
            }
        }
    }

    #[test]
    fn a_started_new_service_can_write_over_the_network() {
        let api = |keeps_data, contracts_equal| {
            previous(Fake {
                services: vec![OLD, API],
                keeps_data,
                contracts_equal,
                ..Fake::default()
            })
        };
        assert_eq!(api(true, false), held(Reason::DataMayHaveChanged));
        assert_eq!(api(true, true), Verdict::Return);
        // Nothing it could reach keeps data.
        assert_eq!(api(false, false), Verdict::Return);
    }

    #[test]
    fn a_new_service_that_did_not_start_is_not_a_writer() {
        let service = Service {
            started: false,
            writes_volume: true,
            holds_data: true,
            ..API
        };
        let fake = Fake {
            services: vec![service],
            backup_policy: false,
            ..Fake::default()
        };
        assert_eq!(previous(fake), Verdict::Return);
    }

    #[test]
    fn a_changed_data_service_is_held_and_an_unchanged_one_is_not() {
        for (writes_volume, holds_data, backup_policy, reason) in [
            (true, true, true, Some(Reason::DataServiceStarted)),
            // Named by the policy, whatever it mounts.
            (false, true, true, Some(Reason::DataServiceStarted)),
            // Nobody said which service holds the data.
            (true, false, false, Some(Reason::DataServiceStarted)),
            // The policy names another service: the contracts decide.
            (true, false, true, None),
            (false, false, false, None),
        ] {
            let service = Service {
                writes_volume,
                holds_data,
                ..API
            };
            let run = |service, contracts_equal| {
                previous(Fake {
                    services: vec![service],
                    backup_policy,
                    contracts_equal,
                    ..Fake::default()
                })
            };
            assert_eq!(
                run(service, true),
                reason.map_or(Verdict::Return, held),
                "{service:?} policy={backup_policy}"
            );
            assert_eq!(
                run(service, false),
                held(reason.unwrap_or(Reason::DataMayHaveChanged))
            );
            let same = Service {
                unchanged: true,
                ..service
            };
            assert_eq!(run(same, false), Verdict::Return);
        }
    }

    #[test]
    fn a_volume_makes_a_writer_even_if_the_releases_seem_to_keep_no_data() {
        let fake = Fake {
            services: vec![Service {
                writes_volume: true,
                ..API
            }],
            keeps_data: false,
            ..Fake::default()
        };
        assert_eq!(previous(fake), held(Reason::DataMayHaveChanged));
    }

    #[test]
    fn a_missing_backup_is_held_also_when_nothing_wrote() {
        for contracts_equal in [false, true] {
            let jobs = if contracts_equal {
                vec![JobEnd::Completed]
            } else {
                vec![]
            };
            for goal in [Goal::PreviousRelease, Goal::PreparedRelease] {
                for (backup, expected) in [
                    (Backup::Missing, held(Reason::BackupMissing)),
                    (Backup::NotNeeded, Verdict::Return),
                    (Backup::Valid, Verdict::Return),
                ] {
                    let mut fake = Fake {
                        jobs: jobs.clone(),
                        contracts_equal,
                        backup,
                        ..Fake::default()
                    };
                    assert_eq!(decide(&mut fake, goal), expected);
                }
            }
        }
    }

    #[test]
    fn a_first_release_settles_only_without_a_writer() {
        let nothing = |mut fake: Fake| decide(&mut fake, Goal::Nothing);
        // It has no backup, and none is asked for.
        let quiet = Fake {
            jobs: vec![JobEnd::NeverStarted],
            backup: Backup::Missing,
            refused: Some("previous"),
            ..Fake::default()
        };
        assert_eq!(nothing(quiet), Verdict::Return);
        let stateless = Fake {
            services: vec![API],
            keeps_data: false,
            ..Fake::default()
        };
        assert_eq!(nothing(stateless), Verdict::Return);
        for fake in [
            Fake {
                jobs: vec![JobEnd::Completed],
                contracts_equal: true,
                ..Fake::default()
            },
            Fake {
                services: vec![API],
                contracts_equal: true,
                ..Fake::default()
            },
        ] {
            assert_eq!(nothing(fake), held(Reason::DataMayHaveChanged));
        }
    }

    #[test]
    fn a_prepared_release_goes_back_only_with_unchanged_data() {
        let prepared = |jobs: Vec<JobEnd>, contracts_equal| {
            let mut fake = Fake {
                jobs,
                contracts_equal,
                // Nothing of the installed release is started again.
                refused: Some("admits"),
                ..Fake::default()
            };
            decide(&mut fake, Goal::PreparedRelease)
        };
        assert_eq!(prepared(vec![], false), Verdict::Return);
        assert_eq!(prepared(vec![JobEnd::Completed], true), Verdict::Return);
        assert_eq!(
            prepared(vec![JobEnd::Completed], false),
            held(Reason::DataMayHaveChanged)
        );
    }

    #[test]
    fn each_refused_fact_is_held_with_its_own_reason() {
        for (fact, reason) in [
            ("previous", Reason::PreviousNotRunning),
            ("stopped", Reason::NewReleaseNotStopped),
            ("admits", Reason::PolicyRefuses),
            ("files", Reason::FilesMissing),
        ] {
            let mut fake = Fake {
                refused: Some(fact),
                ..Fake::default()
            };
            assert_eq!(decide(&mut fake, Goal::PreviousRelease), held(reason));
            assert_eq!(fake.calls.last(), Some(&fact), "nothing asked after it");
        }
    }

    #[test]
    fn an_error_in_any_fact_is_held_and_ends_the_decision() {
        for goal in [Goal::PreviousRelease, Goal::PreparedRelease, Goal::Nothing] {
            // A completed job makes every fact necessary.
            let busy = |erroring| Fake {
                jobs: vec![JobEnd::Completed],
                contracts_equal: true,
                erroring,
                ..Fake::default()
            };
            let mut all = busy(None);
            decide(&mut all, goal);
            if goal == Goal::PreviousRelease {
                assert_eq!(all.calls, FACTS);
            }
            for fact in all.calls {
                let mut fake = busy(Some(fact));
                let verdict = decide(&mut fake, goal);
                assert!(
                    matches!(verdict, Verdict::Held { unproven: true, .. }),
                    "{goal:?} {fact}: {verdict:?}"
                );
                assert_eq!(fake.calls.last(), Some(&fact));
            }
        }
    }

    #[test]
    fn a_deadline_at_any_point_is_held() {
        let run = |expire_at| {
            let mut fake = Fake {
                jobs: vec![JobEnd::Completed],
                contracts_equal: true,
                expire_at,
                ..Fake::default()
            };
            let verdict = decide(&mut fake, Goal::PreviousRelease);
            (verdict, fake.checks.get(), fake.calls.len())
        };
        let (verdict, checks, _) = run(None);
        assert_eq!(verdict, Verdict::Return);
        assert_eq!(checks, FACTS.len() + 1);
        for at in 1..=checks {
            let (verdict, _, calls) = run(Some(at));
            assert_eq!(verdict, held(Reason::DeadlineExceeded), "check {at}");
            assert_eq!(calls, at - 1);
        }
    }
}
