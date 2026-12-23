//! Whether a failed standalone backup provably left nothing behind.
//!
//! A standalone backup that fails in its task ends as `failed` only when
//! every fact below is proven, in order, before the deadline of the proof,
//! which is a short time after the job deadline. Anything
//! unproven keeps today's outcome: the operation awaits owner reconciliation.
//! The host gathers the facts; tests drive the same decision over fakes.
use anyhow::Result;

/// Where the standalone backup stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Stopped {
    /// The task runner reported the program's unsuccessful exit, and the
    /// task's own cleanup handshake was attempted.
    ProgramFailed,
    /// The host stopped the program at its time limit and killed its group.
    TimeLimit,
    /// Core stopped during the backup. After its next start it stopped the
    /// program, and the export was not complete.
    Interrupted,
    /// The task completed and its export was refused before any record of
    /// it was saved.
    ExportRefused,
    /// Anything else: setup, watchdog or recording failures.
    Other,
}

/// Each proof, in the order it is evaluated.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Proof {
    /// The failure came from the task or its export check, and no backup
    /// record was saved.
    Origin,
    /// The instance's backup pointer is byte-identical to its value before
    /// the backup started.
    BackupPointer,
    /// The installed record equals the one journalled at admission.
    Installed,
    /// The task group is killed, empty and removed.
    TaskGroup,
    /// The task watchdog has exited successfully.
    Watchdog,
    /// Capture helpers and plaintext staging are cleaned and confirmed absent.
    Captures,
    /// The instance's jobs control group is empty.
    Jobs,
    /// Partial exports and their directory are removed.
    Export,
}

impl Proof {
    pub(super) fn code(self) -> &'static str {
        match self {
            Self::Origin => "origin",
            Self::BackupPointer => "backup_pointer",
            Self::Installed => "installed",
            Self::TaskGroup => "task_group",
            Self::Watchdog => "watchdog",
            Self::Captures => "captures",
            Self::Jobs => "jobs",
            Self::Export => "export",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Verdict {
    /// Every proof held: the operation may end as `failed`.
    Settled,
    /// The proof did not hold, or `expired` when the deadline passed first.
    Blocked { proof: Proof, expired: bool },
}

/// The facts a settlement relies on. Each method either proves its fact or
/// fails; an error is never a reason to skip a proof.
pub(super) trait Facts {
    /// The deadline of the proof has passed.
    fn expired(&self) -> bool;
    fn pointer_unchanged(&mut self) -> Result<bool>;
    fn installed_unchanged(&mut self) -> Result<bool>;
    /// Kill, verify empty and remove the operation's task groups.
    fn quiesce_tasks(&mut self) -> Result<()>;
    /// Observed by the task's own bounded completion wait.
    fn watchdog_exited(&self) -> bool;
    /// Capture helper leases or a capture staging marker exist.
    fn capture_residue(&mut self) -> Result<bool>;
    /// Run the bundle's reconcile task in this operation, require a receipt
    /// that the helpers are absent, and the staging marker gone.
    fn clean_captures(&mut self) -> Result<()>;
    fn jobs_empty(&mut self) -> Result<bool>;
    /// Remove only partial `snapshot.cms` and `receipt.json` and the then
    /// empty export directory.
    fn remove_export(&mut self) -> Result<()>;
    /// Why a proof could not be made, for the record of the failure.
    fn refused(&mut self, _cause: &anyhow::Error) {}
}

/// The proofs after the origin, in the order they are evaluated.
const ORDER: [Proof; 7] = [
    Proof::BackupPointer,
    Proof::Installed,
    Proof::TaskGroup,
    Proof::Watchdog,
    Proof::Captures,
    Proof::Jobs,
    Proof::Export,
];

pub(super) fn decide(facts: &mut impl Facts, stopped: Stopped, backup_saved: bool) -> Verdict {
    let blocked = |proof| Verdict::Blocked {
        proof,
        expired: false,
    };
    let expired = |proof| Verdict::Blocked {
        proof,
        expired: true,
    };
    if facts.expired() {
        return expired(Proof::Origin);
    }
    if stopped == Stopped::Other || backup_saved {
        return blocked(Proof::Origin);
    }
    let mut last = Proof::Origin;
    for proof in ORDER {
        if facts.expired() {
            return expired(proof);
        }
        let held = match proof {
            Proof::BackupPointer => facts.pointer_unchanged(),
            Proof::Installed => facts.installed_unchanged(),
            Proof::TaskGroup => facts.quiesce_tasks().map(|()| true),
            Proof::Watchdog => Ok(facts.watchdog_exited()),
            Proof::Captures => facts
                .capture_residue()
                .and_then(|residue| {
                    if residue {
                        facts.clean_captures()
                    } else {
                        Ok(())
                    }
                })
                .map(|()| true),
            Proof::Jobs => facts.jobs_empty(),
            Proof::Export => facts.remove_export().map(|()| true),
            Proof::Origin => Ok(false),
        };
        if let Err(cause) = &held {
            facts.refused(cause);
        }
        if !matches!(held, Ok(true)) {
            return blocked(proof);
        }
        last = proof;
    }
    // A proof that finished after the deadline was not proven in time.
    if facts.expired() {
        return expired(last);
    }
    Verdict::Settled
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::anyhow;

    /// Each fact holds unless named; `expire_at` makes the deadline pass
    /// at that many checks, counting from one.
    #[derive(Default)]
    struct Fake {
        failing: Option<Proof>,
        erroring: Option<Proof>,
        residue: bool,
        cleanup_fails: bool,
        expire_at: Option<usize>,
        checks: std::cell::Cell<usize>,
        calls: Vec<&'static str>,
    }
    impl Fake {
        fn fact(&mut self, proof: Proof, name: &'static str) -> Result<bool> {
            self.calls.push(name);
            if self.erroring == Some(proof) {
                return Err(anyhow!("unprovable"));
            }
            Ok(self.failing != Some(proof))
        }
        fn unit(&mut self, proof: Proof, name: &'static str) -> Result<()> {
            if self.fact(proof, name)? {
                Ok(())
            } else {
                Err(anyhow!("refused"))
            }
        }
    }
    impl Facts for Fake {
        fn expired(&self) -> bool {
            let checks = self.checks.get() + 1;
            self.checks.set(checks);
            self.expire_at.is_some_and(|at| checks >= at)
        }
        fn pointer_unchanged(&mut self) -> Result<bool> {
            self.fact(Proof::BackupPointer, "pointer")
        }
        fn installed_unchanged(&mut self) -> Result<bool> {
            self.fact(Proof::Installed, "installed")
        }
        fn quiesce_tasks(&mut self) -> Result<()> {
            self.unit(Proof::TaskGroup, "tasks")
        }
        fn watchdog_exited(&self) -> bool {
            self.failing != Some(Proof::Watchdog)
        }
        fn capture_residue(&mut self) -> Result<bool> {
            self.calls.push("residue");
            if self.erroring == Some(Proof::Captures) {
                return Err(anyhow!("unreadable"));
            }
            Ok(self.residue)
        }
        fn clean_captures(&mut self) -> Result<()> {
            self.calls.push("clean");
            if self.cleanup_fails {
                return Err(anyhow!("helpers remain"));
            }
            Ok(())
        }
        fn jobs_empty(&mut self) -> Result<bool> {
            self.fact(Proof::Jobs, "jobs")
        }
        fn remove_export(&mut self) -> Result<()> {
            self.unit(Proof::Export, "export")
        }
    }

    fn blocked(proof: Proof) -> Verdict {
        Verdict::Blocked {
            proof,
            expired: false,
        }
    }

    #[test]
    fn a_clean_task_failure_settles_and_removes_its_export_last() {
        for stopped in [
            Stopped::ProgramFailed,
            Stopped::TimeLimit,
            Stopped::Interrupted,
            Stopped::ExportRefused,
        ] {
            let mut fake = Fake::default();
            assert_eq!(decide(&mut fake, stopped, false), Verdict::Settled);
            assert_eq!(
                fake.calls,
                ["pointer", "installed", "tasks", "residue", "jobs", "export"]
            );
        }
    }

    #[test]
    fn only_a_task_or_export_failure_without_a_saved_record_can_settle() {
        let mut fake = Fake::default();
        assert_eq!(
            decide(&mut fake, Stopped::Other, false),
            blocked(Proof::Origin)
        );
        assert_eq!(
            decide(&mut fake, Stopped::ProgramFailed, true),
            blocked(Proof::Origin)
        );
        assert_eq!(
            decide(&mut fake, Stopped::ExportRefused, true),
            blocked(Proof::Origin)
        );
        assert!(fake.calls.is_empty(), "no fact gathered: {:?}", fake.calls);
    }

    #[test]
    fn each_proof_failing_alone_blocks_before_any_later_effect() {
        for proof in ORDER {
            for erroring in [false, true] {
                if erroring && proof == Proof::Watchdog {
                    continue;
                }
                let mut fake = Fake::default();
                if erroring {
                    fake.erroring = Some(proof);
                } else if proof == Proof::Captures {
                    fake.residue = true;
                    fake.cleanup_fails = true;
                } else {
                    fake.failing = Some(proof);
                }
                assert_eq!(
                    decide(&mut fake, Stopped::ProgramFailed, false),
                    blocked(proof),
                    "{proof:?} erroring={erroring}"
                );
                // Nothing after the failed proof ran; the export is
                // removed only once every earlier proof held.
                if proof != Proof::Export {
                    assert!(!fake.calls.contains(&"export"), "{proof:?}");
                }
                if ORDER.iter().position(|p| *p == proof) < Some(5) {
                    assert!(!fake.calls.contains(&"jobs"), "{proof:?}");
                }
            }
        }
    }

    #[test]
    fn the_deadline_passing_before_each_proof_blocks_without_running_it() {
        for (index, proof) in ORDER.iter().enumerate() {
            let mut fake = Fake {
                residue: true,
                // Check one is before the origin, check two before the
                // first fact.
                expire_at: Some(index + 2),
                ..Fake::default()
            };
            assert_eq!(
                decide(&mut fake, Stopped::ProgramFailed, false),
                Verdict::Blocked {
                    proof: *proof,
                    expired: true
                }
            );
            assert!(!fake.calls.contains(&"export"), "{proof:?}");
        }
        let mut fake = Fake {
            expire_at: Some(1),
            ..Fake::default()
        };
        assert_eq!(
            decide(&mut fake, Stopped::ProgramFailed, false),
            Verdict::Blocked {
                proof: Proof::Origin,
                expired: true
            }
        );
        assert!(fake.calls.is_empty());
    }

    #[test]
    fn a_proof_that_finishes_after_the_deadline_is_not_proven() {
        let mut fake = Fake {
            expire_at: Some(9),
            ..Fake::default()
        };
        assert_eq!(
            decide(&mut fake, Stopped::ProgramFailed, false),
            Verdict::Blocked {
                proof: Proof::Export,
                expired: true
            }
        );
    }

    #[test]
    fn capture_residue_is_cleaned_in_the_operation_or_blocks() {
        let mut fake = Fake {
            residue: true,
            ..Fake::default()
        };
        assert_eq!(
            decide(&mut fake, Stopped::ProgramFailed, false),
            Verdict::Settled
        );
        assert_eq!(
            fake.calls,
            [
                "pointer",
                "installed",
                "tasks",
                "residue",
                "clean",
                "jobs",
                "export"
            ]
        );
        let mut fake = Fake {
            residue: true,
            cleanup_fails: true,
            ..Fake::default()
        };
        assert_eq!(
            decide(&mut fake, Stopped::ExportRefused, false),
            blocked(Proof::Captures)
        );
        assert!(!fake.calls.contains(&"jobs") && !fake.calls.contains(&"export"));
    }
}
