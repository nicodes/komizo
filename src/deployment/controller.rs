use super::{
    authority,
    failure::{self, Diagnostic, Failure, Reason},
    model::*,
    store::{self, Guard, Installed, Operation, Store},
    transport::Completion,
    validation::*,
};
use anyhow::{Result, anyhow, ensure};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{Read, Seek, Write},
    os::unix::net::UnixStream,
    path::{Path, PathBuf},
    sync::{Arc, Condvar, Mutex, OnceLock, mpsc},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

pub struct Job {
    pub request: Request,
    pub operation_id: String,
    pub deadline: Instant,
    pub admitted_at: i64,
    /// Not a request: Core finishes an operation that a stop interrupted.
    pub internal: bool,
    pub(super) policy_digest: String,
    _guard: Guard,
    response: mpsc::SyncSender<(Operation, Option<Diagnostic>)>,
}

pub trait Backend: Send + Sync + 'static {
    fn maintenance(&self, _store: &Store) -> Result<()> {
        Ok(())
    }
    /// The interrupted operations that `execute` can finish without an owner.
    /// Each one runs as an internal `recover` in the normal queue.
    fn unfinished(&self, _store: &Store) -> Vec<Operation> {
        Vec::new()
    }
    fn execute(
        &self,
        store: &Store,
        policy: &Policy,
        job: &Job,
        operation: &mut Operation,
    ) -> Result<()>;
}

pub struct Coordinator {
    pub store: Store,
    pub policies: PathBuf,
    sender: mpsc::SyncSender<Job>,
    refusals: failure::RefusalJournal,
    unauthenticated: failure::RefusalJournal,
    admitting: Mutex<BTreeSet<String>>,
}

/// Holds a proposed operation identity while its admission runs.
struct Admitting<'a> {
    set: &'a Mutex<BTreeSet<String>>,
    id: String,
}
impl<'a> Admitting<'a> {
    fn claim(set: &'a Mutex<BTreeSet<String>>, id: &str) -> Option<Self> {
        let mut held = set.lock().unwrap_or_else(|error| error.into_inner());
        held.insert(id.to_owned()).then(|| Self {
            set,
            id: id.to_owned(),
        })
    }
}
impl Drop for Admitting<'_> {
    fn drop(&mut self) {
        let mut held = self.set.lock().unwrap_or_else(|error| error.into_inner());
        held.remove(&self.id);
    }
}

type LeaseKey = (PathBuf, String);

#[derive(Default)]
struct MaintenanceOwners {
    held: BTreeSet<LeaseKey>,
    waiting: BTreeMap<LeaseKey, usize>,
}

fn maintenance_owners() -> &'static (Mutex<MaintenanceOwners>, Condvar) {
    static OWNERS: OnceLock<(Mutex<MaintenanceOwners>, Condvar)> = OnceLock::new();
    OWNERS.get_or_init(|| (Mutex::new(MaintenanceOwners::default()), Condvar::new()))
}

/// A short background mutation lease. Admission has priority over new probes.
pub struct MaintenanceLease {
    key: LeaseKey,
    guard: Option<Guard>,
}

impl Drop for MaintenanceLease {
    fn drop(&mut self) {
        let (mutex, changed) = maintenance_owners();
        let mut owners = mutex.lock().unwrap_or_else(|error| error.into_inner());
        // Release the real interprocess lock before waking an admitted caller.
        drop(self.guard.take());
        owners.held.remove(&self.key);
        changed.notify_all();
    }
}

pub fn maintenance_lease(
    store: &Store,
    application: &str,
    instance: &str,
) -> Result<Option<MaintenanceLease>> {
    background_lease(store, application, instance, Duration::ZERO)
}

/// How long one service observation waits for another one of its instance.
const SERVICE_LEASE_WAIT: Duration = Duration::from_secs(5);

/// The services of one instance share its lease, and one observation needs the
/// lease several times. Without a wait, the health checks of the other services
/// can win each time, and a stopped service stays off. An admitted operation
/// still goes first: then this returns nothing at once.
pub fn service_lease(
    store: &Store,
    application: &str,
    instance: &str,
) -> Result<Option<MaintenanceLease>> {
    background_lease(store, application, instance, SERVICE_LEASE_WAIT)
}

fn background_lease(
    store: &Store,
    application: &str,
    instance: &str,
    wait: Duration,
) -> Result<Option<MaintenanceLease>> {
    let key = (
        store.root.clone(),
        Store::instance_key(application, instance)?,
    );
    let deadline = Instant::now() + wait;
    let (mutex, changed) = maintenance_owners();
    let mut owners = mutex
        .lock()
        .map_err(|_| anyhow!("maintenance lease registry failed"))?;
    loop {
        if owners.waiting.contains_key(&key) {
            return Ok(None);
        }
        if !owners.held.contains(&key) {
            break;
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Ok(None);
        }
        owners = changed
            .wait_timeout(owners, remaining)
            .map_err(|_| anyhow!("maintenance lease registry failed"))?
            .0;
    }
    let Some(guard) = store.try_lock(application, instance)? else {
        return Ok(None);
    };
    owners.held.insert(key.clone());
    Ok(Some(MaintenanceLease {
        key,
        guard: Some(guard),
    }))
}

fn admission_lease(
    store: &Store,
    application: &str,
    instance: &str,
    deadline: Instant,
) -> Result<Guard> {
    foreground_lease(store, application, instance, deadline, false)
}

/// Serialize shared infrastructure updates within the existing effect budget.
pub(crate) fn resource_lease(
    store: &Store,
    application: &str,
    instance: &str,
    deadline: Instant,
) -> Result<Guard> {
    foreground_lease(store, application, instance, deadline, true)
}

fn foreground_lease(
    store: &Store,
    application: &str,
    instance: &str,
    deadline: Instant,
    wait_for_operation: bool,
) -> Result<Guard> {
    let key = (
        store.root.clone(),
        Store::instance_key(application, instance)?,
    );
    let (mutex, changed) = maintenance_owners();
    let mut owners = mutex
        .lock()
        .map_err(|_| anyhow!("maintenance lease registry failed"))?;
    *owners.waiting.entry(key.clone()).or_default() += 1;
    let result = loop {
        if Instant::now() >= deadline {
            break Err(Failure::new(
                Reason::DeadlineExceeded,
                "operation expired waiting for its resource lease",
            )
            .into());
        }
        if !owners.held.contains(&key) {
            match store.try_lock(application, instance) {
                Ok(Some(guard)) => break Ok(guard),
                Ok(None) if !wait_for_operation => {
                    break Err(Failure::new(
                        Reason::ActiveOperation,
                        "instance already has an active operation",
                    )
                    .into());
                }
                Err(error) => break Err(error),
                Ok(None) => {}
            }
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        owners = changed
            .wait_timeout(owners, remaining.min(Duration::from_millis(10)))
            .map_err(|_| anyhow!("maintenance lease registry failed"))?
            .0;
    };
    if let Some(waiting) = owners.waiting.get_mut(&key) {
        *waiting -= 1;
        if *waiting == 0 {
            owners.waiting.remove(&key);
        }
    }
    result
}

pub fn now() -> Result<i64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .as_secs()
        .try_into()?)
}

pub fn policy(directory: &Path, application: &str) -> Result<(Policy, String)> {
    ensure!(name(application), "invalid policy application scope");
    let body = store::read_protected(
        &directory.join(format!("{application}.json")),
        MAX_DOCUMENT_BYTES,
    )?;
    let value = crate::strict::value(&body, MAX_DOCUMENT_BYTES)?;
    let policy: Policy = serde_json::from_value(value.clone())?;
    policy.validate()?;
    ensure!(
        policy.application == application,
        "policy file belongs to another application"
    );
    Ok((policy, document_digest(&canonical(&value)?)))
}

fn frame(value: Value) -> Result<Completion> {
    let mut bytes = serde_json::to_vec(&value)?;
    bytes.push(b'\n');
    Ok(Box::new(move |stream| {
        stream.write_all(&bytes)?;
        Ok(())
    }))
}

fn failure_context(store: &Store, request: &Request, error: Option<&anyhow::Error>) -> String {
    if let Some(startup) =
        error.and_then(anyhow::Error::downcast_ref::<super::native::StartupFailure>)
    {
        return startup.to_string();
    }
    let mut private = Vec::new();
    if let Some(registry) = &request.registry {
        private.extend([registry.token.clone(), registry.username.clone()]);
    }
    private.extend(request.secret_updates.iter().map(|u| u.value.clone()));
    private.retain(|value| !value.is_empty());
    let Some(mut context) = error.map_or_else(
        || Some("native worker interrupted unexpectedly".to_owned()),
        |error| failure::redact_bounded(&failure::bounded_text(error), &private, 2048),
    ) else {
        return "protected diagnostic unavailable because its private values exceed redaction bounds"
            .into();
    };
    if let Ok(Some(installed)) = store.installed(&request.application, &request.instance) {
        context = store
            .release(&installed.release_digest)
            .and_then(|document| super::observation::redact(&installed, &document, &context))
            .unwrap_or_else(|_| {
                "protected diagnostic unavailable because installed secret identity could not be verified"
                    .into()
            });
    }
    context.chars().take(2048).collect()
}

/// Journal a failed operation and return the diagnostic its caller may see.
pub(super) fn record_failure(
    store: &Store,
    request: &Request,
    operation: &Operation,
    error: Option<&anyhow::Error>,
) -> Result<Diagnostic> {
    let context = failure_context(store, request, error);
    let reason = error.map_or(Reason::Unclassified, failure::reason);
    let phase = &operation.phase;
    store::atomic(
        &store
            .root
            .join("journal")
            .join(&operation.operation_id)
            .join("failure.json"),
        &serde_json::to_vec(
            &json!({"kind":"komizo.failure","version":1,"operation_id":operation.operation_id,"phase":phase,"code":format!("{phase}_failed"),"reason":reason.code(),"facts":reason.facts(),"context":context,"observed_at":now()?}),
        )?,
        0o600,
    )?;
    Ok(Diagnostic::failure(&operation.operation_id, phase, &reason))
}

/// An operation becomes discoverable only after its complete admission and
/// prior-state evidence is durable. Orphan pre-admission files have never been
/// queued and cannot have executed effects.
fn record_admission(
    store: &Store,
    operation: &Operation,
    admission: &Value,
    policy: &Policy,
    installed: Option<&Installed>,
) -> Result<()> {
    let journal = store.root.join("journal").join(&operation.operation_id);
    store::atomic(
        &journal.join("admission.json"),
        &serde_json::to_vec(admission)?,
        0o600,
    )?;
    store::atomic(
        &journal.join("policy.json"),
        &serde_json::to_vec(policy)?,
        0o600,
    )?;
    if let Some(record) = installed {
        store::atomic(
            &journal.join("previous.json"),
            &serde_json::to_vec(record)?,
            0o600,
        )?;
        if admission["action"] == "backup" {
            super::native::backup_resume::note(store, &operation.operation_id, record)?;
        }
    }
    store.create_operation(operation)
}

/// How long an internal operation may wait in the queue. Its own time starts
/// when it runs.
const RESUME_QUEUE: Duration = Duration::from_secs(24 * 3600);

/// Record an operation of Komizo itself that finishes `target`. It uses the
/// action `recover`, which every Core knows, and its own identity. The record
/// of `target` does not change.
pub(super) fn internal(
    store: &Store,
    target: &Operation,
    policy: &Policy,
    policy_digest: &str,
    installed: Option<&Installed>,
) -> Result<(Operation, i64)> {
    let (at, id) = (now()?, store::identity()?);
    let operation = Operation {
        kind: "komizo.operation".into(),
        version: 1,
        operation_id: id.clone(),
        application: target.application.clone(),
        instance: target.instance.clone(),
        release_digest: target.release_digest.clone(),
        phase: "admitted".into(),
        ok: false,
        previous_release_digest: installed.map(|r| r.release_digest.clone()),
        reconciliation_required: false,
        backup: None,
    };
    record_admission(
        store,
        &operation,
        &json!({"kind":"komizo.admission","version":1,"operation_id":id,"action":"recover",
            "internal":true,"policy_digest":policy_digest,"target_operation":target.operation_id,
            "evidence":{"authority":"controller","admitted_at":at},"remove_volumes":null}),
        policy,
        installed,
    )?;
    Ok((operation, at))
}

/// Queue the internal operation that finishes one interrupted operation.
fn resume(
    backend: &dyn Backend,
    store: &Store,
    policies: &Path,
    sender: &mpsc::SyncSender<Job>,
    target: &Operation,
) -> Result<()> {
    let (application, instance) = (&target.application, &target.instance);
    let wait = Instant::now() + Duration::from_secs(60);
    let guard = resource_lease(store, application, instance, wait)?;
    // An owner command can have come first.
    ensure!(
        backend
            .unfinished(store)
            .iter()
            .any(|operation| operation.operation_id == target.operation_id),
        "the interrupted operation is finished"
    );
    let (policy, policy_digest) = policy(policies, application)?;
    let installed = store.installed(application, instance)?;
    let (operation, at) = internal(store, target, &policy, &policy_digest, installed.as_ref())?;
    let id = operation.operation_id;
    let request: Request = serde_json::from_value(json!({"kind":"komizo.request","version":1,
        "authority":"owner","application":application,"instance":instance,"action":"recover",
        "release_digest":target.release_digest,"operation":target.operation_id,
        "nonce":store::identity()?,"issued_at":at,"expires_at":at + 120}))?;
    let (response, _nobody) = mpsc::sync_channel(1);
    sender
        .send(Job {
            request,
            operation_id: id,
            deadline: Instant::now() + RESUME_QUEUE,
            admitted_at: at,
            internal: true,
            policy_digest,
            _guard: guard,
            response,
        })
        .map_err(|_| anyhow!("host operation queue is unavailable"))
}

impl Coordinator {
    pub fn new(state: PathBuf, policies: PathBuf, backend: Arc<dyn Backend>) -> Result<Arc<Self>> {
        let store = Store::new(state)?;
        store::protected_directory(&policies)?;
        let (sender, receiver) = mpsc::sync_channel::<Job>(32);
        let refusals = failure::RefusalJournal::authenticated(&store.root);
        let unauthenticated = failure::RefusalJournal::unauthenticated(&store.root);
        let coordinator = Arc::new(Self {
            store,
            policies,
            sender,
            refusals,
            unauthenticated,
            admitting: Mutex::new(BTreeSet::new()),
        });
        let maintenance_store = coordinator.store.clone();
        let maintenance_backend = backend.clone();
        let live = Arc::downgrade(&coordinator);
        std::thread::Builder::new()
            .name("komizo-maintenance".into())
            .spawn(move || {
                // Service probes and restarts remain available while an
                // unrelated bounded deployment or backup occupies the worker.
                // The backend takes nonblocking instance leases and never
                // repeats migrations from this independent maintenance path.
                while live.strong_count() > 0 {
                    std::thread::sleep(Duration::from_secs(1));
                    if live.strong_count() == 0 {
                        break;
                    }
                    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        maintenance_backend.maintenance(&maintenance_store)
                    }));
                }
            })?;
        let worker_store = coordinator.store.clone();
        let worker_policies = coordinator.policies.clone();
        let resuming_backend = backend.clone();
        let receiver = Mutex::new(receiver);
        let work = Arc::new(move || {
            loop {
                let job = {
                    let Ok(receiver) = receiver.lock() else { break };
                    let Ok(job) = receiver.recv() else { break };
                    job
                };
                let result = (|| -> Result<(Operation, Option<Diagnostic>)> {
                    let mut operation = worker_store.operation(&job.operation_id)?;
                    let mut diagnostic = None;
                    let executed =
                        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> Result<()> {
                            ensure!(
                                Instant::now() < job.deadline,
                                Failure::new(
                                    Reason::DeadlineExceeded,
                                    "operation expired while queued"
                                )
                            );
                            let (policy, hash) =
                                policy(&worker_policies, &job.request.application)?;
                            ensure!(
                                hash == job.policy_digest,
                                "host policy changed after admission"
                            );
                            super::inspections::forget(
                                &job.request.application,
                                &job.request.instance,
                            );
                            let _beside = super::native::beside_operation();
                            if !job.internal
                                && ["stop", "recover", "remove"]
                                    .contains(&job.request.action.as_str())
                            {
                                super::return_record::close(
                                    &worker_store,
                                    &job.request.application,
                                    &job.request.instance,
                                )?;
                                if job.request.action != "recover"
                                    && let Some(installed) = worker_store.installed(
                                        &job.request.application,
                                        &job.request.instance,
                                    )?
                                {
                                    super::held_deployment::end(&worker_store, &installed)?;
                                }
                            }
                            backend.execute(&worker_store, &policy, &job, &mut operation)?;
                            ensure!(
                                operation.terminal() && operation.ok,
                                "worker did not complete its accepted operation"
                            );
                            Ok(())
                        }));
                    if !matches!(executed, Ok(Ok(()))) {
                        let error = executed
                            .as_ref()
                            .ok()
                            .and_then(|result| result.as_ref().err());
                        diagnostic = Some(record_failure(
                            &worker_store,
                            &job.request,
                            &operation,
                            error,
                        )?);
                        // After effects began, an operation ends as failed only
                        // when its backend proved it settled: a standalone
                        // backup, in `jobs`, that left nothing behind, or a
                        // deployment or start after which the instance is as it
                        // was before. The record above is durable
                        // first, so a crash before the save below leaves a
                        // live operation that startup marks for owner
                        // reconciliation.
                        let settled = match job.request.action.as_str() {
                            "backup" => {
                                operation.phase == "jobs" && error.is_some_and(failure::settled)
                            }
                            "deploy" | "start" => error.is_some_and(failure::returned),
                            // The interrupted operation still says what the
                            // instance needs, and it stays unresolved.
                            "recover" => job.internal,
                            _ => false,
                        };
                        if !operation.terminal() {
                            let phase = if ["admitted", "staging"]
                                .contains(&operation.phase.as_str())
                                || settled
                            {
                                "failed"
                            } else {
                                "needs_reconciliation"
                            };
                            operation.transition(phase)?;
                        }
                        worker_store.save_operation(&operation)?;
                        // What the owner can do now, for the caller. The text of
                        // the failure does not depend on it.
                        let deadline = Instant::now() + Duration::from_secs(20);
                        if operation.reconciliation_required
                            && let Ok(Ok(Some(repair))) =
                                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                                    super::repair::of(&worker_store, &operation, deadline)
                                }))
                        {
                            diagnostic = diagnostic.map(|line| line.with(repair.facts()));
                        }
                    }
                    Ok((operation, diagnostic))
                })();
                super::inspections::forget(&job.request.application, &job.request.instance);
                let response = job.response.clone();
                // Completion means effects and their durable state are settled.
                // Release the lease and credentials before acknowledging it;
                // unrelated route maintenance must not reject the next request.
                drop(job);
                if let Ok(settled) = result {
                    let _ = response.send(settled);
                }
            }
        });
        // Only dequeueing is shared. Each admitted Job retains the exclusive
        // lease for its application and instance until its effects settle.
        for worker in 0..2 {
            let work = work.clone();
            std::thread::Builder::new()
                .name(format!("komizo-effects-{worker}"))
                .spawn(move || work())?;
        }
        let (store, policies, sender) = (
            coordinator.store.clone(),
            coordinator.policies.clone(),
            coordinator.sender.clone(),
        );
        // In the queue and not before the socket opens: one instance that
        // takes long, or fails, does not hold up the others.
        std::thread::Builder::new()
            .name("komizo-resume".into())
            .spawn(move || {
                for target in resuming_backend.unfinished(&store) {
                    let _ = resume(&*resuming_backend, &store, &policies, &sender, &target);
                }
            })?;
        Ok(coordinator)
    }

    /// Refusals that reach admission are journalled. Only a refusal raised
    /// after the request authenticated, including its nonce check, carries a
    /// diagnostic: before that point a caller learns nothing about
    /// applications or authority, and the journal keeps no text it wrote.
    pub fn admit(
        &self,
        body: Vec<u8>,
        peer_uid: u32,
        at: i64,
        key: &mut authority::KeyProvider<'_>,
    ) -> Result<Completion> {
        let admission_started = Instant::now();
        let authenticated = match self.authenticate(&body, peer_uid, at, key) {
            Ok(authenticated) => authenticated,
            Err((step, error)) => {
                let scope = bounded_value(&body, MAX_DOCUMENT_BYTES).ok();
                let label = |field: &str| scope.as_ref().and_then(|value| value[field].as_str());
                let _ = self.unauthenticated.record_unauthenticated(
                    peer_uid,
                    step,
                    label("application"),
                    label("action"),
                );
                return Err(error);
            }
        };
        let private = bounded_value(&body, MAX_DOCUMENT_BYTES)
            .map(|value| failure::private_strings(&value))
            .unwrap_or_default();
        drop(body);
        let request = &authenticated.0.request;
        let (application, action) = (request.application.clone(), request.action.clone());
        let id = store::operation_identity(request).ok();
        let refused = |error: anyhow::Error, diagnostic: Diagnostic| {
            let _ = self.refusals.record(&failure::Refusal {
                peer_uid,
                application: &application,
                action: &action,
                operation_id: id.as_deref(),
                private: &private,
                error: &error,
            });
            error.context(diagnostic)
        };
        let Some(id) = id.clone() else {
            let error = anyhow!("invalid proposed operation identity");
            return Err(refused(error, Diagnostic::refusal(&Reason::Unclassified)));
        };
        // Another copy of this signed request may be admitting the same
        // operation right now. Only the first copy is answered with certainty.
        let Some(_admitting) = Admitting::claim(&self.admitting, &id) else {
            let error = anyhow!("another copy of this request is being admitted");
            return Err(refused(error, Diagnostic::uncertain(&id, None)));
        };
        self.admit_authenticated(authenticated, at, admission_started)
            .map_err(|error| {
                // Every copy of this request has claimed the same identity, so
                // no other admission can create its record from here on.
                let diagnostic = self
                    .recorded(&id)
                    .unwrap_or_else(|| Diagnostic::refusal(&failure::reason(&error)));
                refused(error, diagnostic)
            })
    }

    /// A refusal names no operation only when none was recorded for it.
    /// Otherwise the operation may run, and the caller must inspect it.
    fn recorded(&self, id: &str) -> Option<Diagnostic> {
        let path = self
            .store
            .root
            .join("operations")
            .join(format!("{id}.json"));
        match path.try_exists() {
            Ok(false) => None,
            _ => {
                let phase = self.store.operation(id).ok().map(|o| o.phase);
                Some(Diagnostic::uncertain(id, phase.as_deref()))
            }
        }
    }

    fn authenticate(
        &self,
        body: &[u8],
        peer_uid: u32,
        at: i64,
        key: &mut authority::KeyProvider<'_>,
    ) -> std::result::Result<
        (authority::AdmittedRequest, Policy, String),
        (failure::Step, anyhow::Error),
    > {
        use failure::Step;
        let at_step = |step: Step| move |error: anyhow::Error| (step, error);
        let scope = bounded_value(body, MAX_DOCUMENT_BYTES).map_err(at_step(Step::Document))?;
        let application = scope["application"]
            .as_str()
            .ok_or_else(|| (Step::Document, anyhow!("request application missing")))?;
        let (policy, policy_digest) =
            policy(&self.policies, application).map_err(at_step(Step::Policy))?;
        drop(scope);
        let admitted =
            authority::admit(body, &policy, peer_uid, at, key).map_err(at_step(Step::Authority))?;
        // A replayed request fails here, before any instance state is read.
        match self.store.nonce_used(&admitted.request) {
            Ok(false) => Ok((admitted, policy, policy_digest)),
            Ok(true) => Err((
                Step::Replay,
                anyhow!("request nonce has already been used or cannot be reserved"),
            )),
            Err(error) => Err((Step::Replay, error)),
        }
    }

    fn admit_authenticated(
        &self,
        (admitted, policy, policy_digest): (authority::AdmittedRequest, Policy, String),
        at: i64,
        admission_started: Instant,
    ) -> Result<Completion> {
        let authority::AdmittedRequest {
            mut request,
            digest: request_digest,
            release,
            evidence,
        } = admitted;
        let id = store::operation_identity(&request)?;
        if request.action == "inspect" {
            self.store.reserve(&request, &request_digest, &id)?;
            return self.inspect(&request, &policy);
        }
        if request.action == "export" {
            self.store.reserve(&request, &request_digest, &id)?;
            return self.export(&request, &policy);
        }
        super::udp::check_host(&self.policies, &policy, &request.action)?;
        let work_remaining = request
            .issued_at
            .checked_add(i64::from(request.timeout_seconds))
            .and_then(|n| n.checked_sub(at))
            .ok_or_else(|| anyhow!("operation deadline overflow"))?;
        ensure!(work_remaining > 0, "operation deadline has already elapsed");
        let deadline = admission_started
            + Duration::from_secs(
                (work_remaining as u64).min(u64::from(policy.operation_timeout_seconds)),
            );
        let guard = admission_lease(
            &self.store,
            &request.application,
            &request.instance,
            deadline,
        )?;
        self.blocked(&request)?;
        let installed = self
            .store
            .installed(&request.application, &request.instance)?;
        if !["deploy", "recover", "data-prepare"].contains(&request.action.as_str()) {
            let target = if request.action == "start"
                && installed.as_ref().is_some_and(|r| !r.desired_running)
            {
                self.store
                    .prepared(&request.application, &request.instance)?
                    .or_else(|| installed.clone())
            } else {
                installed.clone()
            };
            ensure!(
                target
                    .as_ref()
                    .is_some_and(|r| r.release_digest == request.release_digest)
                    || (request.action == "backup"
                        && request.release_digest == "absent"
                        && installed.is_none()),
                Failure::new(
                    Reason::TargetChanged,
                    "operation target differs from the installed release"
                )
            );
        }
        self.store.reserve(&request, &request_digest, &id)?;
        if let Some(document) = release {
            self.store.save_release(&document)?;
        }
        let operation = Operation {
            kind: "komizo.operation".into(),
            version: 1,
            operation_id: id.clone(),
            application: request.application.clone(),
            instance: request.instance.clone(),
            release_digest: request.release_digest.clone(),
            phase: "admitted".into(),
            ok: false,
            previous_release_digest: installed.as_ref().map(|r| r.release_digest.clone()),
            reconciliation_required: false,
            backup: None,
        };
        record_admission(
            &self.store,
            &operation,
            &json!({"kind":"komizo.admission","version":1,"operation_id":id,"action":request.action,"policy_digest":policy_digest,"target_operation":request.operation,"evidence":evidence,"remove_volumes":request.remove_volumes}),
            &policy,
            installed.as_ref(),
        )?;
        // The canonical release and audit metadata are durable. Neither bearer
        // proof nor raw request is retained in the queue or on disk.
        request.release = None;
        request.release_proof = None;
        request.proof.clear();
        // Effects may still run for a bounded time after the deadline: a
        // failed deployment may start the previous release again, and a failed
        // backup may prove that it left nothing behind.
        let grace = match request.action.as_str() {
            "deploy" | "start" => super::return_record::GRACE,
            "backup" => super::native::CLEANUP_GRACE,
            _ => Duration::ZERO,
        } + Duration::from_secs(30);
        let (response, receiver) = mpsc::sync_channel(1);
        let queued = self
            .sender
            .try_send(Job {
                request,
                operation_id: id.clone(),
                deadline,
                admitted_at: at,
                internal: false,
                policy_digest,
                _guard: guard,
                response,
            })
            .map_err(|_| anyhow!("host operation queue is unavailable"));
        if queued.is_err() {
            let mut operation = operation;
            operation.transition("failed")?;
            self.store.save_operation(&operation)?;
            return frame(serde_json::to_value(operation)?);
        }
        let store = self.store.clone();
        Ok(Box::new(move |stream| {
            let operation = receiver
                .recv_timeout(deadline.saturating_duration_since(Instant::now()) + grace)
                .map_err(|_| {
                    let phase = store.operation(&id).ok().map(|o| o.phase);
                    anyhow!("operation acknowledgment is uncertain; inspect its proposed identity")
                        .context(Diagnostic::uncertain(&id, phase.as_deref()))
                })?;
            let (operation, diagnostic) = operation;
            if let Some(diagnostic) = diagnostic {
                diagnostic.write(stream)?;
            }
            serde_json::to_writer(&mut *stream, &operation)?;
            stream.write_all(b"\n")?;
            Ok(())
        }))
    }

    fn inspect(&self, request: &Request, policy: &Policy) -> Result<Completion> {
        if let Some(id) = &request.operation {
            let operation = self.store.operation(id)?;
            ensure!(
                operation.application == request.application
                    && operation.instance == request.instance
                    && operation.release_digest == request.release_digest,
                "operation inspection is outside its authenticated scope"
            );
            return frame(serde_json::to_value(operation)?);
        }
        let (installed, prepared) = self.store.view(&request.application, &request.instance)?;
        ensure!(
            request.release_digest == "current"
                || installed
                    .as_ref()
                    .is_some_and(|r| r.release_digest == request.release_digest),
            Failure::new(Reason::TargetChanged, "instance inspection target changed")
        );
        let mut response = json!({"kind":"komizo.instance","version":1,"application":request.application,"instance":request.instance,"installed":installed.as_ref().map(|r|json!({"release_digest":r.release_digest,"desired_running":r.desired_running,"operation_id":r.operation_id}))});
        if let Some(installed) = &installed {
            super::udp::describe(&mut response["installed"], &installed.resources.udp);
        }
        if let Some(prepared) = prepared {
            response["prepared"] = json!({"release_digest":prepared.release_digest,"operation_id":prepared.operation_id});
        }
        if request.instance != "production" {
            let p = policy
                .previews
                .as_ref()
                .ok_or_else(|| anyhow!("preview plan is not admitted"))?;
            let app = format!("https://{}.{}", request.instance, p.hostname_suffix);
            let api = p.api_path.as_ref().map_or_else(
                || format!("https://{}-api.{}", request.instance, p.hostname_suffix),
                |path| format!("{app}{path}"),
            );
            response["plan"] = json!({"app_origin":app,"api_origin":api});
        }
        frame(response)
    }

    fn export(&self, request: &Request, policy: &Policy) -> Result<Completion> {
        let id = request
            .operation
            .as_deref()
            .ok_or_else(|| anyhow!("backup operation missing"))?;
        let operation = self.store.operation(id)?;
        ensure!(
            operation.application == request.application && operation.instance == request.instance,
            "export is outside an accepted backup scope"
        );
        let backup = operation
            .backup
            .as_ref()
            .filter(|b| b.status == "ready")
            .ok_or_else(|| anyhow!("operation has no encrypted backup"))?;
        ensure!(
            backup.release_digest.as_deref() == Some(&request.release_digest),
            "export does not select the captured installed release"
        );
        let name = request.export_name.as_deref().unwrap();
        let metadata = backup
            .files
            .iter()
            .find(|f| f.name == name)
            .ok_or_else(|| anyhow!("backup export name is not recorded"))?;
        let task = policy
            .backup
            .as_ref()
            .ok_or_else(|| anyhow!("backup export policy is absent"))?;
        ensure!(
            metadata.size_bytes <= task.max_export_bytes && digest(&metadata.sha256),
            "export exceeds its protected bound"
        );
        let path = self.store.root.join("exports").join(id).join(name);
        let mut file = store::open_protected(&path, metadata.size_bytes)?;
        ensure!(
            file.metadata()?.len() == metadata.size_bytes,
            "encrypted export size changed"
        );
        let remaining = request
            .issued_at
            .checked_add(i64::from(request.timeout_seconds))
            .and_then(|end| end.checked_sub(now().ok()?))
            .ok_or_else(|| anyhow!("invalid export deadline"))?;
        ensure!(remaining > 0, "encrypted export deadline expired");
        let deadline = Instant::now()
            + Duration::from_secs(
                (remaining as u64).min(u64::from(policy.operation_timeout_seconds)),
            );
        ensure!(
            super::native::hash_file(&mut file, Some(deadline))? == metadata.sha256,
            "encrypted export bytes changed"
        );
        file.rewind()?;
        let header = json!({"kind":"komizo.export","version":1,"operation_id":id,"application":request.application,"instance":request.instance,"release_digest":request.release_digest,"export_name":name,"size_bytes":metadata.size_bytes,"sha256":metadata.sha256});
        let size = metadata.size_bytes;
        Ok(Box::new(move |stream| {
            serde_json::to_writer(&mut *stream, &header)?;
            stream.write_all(b"\n")?;
            let mut remaining = size;
            let mut buffer = [0u8; 65536];
            while remaining > 0 {
                ensure!(
                    Instant::now() < deadline,
                    "encrypted export transfer deadline expired"
                );
                let bound = remaining.min(buffer.len() as u64) as usize;
                let count = file.read(&mut buffer[..bound])?;
                ensure!(count > 0, "encrypted export shortened during transfer");
                stream.write_all(&buffer[..count])?;
                remaining -= count as u64;
            }
            ensure!(
                file.read(&mut buffer[..1])? == 0,
                "encrypted export grew during transfer"
            );
            Ok(())
        }))
    }

    fn blocked(&self, request: &Request) -> Result<()> {
        if request.action == "remove" && request.instance != "production" {
            return Ok(());
        }
        if request.authority == "owner"
            && ["recover", "stop", "secret-set"].contains(&request.action.as_str())
        {
            return Ok(());
        }
        if request.action == "deploy"
            && let Some(installed) = self
                .store
                .installed(&request.application, &request.instance)?
            && super::held_deployment::admits(&self.store, &installed)?
        {
            return Ok(());
        }
        for id in self.store.operation_ids()? {
            let operation = self.store.operation(&id)?;
            if operation.application == request.application
                && operation.instance == request.instance
                && (operation.reconciliation_required || !operation.terminal())
            {
                let resolution = self
                    .store
                    .root
                    .join("reconciliations")
                    .join(format!("{id}.json"));
                let unresolved = || {
                    Failure::new(
                        Reason::InstanceNeedsReconciliation {
                            operation_id: failure::Name::operation(&id),
                        },
                        "instance requires explicit owner reconciliation",
                    )
                };
                ensure!(resolution.try_exists()?, unresolved());
                let value = crate::strict::value(&store::read_protected(&resolution, 4096)?, 4096)?;
                let by = value["resolved_by"]
                    .as_str()
                    .ok_or_else(|| anyhow!("invalid reconciliation record"))?;
                let resolved = self.store.operation(by)?;
                ensure!(
                    resolved.application == operation.application
                        && resolved.instance == operation.instance
                        && resolved.ok,
                    Failure::new(
                        Reason::InstanceNeedsReconciliation {
                            operation_id: failure::Name::operation(&id),
                        },
                        "instance reconciliation has not completed",
                    )
                );
            }
        }
        Ok(())
    }
}

pub fn advance(store: &Store, operation: &mut Operation, phase: &str) -> Result<()> {
    let journal = store.root.join("journal").join(&operation.operation_id);
    store::atomic(
        &journal.join("effect-intent.json"),
        &serde_json::to_vec(&json!({"kind":"komizo.effect-intent","version":1,"phase":phase}))?,
        0o600,
    )?;
    operation.transition(phase)?;
    store.save_operation(operation)
}

pub fn write_frame(stream: &mut UnixStream, operation: &Operation) -> Result<()> {
    serde_json::to_writer(&mut *stream, operation)?;
    stream.write_all(b"\n")?;
    Ok(())
}

#[cfg(test)]
mod lease_tests {
    use super::*;

    fn store() -> (tempfile::TempDir, Store) {
        let directory = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
        let store = Store::new(directory.path().join("state")).unwrap();
        (directory, store)
    }

    #[test]
    fn admission_waits_for_background_handoff_without_refusing_or_renewing_time() {
        let (_directory, store) = store();
        let maintenance = maintenance_lease(&store, "example", "production")
            .unwrap()
            .unwrap();
        let worker_store = store.clone();
        let deadline = Instant::now() + Duration::from_secs(1);
        let waiting = std::thread::spawn(move || {
            admission_lease(&worker_store, "example", "production", deadline)
        });
        let key = (
            store.root.clone(),
            Store::instance_key("example", "production").unwrap(),
        );
        while !maintenance_owners()
            .0
            .lock()
            .unwrap()
            .waiting
            .contains_key(&key)
        {
            assert!(Instant::now() < deadline);
            std::thread::yield_now();
        }
        assert!(
            maintenance_lease(&store, "example", "production")
                .unwrap()
                .is_none()
        );
        drop(maintenance);
        let admitted = waiting.join().unwrap().unwrap();
        assert!(store.lock("example", "production").is_err());
        drop(admitted);
        assert!(store.lock("example", "production").is_ok());
    }

    #[test]
    fn busy_admitted_operation_refuses_immediately_and_background_wait_has_fixed_deadline() {
        let (_directory, store) = store();
        let operation = store.lock("example", "production").unwrap();
        let started = Instant::now();
        assert!(
            admission_lease(
                &store,
                "example",
                "production",
                started + Duration::from_secs(1)
            )
            .is_err()
        );
        assert!(started.elapsed() < Duration::from_millis(250));
        assert!(
            maintenance_lease(&store, "example", "production")
                .unwrap()
                .is_none()
        );
        drop(operation);
        let maintenance = maintenance_lease(&store, "example", "production")
            .unwrap()
            .unwrap();
        let started = Instant::now();
        assert!(
            admission_lease(
                &store,
                "example",
                "production",
                started + Duration::from_millis(20)
            )
            .is_err()
        );
        assert!(started.elapsed() < Duration::from_millis(500));
        let key = (
            store.root.clone(),
            Store::instance_key("example", "production").unwrap(),
        );
        assert!(
            !maintenance_owners()
                .0
                .lock()
                .unwrap()
                .waiting
                .contains_key(&key)
        );
        drop(maintenance);
        assert!(store.lock("example", "production").is_ok());
    }

    #[test]
    fn a_service_observation_waits_for_another_one_but_never_for_an_operation() {
        let (_directory, store) = store();
        let key = (
            store.root.clone(),
            Store::instance_key("example", "production").unwrap(),
        );
        // One round starts the observations of all services at the same moment.
        // The one that loses the lease must get it after the other one.
        for _ in 0..5 {
            let held = service_lease(&store, "example", "production")
                .unwrap()
                .unwrap();
            let waiting_store = store.clone();
            let waiting = std::thread::spawn(move || {
                service_lease(&waiting_store, "example", "production")
                    .unwrap()
                    .is_some()
            });
            std::thread::sleep(Duration::from_millis(20));
            drop(held);
            assert!(waiting.join().unwrap());
        }
        // An operation goes first: the observation does not wait for it, if it
        // runs already or if it waits for the lease.
        let started = Instant::now();
        let operation = store.lock("example", "production").unwrap();
        assert!(
            service_lease(&store, "example", "production")
                .unwrap()
                .is_none()
        );
        drop(operation);
        let held = maintenance_lease(&store, "example", "production")
            .unwrap()
            .unwrap();
        let change = |waiting: bool| {
            let mut owners = maintenance_owners().0.lock().unwrap();
            if waiting {
                owners.waiting.insert(key.clone(), 1);
            } else {
                owners.waiting.remove(&key);
            }
        };
        change(true);
        assert!(
            service_lease(&store, "example", "production")
                .unwrap()
                .is_none()
        );
        change(false);
        assert!(started.elapsed() < SERVICE_LEASE_WAIT);
        drop(held);
    }

    #[test]
    fn background_skip_cannot_hide_an_unsafe_lock_file() {
        let (_directory, store) = store();
        let path = store.root.join("locks/example--production");
        std::os::unix::fs::symlink("/dev/null", &path).unwrap();
        assert!(store.try_lock("example", "production").is_err());
        assert!(maintenance_lease(&store, "example", "production").is_err());
        assert!(
            admission_lease(
                &store,
                "example",
                "production",
                Instant::now() + Duration::from_secs(1)
            )
            .is_err()
        );
        std::fs::remove_file(path).unwrap();
        assert!(
            maintenance_lease(&store, "example", "production")
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn shared_route_updates_serialize_and_give_waiting_effects_priority() {
        let (_directory, store) = store();
        let first = store.lock("platform", "proxy").unwrap();
        let worker_store = store.clone();
        let deadline = Instant::now() + Duration::from_secs(1);
        let waiting = std::thread::spawn(move || {
            resource_lease(&worker_store, "platform", "proxy", deadline)
        });
        let key = (
            store.root.clone(),
            Store::instance_key("platform", "proxy").unwrap(),
        );
        while !maintenance_owners()
            .0
            .lock()
            .unwrap()
            .waiting
            .contains_key(&key)
        {
            assert!(Instant::now() < deadline);
            std::thread::yield_now();
        }
        assert!(
            maintenance_lease(&store, "platform", "proxy")
                .unwrap()
                .is_none()
        );
        drop(first);
        let second = waiting.join().unwrap().unwrap();
        assert!(store.try_lock("platform", "proxy").unwrap().is_none());
        drop(second);
        assert!(store.try_lock("platform", "proxy").unwrap().is_some());
    }
}
