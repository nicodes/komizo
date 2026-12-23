//! What the maintenance loop remembers of records that never change again.
//!
//! Core keeps each operation and each unit intent as evidence, so these
//! folders only grow. An operation that ended without a need for
//! reconciliation, and a committed intent, never change again. The loop reads
//! such a record one time and remembers its name and its file. It reads every
//! other record in each round.
//!
//! Only the maintenance loop uses this memory. Admission, deployments,
//! `recover`, the return of an old release and the start of the controller
//! read every file.
use super::{
    model::ReleaseDocument,
    store::{self, Installed, Operation, Store},
};
use anyhow::{Result, anyhow, ensure};
use std::{
    collections::BTreeMap,
    fs,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, OnceLock},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

/// Two renames within one step of the kernel's clock can leave the same time.
/// So a time counts as proof only when it is at least this old.
const SETTLED: Duration = Duration::from_secs(2);
/// Compare every remembered file with the disk again after this long, also if
/// the folder did not change.
const COMPARE: Duration = Duration::from_secs(60);

/// The identity of a file or folder. A rename into a folder changes the time
/// of the folder, and an atomic replacement changes the inode of the file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Stamp {
    device: u64,
    inode: u64,
    size: u64,
    modified: (i64, i64),
    changed: (i64, i64),
}
impl Stamp {
    fn read(path: &Path) -> Result<Self> {
        let metadata = fs::symlink_metadata(path)?;
        Ok(Self {
            device: metadata.dev(),
            inode: metadata.ino(),
            size: metadata.size(),
            modified: (metadata.mtime(), metadata.mtime_nsec()),
            changed: (metadata.ctime(), metadata.ctime_nsec()),
        })
    }
    /// Old enough that a later change must show another time.
    fn settled(&self, now: SystemTime) -> bool {
        let (seconds, nanoseconds) = self.modified.max(self.changed);
        let (Ok(seconds), Ok(nanoseconds)) = (u64::try_from(seconds), u32::try_from(nanoseconds))
        else {
            return false;
        };
        // A time in the future is no proof either.
        now.duration_since(UNIX_EPOCH + Duration::new(seconds, nanoseconds))
            .is_ok_and(|age| age >= SETTLED)
    }
}

/// One folder of records. `T` is what stays true for a record that can still
/// change, so that the loop can leave out those of another scope.
struct Folder<T> {
    listed: Option<(Stamp, Instant)>,
    closed: BTreeMap<String, Stamp>,
    open: BTreeMap<String, Option<T>>,
}
impl<T> Default for Folder<T> {
    fn default() -> Self {
        Self {
            listed: None,
            closed: BTreeMap::new(),
            open: BTreeMap::new(),
        }
    }
}
impl<T> Folder<T> {
    /// Bring the names up to date. Afterwards `open` holds each record that
    /// the caller must read.
    fn update(
        &mut self,
        directory: &Path,
        clock: (SystemTime, Instant),
        list: impl FnOnce() -> Result<Vec<String>>,
    ) -> Result<()> {
        let stamp = Stamp::read(directory)?;
        if self.listed.is_some_and(|(seen, at)| {
            seen == stamp && clock.1.saturating_duration_since(at) < COMPARE
        }) {
            return Ok(());
        }
        self.listed = None;
        let closed = std::mem::take(&mut self.closed);
        self.open.clear();
        for name in list()? {
            match closed.get(&name) {
                Some(seen) if Stamp::read(&directory.join(&name))? == *seen => {
                    self.closed.insert(name, *seen);
                }
                _ => {
                    self.open.insert(name, None);
                }
            }
        }
        if stamp.settled(clock.0) {
            self.listed = Some((stamp, clock.1));
        }
        Ok(())
    }
    /// The record never changes again. `stamp` was read before its content.
    fn close(&mut self, name: &str, stamp: Stamp, now: SystemTime) {
        if stamp.settled(now) {
            self.open.remove(name);
            self.closed.insert(name.to_owned(), stamp);
        }
    }
    /// Read the open records that `wanted` does not leave out. `read` returns
    /// the record, whether it is closed, and what stays true for it.
    /// After an error nothing is remembered.
    fn read<R>(
        &mut self,
        directory: &Path,
        clock: (SystemTime, Instant),
        list: impl FnOnce() -> Result<Vec<String>>,
        wanted: impl Fn(&T) -> bool,
        mut read: impl FnMut(&Path) -> Result<(R, bool, T)>,
    ) -> Result<Vec<R>> {
        let result = (|| {
            self.update(directory, clock, list)?;
            let names = self
                .open
                .iter()
                .filter(|(_, known)| known.as_ref().is_none_or(&wanted))
                .map(|(name, _)| name.clone())
                .collect::<Vec<_>>();
            let mut records = Vec::new();
            for name in names {
                let path = directory.join(&name);
                let stamp = Stamp::read(&path)?;
                let (record, closed, known) = read(&path)?;
                if closed {
                    self.close(&name, stamp, clock.0);
                } else {
                    if wanted(&known) {
                        records.push(record);
                    }
                    self.open.insert(name, Some(known));
                }
            }
            Ok(records)
        })();
        if result.is_err() {
            *self = Self::default();
        }
        result
    }
}

/// Parsed files that a rename replaces, each with the identity of its file.
struct Documents<T>(BTreeMap<PathBuf, (Stamp, Instant, Arc<T>)>);
impl<T> Default for Documents<T> {
    fn default() -> Self {
        Self(BTreeMap::new())
    }
}
impl<T> Documents<T> {
    /// What the file says, read again if the file changed and at least each
    /// `COMPARE`. An error is never remembered.
    fn get(
        &mut self,
        path: &Path,
        clock: (SystemTime, Instant),
        read: impl FnOnce() -> Result<T>,
    ) -> Result<Arc<T>> {
        // This also drops the files that nobody asks for any more.
        self.0
            .retain(|_, (_, at, _)| clock.1.saturating_duration_since(*at) < COMPARE);
        let stamp = Stamp::read(path)?;
        if let Some((seen, _, value)) = self.0.get(path)
            && *seen == stamp
        {
            return Ok(value.clone());
        }
        self.0.remove(path);
        let value = Arc::new(read()?);
        if stamp.settled(clock.0) {
            self.0
                .insert(path.to_owned(), (stamp, clock.1, value.clone()));
        }
        Ok(value)
    }
}

#[derive(Default)]
struct Memory {
    installed: Mutex<Documents<Installed>>,
    releases: Mutex<Documents<ReleaseDocument>>,
    /// The application and the instance of an operation never change.
    operations: Mutex<Folder<(String, String)>>,
    intents: Mutex<Folder<()>>,
}

fn memory(store: &Store) -> Arc<Memory> {
    static MEMORY: OnceLock<Mutex<BTreeMap<PathBuf, Arc<Memory>>>> = OnceLock::new();
    MEMORY
        .get_or_init(Mutex::default)
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .entry(store.root.clone())
        .or_default()
        .clone()
}

fn clock() -> (SystemTime, Instant) {
    (SystemTime::now(), Instant::now())
}

/// The same answer as `Store::unresolved`, for the maintenance loop.
pub fn unresolved(store: &Store, application: &str, instance: &str) -> Result<Vec<Operation>> {
    unresolved_at(store, application, instance, clock())
}
fn unresolved_at(
    store: &Store,
    application: &str,
    instance: &str,
    clock: (SystemTime, Instant),
) -> Result<Vec<Operation>> {
    Store::instance_key(application, instance)?;
    let memory = memory(store);
    let open = memory
        .operations
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .read(
            &store.root.join("operations"),
            clock,
            || {
                Ok(store
                    .operation_ids()?
                    .into_iter()
                    .map(|id| format!("{id}.json"))
                    .collect())
            },
            |(a, i)| a == application && i == instance,
            |path| {
                let operation = store.operation(&store::operation_name(path)?)?;
                let scope = (operation.application.clone(), operation.instance.clone());
                let closed = operation.terminal() && !operation.reconciliation_required;
                Ok((operation, closed, scope))
            },
        )?;
    // A reconciliation is another file in another folder. Read it each time.
    let mut result = Vec::new();
    for operation in open {
        if !store.resolved_in_scope(&operation)? {
            result.push(operation);
        }
    }
    Ok(result)
}

/// The same answer as `proxy::instances`, for the maintenance loop.
pub(super) fn instances(store: &Store) -> Result<Vec<Arc<Installed>>> {
    let memory = memory(store);
    let mut seen = memory.installed.lock().unwrap_or_else(|e| e.into_inner());
    let clock = clock();
    super::proxy::instance_files(store)?
        .into_iter()
        .map(|path| seen.get(&path, clock, || super::proxy::instance(store, &path)))
        .collect()
}

/// The same answer as `Store::release`, for the maintenance loop.
pub(super) fn release(store: &Store, digest: &str) -> Result<Arc<ReleaseDocument>> {
    let path = store.release_path(digest)?;
    let memory = memory(store);
    let mut seen = memory.releases.lock().unwrap_or_else(|e| e.into_inner());
    let document = seen.get(&path, clock(), || store.release(digest))?;
    ensure!(
        document.digest == digest,
        anyhow!("remembered release identity mismatch")
    );
    Ok(document)
}

/// The unit intents that are not committed, for the maintenance loop.
pub(super) fn open_intents<R>(
    store: &Store,
    list: impl FnOnce() -> Result<Vec<String>>,
    mut read: impl FnMut(&Path) -> Result<(R, bool)>,
) -> Result<Vec<R>> {
    let memory = memory(store);
    let mut folder = memory.intents.lock().unwrap_or_else(|e| e.into_inner());
    folder.read(
        &store.root.join("unit-intents"),
        clock(),
        list,
        |()| true,
        |path| read(path).map(|(record, closed)| (record, closed, ())),
    )
}

/// Core is about to write this operation. Nothing about it stays remembered.
pub(super) fn forget_operation(store: &Store, id: &str) {
    let memory = memory(store);
    let mut folder = memory.operations.lock().unwrap_or_else(|e| e.into_inner());
    folder.listed = None;
    folder.closed.remove(&format!("{id}.json"));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    fn operation(id: &str, phase: &str) -> Operation {
        serde_json::from_value(serde_json::json!({"kind":"komizo.operation","version":1,
            "operation_id":id.repeat(32),"application":"alpha","instance":"production",
            "release_digest":format!("sha256:{}", "1".repeat(64)),"phase":phase,
            "ok":phase == "ready","reconciliation_required":phase == "needs_reconciliation"}))
        .unwrap()
    }
    fn fixture() -> (tempfile::TempDir, Store) {
        use std::os::unix::fs::PermissionsExt;
        let directory = tempfile::tempdir().unwrap();
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let store = Store::new(directory.path().canonicalize().unwrap()).unwrap();
        (directory, store)
    }
    /// The clock after `seconds`, so that a test need not wait.
    fn later(seconds: u64) -> (SystemTime, Instant) {
        let (wall, tick) = clock();
        (
            wall + Duration::from_secs(seconds),
            tick + Duration::from_secs(seconds),
        )
    }
    /// A test with a later clock says that time passed, so it must also pass
    /// for the kernel: its times are only as fine as its tick.
    fn pass() {
        std::thread::sleep(Duration::from_millis(50));
    }
    fn open(store: &Store, seconds: u64) -> Vec<String> {
        let found = unresolved_at(store, "alpha", "production", later(seconds)).unwrap();
        let expected = store.unresolved("alpha", "production").unwrap();
        let names = |list: &[Operation]| {
            list.iter()
                .map(|o| o.operation_id[..1].to_owned())
                .collect::<Vec<_>>()
        };
        assert_eq!(names(&found), names(&expected), "the full read disagrees");
        names(&found)
    }
    fn closed(store: &Store) -> Vec<String> {
        let memory = memory(store);
        let folder = memory.operations.lock().unwrap();
        folder.closed.keys().map(|k| k[..1].to_owned()).collect()
    }

    #[test]
    fn only_an_operation_that_cannot_change_again_is_remembered() {
        let (_directory, store) = fixture();
        for (id, phase) in [
            ("a", "ready"),
            ("b", "failed"),
            ("c", "needs_reconciliation"),
            ("d", "jobs"),
        ] {
            store.create_operation(&operation(id, phase)).unwrap();
        }
        assert_eq!(open(&store, 10), ["c", "d"]);
        assert_eq!(closed(&store), ["a", "b"]);
        // The resolution is a file in another folder. It counts at once.
        fs::create_dir_all(store.root.join("reconciliations")).unwrap();
        store::atomic(
            &store
                .root
                .join("reconciliations")
                .join(format!("{}.json", "c".repeat(32))),
            &serde_json::to_vec(&serde_json::json!({"resolved_by":"a".repeat(32)})).unwrap(),
            0o600,
        )
        .unwrap();
        assert_eq!(open(&store, 11), ["d"]);
        assert_eq!(closed(&store), ["a", "b"]);
        // Another instance sees nothing of this one.
        assert!(
            unresolved_at(&store, "alpha", "pr-1", later(11))
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn a_change_directly_after_the_read_is_seen_in_the_next_round() {
        let (_directory, store) = fixture();
        store.create_operation(&operation("a", "ready")).unwrap();
        // The folder and the file are younger than two seconds, so another
        // write can still have the same time. Nothing counts as proof yet.
        assert!(open(&store, 0).is_empty());
        assert!(closed(&store).is_empty());
        store.create_operation(&operation("b", "jobs")).unwrap();
        assert_eq!(open(&store, 0), ["b"]);
        store.save_operation(&operation("b", "ready")).unwrap();
        store.create_operation(&operation("c", "jobs")).unwrap();
        assert_eq!(open(&store, 0), ["c"]);
        assert_eq!(open(&store, 10), ["c"]);
        assert_eq!(closed(&store), ["a", "b"]);
    }

    #[test]
    fn a_remembered_operation_that_changes_after_all_is_read_again() {
        let (_directory, store) = fixture();
        for id in ["a", "b"] {
            store.create_operation(&operation(id, "ready")).unwrap();
        }
        assert!(open(&store, 10).is_empty());
        assert_eq!(closed(&store), ["a", "b"]);
        pass();
        // Core itself writes it.
        store
            .save_operation(&operation("a", "needs_reconciliation"))
            .unwrap();
        assert_eq!(open(&store, 11), ["a"]);
        pass();
        // Another writer replaces the file, and Core does not know it.
        let path = store
            .root
            .join("operations")
            .join(format!("{}.json", "b".repeat(32)));
        let body = serde_json::to_vec(&operation("b", "needs_reconciliation")).unwrap();
        store::atomic(&path, &body, 0o600).unwrap();
        assert_eq!(open(&store, 12), ["a", "b"]);
        assert!(closed(&store).is_empty());
    }

    #[test]
    fn a_change_that_the_folder_does_not_show_is_seen_after_a_minute() {
        let (_directory, store) = fixture();
        store.create_operation(&operation("a", "ready")).unwrap();
        assert!(open(&store, 10).is_empty());
        pass();
        let path = store
            .root
            .join("operations")
            .join(format!("{}.json", "a".repeat(32)));
        fs::write(
            path,
            serde_json::to_vec(&operation("a", "needs_reconciliation")).unwrap(),
        )
        .unwrap();
        assert_eq!(open(&store, 10 + COMPARE.as_secs() + 1), ["a"]);
    }

    #[test]
    fn an_unreadable_record_is_an_error_and_nothing_is_kept() {
        let (_directory, store) = fixture();
        store.create_operation(&operation("a", "ready")).unwrap();
        assert!(open(&store, 10).is_empty());
        pass();
        let operations = store.root.join("operations");
        let bad = operations.join(format!("{}.json", "b".repeat(32)));
        store::atomic(&bad, b"{", 0o600).unwrap();
        for _ in 0..2 {
            assert!(unresolved_at(&store, "alpha", "production", later(20)).is_err());
            assert!(closed(&store).is_empty());
        }
        fs::remove_file(&bad).unwrap();
        fs::write(operations.join("notes.txt"), b"x").unwrap();
        assert!(unresolved_at(&store, "alpha", "production", later(20)).is_err());
        fs::remove_file(operations.join("notes.txt")).unwrap();
        fs::rename(&operations, store.root.join("moved")).unwrap();
        assert!(unresolved_at(&store, "alpha", "production", later(20)).is_err());
        fs::rename(store.root.join("moved"), &operations).unwrap();
        assert!(open(&store, 20).is_empty());
        assert_eq!(closed(&store), ["a"]);
    }

    #[test]
    fn a_document_is_read_again_after_each_change_and_each_minute() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("a.json");
        let replace = |body: &str| {
            let next = directory.path().join("next");
            fs::write(&next, body).unwrap();
            fs::rename(&next, &path).unwrap();
        };
        let reads = RefCell::new(0);
        let mut documents = Documents::<String>::default();
        let mut get = |seconds| {
            documents
                .get(&path, later(seconds), || {
                    *reads.borrow_mut() += 1;
                    let body = fs::read_to_string(&path)?;
                    ensure!(body != "bad", "unreadable");
                    Ok(body)
                })
                .map(|value| (*value).clone())
        };
        assert!(get(10).is_err());
        replace("one");
        // Younger than two seconds: read each time.
        assert_eq!(
            (get(0).unwrap(), get(0).unwrap()),
            ("one".into(), "one".into())
        );
        assert_eq!(*reads.borrow(), 2);
        assert_eq!(
            (get(10).unwrap(), get(11).unwrap()),
            ("one".into(), "one".into())
        );
        assert_eq!(*reads.borrow(), 3);
        // The same size, so only the identity of the file shows the change.
        replace("two");
        assert_eq!(get(12).unwrap(), "two");
        assert_eq!(*reads.borrow(), 4);
        assert_eq!(get(12 + COMPARE.as_secs()).unwrap(), "two");
        assert_eq!(*reads.borrow(), 5);
        replace("bad");
        assert!(get(80).is_err());
        assert!(get(80).is_err());
        fs::remove_file(&path).unwrap();
        assert!(get(80).is_err());
        assert_eq!(*reads.borrow(), 7);
    }

    #[test]
    fn finished_records_are_read_one_time() {
        let directory = tempfile::tempdir().unwrap();
        for name in ["a", "b", "c"] {
            fs::write(directory.path().join(name), name).unwrap();
        }
        let reads = RefCell::new(Vec::new());
        let mut folder = Folder::<()>::default();
        let mut round = |seconds| {
            folder
                .read(
                    directory.path(),
                    later(seconds),
                    || Ok(vec!["a".into(), "b".into(), "c".into()]),
                    |()| true,
                    |path| {
                        let name = path.file_name().unwrap().to_str().unwrap().to_owned();
                        reads.borrow_mut().push(name.clone());
                        Ok((name.clone(), name != "c", ()))
                    },
                )
                .unwrap()
        };
        assert_eq!(round(10), ["c"]);
        assert_eq!(round(11), ["c"]);
        assert_eq!(round(10 + COMPARE.as_secs()), ["c"]);
        assert_eq!(*reads.borrow(), ["a", "b", "c", "c", "c"]);
    }
}
