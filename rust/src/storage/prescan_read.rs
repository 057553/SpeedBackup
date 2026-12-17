//! Read ahead on idle root workers. Only the root owner applies metadata,
//! in readdir / depth-first order, including the first name of each hardlink.
use super::external_tree;
use std::{
    collections::VecDeque,
    fs::{self, File, Metadata, ReadDir},
    io,
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::Path,
    sync::{
        atomic::{AtomicUsize, Ordering},
        mpsc, Arc, Mutex,
    },
};

type Job = Box<dyn FnOnce() + Send>;
struct Budget {
    helpers: AtomicUsize,
    pending: AtomicUsize,
    pub batches: AtomicUsize,
    pub directories: AtomicUsize,
}
pub(super) struct Helpers {
    rx: Mutex<mpsc::Receiver<Job>>,
    spare: AtomicUsize,
    extra: Mutex<Vec<std::thread::JoinHandle<()>>>,
    budget: Arc<Budget>,
}
#[derive(Clone)]
pub(super) struct Queue {
    tx: mpsc::Sender<Job>,
    helpers: Arc<Helpers>,
    budget: Arc<Budget>,
}
pub(super) fn pool(spare: usize) -> (Queue, Arc<Helpers>) {
    let (tx, rx) = mpsc::channel();
    let budget = Arc::new(Budget {
        helpers: 0.into(),
        pending: 0.into(),
        batches: 0.into(),
        directories: 0.into(),
    });
    let helpers = Arc::new(Helpers {
        rx: Mutex::new(rx),
        budget: budget.clone(),
        spare: spare.into(),
        extra: Mutex::new(Vec::new()),
    });
    (
        Queue {
            tx,
            budget,
            helpers: helpers.clone(),
        },
        helpers,
    )
}
impl Helpers {
    #[cfg(test)]
    pub(super) fn serve_ready(&self, ready: &std::sync::Barrier) {
        self.budget.helpers.fetch_add(1, Ordering::Release);
        ready.wait();
        self.receive();
    }
    pub(super) fn serve(&self) {
        self.budget.helpers.fetch_add(1, Ordering::Release);
        self.receive();
    }
    // A small, single-directory app should not pay for an entire pool.
    // Spawn at most one additional reader per concurrent read-ahead request.
    fn grow(self: &Arc<Self>) {
        if self.spare.load(Ordering::Relaxed) == 0
            || self.budget.pending.load(Ordering::Relaxed)
                < self.budget.helpers.load(Ordering::Acquire)
        {
            return;
        }
        if self
            .spare
            .try_update(Ordering::AcqRel, Ordering::Relaxed, |n| n.checked_sub(1))
            .is_err()
        {
            return;
        }
        let rx = self.clone();
        // Advertise the reader only after a successful spawn. Failure leaves
        // the caller free to read inline without waiting on a nonexistent worker.
        if let Ok(worker) = std::thread::Builder::new()
            .name("prescan-read".into())
            .spawn(move || rx.receive())
        {
            self.extra
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(worker);
            self.budget.helpers.fetch_add(1, Ordering::Release);
        }
    }
    pub(super) fn join(&self) -> Result<usize, ()> {
        let handles = std::mem::take(
            &mut *self
                .extra
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        let n = handles.len();
        let mut ok = true;
        for worker in handles {
            ok &= worker.join().is_ok();
        }
        if ok {
            Ok(n)
        } else {
            Err(())
        }
    }
    fn receive(&self) {
        loop {
            let job = self
                .rx
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .recv();
            match job {
                Ok(f) => f(),
                Err(_) => break,
            }
        }
    }
    pub(super) fn counts(&self) -> (usize, usize) {
        (
            self.budget.batches.load(Ordering::Relaxed),
            self.budget.directories.load(Ordering::Relaxed),
        )
    }
}
struct Permit(Arc<Budget>);
impl Drop for Permit {
    fn drop(&mut self) {
        self.0.pending.fetch_sub(1, Ordering::Release);
    }
}
struct Ticket<T>(mpsc::Receiver<T>, Permit);
impl<T> Ticket<T> {
    fn take(self) -> io::Result<T> {
        let Ticket(reply, _permit) = self;
        reply
            .recv()
            .map_err(|_| io::Error::other("prescan worker stopped"))
    }
}
impl Queue {
    fn reserve(&self) -> Option<Permit> {
        // Count unread replies too. A deep stack cannot accumulate an unbounded
        // number of sibling directory handles or metadata buffers.
        self.helpers.grow();
        let limit = 2 * self.budget.helpers.load(Ordering::Acquire);
        if limit == 0 {
            return None;
        }
        self.budget
            .pending
            .try_update(Ordering::AcqRel, Ordering::Relaxed, |n| {
                (n < limit).then_some(n + 1)
            })
            .ok()?;
        Some(Permit(self.budget.clone()))
    }
    fn submit<T: Send + 'static>(
        &self,
        permit: Permit,
        job: impl FnOnce() -> T + Send + 'static,
    ) -> Ticket<T> {
        let (send, recv) = mpsc::sync_channel(1);
        let f: Job = Box::new(move || {
            let _ = send.send(job());
        });
        if let Err(mpsc::SendError(f)) = self.tx.send(f) {
            f()
        }
        Ticket(recv, permit)
    }
}

const BATCH: usize = 128;
type Entries = Vec<io::Result<fs::DirEntry>>;
type Rows = Vec<Result<(std::ffi::OsString, Metadata), (io::Error, Option<std::ffi::OsString>)>>;
fn read_entries(iter: &mut ReadDir) -> Entries {
    iter.take(BATCH).collect()
}
fn stat(entries: impl IntoIterator<Item = io::Result<fs::DirEntry>>) -> Rows {
    entries
        .into_iter()
        .map(|item| {
            let entry = item.map_err(|e| (e, None))?;
            // No-follow DirEntry metadata, relative to the pinned directory.
            let name = entry.file_name();
            match entry.metadata() {
                Ok(meta) => Ok((name, meta)),
                Err(e) => {
                    let nonfile = entry.file_type().is_ok_and(|t| !t.is_file());
                    Err((e, nonfile.then_some(name)))
                }
            }
        })
        .collect()
}
struct Cursor {
    dir: Arc<File>,
    iter: ReadDir,
    first: Rows,
}
impl Cursor {
    fn open(file: File, expected: &Metadata) -> io::Result<Self> {
        let actual = file.metadata()?;
        if actual.ino() != expected.ino() || actual.dev() != expected.dev() {
            return Err(io::Error::other("directory replaced during prescan"));
        }
        let mut iter = fs::read_dir(format!("/proc/self/fd/{}", file.as_raw_fd()))?;
        let first = stat(iter.by_ref().take(BATCH));
        Ok(Self {
            dir: Arc::new(file),
            iter,
            first,
        })
    }
    fn child(dir: &File, name: &std::ffi::OsStr, expected: &Metadata) -> io::Result<Self> {
        use std::os::unix::ffi::OsStrExt;
        let c = std::ffi::CString::new(name.as_bytes())?;
        Self::open(external_tree::open_scan_directory(dir, &c)?, expected)
    }
}
pub(super) struct Child(Ticket<io::Result<Cursor>>);
pub(super) struct Directory {
    file: Arc<File>,
    iter: ReadDir,
    ready: Option<Rows>,
    ahead: VecDeque<Ticket<Rows>>,
    done: bool,
}
impl Directory {
    pub(super) fn root(path: &Path, expected: &Metadata) -> io::Result<Self> {
        let file = File::options()
            .read(true)
            .custom_flags(
                speedbackup_native_rs::O_DIRECTORY_NATIVE
                    | speedbackup_native_rs::O_NOFOLLOW_NATIVE,
            )
            .open(path)?;
        Ok(Self::new(Cursor::open(file, expected)?))
    }
    fn new(cursor: Cursor) -> Self {
        Self {
            file: cursor.dir,
            iter: cursor.iter,
            done: cursor.first.len() < BATCH,
            ready: Some(cursor.first),
            ahead: VecDeque::new(),
        }
    }
    pub(super) fn child(
        &self,
        name: &std::ffi::OsStr,
        meta: &Metadata,
        queued: Option<Child>,
    ) -> io::Result<Self> {
        Ok(Self::new(match queued {
            Some(job) => job.0.take()??,
            None => Cursor::child(&self.file, name, meta)?,
        }))
    }
    // Keep some capacity available to the flat-file batches of the active child.
    pub(super) fn prefetch(
        &self,
        rows: &Rows,
        start: &mut usize,
        jobs: &mut VecDeque<(usize, Child)>,
        q: &Queue,
    ) {
        while *start < rows.len()
            && (jobs.len() < q.budget.helpers.load(Ordering::Relaxed)
                || q.helpers.spare.load(Ordering::Relaxed) > 0)
        {
            let i = *start;
            if let Ok((name, meta)) = &rows[i] {
                if meta.is_dir() {
                    let Some(permit) = q.reserve() else { break };
                    let dir = self.file.clone();
                    let name = name.clone();
                    let meta = meta.clone();
                    q.budget.directories.fetch_add(1, Ordering::Relaxed);
                    jobs.push_back((
                        i,
                        Child(q.submit(permit, move || Cursor::child(&dir, &name, &meta))),
                    ));
                }
            }
            *start += 1;
        }
    }
    pub(super) fn next(&mut self, q: &Queue) -> io::Result<Option<Rows>> {
        if self.ready.is_none() && self.ahead.is_empty() && !self.done {
            let rows = stat(self.iter.by_ref().take(BATCH));
            self.done = rows.len() < BATCH;
            self.ready = Some(rows);
        }
        // Sibling I/O takes priority over reading the next page of directory names.
        if self
            .ready
            .as_ref()
            .is_some_and(|r| r.iter().any(|e| e.as_ref().is_ok_and(|(_, m)| m.is_dir())))
        {
            return Ok(self.ready.take());
        }
        while !self.done {
            let Some(permit) = q.reserve() else { break };
            let entries = read_entries(&mut self.iter);
            self.done = entries.len() < BATCH;
            if entries.is_empty() {
                break;
            }
            q.budget.batches.fetch_add(1, Ordering::Relaxed);
            self.ahead
                .push_back(q.submit(permit, move || stat(entries)));
        }
        if let Some(rows) = self.ready.take() {
            return Ok(Some(rows));
        }
        self.ahead.pop_front().map(Ticket::take).transpose()
    }
}
