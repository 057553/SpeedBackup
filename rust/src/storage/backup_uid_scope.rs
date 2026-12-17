//! Backup scopes belong to the daemon, not an archive worker or the APK.
//! A UID hold has its own crash guardian; the on-disk record is committed
//! before writing the kernel control and names the exact cgroup inode.
use super::*;
use std::collections::{HashMap, HashSet};
use std::os::fd::OwnedFd;
use std::os::unix::fs::FileExt;
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};

#[path = "backup_v1_window.rs"]
mod v1_window;

#[derive(Clone, Debug, PartialEq, Eq)]
struct Lease {
    user: i32,
    uid: i32,
    token: i32,
    pkg: String,
    daemon: i32,
    daemon_start: u64,
    owner: i32,
    owner_start: u64,
    dev: u64,
    ino: u64,
    boot: String,
    layout: &'static str,
}

fn app_uid(user: i32, uid: i32) -> bool {
    user >= 0 && uid / 100000 == user && (10000..=19999).contains(&(uid % 100000))
}
fn uid_path(layout: &str, uid: i32) -> PathBuf {
    let base = Path::new("/sys/fs/cgroup");
    let parent = if layout == "root" {
        base.to_owned()
    } else {
        base.join(layout)
    };
    parent.join(format!("uid_{uid}"))
}
fn valid_package(pkg: &str) -> bool {
    is_valid_pkg_name(pkg) && pkg.split('.').all(|component| !component.is_empty())
}
fn valid_nonce(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 64
        && n.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_-".contains(&c))
}
fn boot_id() -> io::Result<String> {
    let text = fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
    let id = text.trim();
    if id.len() != 36 || !id.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-') {
        return Err(invalid());
    }
    Ok(id.to_owned())
}
impl Lease {
    fn path(&self) -> PathBuf {
        uid_path(self.layout, self.uid)
    }
    fn journal(&self, root: &Path) -> PathBuf {
        root.join(format!(".cgroup_leases/uid-{}.hold", self.uid))
    }
    fn intent(&self, root: &Path) -> PathBuf {
        root.join(format!(
            ".cgroup_leases/uid-{}-{}-{}.intent",
            self.uid, self.daemon, self.token
        ))
    }
    fn encode(&self) -> String {
        format!(
            "2 {} {} {} {} {} {} {} {} {} {} {} {}\n",
            self.user,
            self.uid,
            self.token,
            self.pkg,
            self.daemon,
            self.daemon_start,
            self.owner,
            self.owner_start,
            self.dev,
            self.ino,
            self.boot,
            self.layout
        )
    }
    fn decode(text: &str) -> io::Result<Self> {
        let a: Vec<_> = text.split_whitespace().collect();
        let (layout, fields) = match a.as_slice() {
            ["1", fields @ ..] => ("apps", fields),
            ["2", fields @ .., "apps"] => ("apps", fields),
            ["2", fields @ .., "root"] => ("root", fields),
            ["2", fields @ .., "app"] => ("app", fields),
            _ => return Err(invalid()),
        };
        let [user, uid, token, pkg, daemon, ds, owner, os, dev, ino, boot] = fields else {
            return Err(invalid());
        };
        let i = |s: &str| s.parse::<i32>().map_err(|_| invalid());
        let n = |s: &str| s.parse::<u64>().map_err(|_| invalid());
        let out = Self {
            layout,
            user: i(user)?,
            uid: i(uid)?,
            token: i(token)?,
            pkg: pkg.to_string(),
            daemon: i(daemon)?,
            daemon_start: n(ds)?,
            owner: i(owner)?,
            owner_start: n(os)?,
            dev: n(dev)?,
            ino: n(ino)?,
            boot: boot.to_string(),
        };
        if !app_uid(out.user, out.uid)
            || !valid_package(&out.pkg)
            || out.token < 0
            || out.daemon < 2
            || out.owner < 2
            || out.daemon_start == 0
            || out.owner_start == 0
            || out.ino == 0
            || boot.len() != 36
            || !boot.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
        {
            return Err(invalid());
        }
        Ok(out)
    }
    fn current(&self, root: &Path) -> io::Result<Option<Self>> {
        match read_lease(&self.journal(root)) {
            Ok(v) => Ok(Some(v)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }
    fn persist(&self, root: &Path) -> io::Result<()> {
        let dst = self.intent(root);
        let dir = dst.parent().ok_or_else(invalid)?;
        let _lock = journal_lock(dir)?;
        if self.current(root)?.is_some() {
            return Err(invalid());
        }
        let tmp = dir.join(format!(
            ".uid-{}-{}-{}-{}.tmp",
            self.uid, self.daemon, self.daemon_start, self.token
        ));
        let tmp = tmp.with_extension(format!(
            "{}-{}.tmp",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(O_NOFOLLOW_NATIVE)
            .open(&tmp)?;
        let result = f
            .write_all(self.encode().as_bytes())
            .and_then(|_| f.sync_all())
            .and_then(|_| fs::rename(&tmp, &dst));
        if result.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        result?;
        if let Err(error) = sync_dir(dir) {
            // The caller still owns the journal lock. No mutation or guardian exists yet.
            if let Err(cleanup) = fs::remove_file(&dst) {
                eprintln!("INTENT_ROLLBACK_FAILED error={cleanup}");
            }
            return Err(error);
        }
        Ok(())
    }
    fn same_inode(&self, f: &File) -> io::Result<bool> {
        let m = f.metadata()?;
        Ok(m.dev() == self.dev && m.ino() == self.ino)
    }
}
fn read_lease(path: &Path) -> io::Result<Lease> {
    let mut f = fs::OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW_NATIVE)
        .open(path)?;
    let m = f.metadata()?;
    if !m.is_file() || m.uid() != 0 || m.nlink() != 1 || m.mode() & 0o077 != 0 || m.len() > 1024 {
        return Err(invalid());
    }
    let mut text = String::new();
    f.read_to_string(&mut text)?;
    let r = Lease::decode(&text)?;
    if path.file_name() != r.journal(Path::new("/")).file_name()
        && path.file_name() != r.intent(Path::new("/")).file_name()
    {
        return Err(invalid());
    }
    Ok(r)
}
fn retire_quiet_nonce(active: &mut Option<String>, phase: &str, nonce: &str) -> bool {
    if phase != "quiet-end" || active.as_deref() != Some(nonce) {
        return false;
    }
    *active = None;
    true
}

#[test]
fn quiet_cancel_only_retires_its_own_window() {
    let mut active = Some(String::from("a"));
    assert!(!retire_quiet_nonce(&mut active, "quiet-check", "a"));
    assert!(!retire_quiet_nonce(&mut active, "quiet-end", "b"));
    assert!(retire_quiet_nonce(&mut active, "quiet-end", "a"));
    assert!(active.is_none());
    assert!(!retire_quiet_nonce(&mut active, "quiet-end", "a"));
}

fn control(group: &Path) -> io::Result<File> {
    if group.canonicalize()? != group {
        return Err(invalid());
    }
    let path = group.join("cgroup.freeze");
    if !valid_thaw_control(path.to_str().ok_or_else(invalid)?, true) {
        return Err(invalid());
    }
    fs::OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(O_NOFOLLOW_NATIVE)
        .open(path)
}
fn bit(f: &File) -> io::Result<u8> {
    let mut b = [0u8; 16];
    let n = f.read_at(&mut b, 0)?;
    match &b[..n] {
        b"0" | b"0\n" => Ok(0),
        b"1" | b"1\n" => Ok(1),
        _ => Err(invalid()),
    }
}
fn set_bit(f: &File, value: u8) -> io::Result<()> {
    let text = if value == 1 { b"1\n" } else { b"0\n" };
    if f.write_at(text, 0)? != text.len() || bit(f)? != value {
        return Err(invalid());
    }
    Ok(())
}
fn release(root: &Path, lease: &Lease, pinned: Option<&File>) -> io::Result<()> {
    release_inner(root, lease, pinned, false)
}

fn release_inner(
    root: &Path,
    lease: &Lease,
    pinned: Option<&File>,
    normal_end: bool,
) -> io::Result<()> {
    let dir = root.join(".cgroup_leases");
    let _lock = journal_lock(&dir)?;
    if lease.current(root)?.as_ref() != Some(lease) {
        return Ok(());
    }
    if boot_id()? == lease.boot {
        match control(&lease.path()) {
            Ok(current) => {
                // If the original group was removed and recreated, only the
                // replacement survives and it must never receive a thaw.
                if lease.same_inode(&current)? {
                    let f = pinned.unwrap_or(&current);
                    if !lease.same_inode(f)? {
                        return Err(invalid());
                    }
                    if bit(f)? != 0 {
                        set_bit(f, 0)?;
                        if normal_end {
                            // Single-threaded daemon dispatch excludes leaf event
                            // handling here. Only a successful write to our exact
                            // parent disarms leaf watches; failed writes leave them armed.
                            disarm_released_descendants(&dir, lease)?;
                        }
                    }
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound && !lease.path().exists() => {}
            Err(e) => return Err(e),
        }
    }
    fs::remove_file(lease.journal(root))?;
    sync_dir(&dir)
}

fn owns_descendant(lease: &Lease, record: &Record) -> bool {
    let group = lease.path();
    record.uid == lease.uid
        && record.owner == lease.owner
        && record.owner_start == lease.owner_start
        && record.daemon == lease.daemon
        && record.daemon_start == lease.daemon_start
        && record.process.split(':').next() == Some(lease.pkg.as_str())
        && Path::new(&record.path)
            .parent()
            .is_some_and(|leaf| leaf != group && leaf.starts_with(&group))
}

fn has_only_departed_thread(threads: &str, pid: i32) -> bool {
    threads
        .split_whitespace()
        .all(|tid| tid.parse::<i32>() == Ok(pid))
}

fn departed_leaf_process(record: &Record) -> bool {
    matches!(proc_state_char_rs(record.pid), 'Z' | 'X' | 'x')
        && parse_status_uid_c(record.pid) == record.uid
        && same_process(record.pid, record.start)
}

fn only_departed_leaf_thread(record: &Record, leaf: &Path) -> io::Result<bool> {
    if !has_only_departed_thread(
        &fs::read_to_string(leaf.join("cgroup.threads"))?,
        record.pid,
    ) {
        return Ok(false);
    }
    for entry in fs::read_dir(format!("/proc/{}/task", record.pid))? {
        if entry?
            .file_name()
            .to_str()
            .and_then(|tid| tid.parse::<i32>().ok())
            != Some(record.pid)
        {
            return Ok(false);
        }
    }
    Ok(departed_leaf_process(record) && cg_v2_dir_for_pid(record.pid).as_deref() == Some(leaf))
}

// An initial package scan has no active UID scope yet. This is
// exclusively for abandoning an uncommitted attempt by its live writer.
// A zombie leader alone does not prove thread-group exit.
pub(super) fn departed_startup_target(record: &Record) -> bool {
    if active()
        || record.stopping
        || record.worker != std::process::id() as i32
        || !same_process(record.worker, record.worker_start)
    {
        return false;
    }
    let path = Path::new(&record.path);
    let Some(leaf) = path.parent() else {
        return false;
    };
    if !leaf.ends_with(format!("uid_{}/pid_{}", record.uid, record.pid))
        || !path.ends_with("cgroup.freeze")
    {
        return false;
    }
    if departed_leaf_process(record) && only_departed_leaf_thread(record, leaf).unwrap_or(false) {
        return true;
    }
    // Android may unlink the leaf before it reaps the zombie or
    // reap the leader before removing an already empty leaf. Verify
    // the two independent lifetimes, including the last thread.
    let absent = |p: &Path| matches!(fs::metadata(p), Err(e) if e.kind()==io::ErrorKind::NotFound);
    let proc = PathBuf::from(format!("/proc/{}", record.pid));
    if absent(&proc) {
        // The caller also requires the pinned inode to be thawed under
        // the journal lock. Never cover a replacement or a populated leaf.
        return (absent(leaf)
            || (fs::read_to_string(leaf.join("cgroup.threads"))
                .is_ok_and(|t| t.trim().is_empty())
                && fs::read_to_string(leaf.join("cgroup.events"))
                    .is_ok_and(|e| parse_events_value(&e, "populated") == '0')))
            && absent(&proc);
    }
    if !absent(leaf) || !departed_leaf_process(record) {
        return false;
    }
    let raw = unsafe { syscall(SYS_PIDFD_OPEN, record.pid as c_ulong, 0u64) };
    if raw < 0 {
        return false;
    }
    let fd = unsafe { File::from_raw_fd(raw as c_int) };
    pidfd_exited(&fd, 0).unwrap_or(false)
        && departed_pid(record.pid, Some(record.start))
        && departed_leaf_process(record)
        && absent(leaf)
}

pub(super) fn may_await_leaf_event(c: &Context, record: &Record) -> bool {
    !record.stopping && admits_backup_departure(c, record)
}

pub(super) fn admits_backup_departure(c: &Context, record: &Record) -> bool {
    record.owner == c.owner
        && record.owner_start == c.owner_start
        && record.daemon == c.daemon
        && record.daemon_start == c.daemon_start
        && SCOPES.with(|pool| {
            pool.try_borrow().is_ok_and(|pool| {
                pool.active.iter().any(|scope| {
                    scope.backup_only
                        && scope.exclusive
                        && scope.uid == record.uid
                        && record.process.split(':').next() == Some(scope.pkg.as_str())
                        && scope.attempts.is_empty()
                        && scope.write_attempt.is_none()
                        && scope.write_worker.is_none()
                })
            })
        })
}

// A zombie may outlive its kernel freezer acknowledgement. Only a backup
// scope's still-held parent can authorize retiring that exact empty leaf.
// Never signal the old PID or change a replacement cgroup.
pub(super) fn retire_exited_backup_leaf(c: &Context, record: &Record) -> io::Result<bool> {
    if record.stopping || !departed_leaf_process(record) {
        return Ok(false);
    }
    SCOPES.with(|pool| {
        let scopes = pool.try_borrow().map_err(|_| invalid())?;
        let Some(scope) = scopes.active.iter().find(|scope| {
            scope.backup_only
                && scope
                    .hold
                    .as_ref()
                    .is_some_and(|hold| owns_descendant(&hold.lease, record))
        }) else {
            return Ok(false);
        };
        let Some(hold) = scope.hold.as_ref() else {
            return Ok(false);
        };
        let lease = &hold.lease;
        let group = lease.path();
        let leaf = group.join(format!("pid_{}", record.pid));
        if leaf.join("cgroup.freeze") != Path::new(&record.path)
            || cg_v2_dir_for_pid(record.pid).as_ref() != Some(&leaf)
        {
            return Ok(false);
        }
        let dir = c.root.join(".cgroup_leases");
        let _lock = journal_lock(&dir)?;
        let journal = dir.join(record.key());
        if read_record(&journal)?.text() != record.text()
            || lease.current(&c.root)?.as_ref() != Some(lease)
            || !lease.same_inode(&control(&group)?)?
            || !lease.same_inode(&hold.ctrl)?
            || bit(&hold.ctrl)? != 1
            || parse_events_value(&fs::read_to_string(group.join("cgroup.events"))?, "frozen")
                != '1'
        {
            return Ok(false);
        }
        let leaf_control = control(&leaf)?;
        let identity = leaf_control.metadata()?;
        if identity.dev() != record.dev
            || identity.ino() != record.ino
            || !only_departed_leaf_thread(record, &leaf)?
        {
            return Ok(false);
        }

        // Invalidate open reads before touching the leaf. The parent stays
        // frozen throughout, so even an entrant cannot run here.
        note_breach(&c.root, scope.user, &scope.pkg)?;
        if bit(&leaf_control)? != 0 {
            set_bit(&leaf_control, 0)?;
        }
        fs::remove_file(journal)?;
        sync_dir(&dir)?;
        dirty();
        log_restart_boundary(format_args!(
            "CGFREEZER_EXITED_LEAF_RETIRED package={} uid={} pid={}",
            scope.pkg, record.uid, record.pid
        ));
        Ok(true)
    })
}

// Caller still holds the journal lock across kernel release and journal handoff.
fn disarm_released_descendants(dir: &Path, lease: &Lease) -> io::Result<()> {
    // Invalidate the in-memory watch list even if writing one record fails.
    dirty();
    for file in lease_paths(dir)? {
        let mut record = read_record(&file)?;
        if record.stopping || !owns_descendant(lease, &record) {
            continue;
        }
        // Keep the owning worker identity and the exact control inode. Recovery
        // still restores these endpoints if the normal THAW_BATCH never comes.
        record.stopping = true;
        persist_record(dir, &record)?;
    }
    Ok(())
}

// PM certifies the UID's package mapping. Verify the current process tree
// independently before acquiring it. Isolated/out-of-tree services must not
// silently be included in an exclusive UID guarantee.
fn scan_member_uid(pid: i32) -> i32 {
    let mut prefix = [0; 512];
    if let Ok(n) =
        File::open(format!("/proc/{pid}/status")).and_then(|mut file| file.read(&mut prefix))
    {
        let mut lines = prefix[..n].split_inclusive(|byte| *byte == b'\n');
        if let Some(value) = lines.find_map(|line| {
            line.strip_prefix(b"Uid:")
                .and_then(|line| line.strip_suffix(b"\n"))
        }) {
            if let Ok(value) = std::str::from_utf8(value) {
                return atoi_prefix_i32(value);
            }
        }
    }
    parse_status_uid_c(pid)
}

fn scan_package_members(
    pids: &[i32],
    pkg: &str,
    user: i32,
    uid: i32,
    group: &Path,
) -> Option<Vec<(i32, u64)>> {
    let mut members = Vec::new();
    for &pid in pids {
        let actual = scan_member_uid(pid);
        if actual == uid + 10000 {
            return None;
        }
        if actual < 0 || actual / 100000 != user {
            continue;
        }
        if actual != uid
            && !read_cmdline_c(pid, 512).is_some_and(|name| is_package_process_name(&name, pkg))
        {
            continue;
        }
        let start = read_proc_start_time(pid)?;
        // PM certified this UID as exclusive. Custom-named services belong to
        // the hold only when both kernel views agree on UID and membership.
        if actual != uid
            || !cg_v2_dir_for_pid(pid).is_some_and(|d| d.starts_with(group))
            || !same_process(pid, start)
        {
            return None;
        }
        members.push((pid, start));
    }
    Some(members)
}

fn package_contained(
    pkg: &str,
    user: i32,
    uid: i32,
    group: &Path,
    allow_empty: bool,
) -> io::Result<bool> {
    let mut pids = Vec::new();
    for entry in fs::read_dir("/proc")? {
        if let Some(pid) = entry?
            .file_name()
            .to_str()
            .and_then(|s| s.parse::<i32>().ok())
        {
            pids.push(pid);
        }
    }
    // Every verification boundary takes a new full snapshot. The independent
    // /proc reads can overlap; cgroup membership is checked after all joins.
    let scan = |part: &[i32]| scan_package_members(part, pkg, user, uid, group);
    let members = if pids.len() < 128 {
        scan(&pids)
    } else {
        std::thread::scope(|scope| {
            let mut parts = pids.chunks(pids.len().div_ceil(4));
            let first = parts.next()?;
            let mut workers = Vec::new();
            let mut members = Vec::new();
            for part in parts {
                match std::thread::Builder::new().spawn_scoped(scope, move || scan(part)) {
                    Ok(worker) => workers.push(worker),
                    Err(_) => members.extend(scan(part)?),
                }
            }
            members.extend(scan(first)?);
            for worker in workers {
                members.extend(worker.join().ok()??);
            }
            Some(members)
        })
    };
    let Some(members) = members else {
        return Ok(false);
    };
    let from_proc: HashSet<_> = members.into_iter().collect();
    if allow_empty && from_proc.is_empty() {
        let scan = scan_package_checked(pkg, user, false, Some(uid), true);
        if scan.rc != 0 || scan.count != 0 {
            return Ok(false);
        }
    }
    verify_group_membership(group, uid, from_proc, allow_empty)
}

fn verify_group_membership(
    group: &Path,
    uid: i32,
    mut from_proc: HashSet<(i32, u64)>,
    allow_empty: bool,
) -> io::Result<bool> {
    if from_proc.is_empty()
        && (!allow_empty
            || parse_events_value(
                &fs::read_to_string(group.join("cgroup.events"))?,
                "populated",
            ) != '0')
    {
        return Ok(false);
    }
    let mut dirs = vec![group.to_owned()];
    for entry in fs::read_dir(group)? {
        let e = entry?;
        if !e.file_type()?.is_dir() {
            continue;
        }
        let name = e.file_name();
        let s = name.to_str().ok_or_else(invalid)?;
        if !s
            .strip_prefix("pid_")
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        {
            return Ok(false);
        }
        dirs.push(e.path());
    }
    for d in dirs {
        // Only a removed PID leaf with its parent still mounted is a normal
        // membership race. Missing controls on an existing group stay errors.
        let vanished_leaf = |e: &io::Error| {
            d != group
                && e.kind() == io::ErrorKind::NotFound
                && matches!(fs::symlink_metadata(&d), Err(m) if m.kind() == io::ErrorKind::NotFound)
                && fs::metadata(group).is_ok_and(|m| m.is_dir())
        };
        if d != group {
            let entries = match fs::read_dir(&d) {
                Err(e) if vanished_leaf(&e) => return Ok(false),
                result => result?,
            };
            for entry in entries {
                if entry?.file_type()?.is_dir() {
                    return Ok(false);
                }
            }
        }
        let members = match fs::read_to_string(d.join("cgroup.procs")) {
            Err(e) if vanished_leaf(&e) => return Ok(false),
            result => result?,
        };
        for member in members.split_whitespace() {
            let pid = member.parse::<i32>().map_err(|_| invalid())?;
            let Some(start) = read_proc_start_time(pid) else {
                return Ok(false);
            };
            if !from_proc.remove(&(pid, start))
                || parse_status_uid_c(pid) != uid
                || cg_v2_dir_for_pid(pid).as_ref() != Some(&d)
                || !same_process(pid, start)
            {
                return Ok(false);
            }
        }
    }
    // Membership churn (including a PID moving out between the two views)
    // cannot be used to admit a hold or certify an in-flight read.
    Ok(from_proc.is_empty())
}

fn generation_path(root: &Path, user: i32, pkg: &str) -> PathBuf {
    root.join(format!(".cgroup_leases/epoch-{user}-{pkg}"))
}
pub(super) fn note_breach(root: &Path, user: i32, pkg: &str) -> io::Result<()> {
    if !valid_package(pkg) {
        return Err(invalid());
    }
    // One atomic append per observed breach, including events raised by
    // native freeze workers. Read-window cursors use the file length.
    let mut f = fs::OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .custom_flags(O_NOFOLLOW_NATIVE)
        .open(generation_path(root, user, pkg))?;
    f.write_all(b"!")
}
fn generation(root: &Path, user: i32, pkg: &str) -> io::Result<u64> {
    match fs::symlink_metadata(generation_path(root, user, pkg)) {
        Ok(m) if m.is_file() && m.uid() == 0 && m.nlink() == 1 && m.mode() & 0o077 == 0 => {
            Ok(m.len())
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(0),
        _ => Err(invalid()),
    }
}

fn identity_fd(pid: i32, start: u64) -> io::Result<File> {
    let fd = unsafe { File::from_raw_fd(speedbackup_native_rs::pidfd_open(pid)?) };
    if !same_process(pid, start) {
        return Err(invalid());
    }
    Ok(fd)
}
fn job_identity(root: &Path) -> io::Result<(i32, u64)> {
    let pid = fs::read_to_string(root.join("owner.pid"))?
        .trim()
        .parse::<i32>()
        .map_err(|_| invalid())?;
    let raw = fs::read_to_string(root.join("owner.identity"))?;
    let (boot, start) = raw.trim_end().split_once(':').ok_or_else(invalid)?;
    let start = start.parse::<u64>().map_err(|_| invalid())?;
    if boot != boot_id()? || !same_process(pid, start) {
        return Err(invalid());
    }
    Ok((pid, start))
}
fn poll_fd(f: &impl AsRawFd, events: i16) -> DaemonPollFd {
    DaemonPollFd {
        fd: f.as_raw_fd(),
        events,
        revents: 0,
    }
}
fn wait_ready(fds: &mut [DaemonPollFd], ms: i32) -> io::Result<i32> {
    loop {
        let n = unsafe { poll(fds.as_mut_ptr(), fds.len(), ms) };
        if n >= 0 {
            return Ok(n);
        }
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::Interrupted {
            return Err(e);
        }
    }
}
fn pidfd_exit_event(revents: i16) -> bool {
    // pidfd_open flags=0 reports process exit via POLLIN and may report
    // POLLHUP once reaped. An fd error alone is not proof of process death.
    revents & (1 | 16) != 0
}
fn pidfd_exited(fd: &File, ms: i32) -> io::Result<bool> {
    let mut d = [poll_fd(fd, 1)];
    if wait_ready(&mut d, ms)? == 0 {
        return Ok(false);
    }
    if pidfd_exit_event(d[0].revents) {
        Ok(true)
    } else {
        Err(invalid())
    }
}
fn peer_disconnected(link: &mut UnixStream, revents: i16) -> io::Result<bool> {
    if revents & (1 | 16 | 8) == 0 {
        return Ok(false);
    }
    link.set_nonblocking(true)?;
    match link.read(&mut [0u8]) {
        Ok(0) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::ConnectionReset => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(false),
        // No data is permitted from the supervisor after its initial handshake.
        Ok(_) => Ok(false),
        Err(e) => Err(e),
    }
}
// Caller holds the journal flock. A same-name intent after pid reuse still
// must agree on boot, daemon start, token, and cgroup inode.
fn discard_intent(root: &Path, lease: &Lease) -> io::Result<bool> {
    let path = lease.intent(root);
    match read_lease(&path) {
        Ok(record) if &record == lease => {
            fs::remove_file(path)?;
            sync_dir(&root.join(".cgroup_leases"))?;
            Ok(true)
        }
        Ok(_) => Err(invalid()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}
// Invoke only as a child of the cgfreezer daemon. fd 0 is its private
// socketpair, never a path or an address supplied by the app.
pub(crate) fn guardian(args: &[String]) -> io::Result<()> {
    let [root, uid, token] = args else {
        return Err(invalid());
    };
    let root = Path::new(root);
    private_dir(root)?;
    let uid = uid.parse::<i32>().map_err(|_| invalid())?;
    let token = token.parse::<i32>().map_err(|_| invalid())?;
    let mut link = unsafe { UnixStream::from_raw_fd(0) };
    let mut peer = PeerCredentials {
        pid: 0,
        uid: u32::MAX,
        gid: u32::MAX,
    };
    let mut size = std::mem::size_of::<PeerCredentials>() as u32;
    if unsafe {
        getsockopt(
            link.as_raw_fd(),
            1,
            17,
            (&mut peer as *mut PeerCredentials).cast(),
            &mut size,
        )
    } != 0
        || size as usize != std::mem::size_of::<PeerCredentials>()
        || peer.uid != 0
    {
        return Err(invalid());
    }
    let intent = root.join(format!(
        ".cgroup_leases/uid-{uid}-{}-{token}.intent",
        peer.pid
    ));
    let lease = read_lease(&intent)?;
    if lease.uid != uid
        || lease.token != token
        || peer.pid != lease.daemon
        || lease.boot != boot_id()?
    {
        return Err(invalid());
    }
    let daemon_fd = identity_fd(lease.daemon, lease.daemon_start)?;
    let owner_fd = identity_fd(lease.owner, lease.owner_start)?;
    let (job, start) = job_identity(root)?;
    let job_fd = identity_fd(job, start)?;
    let f = control(&lease.path())?;
    if !lease.same_inode(&f)? {
        return Err(invalid());
    }
    link.write_all(b"R")?;
    let mut fds = [
        poll_fd(&link, 1),
        poll_fd(&daemon_fd, 1),
        poll_fd(&owner_fd, 1),
        poll_fd(&job_fd, 1),
    ];
    let identities = [
        (lease.daemon, lease.daemon_start),
        (lease.owner, lease.owner_start),
        (job, start),
    ];
    let (supervisor_exited, abandoned) = loop {
        // An error-only pidfd event is not proof of death. Fall back to
        // checking that exact PID/start pair without spinning on POLLERR.
        let degraded = fds[1..].iter().any(|d| d.fd < 0);
        wait_ready(&mut fds, if degraded { 250 } else { -1 })?;
        let abandoned = peer_disconnected(&mut link, fds[0].revents)?;
        let mut exited = false;
        for (d, (pid, birth)) in fds[1..].iter_mut().zip(identities) {
            if pidfd_exit_event(d.revents) {
                exited = true;
                break;
            }
            if d.revents != 0 {
                d.fd = -1;
            }
            if d.fd < 0 {
                exited = match read_proc_start_time(pid) {
                    Some(t) => t != birth || matches!(proc_state_char_rs(pid), 'Z' | 'X' | 'x'),
                    None => {
                        matches!(fs::symlink_metadata(format!("/proc/{pid}")), Err(e) if e.kind()==io::ErrorKind::NotFound)
                    }
                };
                if exited {
                    break;
                }
            }
        }
        if exited || abandoned {
            break (exited, abandoned);
        }
        if fds[0].revents & (8 | 32) != 0 {
            return Err(invalid());
        }
    };
    // A normal release removes the journal before closing the socket. Only
    // an abnormal expiry of this exact lease may unlock the pinned inode.
    let owned_or_preparing = {
        let _lock = journal_lock(&root.join(".cgroup_leases"))?;
        // If the guardian outlives its job but wakes before activation, revoke
        // the intent under the same lock used for rename + freeze. A later
        // activation can no longer consume it.
        lease.current(root)?.as_ref() == Some(&lease) || discard_intent(root, &lease)?
    };
    if owned_or_preparing {
        let c = Context {
            root: root.to_owned(),
            owner: lease.owner,
            owner_start: lease.owner_start,
            daemon: lease.daemon,
            daemon_start: lease.daemon_start,
        };
        let _ = taint(&c, "uid_guard_owner_lost", None);
        release(root, &lease, Some(&f))?;
        // If the daemon itself was killed, release native-owned PID/Binder
        // leases as well. The process-start lock excludes a replacement.
        if supervisor_exited || abandoned {
            // During exit the kernel can close the daemon's sockets before
            // notifying pidfds. An EOF on this private socket with an active
            // exact journal is an abandoned lease, even when all three pidfd
            // revents in the original poll are still zero.
            if !pidfd_exited(&daemon_fd, if abandoned { 150 } else { 0 })? {
                // Ask this run's daemon to reap its workers, release their
                // Binder/leaf leases and exit, even if only the shell died.
                let rc = unsafe {
                    syscall(
                        SYS_PIDFD_SEND_SIGNAL as i64,
                        daemon_fd.as_raw_fd() as i64,
                        15i64,
                        0i64,
                        0i64,
                    )
                };
                if rc != 0 && errno_now() != ESRCH {
                    return Err(io::Error::last_os_error());
                }
                if !pidfd_exited(&daemon_fd, 5000)? {
                    unsafe {
                        syscall(
                            SYS_PIDFD_SEND_SIGNAL as i64,
                            daemon_fd.as_raw_fd() as i64,
                            9i64,
                            0i64,
                            0i64,
                        )
                    };
                    if !pidfd_exited(&daemon_fd, 3000)? {
                        return Err(invalid());
                    }
                }
            }
            let socket = root.join("cg.sock");
            let until = Instant::now() + Duration::from_secs(5);
            let _lock = loop {
                match daemon_owner_lock(socket.to_str().ok_or_else(invalid)?) {
                    Ok(lock) => break lock,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock && Instant::now() < until => {}
                    Err(e) => return Err(e),
                }
                std::thread::sleep(Duration::from_millis(50));
            };
            CONTEXT.with(|slot| *slot.borrow_mut() = Some(c));
            // In-flight workers may outlive SIGKILL briefly. Their own
            // receipts carry start times and are never replayed live.
            for _ in 0..100 {
                if recover(None, true).is_ok() {
                    return Ok(());
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            recover(None, true)?;
        }
    }
    Ok(())
}

struct RestartRecheck {
    yielded: Instant,
    pid: i32,
    birth: u64,
    death: Option<File>,
    parked: Option<Hold>,
}

struct Scope {
    user: i32,
    pkg: String,
    uid: i32,
    token: i32,
    hold: Option<Hold>,
    exclusive: bool,
    backup_only: bool,
    respawn_guard: bool,
    quiet_nonce: Option<String>,
    restart_recheck: Option<RestartRecheck>,
    opaque: bool,
    leaves: Vec<Leaf>,
    v1_window: Option<v1_window::Window>,
    renew_layout: Option<&'static str>,
    refresh_pending: bool,
    pending_pids: HashMap<i32, u64>,
    retiring_v1_groups: Vec<(PathBuf, u64, u64)>,
    last_death: Option<(i32, Instant)>,
    burst_until: Option<Instant>,
    last_dirty: Option<Instant>,
    ever_armed: bool,
    attempts: HashMap<String, u64>,
    write_attempt: Option<String>,
    write_worker: Option<File>,
}
struct Leaf {
    pid: i32,
    start: u64,
    dev: u64,
    ino: u64,
    path: PathBuf,
    events: File,
    frozen: bool,
}
#[derive(PartialEq, Eq)]
enum Coverage {
    Frozen,
    Exposed,
    Unsupported,
    EmptyLeaf,
}
#[derive(Default)]
struct Ledger {
    active: Vec<Scope>,
    // Final read may have closed before the shell obtains the completion
    // receipt. Only an already-armed nonce can consume such a sealed result.
    sealed: HashMap<(i32, String, String), Instant>,
    managed: Vec<(i32, String, i32)>,
}
impl Ledger {
    fn seal(&mut self, key: (i32, String, String)) {
        // These are negative receipts only. An evicted FINISH has no armed
        // start generation and fails closed; it can never return CLEAN.
        if self.sealed.len() >= 256 {
            if let Some(old) = self
                .sealed
                .iter()
                .min_by_key(|(_, at)| **at)
                .map(|(k, _)| k.clone())
            {
                self.sealed.remove(&old);
            }
        }
        self.sealed.insert(key, Instant::now());
    }
}
// Move the ledger out for calls that can run external code. Re-entry sees a
// busy ledger, never an empty pool or a RefCell panic. The guard restores the
// ledger on both early returns and unwinding.
struct ScopeSlot(RefCell<Option<Ledger>>);
impl ScopeSlot {
    fn try_borrow(&self) -> Result<std::cell::Ref<'_, Ledger>, ()> {
        std::cell::Ref::filter_map(self.0.try_borrow().map_err(|_| ())?, Option::as_ref)
            .map_err(|_| ())
    }
    fn try_borrow_mut(&self) -> Result<std::cell::RefMut<'_, Ledger>, ()> {
        std::cell::RefMut::filter_map(self.0.try_borrow_mut().map_err(|_| ())?, Option::as_mut)
            .map_err(|_| ())
    }
}
thread_local! {static SCOPES:ScopeSlot=ScopeSlot(RefCell::new(Some(Ledger::default())));}
// While the ledger is checked out, queries cannot authorize departure,
// exclusive refresh or inheritance (false/None). Scope presence, sweep
// restrictions, ownership and conflicts conservatively return true.
// Only the outer daemon loop may collect poll descriptors (empty on busy).
// Fallible mutations return an error; optional lookups return None.
fn with_ledger<T>(f: impl FnOnce(&mut Ledger) -> io::Result<T>) -> io::Result<T> {
    struct Restore<'a>(&'a ScopeSlot, Option<Ledger>);
    impl Drop for Restore<'_> {
        fn drop(&mut self) {
            self.0 .0.replace(self.1.take());
        }
    }
    SCOPES.with(|slot| {
        let ledger = slot
            .0
            .try_borrow_mut()
            .map_err(|_| invalid())?
            .take()
            .ok_or_else(invalid)?;
        let mut guard = Restore(slot, Some(ledger));
        f(guard.1.as_mut().ok_or_else(invalid)?)
    })
}
fn observe_leaves(c: &Context, s: &mut Scope) -> io::Result<()> {
    for leaf in &mut s.leaves {
        let mut fds = [poll_fd(&leaf.events, 2 | 8)];
        if wait_ready(&mut fds, 0)? == 0 {
            continue;
        }
        let updated = read_events(&mut leaf.events);
        // A change event only supplies the latest effective state, so two
        // intervening transitions can be coalesced. Never infer continuous
        // suspension solely from a final "1".
        if !s.attempts.is_empty() {
            note_breach(&c.root, s.user, &s.pkg)?;
        }
        leaf.frozen = updated.is_ok_and(|ev| parse_events_value(&ev, "frozen") == '1');
        if !leaf.frozen && !same_process(leaf.pid, leaf.start) {
            // An unlinked kernfs fd stays pollable forever. Drop retired
            // descriptors after the per-package epoch has recorded the loss.
            leaf.start = 0;
        }
    }
    s.leaves.retain(|l| l.start != 0);
    Ok(())
}
fn leaf_cover(c: &Context, s: &mut Scope) -> io::Result<Coverage> {
    observe_leaves(c, s)?;
    let scan = scan_package_checked(&s.pkg, s.user, false, Some(s.uid), s.exclusive);
    if scan.rc == -4 {
        return Ok(Coverage::Unsupported);
    }
    if scan.rc == -3 {
        return Ok(Coverage::Exposed);
    }
    if scan.rc != 0 {
        return Err(invalid());
    }
    if scan.count == 0 {
        return Ok(Coverage::EmptyLeaf);
    }
    let pids: Vec<i32> = scan
        .csv
        .split(',')
        .map(|row| {
            row.split(':')
                .next()
                .and_then(|v| v.parse().ok())
                .ok_or_else(invalid)
        })
        .collect::<io::Result<_>>()?;
    let backends: Vec<_> = pids
        .iter()
        .map(|&pid| cgfb_select_for_pid(pid, false))
        .collect();
    if backends.contains(&CgFreezeBackend::V1) {
        if !s.exclusive
            || !s.backup_only
            || backends.iter().any(|b| *b != CgFreezeBackend::V1)
            || (!s.attempts.is_empty() && s.v1_window.is_none())
        {
            return Ok(Coverage::Unsupported);
        }
        if s.attempts.is_empty() {
            s.v1_window = None;
            let window = match v1_window::Window::open(s.uid, &pids) {
                Ok(window) => window,
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Coverage::Exposed),
                Err(e) => {
                    cgfreezer_stderr(format_args!(
                        "CGFREEZER_V1_WINDOW_UNAVAILABLE package={} error={e}",
                        s.pkg
                    ));
                    return Ok(Coverage::Unsupported);
                }
            };
            // The first package scan preceded event registration. Repeat it with
            // the window open before accepting this as the archive's baseline.
            s.v1_window = Some(window);
            let confirmed = scan_package_checked(&s.pkg, s.user, false, Some(s.uid), true);
            if confirmed.rc != 0 || confirmed.csv != scan.csv {
                return Ok(Coverage::Exposed);
            }
        }
        return Ok(
            match s
                .v1_window
                .as_mut()
                .ok_or_else(invalid)?
                .intact(s.uid, &pids)
            {
                Ok(true) => Coverage::Frozen,
                result => {
                    cgfreezer_stderr(format_args!(
                        "CGFREEZER_V1_WINDOW_CHANGED package={} result={result:?}",
                        s.pkg
                    ));
                    Coverage::Exposed
                }
            },
        );
    }
    if !s.attempts.is_empty() && s.v1_window.is_some() {
        return Ok(Coverage::Exposed);
    }
    s.v1_window = None;
    let mut seen = Vec::new();
    let mut changed = false;
    for (pid, backend) in pids.into_iter().zip(backends) {
        let start = read_proc_start_time(pid).ok_or_else(invalid)?;
        if backend != CgFreezeBackend::V2 {
            return Ok(Coverage::Unsupported);
        }
        let group = cg_v2_dir_for_pid(pid).ok_or_else(invalid)?;
        let m = fs::metadata(group.join("cgroup.freeze"))?;
        seen.push((pid, start, m.dev(), m.ino()));
        if let Some(l) = s.leaves.iter_mut().find(|l| {
            l.pid == pid
                && l.start == start
                && l.dev == m.dev()
                && l.ino == m.ino()
                && l.path == group
        }) {
            // Also check a freshly opened sysfs snapshot. Do not consume the
            // pinned fd here: it retains notifications for coalesced changes.
            let now =
                parse_events_value(&fs::read_to_string(group.join("cgroup.events"))?, "frozen")
                    == '1';
            if now != l.frozen && !s.attempts.is_empty() {
                note_breach(&c.root, s.user, &s.pkg)?;
            }
            l.frozen = now;
            if !now || !same_process(pid, start) || cg_v2_dir_for_pid(pid).as_ref() != Some(&group)
            {
                return Ok(Coverage::Exposed);
            }
        } else {
            let mut events = File::open(group.join("cgroup.events"))?;
            let frozen = parse_events_value(&read_events(&mut events)?, "frozen") == '1';
            if !same_process(pid, start) || cg_v2_dir_for_pid(pid).as_ref() != Some(&group) {
                return Ok(Coverage::Exposed);
            }
            // These are read-only descriptors, including processes which
            // Android already froze before this scope was started.
            s.leaves.push(Leaf {
                pid,
                start,
                dev: m.dev(),
                ino: m.ino(),
                path: group,
                events,
                frozen,
            });
            changed = true;
            if !frozen {
                return Ok(Coverage::Exposed);
            }
        }
    }
    let old = s.leaves.len();
    s.leaves
        .retain(|l| seen.contains(&(l.pid, l.start, l.dev, l.ino)));
    if (changed || s.leaves.len() != old) && !s.attempts.is_empty() {
        note_breach(&c.root, s.user, &s.pkg)?;
    }
    Ok(Coverage::Frozen)
}
fn covered(c: &Context, s: &mut Scope) -> io::Result<Coverage> {
    let result = sample_coverage(c, s);
    if !s.attempts.is_empty() && !matches!(&result, Ok(Coverage::Frozen)) {
        // All concurrently reading archives for this app shared the exposure.
        note_breach(&c.root, s.user, &s.pkg)?;
    }
    result
}
// A task killer can remove an empty UID hierarchy even while the daemon
// holds its freezer fd. An inode-bound lease cannot protect the replacement.
fn refresh_parent(c: &Context, s: &mut Scope) -> io::Result<bool> {
    let Some(h) = s.hold.as_mut() else {
        return Ok(false);
    };
    match h.check(c, !s.attempts.is_empty()) {
        Ok(()) => return Ok(true),
        Err(e) => {
            // Never turn loss of the guardian, journal or filesystem access into
            // a recoverable process restart.
            let mut guardian = [poll_fd(&h.guardian, 1)];
            if wait_ready(&mut guardian, 0)? != 0 {
                return Err(e);
            }
            let dir = c.root.join(".cgroup_leases");
            let _lock = journal_lock(&dir)?;
            if h.lease.current(&c.root)?.as_ref() != Some(&h.lease) {
                return Err(e);
            }
            match control(&h.lease.path()) {
                Ok(current) if h.lease.same_inode(&current)? => {
                    if e.kind() != io::ErrorKind::WouldBlock {
                        return Err(e);
                    }
                    // A live guardian still owns this same inode. If its
                    // request was cleared, retire only our journal; never
                    // thaw a concurrently refrozen parent.
                    if bit(&current)? != 0 {
                        return Ok(false);
                    }
                }
                Err(lookup) if lookup.kind() != io::ErrorKind::NotFound => return Err(lookup),
                _ => {}
            }
            cgfreezer_stderr(format_args!(
                "CGFREEZER_UID_HOLD_RETIRED package={} uid={} reason={:?}",
                s.pkg,
                s.uid,
                e.kind()
            ));
            note_breach(&c.root, s.user, &s.pkg)?;
            // No write to either freezer. The old guardian checks this exact
            // journal identity before acting on EOF.
            fs::remove_file(h.lease.journal(&c.root))?;
            sync_dir(&dir)?;
        }
    }
    let _ = h.guardian.shutdown(Shutdown::Both);
    s.renew_layout = Some(h.lease.layout);
    s.hold = None;
    Ok(false)
}
// Verify an exact member against its scope's journal and effective freezer state.
fn held_pid_frozen(c: &Context, h: &Hold, pid: i32, birth: u64) -> io::Result<bool> {
    let group = h.lease.path();
    let Some(leaf) = cg_v2_dir_for_pid(pid) else {
        return Ok(false);
    };
    let mut guardian = [poll_fd(&h.guardian, 1)];
    if leaf == group
        || !leaf.starts_with(&group)
        || wait_ready(&mut guardian, 0)? != 0
        || h.lease.current(&c.root)?.as_ref() != Some(&h.lease)
        || !h.lease.same_inode(&control(&group)?)?
        || bit(&h.ctrl)? != 1
    {
        return Ok(false);
    }
    let mut events = File::open(group.join("cgroup.events"))?;
    let pinned = h.events.metadata()?;
    let fresh = events.metadata()?;
    if (fresh.dev(), fresh.ino()) != (pinned.dev(), pinned.ino())
        || parse_events_value(&read_events(&mut events)?, "frozen") != '1'
        || parse_events_value(&fs::read_to_string(leaf.join("cgroup.events"))?, "frozen") != '1'
        || cg_v2_dir_for_pid(pid).as_ref() != Some(&leaf)
        || parse_status_uid_c(pid) != h.lease.uid
        || !same_process(pid, birth)
    {
        return Ok(false);
    }
    Ok(true)
}

fn sample_coverage(c: &Context, s: &mut Scope) -> io::Result<Coverage> {
    if s.opaque {
        return Ok(Coverage::Unsupported);
    }
    if s.hold.is_some() && !refresh_parent(c, s)? && s.renew_layout.is_none() {
        return Ok(Coverage::Exposed);
    }
    reacquire_parent(c, s)?;
    if s.restart_recheck.is_some() {
        return Ok(Coverage::Exposed);
    }
    if let Some(h) = s.hold.as_ref() {
        // At an attempt boundary also verify no matching isolated/out-of-tree
        // process has appeared while the parent remained frozen.
        let group = h.lease.path();
        // A start callback can precede specialization. Keep that PID as a
        // barrier until it has gone, been reused, or joined the held subtree.
        s.pending_pids.retain(|pid, birth| {
            if matches!(fs::metadata(format!("/proc/{pid}")), Err(e) if e.kind() == io::ErrorKind::NotFound) {
                return false;
            }
            let current = read_proc_start_time(*pid);
            if current.is_some_and(|now| *birth != now) { return false; }
            !(current.is_some() && parse_status_uid_c(*pid) == s.uid
                && cg_v2_dir_for_pid(*pid).is_some_and(|d| d.starts_with(&group))
                && read_proc_start_time(*pid) == current)
        });
        if !s.pending_pids.is_empty() {
            return Ok(Coverage::Exposed);
        }
        // An app killed during capture leaves a still-frozen empty subtree.
        // The empty case checks both the package scan and the kernel's empty
        // membership within the same verification.
        return Ok(if package_contained(&s.pkg, s.user, s.uid, &group, true)? {
            Coverage::Frozen
        } else {
            Coverage::Exposed
        });
    }
    if s.renew_layout.is_none() && s.pending_pids.is_empty() {
        return leaf_cover(c, s);
    }
    let coverage = match leaf_cover(c, s) {
        // A replacement leaf can vanish between the process and cgroup reads.
        Err(e) if e.kind() == io::ErrorKind::NotFound => Coverage::Exposed,
        result => result?,
    };
    // A replacement PID can already be safely frozen at its own leaf while
    // Android rebuilds the UID parent. Do not forget start events ahead of /proc.
    s.pending_pids.retain(|pid, birth| {
        if matches!(fs::symlink_metadata(format!("/proc/{pid}")), Err(e) if e.kind() == io::ErrorKind::NotFound) {
            return false;
        }
        let current = read_proc_start_time(*pid);
        !current.is_some_and(|now| now != *birth)
            && !(coverage == Coverage::Frozen
                && current == Some(*birth)
                && parse_status_uid_c(*pid) == s.uid
                && (s.leaves.iter().any(|leaf| leaf.pid == *pid && leaf.start == *birth && leaf.frozen)
                    || s.v1_window.as_ref().is_some_and(|window| window.covers_pid(*pid, *birth))))
    });
    Ok(
        if coverage == Coverage::Frozen
            && s.pending_pids.is_empty()
            && s.leaves.iter().all(|leaf| {
                parse_status_uid_c(leaf.pid) == s.uid && same_process(leaf.pid, leaf.start)
            })
        {
            Coverage::Frozen
        } else {
            Coverage::Exposed
        },
    )
}
// Only the daemon can renew the parent held by a previously admitted exclusive scope.
pub(crate) fn renew_on_refresh(pkg: &str, user: i32, busy: bool) -> io::Result<()> {
    let Some(c) = context() else { return Ok(()) };
    if blocked() {
        return Err(invalid());
    }
    with_ledger(|pool| {
        let Some(s) = pool
            .active
            .iter_mut()
            .find(|s| s.exclusive && s.user == user && s.pkg == pkg)
        else {
            return Ok(());
        };
        s.refresh_pending = busy;
        if busy {
            Ok(())
        } else {
            renew_parent_for_event(&c, s)
        }
    })
}

pub(crate) fn admits_event_refresh(pkg: &str, user: i32, token: i32, pid: i32, birth: u64) -> bool {
    SCOPES.with(|pool| {
        pool.try_borrow().is_ok_and(|pool| {
            pool.active.iter().any(|s| {
                s.user == user
                    && s.pkg == pkg
                    && s.token == token
                    && may_refresh_leaf_event(s)
                    && s.pending_pids.get(&pid) == Some(&birth)
                    && parse_status_uid_c(pid) == s.uid
                    && same_process(pid, birth)
                    && matches!(
                        cgfb_select_for_pid(pid, false),
                        CgFreezeBackend::V1 | CgFreezeBackend::V2
                    )
            })
        })
    })
}

// The exact leaf preflight runs in the daemon that owns the scope, so
// the caller need not send a separate observer registration round trip.
pub(crate) fn admit_observer_refresh(
    pkg: &str,
    user: i32,
    token: i32,
    pid: i32,
    birth: u64,
    backend: CgFreezeBackend,
    main_only: bool,
) -> Option<KillTarget> {
    if blocked() || birth == 0 {
        return None;
    }
    SCOPES.with(|pool| {
        let mut pool = pool.try_borrow_mut().ok()?;
        let Some(scope) = pool.active.iter_mut().find(|scope| {
            scope.user == user
                && scope.pkg == pkg
                && scope.token == token
                && may_refresh_leaf_event(scope)
        }) else {
            return None;
        };
        let identity = snapshot_for_uid(pid, pkg, user, Some(scope.uid)).ok()?;
        if identity.uid != scope.uid
            || identity.start_time != birth
            || (main_only && identity.process != pkg)
            || cgfb_select_for_pid(pid, false) != backend
        {
            return None;
        }
        if scope.pending_pids.len() >= 256 && !scope.pending_pids.contains_key(&pid) {
            scope
                .pending_pids
                .retain(|pid, birth| !departed_pid(*pid, Some(*birth)));
            if scope.pending_pids.len() >= 256 {
                return None;
            }
        }
        scope.pending_pids.insert(pid, birth);
        Some(identity)
    })
}

// Only the sole idle backup owner can run a v1 event synchronously.
// Restore, active attempts and multi-package scopes keep isolated workers.
pub(crate) fn sole_idle_leaf_owner(pkg: &str, user: i32, token: i32) -> bool {
    SCOPES.with(|pool| {
        let Ok(pool) = pool.try_borrow() else {
            return false;
        };
        pool.active.len() == 1
            && pool.active.iter().any(|s| {
                s.pkg == pkg && s.user == user && s.token == token && may_refresh_leaf_event(s)
            })
    })
}

pub(crate) fn sole_idle_pid_owner(t: &KillTarget) -> bool {
    SCOPES.with(|pool| {
        let Ok(pool) = pool.try_borrow() else {
            return false;
        };
        pool.active.len() == 1
            && pool.active.iter().any(|s| {
                s.uid == t.uid
                    && s.pkg == t.process
                    && may_refresh_leaf_event(s)
                    && s.pending_pids.get(&t.pid) == Some(&t.start_time)
            })
    })
}

fn may_refresh_leaf_event(s: &Scope) -> bool {
    s.exclusive
        && (s.backup_only || s.respawn_guard)
        && s.hold.is_none()
        && s.renew_layout.is_none()
        && s.attempts.is_empty()
        && s.write_attempt.is_none()
        && s.write_worker.is_none()
}

fn v1_fatal_signal_pending(status: &str) -> bool {
    const SIGKILL_MASK: u64 = 1 << 8;
    ["SigPnd:", "ShdPnd:"].iter().all(|key| {
        status
            .lines()
            .find_map(|line| line.strip_prefix(*key))
            .and_then(|mask| u64::from_str_radix(mask.trim(), 16).ok())
            .is_some_and(|mask| mask & SIGKILL_MASK != 0)
    })
}

#[test]
fn v1_killed_member_requires_both_fatal_signal_masks() {
    assert!(v1_fatal_signal_pending(
        "SigPnd:\t0000000000000100\nShdPnd:\t0000000000000100\n"
    ));
    assert!(!v1_fatal_signal_pending(
        "SigPnd:\t0000000000000100\nShdPnd:\t0000000000000000\n"
    ));
    assert!(!v1_fatal_signal_pending("ShdPnd:\t0000000000000100\n"));
    assert!(!v1_fatal_signal_pending(
        "SigPnd:\t0000000000000001\nShdPnd:\t0000000000000001\n"
    ));
}

fn release_v1_killed_member(s: &mut Scope, pid: i32, birth: u64) -> io::Result<bool> {
    if !may_refresh_leaf_event(s)
        || birth == 0
        || !same_process(pid, birth)
        || parse_status_uid_c(pid) != s.uid
        || cgfb_select_for_pid(pid, false) != CgFreezeBackend::V1
    {
        return Ok(false);
    }
    let Some(mount) = find_v1_freezer_mount() else {
        return Ok(false);
    };
    let membership = format!("/speedbackup_frozen_{pid}");
    let original = || {
        same_process(pid, birth)
            && parse_status_uid_c(pid) == s.uid
            && parse_v1_freezer_relpath(pid).as_deref() == Some(membership.as_str())
    };
    if !original() {
        return Ok(false);
    }

    let directory = PathBuf::from(format!("{mount}{membership}"));
    let directory_identity = directory.metadata()?;
    let control_path = directory.join("freezer.state");
    let mut pinned = fs::OpenOptions::new().write(true).open(&control_path)?;
    let identity = pinned.metadata()?;
    if normalize_v1_state(&fs::read_to_string(&control_path)?) != '1' {
        return Ok(false);
    }
    for entry in fs::read_dir(&directory)? {
        if entry?.file_type()?.is_dir() {
            return Ok(false);
        }
    }
    let members = fs::read_to_string(directory.join("cgroup.procs"))?;
    if !members.split_whitespace().eq([pid.to_string().as_str()]) {
        return Ok(false);
    }
    let tasks = fs::read_to_string(directory.join("tasks"))?;
    if tasks.trim().is_empty() {
        return Ok(false);
    }
    for task in tasks.split_whitespace() {
        let Ok(tid) = task.parse::<i32>() else {
            return Ok(false);
        };
        let Some(status) = read_file_c(&format!("/proc/{pid}/task/{tid}/status"), 4096) else {
            return Ok(false);
        };
        if !v1_fatal_signal_pending(&status) {
            return Ok(false);
        }
    }
    let current = fs::metadata(&control_path)?;
    if !original()
        || identity.dev() != current.dev()
        || identity.ino() != current.ino()
        || fs::read_to_string(directory.join("tasks"))? != tasks
        || fs::read_to_string(directory.join("cgroup.procs"))? != members
    {
        return Ok(false);
    }
    // V1 can keep SIGKILL queued while every task is in the freezer.
    // Release only that already-fatal group, keeping the journal for cleanup.
    pinned.write_all(b"THAWED\n")?;
    s.retiring_v1_groups.push((
        directory,
        directory_identity.dev(),
        directory_identity.ino(),
    ));
    Ok(true)
}

fn clean_retired_v1_groups(s: &mut Scope) {
    s.retiring_v1_groups.retain(|(path, dev, ino)| {
        if !fs::metadata(path).is_ok_and(|current| current.dev() == *dev && current.ino() == *ino) {
            return false;
        }
        match fs::remove_dir(path) {
            Err(e) if matches!(e.raw_os_error(), Some(16 | 39)) => true, // EBUSY / ENOTEMPTY
            _ => false,
        }
    });
}
fn renew_parent_for_event(c: &Context, s: &mut Scope) -> io::Result<()> {
    if s.hold.is_some() {
        refresh_parent(c, s)?;
    }
    reacquire_parent(c, s)?;
    yield_parent_for_specialization(c, s)
}

fn reacquire_parent(c: &Context, s: &mut Scope) -> io::Result<()> {
    if let Some(wait) = &s.restart_recheck {
        if wait.death.is_some()
            && same_process(wait.pid, wait.birth)
            && parse_status_uid_c(wait.pid) != s.uid
        {
            return Ok(());
        }
    }
    if let Some(layout) = s.renew_layout {
        let parked = s
            .restart_recheck
            .as_mut()
            .and_then(|wait| wait.parked.take());
        if let Some(mut hold) = parked {
            match hold.refreeze(c) {
                Ok(true) => s.hold = Some(hold),
                Ok(false) => {
                    s.restart_recheck.as_mut().ok_or_else(invalid)?.parked = Some(hold);
                    return Ok(());
                }
                Err(e) => {
                    release(&c.root, &hold.lease, Some(&hold.ctrl))?;
                    hold.retire_parked(c)?;
                    if e.kind() != io::ErrorKind::NotFound {
                        return Err(e);
                    }
                }
            }
        }
        if s.hold.is_none() {
            s.hold = Hold::acquire(c, s.user, &s.pkg, s.uid, s.token, Some(layout))?;
        }
        if s.hold.is_some() {
            // Switching from leaf watches to the parent is a new boundary.
            if !s.attempts.is_empty() {
                note_breach(&c.root, s.user, &s.pkg)?;
            }
            s.leaves.clear();
            s.renew_layout = None;
            if let Some(wait) = s.restart_recheck.take() {
                s.refresh_pending = false;
                log_restart_boundary(format_args!(
                    "CGFREEZER_UID_HOLD_REACQUIRED package={} uid={} frozen=1 yieldToVerifiedMs={}",
                    s.pkg,
                    s.uid,
                    wait.yielded.elapsed().as_millis()
                ));
            }
        }
    }
    Ok(())
}

// Some Android builds place a zygote child in the app subtree before it
// changes UID. The parent's freezer then prevents that child from ever
// completing specialization. Only yield our own hold, with no strict reader or writer armed.
fn blocked_specialization(group: &Path) -> io::Result<Option<(i32, u64)>> {
    for entry in fs::read_dir(group)? {
        let entry = entry?;
        let leaf = entry.path();
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.strip_prefix("pid_"))
            .and_then(|name| name.parse::<i32>().ok())
        else {
            continue;
        };
        let Some(birth) = read_proc_start_time(pid) else {
            continue;
        };
        if parse_status_uid_c(pid) != 0
            || cg_v2_dir_for_pid(pid).as_ref() != Some(&leaf)
            || !fs::read_to_string(format!("/proc/{pid}/wchan"))
                .is_ok_and(|state| state.trim() == "do_freezer_trap")
            || !same_process(pid, birth)
        {
            continue;
        }
        return Ok(Some((pid, birth)));
    }
    Ok(None)
}

fn yield_parent_for_specialization(c: &Context, s: &mut Scope) -> io::Result<()> {
    if !s.backup_only || !s.attempts.is_empty() || s.write_worker.is_some() {
        return Ok(());
    }
    if let Some(h) = s.hold.as_mut() {
        let pid = match blocked_specialization(&h.lease.path()) {
            Ok(Some(pid)) => pid,
            Ok(None) => return Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e),
        };
        let (pid, birth) = pid;
        let death = match identity_fd(pid, birth) {
            Ok(fd) => fd,
            Err(_) if !same_process(pid, birth) => return Ok(()),
            Err(e) => return Err(e),
        };
        match h.check(c, false) {
            Ok(()) => (),
            // Our exact hold can block specialization while the effective bit is
            // still settling. Release still verifies the journal and freezer inode.
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => (),
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e),
        }
        if !same_process(pid, birth) || parse_status_uid_c(pid) != 0 {
            return Ok(());
        }
        // Keep the journal and crash guardian for this exact inode. A parked
        // hold is never visible as frozen coverage to a reader or writer.
        {
            let _lock = journal_lock(&c.root.join(".cgroup_leases"))?;
            h.check_ownership(c, false)?;
            note_breach(&c.root, s.user, &s.pkg)?;
            h.park(c)?;
        }
        s.renew_layout = Some(h.lease.layout);
        let parked = s.hold.take();
        s.restart_recheck = Some(RestartRecheck {
            yielded: Instant::now(),
            pid,
            birth,
            death: Some(death),
            parked,
        });
        log_restart_boundary(format_args!(
            "CGFREEZER_UID_HOLD_YIELD package={} uid={} pid={} observedUid=0 wchan=do_freezer_trap",
            s.pkg, s.uid, pid
        ));
    }
    Ok(())
}

pub(crate) fn log_restart_boundary(args: std::fmt::Arguments<'_>) {
    cgfreezer_stderr(args);
    #[cfg(target_os = "android")]
    {
        #[link(name = "log")]
        unsafe extern "C" {
            fn __android_log_write(
                priority: std::ffi::c_int,
                tag: *const std::ffi::c_char,
                text: *const std::ffi::c_char,
            ) -> std::ffi::c_int;
        }
        if let Ok(text) = std::ffi::CString::new(args.to_string()) {
            unsafe {
                __android_log_write(4, c"SpeedBackupGuard".as_ptr(), text.as_ptr());
            }
        }
    }
}

pub(crate) fn invalidate_departure(pkg: &str, user: i32) -> io::Result<()> {
    if let Some(c) = context() {
        note_breach(&c.root, user, pkg)?;
    }
    Ok(())
}

pub(crate) fn poll_fds() -> Vec<DaemonPollFd> {
    SCOPES.with(|pool| {
        let Ok(p) = pool.try_borrow() else {
            debug_assert!(false, "poll_fds during ledger mutation");
            return Vec::new();
        };
        let mut fds = Vec::new();
        for h in p.active.iter().filter_map(|s| s.hold.as_ref()) {
            fds.push(poll_fd(&h.events, 2 | 8));
            fds.push(poll_fd(&h.guardian, 1));
        }
        for l in p.active.iter().flat_map(|s| s.leaves.iter()) {
            fds.push(poll_fd(&l.events, 2 | 8));
        }
        for wait in p.active.iter().filter_map(|s| s.restart_recheck.as_ref()) {
            if let Some(event) = &wait.death {
                fds.push(poll_fd(event, 1));
            }
            if let Some(h) = &wait.parked {
                fds.push(poll_fd(&h.guardian, 1));
            }
        }
        fds
    })
}

fn stop_writer(worker: &File) -> io::Result<()> {
    let rc = unsafe {
        syscall(
            SYS_PIDFD_SEND_SIGNAL as i64,
            worker.as_raw_fd() as i64,
            SIGKILL as i64,
            0i64,
            0i64,
        )
    };
    if rc != 0 && errno_now() != ESRCH {
        return Err(io::Error::last_os_error());
    }
    if pidfd_exited(worker, 200)? {
        Ok(())
    } else {
        Err(io::ErrorKind::TimedOut.into())
    }
}

pub(crate) fn abort_writers() -> io::Result<()> {
    SCOPES.with(|pool| {
        let mut result = Ok(());
        for scope in &mut pool.try_borrow_mut().map_err(|_| invalid())?.active {
            if let Some(worker) = &scope.write_worker {
                match stop_writer(worker) {
                    Ok(()) => scope.write_worker = None,
                    Err(e) => result = Err(e),
                }
            }
        }
        result
    })
}

pub(crate) fn service(workers_idle: bool) -> io::Result<()> {
    let Some(c) = context() else { return Ok(()) };
    with_ledger(|pool| {
        for s in &mut pool.active {
            clean_retired_v1_groups(s);
            if let Some(wait) = s.restart_recheck.as_mut() {
                if let Some(h) = &wait.parked {
                    if wait_ready(&mut [poll_fd(&h.guardian, 1)], 0)? != 0 {
                        h.retire_parked(&c)?;
                        return Err(invalid());
                    }
                }
                if let Some(fd) = wait.death.as_ref() {
                    if pidfd_exited(fd, 0)? {
                        wait.death = None;
                        s.refresh_pending = true;
                    }
                }
            }
            if workers_idle && s.refresh_pending {
                s.refresh_pending = false;
                renew_parent_for_event(&c, s)?;
            }
            if let Some(h) = s.hold.as_mut() {
                let mut fds = [poll_fd(&h.events, 2 | 8), poll_fd(&h.guardian, 1)];
                let notified = wait_ready(&mut fds, 0)? > 0;
                if notified && s.write_attempt.is_some() {
                    note_breach(&c.root, s.user, &s.pkg)?;
                }
                if notified {
                    let needs_renewal = !refresh_parent(&c, s)? && s.renew_layout.is_some();
                    if workers_idle {
                        if needs_renewal {
                            renew_parent_for_event(&c, s)?;
                        } else {
                            yield_parent_for_specialization(&c, s)?;
                        }
                    } else if needs_renewal || s.backup_only {
                        s.refresh_pending = true;
                    }
                }
            } else {
                observe_leaves(&c, s)?;
            }
            if let (Some(nonce), Some(worker)) = (&s.write_attempt, &s.write_worker) {
                if s.hold.is_none()
                    || s.attempts.get(nonce).copied() != Some(generation(&c.root, s.user, &s.pkg)?)
                {
                    stop_writer(worker)?;
                    s.write_worker = None;
                }
            }
        }
        Ok(())
    })
}
pub(crate) fn recover_previous() -> io::Result<()> {
    let Some(c) = context() else { return Ok(()) };
    let dir = c.root.join(".cgroup_leases");
    for f in fs::read_dir(&dir)? {
        let f = f?;
        let path = f.path();
        let intent = path.extension() == Some(std::ffi::OsStr::new("intent"));
        if !intent && path.extension() != Some(std::ffi::OsStr::new("hold")) {
            continue;
        }
        let lease = match read_lease(&path) {
            Ok(v) => v,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        if lease.daemon == c.daemon && lease.daemon_start == c.daemon_start {
            continue;
        }
        if mutator_alive(lease.daemon, lease.daemon_start) {
            return Err(invalid());
        }
        if intent {
            // A dead owner's preparation never authorized a kernel write.
            let _lock = journal_lock(&dir)?;
            discard_intent(&c.root, &lease)?;
        } else {
            taint(&c, "uid_guard_restart", None)?;
            release(&c.root, &lease, None)?;
        }
    }
    Ok(())
}
pub(crate) fn active() -> bool {
    SCOPES.with(|p| p.try_borrow().map_or(true, |p| !p.active.is_empty()))
}
pub(crate) fn release_all() -> io::Result<()> {
    let Some(c) = context() else { return Ok(()) };
    with_ledger(|pool| {
        let active = &mut pool.active;
        let mut failure = None;
        active.retain(|s| {
            let mut keep = false;
            if let Some(h) = &s.hold {
                match release(&c.root, &h.lease, Some(&h.ctrl)) {
                    Ok(_) => {
                        let _ = h.guardian.shutdown(Shutdown::Both);
                    }
                    Err(e) => {
                        failure.get_or_insert(e);
                        keep = true;
                    }
                }
            }
            if let Some(h) = s.restart_recheck.as_ref().and_then(|w| w.parked.as_ref()) {
                if let Err(e) = h.retire_parked(&c) {
                    failure.get_or_insert(e);
                    keep = true;
                }
            }
            keep
        });
        failure.map_or(Ok(()), Err)
    })
}
pub(crate) fn inherited(uid: i32, path: &Path) -> bool {
    SCOPES.with(|p| {
        let Ok(p) = p.try_borrow() else {
            debug_assert!(false, "inherited during ledger mutation");
            return false;
        };
        p.active.iter().filter_map(|s| s.hold.as_ref()).any(|h| {
            h.lease.uid == uid && path.starts_with(h.lease.path()) && bit(&h.ctrl).ok() == Some(1)
        })
    })
}
/// A refresh worker inherits the parent daemon's read-only snapshot at fork.
/// Check the durable owner and current control inode again before attesting it.
pub(crate) fn inherited_receipt(pkg: &str, uid: i32, path: &Path) -> Option<(i32, PathBuf)> {
    let ctx = context()?;
    SCOPES.with(|scopes| {
        let scopes = scopes.try_borrow().ok()?;
        let hold = scopes
            .active
            .iter()
            .find(|s| s.uid == uid && s.pkg == pkg)?
            .hold
            .as_ref()?;
        let lease = &hold.lease;
        let group = lease.path();
        if path.parent()? == group
            || !path.starts_with(&group)
            || lease.current(&ctx.root).ok()?.as_ref() != Some(lease)
            || !lease.same_inode(&control(&group).ok()?).ok()?
            || bit(&hold.ctrl).ok()? != 1
            || parse_events_value(
                &fs::read_to_string(group.join("cgroup.events")).ok()?,
                "frozen",
            ) != '1'
        {
            return None;
        }
        Some((lease.token, group))
    })
}
pub(crate) fn restrict_sweep(uid: i32, package: Option<(&str, i32)>) -> bool {
    SCOPES.with(|p| {
        let Ok(p) = p.try_borrow() else {
            return true;
        };
        p.managed
            .iter()
            .any(|(u, p, i)| package.map_or(*i == uid, |(name, user)| name == p && user == *u))
    })
}
pub(crate) fn owns_parent_path(path: &Path) -> bool {
    SCOPES.with(|p| {
        let Ok(p) = p.try_borrow() else {
            return true;
        };
        p.active
            .iter()
            .filter_map(|s| s.hold.as_ref())
            .any(|h| path == h.lease.path().join("cgroup.freeze"))
    })
}
pub(crate) fn conflicts(line: &str) -> bool {
    let fields: Vec<_> = line.split_whitespace().collect();
    SCOPES.with(|p| {
        let Ok(p) = p.try_borrow() else {
            return true;
        };
        p.active.iter().any(|s| match fields.as_slice() {
            ["THAW_UID", uid, ..] => uid
                .parse::<i32>()
                .is_ok_and(|uid| s.uid == uid || (s.uid == -1 && uid / 100000 == s.user)),
            ["THAW_PKG", pkg, user, ..] => {
                *pkg == s.pkg && user.parse::<i32>().ok() == Some(s.user)
            }
            _ => false,
        })
    })
}
pub(crate) fn owns_sweep_member(pid: i32, path: Option<&str>) -> io::Result<bool> {
    let Some(c) = context() else { return Ok(false) };
    let dir = c.root.join(".cgroup_leases");
    for file in lease_paths(&dir)? {
        let r = read_record(&file)?;
        if r.daemon == c.daemon
            && r.daemon_start == c.daemon_start
            && (pid < 0 || (r.pid == pid && same_process(pid, r.start)))
            && path.is_none_or(|v| v == r.path)
            && fs::metadata(&r.path).is_ok_and(|m| m.dev() == r.dev && m.ino() == r.ino)
        {
            return Ok(true);
        }
    }
    Ok(false)
}
fn boundary(
    c: &Context,
    ledger: &mut Ledger,
    args: &[&str],
    busy: bool,
) -> io::Result<&'static str> {
    let [op, user, pkg, tail @ ..] = args else {
        return Err(invalid());
    };
    let user = user.parse::<i32>().map_err(|_| invalid())?;
    if user < 0 || !valid_package(pkg) {
        return Err(invalid());
    }
    let index = ledger
        .active
        .iter()
        .position(|s| s.user == user && &s.pkg == pkg);
    let retry = *op == "ATTEMPT_BEGIN" && matches!(tail, [_, "retry"]);
    let write = *op == "ATTEMPT_BEGIN" && matches!(tail, [_, "write"]);
    let tail = if retry || write { &tail[..1] } else { tail };
    match (*op, tail) {
        ("SCOPE_BEGIN", [uid, token, mode]) => {
            let uid = uid.parse::<i32>().map_err(|_| invalid())?;
            let token = token.parse::<i32>().map_err(|_| invalid())?;
            let backup_only = *mode == "exclusive-backup";
            // Escalation can reuse exact event admission but never grants
            // a restore writer access or changes the protected-write path.
            let respawn_guard = *mode == "exclusive-respawn";
            let exclusive = backup_only || respawn_guard || *mode == "exclusive";
            if token < 0
                || !matches!(
                    *mode,
                    "exclusive" | "exclusive-backup" | "exclusive-respawn" | "leaf" | "opaque"
                )
                || (uid != -1 && (uid < 0 || uid / 100000 != user))
                || (exclusive && !app_uid(user, uid))
                || busy
                || blocked()
            {
                return Err(invalid());
            }
            if let Some(i) = index {
                let s = &ledger.active[i];
                if s.token == token
                    && s.uid == uid
                    && s.opaque == (*mode == "opaque")
                    && s.exclusive == exclusive
                    && s.backup_only == backup_only
                    && s.respawn_guard == respawn_guard
                {
                    return Ok(if s.hold.is_some() { "PARENT" } else { "LEAF" });
                }
                return Err(invalid());
            }
            if ledger.active.len() >= 128
                || (uid >= 0 && ledger.active.iter().any(|s| s.uid == uid))
            {
                return Err(invalid());
            }
            let hold = if exclusive {
                Hold::acquire(c, user, pkg, uid, token, None)?
            } else {
                None
            };
            let response = if hold.is_some() { "PARENT" } else { "LEAF" };
            let mut managed_uids = vec![uid];
            if uid == -1 {
                let scan = scan_package_collect(pkg, user, false);
                if scan.rc == 0 {
                    for row in scan.csv.split(',') {
                        if let Some(found) = row.split(':').nth(1).and_then(|v| v.parse().ok()) {
                            if app_uid(user, found) {
                                managed_uids.push(found);
                            }
                        }
                    }
                }
            }
            for managed in managed_uids {
                if !ledger
                    .managed
                    .iter()
                    .any(|(u, p, i)| *u == user && p == *pkg && *i == managed)
                {
                    ledger.managed.push((user, (*pkg).to_owned(), managed));
                }
            }
            ledger.active.push(Scope {
                user,
                pkg: (*pkg).to_owned(),
                uid,
                token,
                hold,
                exclusive,
                backup_only,
                respawn_guard,
                quiet_nonce: None,
                restart_recheck: None,
                opaque: *mode == "opaque",
                attempts: HashMap::new(),
                write_attempt: None,
                write_worker: None,
                leaves: Vec::new(),
                v1_window: None,
                renew_layout: None,
                refresh_pending: false,
                pending_pids: HashMap::new(),
                retiring_v1_groups: Vec::new(),
                last_death: None,
                burst_until: None,
                last_dirty: None,
                ever_armed: false,
            });
            Ok(response)
        }
        ("SCOPE_PID_COVERED", [token, pid, birth]) => {
            let token = token.parse::<i32>().map_err(|_| invalid())?;
            let pid = pid.parse::<i32>().map_err(|_| invalid())?;
            let birth = birth.parse::<u64>().map_err(|_| invalid())?;
            let s = &ledger.active[index.ok_or_else(invalid)?];
            let Some(h) = &s.hold else {
                return Ok("RESCAN");
            };
            if blocked()
                || !s.exclusive
                || s.token != token
                || birth == 0
                || pid <= 0
                || !same_process(pid, birth)
                || parse_status_uid_c(pid) != s.uid
            {
                return Ok("RESCAN");
            }
            // Read-only effective suspension, never authority to thaw the leaf.
            Ok(if held_pid_frozen(c, h, pid, birth)? {
                "COVERED"
            } else {
                "RESCAN"
            })
        }
        ("SCOPE_OBSERVER_EVENT", [uid, token, pid, event, owned @ ..]) if owned.len() <= 1 => {
            let uid = uid.parse::<i32>().map_err(|_| invalid())?;
            let token = token.parse::<i32>().map_err(|_| invalid())?;
            let pid = pid.parse::<i32>().map_err(|_| invalid())?;
            let s = &mut ledger.active[index.ok_or_else(invalid)?];
            if blocked()
                || uid != s.uid
                || token != s.token
                || !matches!(*event, "death" | "refresh" | "bound")
                || (pid <= 0 && (pid != -1 || *event == "death"))
            {
                return Err(invalid());
            }
            if !owned.is_empty() && *event != "death" {
                return Err(invalid());
            }
            // A transient restart must also invalidate a quiet IME write between scans.
            s.quiet_nonce = None;
            // logd can deliver start after AMS death. A stale hint has no
            // coverage authority and must not serialize the next live PID
            // behind a package scan. Preserve all pending read obligations.
            if !busy
                && pid > 0
                && matches!(*event, "refresh" | "bound")
                && may_refresh_leaf_event(s)
                && departed_pid(pid, read_proc_start_time(pid))
            {
                log_restart_boundary(format_args!(
                    "CGFREEZER_STALE_LEAF_EVENT pid={pid} event={event}"
                ));
                return Ok("INVALIDATED");
            }
            // Both cpuacct and unified leaf creation can precede argv or credentials.
            // A package scan cannot resolve that exact child yet and would
            // block rename/bound events on the same native request stream.
            if !busy
                && pid > 0
                && matches!(*event, "refresh" | "bound")
                && may_refresh_leaf_event(s)
                && (cgfb_ensure_global(false) == CgFreezeBackend::V1
                    || (*event == "refresh"
                        && cgfb_ensure_global(false) == CgFreezeBackend::V2
                        && cg_v2_dir_for_pid(pid)
                            .is_some_and(|leaf| leaf.ends_with(format!("uid_{uid}/pid_{pid}")))))
            {
                if let Some(birth) = read_proc_start_time(pid) {
                    let observed_uid = parse_status_uid_c(pid);
                    let identity_pending = observed_uid == 0
                        || (observed_uid == uid
                            && snapshot_package_target(pid, pkg, user).is_none_or(|target| {
                                target.uid != uid || target.start_time != birth
                            }));
                    // A fully identified v1 leader can be handled by the exact
                    // observer. TARGET is a dispatch hint only. Do not allow
                    // this shortcut to certify coverage or skip a guarded scan.
                    let target_v1 = observed_uid == uid
                        && !identity_pending
                        && cgfb_ensure_global(false) == CgFreezeBackend::V1
                        && cgfb_select_for_pid(pid, false) == CgFreezeBackend::V1;
                    if (identity_pending || target_v1)
                        && !departed_pid(pid, Some(birth))
                        && same_process(pid, birth)
                    {
                        if s.pending_pids.len() >= 256 && !s.pending_pids.contains_key(&pid) {
                            s.pending_pids
                                .retain(|pid, birth| !departed_pid(*pid, Some(*birth)));
                            if s.pending_pids.len() >= 256 {
                                return Err(invalid());
                            }
                        }
                        s.pending_pids.insert(pid, birth);
                        if target_v1 {
                            return Ok("TARGET");
                        }
                        // Keep pending proof for guarded reads. This reply
                        // never certifies suspension, even if no later event arrives.
                        let backend = cgfb_ensure_global(false).name();
                        log_restart_boundary(format_args!(
                            "CGFREEZER_IDENTITY_PENDING backend={backend} package={pkg} pid={pid}"
                        ));
                        return Ok("INVALIDATED");
                    }
                }
            }
            // A leaf-only scope can freeze the exact identified v2 PID before
            // sampling the package. Keep full coverage checks at guarded reads.
            let v2_identity = if !busy
                && pid > 0
                && matches!(*event, "refresh" | "bound")
                && may_refresh_leaf_event(s)
                && cgfb_select_for_pid(pid, false) == CgFreezeBackend::V2
            {
                snapshot_package_target(pid, pkg, user).filter(|identity| identity.uid == uid)
            } else {
                None
            };
            if let Some(identity) = v2_identity {
                if s.pending_pids.get(&pid) == Some(&identity.start_time)
                    && cg_v2_dir_for_pid(pid).is_some_and(|leaf| {
                        let ctrl = leaf.join("cgroup.freeze");
                        cgroup_lease::owns_frozen_leaf(pid, uid, identity.start_time, &ctrl)
                    })
                {
                    return Ok("COVERED");
                }
                if !s.pending_pids.contains_key(&pid) && s.pending_pids.len() >= 256 {
                    return Err(invalid());
                }
                s.pending_pids.insert(pid, identity.start_time);
                return Ok("TARGET");
            }
            if *event == "bound" {
                if !busy
                    && may_refresh_leaf_event(s)
                    && parse_status_uid_c(pid) == uid
                    && cgfb_select_for_pid(pid, false) == CgFreezeBackend::V1
                {
                    if let Some(birth) = read_proc_start_time(pid) {
                        if !s.pending_pids.contains_key(&pid) && s.pending_pids.len() >= 256 {
                            return Err(invalid());
                        }
                        s.pending_pids.insert(pid, birth);
                    }
                    return Ok("RESCAN");
                }
                if !s.backup_only
                    || !s.restart_recheck.as_ref().is_some_and(|wait| {
                        wait.pid == pid
                            && same_process(pid, wait.birth)
                            && parse_status_uid_c(pid) == uid
                    })
                {
                    return Ok("RESCAN");
                }
                if busy {
                    s.refresh_pending = true;
                    return Ok("INVALIDATED");
                }
                reacquire_parent(c, s)?;
                return Ok(if s.hold.is_some() {
                    "COVERED"
                } else {
                    "INVALIDATED"
                });
            }
            if !s.exclusive
                || (!s.backup_only
                    && !s.respawn_guard
                    && s.hold.is_none()
                    && s.renew_layout.is_none())
            {
                return Ok("RESCAN");
            }
            if *event == "death" && s.last_death.is_none_or(|(last, _)| last != pid) {
                let now = Instant::now();
                if s.last_death
                    .is_some_and(|(_, when)| now.duration_since(when) < Duration::from_secs(1))
                {
                    s.burst_until = Some(now + Duration::from_millis(750));
                }
                s.last_death = Some((pid, now));
            }
            if *event == "death"
                && (s.backup_only || may_refresh_leaf_event(s))
                && s.attempts.is_empty()
                && s.write_attempt.is_none()
                && s.write_worker.is_none()
            {
                if let Some(birth) = owned.first() {
                    let birth = birth.parse::<u64>().map_err(|_| invalid())?;
                    match release_v1_killed_member(s,pid,birth) {
                        Ok(true)=>log_restart_boundary(format_args!(
                            "CGFREEZER_V1_KILLED_MEMBER_RELEASED package={} uid={} pid={pid}",s.pkg,uid)),
                        Ok(false)=>{},
                        Err(error)=>cgfreezer_stderr(format_args!(
                            "CGFREEZER_V1_KILLED_MEMBER_RETAINED package={} pid={pid} reason={error}",s.pkg)),
                    }
                }
                // A PID death does not certify coverage. Existing kernel
                // watches and the next process event still reconcile the
                // scope; a departed PID need not delay that event's scan.
                return Ok("INVALIDATED");
            }
            let mut departed = false;
            if pid > 0 && *event != "death" {
                if !s.pending_pids.contains_key(&pid) && s.pending_pids.len() >= 256 {
                    return Err(invalid());
                }
                if let Some(birth) = read_proc_start_time(pid) {
                    departed = matches!(proc_state_char_rs(pid), 'Z' | 'X' | 'x')
                        && same_process(pid, birth);
                    if !departed {
                        // A named process already held under our v2 parent
                        // needs an exact-member check, without a package-wide scan.
                        if s.backup_only
                            && !busy
                            && s.attempts.is_empty()
                            && s.pending_pids.is_empty()
                            && parse_status_uid_c(pid) == uid
                            && read_cmdline_c(pid, 512)
                                .is_some_and(|name| is_package_process_name(&name, pkg))
                            && s.hold
                                .as_ref()
                                .is_some_and(|h| held_pid_frozen(c, h, pid, birth).unwrap_or(false))
                        {
                            return Ok("COVERED");
                        }
                        s.pending_pids.insert(pid, birth);
                        if *event == "refresh"
                            && !busy
                            && may_refresh_leaf_event(s)
                            && !s
                                .v1_window
                                .as_ref()
                                .is_some_and(|window| window.covers_pid(pid, birth))
                            && parse_status_uid_c(pid) == uid
                            && same_process(pid, birth)
                            && cgfb_select_for_pid(pid, false) == CgFreezeBackend::V1
                        {
                            // The checked package refresh is already responsible for the new v1 PID.
                            // Keep the exact birth queued for any later coverage certification.
                            return Ok("RESCAN");
                        }
                    }
                } else if matches!(fs::symlink_metadata(format!("/proc/{pid}")), Err(e) if e.kind() == io::ErrorKind::NotFound)
                {
                    departed = true;
                } else {
                    return Err(invalid());
                }
            }
            if (*event == "death" || busy || departed) && !s.attempts.is_empty() {
                note_breach(&c.root, user, pkg)?;
            }
            if busy {
                s.refresh_pending = true;
                return Ok("INVALIDATED");
            }
            if *event == "refresh" && pid > 0 && parse_status_uid_c(pid) == 0 {
                // Let the exact blocked Zygote child specialize before doing a
                // global process scan that cannot certify it yet.
                yield_parent_for_specialization(c, s)?;
                if s.restart_recheck.is_some() {
                    return Ok("INVALIDATED");
                }
            }
            // An argv transition can occur between the two identity
            // snapshots above. A fresh exact event is still required. Do
            // not make a package-wide proc scan on the daemon event thread.
            if *event == "refresh"
                && pid > 0
                && may_refresh_leaf_event(s)
                && cgfb_ensure_global(false) == CgFreezeBackend::V2
            {
                // am_proc_start can arrive before the new leaf exists. Never
                // serialize a live rename behind a synchronous /proc walk on
                // the sole daemon reader. Keep the pending birth and require
                // the observer to revalidate this exact PID or do its full
                // RESCAN. Neither the hint nor this reply certifies coverage.
                let published = cg_v2_dir_for_pid(pid)
                    .is_some_and(|leaf| leaf.ends_with(format!("uid_{uid}/pid_{pid}")));
                if published
                    || (!departed
                        && s.pending_pids.get(&pid).is_some_and(|birth| {
                            same_process(pid, *birth)
                                && matches!(parse_status_uid_c(pid), u if u == 0 || u == uid)
                        }))
                {
                    if !published {
                        log_restart_boundary(format_args!("CGFREEZER_PRELEAF_RESCAN pid={pid}"));
                    }
                    return Ok("RESCAN");
                }
            }
            // A scope can acknowledge a covered callback without starting a
            // redundant freeze worker. This reply does not seal any archive.
            let state = if *event == "death" {
                sample_coverage(c, s)?
            } else {
                covered(c, s)?
            };
            yield_parent_for_specialization(c, s)?;
            if s.restart_recheck.is_some() {
                return Ok("INVALIDATED");
            }
            // A legacy guarded read already lost its proof. A stale callback or a child
            // blocked before specialization must wait for a fresh read boundary.
            // A live, uncovered process still uses the ordinary refresh worker.
            if state == Coverage::Exposed
                && *event == "refresh"
                && s.backup_only
                && !s.attempts.is_empty()
                && (departed
                    || s.hold.as_ref().is_some_and(|h| {
                        blocked_specialization(&h.lease.path()).is_ok_and(|pid| pid.is_some())
                    }))
            {
                log_restart_boundary(format_args!(
                    "CGFREEZER_OBSERVER_REFRESH_DEFERRED package={} uid={} pid={} departed={}",
                    s.pkg, uid, pid, departed
                ));
                return Ok("INVALIDATED");
            }
            match state {
                Coverage::Frozen => Ok("COVERED"),
                Coverage::Exposed if *event == "refresh" => Ok("RESCAN"),
                Coverage::Exposed => Ok("INVALIDATED"),
                Coverage::Unsupported | Coverage::EmptyLeaf => Ok("RESCAN"),
            }
        }
        ("SCOPE_PROCESS_DIED", [uid, token, pid]) => {
            let uid = uid.parse::<i32>().map_err(|_| invalid())?;
            let token = token.parse::<i32>().map_err(|_| invalid())?;
            let pid = pid.parse::<i32>().map_err(|_| invalid())?;
            let s = &mut ledger.active[index.ok_or_else(invalid)?];
            if busy
                || blocked()
                || !s.exclusive
                || s.hold.is_none()
                || s.uid != uid
                || s.token != token
                || pid <= 0
            {
                return Err(invalid());
            }
            if !s.attempts.is_empty() {
                note_breach(&c.root, user, pkg)?;
            }
            // This is an invalidation receipt, not a freeze receipt. A dying
            // PID can still exist in procfs. Never signal it or attribute its
            // number to the next process. Birth events cover its replacement.
            match sample_coverage(c, s)? {
                Coverage::Frozen => Ok("COVERED"),
                Coverage::Exposed => Ok("INVALIDATED"),
                Coverage::Unsupported | Coverage::EmptyLeaf => Ok("RESCAN"),
            }
        }
        ("SCOPE_END", [uid, token]) => {
            let uid = uid.parse::<i32>().map_err(|_| invalid())?;
            let token = token.parse::<i32>().map_err(|_| invalid())?;
            let Some(i) = index else {
                return Ok("RELEASED");
            };
            let s = &mut ledger.active[i];
            if token != s.token || (uid != -1 && s.uid != uid) {
                return Err(invalid());
            }
            if let Some(worker) = &s.write_worker {
                stop_writer(worker)?;
                s.write_worker = None;
            }
            if let Some(h) = s
                .restart_recheck
                .as_ref()
                .and_then(|wait| wait.parked.as_ref())
            {
                h.retire_parked(c)?;
            }
            if let Some(h) = &s.hold {
                if release_inner(&c.root, &h.lease, Some(&h.ctrl), true).is_err() {
                    block("scope_release_watch_cleanup_failed");
                    return Err(invalid());
                }
                // Descendant socket workers may briefly inherit the daemon's
                // fd. Explicit shutdown also wakes its guardian in that case.
                let _ = h.guardian.shutdown(Shutdown::Both);
            }
            let s = ledger.active.remove(i);
            for (nonce, _) in s.attempts {
                // Only FINISH proves the producer has closed its reads. Never
                // pre-authorize a still-open producer across the normal thaw.
                ledger.seal((user, s.pkg.clone(), nonce));
            }
            Ok("RELEASED")
        }
        ("ATTEMPT_WRITER", [nonce, pid, birth]) if valid_nonce(nonce) => {
            let s = &mut ledger.active[index.ok_or_else(invalid)?];
            if blocked()
                || s.hold.is_none()
                || s.write_worker.is_some()
                || s.write_attempt.as_deref() != Some(*nonce)
                || s.attempts.get(*nonce).copied() != Some(generation(&c.root, user, pkg)?)
            {
                return Err(invalid());
            }
            let pid: i32 = pid.parse().map_err(|_| invalid())?;
            let birth: u64 = birth.parse().map_err(|_| invalid())?;
            if pid <= 1 || parse_status_uid_c(pid) != 0 {
                return Err(invalid());
            }
            s.write_worker = Some(identity_fd(pid, birth)?);
            Ok("REGISTERED")
        }
        ("ATTEMPT_STATUS", [nonce, phase, token]) if valid_nonce(nonce) => {
            let s = &mut ledger.active[index.ok_or_else(invalid)?];
            if blocked() || busy {
                return Ok("BUSY");
            }
            if !s.respawn_guard || !s.exclusive || !app_uid(user, s.uid) {
                return Ok("UNPROTECTED");
            }
            if s.token.to_string() != *token {
                return Ok("STALE");
            }
            // Read-only restore admission. The fourth field is the UID from
            // the live observer. Never issue a write lease or consume a nonce.
            if *phase == "quiet-probe" {
                if *nonce != s.uid.to_string()
                    || s.quiet_nonce.is_some()
                    || s.refresh_pending
                    || !s.pending_pids.is_empty()
                    || !s.leaves.is_empty()
                    || s.last_dirty.is_some()
                    || s.last_death.is_some()
                    || s.restart_recheck.is_some()
                    || !s.attempts.is_empty()
                    || s.write_attempt.is_some()
                    || !uid_pids(s.uid as u32)?.is_empty()
                {
                    return Ok("LIVE");
                }
                return Ok("QUIET");
            }
            // End retires only its own nonce even on LIVE or a scan error.
            // It must still report the failed admission to the writer.
            let ending = retire_quiet_nonce(&mut s.quiet_nonce, phase, nonce);
            if !s.attempts.is_empty() || !uid_pids(s.uid as u32)?.is_empty() {
                return Ok("LIVE");
            }
            match *phase {
                "quiet-start" if s.quiet_nonce.is_none() => s.quiet_nonce = Some((*nonce).into()),
                "quiet-check" if s.quiet_nonce.as_deref() == Some(*nonce) => (),
                "quiet-end" if ending => (),
                _ => return Ok("DIRTY"),
            }
            Ok("QUIET")
        }
        ("ATTEMPT_STATUS", [nonce]) if valid_nonce(nonce) => {
            let key = (user, (*pkg).to_owned(), (*nonce).to_owned());
            if ledger.sealed.contains_key(&key) {
                return Ok("DIRTY");
            }
            let Some(start) = index.and_then(|i| ledger.active[i].attempts.get(*nonce)) else {
                return Ok("DONE");
            };
            Ok(if generation(&c.root, user, pkg)? == *start {
                "ARMED"
            } else {
                "DIRTY"
            })
        }
        ("ATTEMPT_BEGIN" | "ATTEMPT_FINISH" | "ATTEMPT_ABORT", [nonce]) if valid_nonce(nonce) => {
            let key = (user, (*pkg).to_owned(), (*nonce).to_owned());
            if *op != "ATTEMPT_BEGIN" {
                if ledger.sealed.remove(&key).is_some() {
                    return Ok(if *op == "ATTEMPT_ABORT" {
                        "CLEAN"
                    } else {
                        "DIRTY"
                    });
                }
            }
            let Some(i) = index else {
                return if *op == "ATTEMPT_ABORT" {
                    Ok("CLEAN")
                } else if *op == "ATTEMPT_BEGIN" {
                    Ok("UNGUARDED")
                } else {
                    Err(invalid())
                };
            };
            let s = &mut ledger.active[i];
            if *op != "ATTEMPT_BEGIN" && s.write_attempt.as_deref() == Some(*nonce) {
                if *op == "ATTEMPT_FINISH" {
                    match &s.hold {
                        Some(h) => {
                            let mut watches = [poll_fd(&h.events, 2 | 8), poll_fd(&h.guardian, 1)];
                            if wait_ready(&mut watches, 0)? > 0 {
                                note_breach(&c.root, user, pkg)?;
                            }
                        }
                        None => note_breach(&c.root, user, pkg)?,
                    }
                }
                s.write_attempt = None;
                s.write_worker = None;
            }
            if *op == "ATTEMPT_ABORT" {
                s.attempts.remove(*nonce);
                if s.attempts.is_empty() {
                    s.v1_window = None;
                }
                return Ok("CLEAN");
            }
            if blocked() {
                return Err(invalid());
            }
            if *op == "ATTEMPT_BEGIN" {
                if s.v1_window.is_some() && !s.attempts.is_empty() {
                    return Ok("UNSTABLE");
                }
                if write
                    && (s.backup_only
                        || s.respawn_guard
                        || !s.exclusive
                        || s.hold.is_none()
                        || s.write_attempt.is_some())
                {
                    return Ok("UNSUPPORTED");
                }
                if s.attempts.contains_key(*nonce)
                    || ledger.sealed.contains_key(&key)
                    || s.attempts.len() >= 256
                {
                    return Err(invalid());
                }
                // A refresh worker may still be reconciling a new PID when the
                // producer retries a dirty read. No nonce has been armed yet.
                let verified_scope =
                    s.ever_armed || (s.exclusive && (s.hold.is_some() || s.renew_layout.is_some()));
                // Delay this item's reread only during an observed burst. An
                // ordinary first read, or another entry, pays no quiet period.
                // Periodically re-probe even under continuous lifecycle noise.
                if retry
                    && s.burst_until.is_some_and(|until| Instant::now() < until)
                    && s.last_dirty
                        .is_some_and(|dirty| dirty.elapsed() < Duration::from_secs(30))
                {
                    return Ok("UNSTABLE");
                }
                if busy {
                    return if verified_scope {
                        Ok("UNSTABLE")
                    } else {
                        Err(invalid())
                    };
                }
                match covered(c, s)? {
                    Coverage::Frozen => {}
                    Coverage::EmptyLeaf if s.ever_armed => return Ok("NO_PIDS"),
                    Coverage::Unsupported | Coverage::EmptyLeaf => return Ok("UNSUPPORTED"),
                    Coverage::Exposed if verified_scope || s.v1_window.is_some() => {
                        yield_parent_for_specialization(c, s)?;
                        return Ok("UNSTABLE");
                    }
                    _ => return Err(invalid()),
                }
                s.ever_armed = true;
                s.attempts
                    .insert((*nonce).to_owned(), generation(&c.root, user, pkg)?);
                if write {
                    if s.hold.is_none() {
                        s.attempts.remove(*nonce);
                        return Ok("UNSUPPORTED");
                    }
                    s.write_attempt = Some((*nonce).to_owned());
                }
                Ok("ARMED")
            } else {
                let clean = if busy {
                    if !s.attempts.is_empty() {
                        note_breach(&c.root, user, pkg)?;
                    }
                    false
                } else {
                    covered(c, s)? == Coverage::Frozen
                };
                let start = s.attempts.remove(*nonce).ok_or_else(invalid)?;
                if s.attempts.is_empty() {
                    s.v1_window = None;
                }
                Ok(if clean && generation(&c.root, user, pkg)? == start {
                    "CLEAN"
                } else {
                    s.last_dirty = Some(Instant::now());
                    "DIRTY"
                })
            }
        }
        _ => Err(invalid()),
    }
}
pub(crate) fn request(line: &str, busy: bool) -> String {
    let args: Vec<_> = line.split_whitespace().collect();
    let r = context()
        .ok_or_else(invalid)
        .and_then(|c| with_ledger(|ledger| boundary(&c, ledger, &args, busy)));
    let kind = if line.starts_with("SCOPE_") {
        "SCOPE"
    } else {
        "ATTEMPT"
    };
    format!("CGFREEZER_{kind} result={}\n", r.unwrap_or("HARD"))
}
fn start_guardian(root: &Path, lease: &Lease) -> io::Result<(UnixStream, std::process::Child)> {
    let (ours, theirs) = UnixStream::pair()?;
    let fd: OwnedFd = theirs.into();
    let child = Command::new(std::env::current_exe()?)
        .arg0("cgfreezer")
        .arg("backup-uid-watch")
        .arg(root)
        .arg(lease.uid.to_string())
        .arg(lease.token.to_string())
        .stdin(Stdio::from(fd))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()?;
    Ok((ours, child))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn context_fixture() -> Context {
        Context {
            root: PathBuf::from("/invalid-unused-test-scope"),
            owner: 12,
            owner_start: 23,
            daemon: 34,
            daemon_start: 45,
        }
    }

    fn lease_fixture() -> Lease {
        Lease {
            layout: "apps",
            user: 0,
            uid: 10241,
            token: 12,
            pkg: "com.example.test".into(),
            daemon: 34,
            daemon_start: 45,
            owner: 12,
            owner_start: 23,
            dev: 1,
            ino: 22,
            boot: "01234567-89ab-cdef-0123-456789abcdef".into(),
        }
    }
    #[test]
    fn journal_rejects_shared_system_isolated_and_cross_user_identities() {
        let r = lease_fixture();
        assert_eq!(Lease::decode(&r.encode()).unwrap(), r);
        for uid in [999, 20000, 99001, 110241] {
            assert!(Lease::decode(&Lease { uid, ..r.clone() }.encode()).is_err());
        }
        assert!(Lease::decode(
            &Lease {
                pkg: "../example".into(),
                ..r.clone()
            }
            .encode()
        )
        .is_err());
        assert_ne!(r.intent(Path::new("/run")), r.journal(Path::new("/run")));
        assert!(app_uid(1, 110241));
    }

    #[test]
    fn renewal_requires_kernel_confirmation_of_empty_membership() {
        let group =
            std::env::temp_dir().join(format!("speedbackup-empty-uid-{}", std::process::id()));
        fs::create_dir(&group).unwrap();
        let events = group.join("cgroup.events");
        let members = group.join("cgroup.procs");
        fs::write(&events, "populated 0\nfrozen 0\n").unwrap();
        fs::write(&members, "").unwrap();
        assert!(!verify_group_membership(&group, 10241, HashSet::new(), false).unwrap());
        assert!(verify_group_membership(&group, 10241, HashSet::new(), true).unwrap());
        fs::write(&events, "populated 1\nfrozen 0\n").unwrap();
        assert!(!verify_group_membership(&group, 10241, HashSet::new(), true).unwrap());
        fs::write(&events, "populated 0\nfrozen 0\n").unwrap();
        fs::write(&members, format!("{}\n", std::process::id())).unwrap();
        assert!(!verify_group_membership(&group, 10241, HashSet::new(), true).unwrap());
        fs::remove_file(events).unwrap();
        fs::remove_file(members).unwrap();
        fs::remove_dir(group).unwrap();
    }

    #[test]
    fn pidfd_error_alone_is_not_process_death() {
        for flags in [0, 2, 8, 32, 8 | 32] {
            assert!(!pidfd_exit_event(flags));
        }
        for flags in [1, 16, 1 | 16] {
            assert!(pidfd_exit_event(flags));
        }
    }

    #[test]
    fn exited_leaf_rejects_another_thread_or_invalid_membership() {
        assert!(has_only_departed_thread("", 16124));
        assert!(has_only_departed_thread("16124\n", 16124));
        assert!(!has_only_departed_thread("16124\n16125\n", 16124));
        assert!(!has_only_departed_thread("unreadable", 16124));
    }

    #[test]
    fn parent_release_disarms_only_owned_descendant_records() {
        let lease = lease_fixture();
        let r = Record {
            pid: 555,
            uid: lease.uid,
            start: 11,
            dev: 12,
            ino: 13,
            owner: lease.owner,
            owner_start: lease.owner_start,
            daemon: lease.daemon,
            daemon_start: lease.daemon_start,
            worker: 44,
            worker_start: 32,
            path: lease
                .path()
                .join("pid_555/cgroup.freeze")
                .to_str()
                .unwrap()
                .to_owned(),
            process: format!("{}:worker", lease.pkg),
            stopping: false,
        };
        assert!(owns_descendant(&lease, &r));
        for foreign in [
            Record {
                process: format!("{}.sibling", lease.pkg),
                ..r.clone()
            },
            Record {
                uid: lease.uid + 1,
                ..r.clone()
            },
            Record {
                owner_start: r.owner_start + 1,
                ..r.clone()
            },
            Record {
                daemon_start: r.daemon_start + 1,
                ..r.clone()
            },
            Record {
                path: format!(
                    "/sys/fs/cgroup/apps/uid_{}0/pid_555/cgroup.freeze",
                    lease.uid
                ),
                ..r.clone()
            },
            Record {
                path: lease
                    .path()
                    .join("cgroup.freeze")
                    .to_str()
                    .unwrap()
                    .to_owned(),
                ..r.clone()
            },
        ] {
            assert!(!owns_descendant(&lease, &foreign));
        }
    }
    #[test]
    fn private_socket_eof_is_evidence_before_any_pidfd_event() {
        let (mut monitor, mut daemon) = UnixStream::pair().unwrap();
        assert!(!peer_disconnected(&mut monitor, 8).unwrap());
        daemon.write_all(b"x").unwrap();
        assert!(!peer_disconnected(&mut monitor, 1).unwrap());
        drop(daemon);
        assert!(peer_disconnected(&mut monitor, 1).unwrap());
        assert!(!pidfd_exit_event(0));
    }

    #[test]
    fn guardian_cancels_only_its_own_uncommitted_intent() {
        // Live journals require UID 0, the same privilege as this Android test.
        if parse_status_uid_c(std::process::id() as i32) != 0 {
            return;
        }
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root =
            std::env::temp_dir().join(format!("speedbackup-intent-{}-{nonce}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let dir = root.join(".cgroup_leases");
        fs::create_dir(&dir).unwrap();
        let r = lease_fixture();
        r.persist(&root).unwrap();
        let old = Lease {
            daemon_start: r.daemon_start + 1,
            ..r.clone()
        };
        {
            let _lock = journal_lock(&dir).unwrap();
            assert!(discard_intent(&root, &old).is_err());
            assert!(discard_intent(&root, &r).unwrap());
            assert!(!discard_intent(&root, &r).unwrap());
            assert_eq!(
                fs::rename(r.intent(&root), r.journal(&root))
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::NotFound
            );
        }
        fs::remove_file(dir.join(".lock")).unwrap();
        fs::remove_dir(dir).unwrap();
        fs::remove_dir(root).unwrap();
    }

    #[test]
    fn nested_scope_operations_fail_closed_then_restore_ledger() {
        assert!(with_ledger(|_| {
            assert!(with_ledger(|_| Ok(())).is_err());
            assert!(SCOPES.with(|p| p.try_borrow().is_err()));
            Err::<(), _>(invalid())
        })
        .is_err());
        assert!(with_ledger(|_| Ok(())).is_ok());
    }

    #[test]
    fn stale_negative_receipts_do_not_exhaust_attempt_capacity() {
        let mut ledger = Ledger::default();
        for i in 0..300 {
            ledger.seal((0, "com.example.test".into(), format!("tar-{i}")));
        }
        assert_eq!(ledger.sealed.len(), 256);
        let missing = (0..300)
            .map(|i| format!("tar-{i}"))
            .find(|id| {
                !ledger
                    .sealed
                    .contains_key(&(0, "com.example.test".into(), id.clone()))
            })
            .unwrap();
        assert!(boundary(
            &context_fixture(),
            &mut ledger,
            &["ATTEMPT_FINISH", "0", "com.example.test", &missing],
            false
        )
        .is_err());
    }

    #[test]
    fn unfinished_read_is_never_sealed_clean_by_release() {
        let c = context_fixture();
        let mut l = Ledger::default();
        assert_eq!(
            boundary(
                &c,
                &mut l,
                &[
                    "SCOPE_BEGIN",
                    "0",
                    "com.example.test",
                    "10241",
                    "12",
                    "leaf"
                ],
                false
            )
            .unwrap(),
            "LEAF"
        );
        let s = &mut l.active[0];
        s.attempts.insert("tar-one".into(), 0);
        s.attempts.insert("tar-two".into(), 0);
        assert!(boundary(
            &c,
            &mut l,
            &["SCOPE_END", "0", "com.example.test", "-1", "13"],
            false
        )
        .is_err());
        assert_eq!(
            boundary(
                &c,
                &mut l,
                &["SCOPE_END", "0", "com.example.test", "-1", "12"],
                false
            )
            .unwrap(),
            "RELEASED"
        );
        assert!(boundary(
            &c,
            &mut l,
            &["ATTEMPT_FINISH", "1", "com.example.test", "tar-one"],
            false
        )
        .is_err());
        assert_eq!(
            boundary(
                &c,
                &mut l,
                &["ATTEMPT_FINISH", "0", "com.example.test", "tar-one"],
                false
            )
            .unwrap(),
            "DIRTY"
        );
        assert_eq!(
            boundary(
                &c,
                &mut l,
                &["ATTEMPT_ABORT", "0", "com.example.test", "tar-two"],
                false
            )
            .unwrap(),
            "CLEAN"
        );
        assert!(boundary(
            &c,
            &mut l,
            &["ATTEMPT_FINISH", "0", "com.example.test", "tar-two"],
            false
        )
        .is_err());
    }

    #[test]
    fn provider_probe_is_read_only_and_fails_closed() {
        let c = context_fixture();
        let mut l = Ledger::default();
        // A synthetic leaf avoids creating a real cgroup hold.
        let begin = [
            "SCOPE_BEGIN",
            "999",
            "org.example.test",
            "99919999",
            "71",
            "leaf",
        ];
        assert_eq!(boundary(&c, &mut l, &begin, false).unwrap(), "LEAF");
        let mut args = [
            "ATTEMPT_STATUS",
            "999",
            "org.example.test",
            "99919999",
            "quiet-probe",
            "71",
        ];
        assert_eq!(boundary(&c, &mut l, &args, false).unwrap(), "UNPROTECTED");
        l.active[0].exclusive = true;
        l.active[0].respawn_guard = true;
        assert_eq!(boundary(&c, &mut l, &args, false).unwrap(), "QUIET");
        assert!(l.active[0].quiet_nonce.is_none());
        assert_eq!(boundary(&c, &mut l, &args, true).unwrap(), "BUSY");
        args[5] = "72";
        assert_eq!(boundary(&c, &mut l, &args, false).unwrap(), "STALE");
        args[5] = "71";
        args[3] = "99919998";
        assert_eq!(boundary(&c, &mut l, &args, false).unwrap(), "LIVE");
        args[3] = "99919999";
        l.active[0].pending_pids.insert(41, 100);
        assert_eq!(boundary(&c, &mut l, &args, false).unwrap(), "LIVE");
        l.active[0].pending_pids.clear();
        l.active[0].quiet_nonce = Some("prior".into());
        assert_eq!(boundary(&c, &mut l, &args, false).unwrap(), "LIVE");
        assert_eq!(l.active[0].quiet_nonce.as_deref(), Some("prior"));
    }

    #[test]
    fn opaque_package_scope_cannot_certify_any_archive() {
        let c = context_fixture();
        let mut l = Ledger::default();
        let begin = [
            "SCOPE_BEGIN",
            "0",
            "com.example.test",
            "10241",
            "12",
            "opaque",
        ];
        assert_eq!(boundary(&c, &mut l, &begin, false).unwrap(), "LEAF");
        assert_eq!(boundary(&c, &mut l, &begin, false).unwrap(), "LEAF");
        assert_eq!(
            boundary(
                &c,
                &mut l,
                &["ATTEMPT_BEGIN", "0", "com.example.test", "archive"],
                false
            )
            .unwrap(),
            "UNSUPPORTED"
        );
        assert!(l.active[0].attempts.is_empty());
        assert!(boundary(
            &c,
            &mut l,
            &[
                "SCOPE_BEGIN",
                "0",
                "com.example.test",
                "10241",
                "12",
                "leaf"
            ],
            false
        )
        .is_err());
        assert!(boundary(
            &c,
            &mut l,
            &["ATTEMPT_FINISH", "0", "com.example.test", "archive"],
            false
        )
        .is_err());
    }
    #[test]
    fn no_registered_scope_does_not_authorize_a_read_window() {
        let c = context_fixture();
        let mut l = Ledger::default();
        assert_eq!(
            boundary(
                &c,
                &mut l,
                &["ATTEMPT_BEGIN", "0", "com.example.test", "n"],
                false
            )
            .unwrap(),
            "UNGUARDED"
        );
        assert!(boundary(
            &c,
            &mut l,
            &["ATTEMPT_FINISH", "0", "com.example.test", "n"],
            false
        )
        .is_err());
        for invalid in ["", "../a", "a b", &"a".repeat(65)] {
            assert!(!valid_nonce(invalid));
        }
    }
}

struct Hold {
    lease: Lease,
    ctrl: File,
    events: File,
    guardian: UnixStream,
}
// A guardian owns recovery independently of its parent. Reap exited
// children without waiting on a live thaw or running a thread per package.
fn reap_guardian(mut child: std::process::Child) {
    // cgfreezer's daemon loop calls waitpid(-1, WNOHANG) on every pass.
    // Do not retain stale Child handles after that loop reaps a guardian.
    let _ = child.try_wait();
}
impl Hold {
    fn acquire(
        c: &Context,
        user: i32,
        pkg: &str,
        uid: i32,
        token: i32,
        previous_layout: Option<&'static str>,
    ) -> io::Result<Option<Self>> {
        if !app_uid(user, uid) {
            return Ok(None);
        }
        let started = Instant::now();
        let mut chosen = None;
        for layout in ["apps", "root", "app"] {
            let group = uid_path(layout, uid);
            let Ok(ctrl) = control(&group) else { continue };
            // An empty group is eligible only at the layout already verified
            // for this same exclusive UID, never during first admission.
            let allow_empty = previous_layout == Some(layout);
            if !package_contained(pkg, user, uid, &group, allow_empty).unwrap_or(false) {
                continue;
            }
            if bit(&ctrl)? != 0 {
                return Ok(None);
            }
            chosen = Some((layout, group, ctrl, allow_empty));
            break;
        }
        let Some((layout, group, ctrl, allow_empty)) = chosen else {
            return Ok(None);
        };
        let preflight = started.elapsed();
        let Ok((job, start)) = job_identity(&c.root) else {
            return Ok(None);
        };
        if identity_fd(job, start).is_err() {
            return Ok(None);
        }
        let meta = ctrl.metadata()?;
        let lease = Lease {
            user,
            layout,
            pkg: pkg.to_owned(),
            uid,
            token,
            owner: c.owner,
            owner_start: c.owner_start,
            daemon: c.daemon,
            daemon_start: c.daemon_start,
            dev: meta.dev(),
            ino: meta.ino(),
            boot: boot_id()?,
        };
        let mut events = File::open(group.join("cgroup.events"))?;
        let _ = read_events(&mut events)?;
        lease.persist(&c.root)?;
        let guardian_started = Instant::now();
        let (guardian, mut guardian_child) = match start_guardian(&c.root, &lease) {
            Ok(g) => g,
            Err(_) => {
                // No write has been attempted: remove only the intent, never
                // thaw a concurrent pre-existing holder on admission failure.
                let dir = c.root.join(".cgroup_leases");
                let _lock = journal_lock(&dir)?;
                discard_intent(&c.root, &lease)?;
                return Ok(None);
            }
        };
        let mut hold = Self {
            ctrl,
            events,
            guardian,
            lease,
        };
        let guardian_spawned = started.elapsed();
        let result = (|| -> io::Result<bool> {
            let dir = c.root.join(".cgroup_leases");
            let _lock = journal_lock(&dir)?;
            if hold.lease.current(&c.root)?.is_some()
                || !hold.lease.same_inode(&control(&group)?)?
                || !package_contained(pkg, user, uid, &group, allow_empty)?
                || bit(&hold.ctrl)? != 0
            {
                // Still pre-write. Remove only this intent while holding the
                // same lock the crash guardian uses.
                discard_intent(&c.root, &hold.lease)?;
                return Ok(false);
            }
            // The guardian authenticates the intent independently while we
            // verify the process tree. Both must succeed before any write.
            let membership_checked = started.elapsed();
            let remaining = Duration::from_secs(3).saturating_sub(guardian_started.elapsed());
            let mut reply = [0];
            if remaining.is_zero()
                || hold.guardian.set_read_timeout(Some(remaining)).is_err()
                || hold.guardian.read_exact(&mut reply).is_err()
                || reply != *b"R"
                || wait_ready(&mut [poll_fd(&hold.guardian, 1)], 0)? != 0
                || !hold.lease.same_inode(&control(&group)?)?
                || bit(&hold.ctrl)? != 0
            {
                discard_intent(&c.root, &hold.lease)?;
                return Ok(false);
            }
            let guardian_ready = started.elapsed();
            fs::rename(hold.lease.intent(&c.root), hold.lease.journal(&c.root))?;
            sync_dir(&dir)?;
            set_bit(&hold.ctrl, 1)?;
            let requested = started.elapsed();
            if !package_contained(pkg, user, uid, &group, allow_empty)? {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            let post_write = started.elapsed();
            hold.confirm_frozen(&group)?;
            let kernel_confirmed = started.elapsed();
            if !package_contained(pkg, user, uid, &group, allow_empty)? {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            if previous_layout.is_some() {
                let finished = started.elapsed();
                log_restart_boundary(format_args!(
                    "CGFREEZER_UID_RENEW_TIMING package={pkg} uid={uid} preflightMs={} guardianSpawnMs={} preWriteMembershipMs={} guardianWaitMs={} requestMs={} postWriteMembershipMs={} kernelConfirmMs={} finalMembershipMs={} totalMs={}",
                    preflight.as_millis(),
                    (guardian_spawned - preflight).as_millis(),
                    (membership_checked - guardian_spawned).as_millis(),
                    (guardian_ready - membership_checked).as_millis(),
                    (requested - guardian_ready).as_millis(),
                    (post_write - requested).as_millis(),
                    (kernel_confirmed - post_write).as_millis(),
                    (finished - kernel_confirmed).as_millis(),
                    finished.as_millis()
                ));
            }
            Ok(true)
        })();
        match result {
            Ok(true) => {
                reap_guardian(guardian_child);
                Ok(Some(hold))
            }
            Ok(false) => {
                let _ = guardian_child.kill();
                let _ = guardian_child.wait();
                Ok(None)
            }
            Err(e) => {
                // If release fails, keep the independent recovery guardian.
                if let Err(err) = release(&c.root, &hold.lease, Some(&hold.ctrl)) {
                    reap_guardian(guardian_child);
                    return Err(err);
                }
                // Keep the socket live until the intent is gone. If the lock
                // or unlink fails, EOF hands recovery to the existing watcher.
                let cleanup = (|| -> io::Result<()> {
                    let _lock = journal_lock(&c.root.join(".cgroup_leases"))?;
                    discard_intent(&c.root, &hold.lease)?;
                    Ok(())
                })();
                if let Err(error) = cleanup {
                    reap_guardian(guardian_child);
                    return Err(error);
                }
                let _ = guardian_child.kill();
                let _ = guardian_child.wait();
                if e.kind() == io::ErrorKind::WouldBlock {
                    Ok(None)
                } else {
                    Err(e)
                }
            }
        }
    }
    fn check_ownership(&self, c: &Context, parked: bool) -> io::Result<()> {
        let owner_matches = if parked {
            self.lease.current(&c.root)?.is_none()
                && read_lease(&self.lease.intent(&c.root))? == self.lease
        } else {
            self.lease.current(&c.root)?.as_ref() == Some(&self.lease)
        };
        if wait_ready(&mut [poll_fd(&self.guardian, 1)], 0)? != 0 || !owner_matches {
            return Err(invalid());
        }
        let group = self.lease.path();
        let current_events = File::open(group.join("cgroup.events"))?.metadata()?;
        let pinned_events = self.events.metadata()?;
        if !self.lease.same_inode(&control(&group)?)?
            || (current_events.dev(), current_events.ino())
                != (pinned_events.dev(), pinned_events.ino())
        {
            // The replacement is never touched with this lease.
            return Err(io::ErrorKind::NotFound.into());
        }
        Ok(())
    }

    // Caller holds the journal lock. The parked intent cannot authorize thaw
    // during crash recovery if another owner sets the bit while we are parked.
    fn park(&self, c: &Context) -> io::Result<()> {
        set_bit(&self.ctrl, 0)?;
        fs::rename(self.lease.journal(&c.root), self.lease.intent(&c.root))?;
        sync_dir(&c.root.join(".cgroup_leases"))
    }

    fn retire_parked(&self, c: &Context) -> io::Result<()> {
        let _lock = journal_lock(&c.root.join(".cgroup_leases"))?;
        discard_intent(&c.root, &self.lease)?;
        let _ = self.guardian.shutdown(Shutdown::Both);
        Ok(())
    }

    fn refreeze(&mut self, c: &Context) -> io::Result<bool> {
        let group = self.lease.path();
        let start = Instant::now();
        let _lock = journal_lock(&c.root.join(".cgroup_leases"))?;
        self.check_ownership(c, true)?;
        if bit(&self.ctrl)? != 0 {
            // An external freeze on the same inode does not belong to us.
            return Err(io::ErrorKind::NotFound.into());
        }
        if !package_contained(
            &self.lease.pkg,
            self.lease.user,
            self.lease.uid,
            &group,
            true,
        )? {
            return Ok(false);
        }
        self.check_ownership(c, true)?;
        if bit(&self.ctrl)? != 0 {
            return Err(io::ErrorKind::NotFound.into());
        }
        fs::rename(self.lease.intent(&c.root), self.lease.journal(&c.root))?;
        sync_dir(&c.root.join(".cgroup_leases"))?;
        set_bit(&self.ctrl, 1)?;
        if let Err(e) = self.confirm_frozen(&group) {
            if e.kind() == io::ErrorKind::WouldBlock {
                self.park(c)?;
                return Ok(false);
            }
            return Err(e);
        }
        if !package_contained(
            &self.lease.pkg,
            self.lease.user,
            self.lease.uid,
            &group,
            true,
        )? {
            self.park(c)?;
            return Ok(false);
        }
        self.check_ownership(c, false)?;
        if bit(&self.ctrl)? != 1
            || parse_events_value(&read_events(&mut self.events)?, "frozen") != '1'
        {
            return Err(invalid());
        }
        log_restart_boundary(format_args!(
            "CGFREEZER_UID_REARM_EXISTING package={} uid={} elapsedMs={}",
            self.lease.pkg,
            self.lease.uid,
            start.elapsed().as_millis()
        ));
        Ok(true)
    }

    fn confirm_frozen(&mut self, group: &Path) -> io::Result<()> {
        let deadline = Instant::now() + Duration::from_secs(1);
        let effective = loop {
            let value = parse_events_value(&read_events(&mut self.events)?, "frozen");
            let remaining = deadline.saturating_duration_since(Instant::now());
            if value != '0' || remaining.is_zero() {
                break value;
            }
            let mut events = [poll_fd(&self.events, 2 | 8)];
            wait_ready(&mut events, remaining.as_millis().max(1) as i32)?;
            if events[0].revents & (16 | 32) != 0 {
                return Err(io::ErrorKind::NotFound.into());
            }
        };
        let current_events = File::open(group.join("cgroup.events"))?.metadata()?;
        let pinned_events = self.events.metadata()?;
        if !self.lease.same_inode(&control(group)?)? || bit(&self.ctrl)? != 1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "uid_freezer_request_changed",
            ));
        }
        if (current_events.dev(), current_events.ino())
            != (pinned_events.dev(), pinned_events.ino())
        {
            return Err(io::ErrorKind::NotFound.into());
        }
        match effective {
            '1' => {
                log_restart_boundary(format_args!(
                    "CGFREEZER_UID_KERNEL_FROZEN package={} uid={}",
                    self.lease.pkg, self.lease.uid
                ));
                Ok(())
            }
            '0' => Err(io::ErrorKind::WouldBlock.into()),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "uid_cgroup_events_missing_frozen",
            )),
        }
    }
    fn check(&mut self, c: &Context, armed: bool) -> io::Result<()> {
        let mut p = [poll_fd(&self.guardian, 1)];
        if wait_ready(&mut p, 0)? != 0 {
            release(&c.root, &self.lease, Some(&self.ctrl))?;
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "uid_freezer_guardian_disconnected",
            ));
        }
        let group = self.lease.path();
        if !self.lease.same_inode(&control(&group)?)? {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "uid_freezer_control_inode_changed",
            ));
        }
        let mut pending = [poll_fd(&self.events, 2 | 8)];
        let signaled = wait_ready(&mut pending, 0)? > 0;
        let events = if signaled {
            read_events(&mut self.events)?
        } else {
            // Keep notifications queued on the pinned fd. A fresh snapshot
            // must still describe the exact inode registered for this hold.
            let mut fresh = File::open(group.join("cgroup.events"))?;
            let actual = fresh.metadata()?;
            let pinned = self.events.metadata()?;
            if (actual.dev(), actual.ino()) != (pinned.dev(), pinned.ino()) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "uid_freezer_events_inode_changed",
                ));
            }
            read_events(&mut fresh)?
        };
        let requested = bit(&self.ctrl)? == 1;
        let effective = parse_events_value(&events, "frozen");
        if !matches!(effective, '0' | '1') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "uid_cgroup_events_missing_frozen",
            ));
        }
        if requested {
            // A birth or departure can briefly change effective coverage while
            // the kernel still owns the freeze request. Invalidate the read
            // and leave that request in place instead of issuing another
            // freeze and treating its convergence delay as lease loss.
            if effective == '0' || (signaled && armed) {
                note_breach(&c.root, self.lease.user, &self.lease.pkg)?;
            }
            return if effective == '1' {
                Ok(())
            } else {
                Err(io::ErrorKind::WouldBlock.into())
            };
        }
        note_breach(&c.root, self.lease.user, &self.lease.pkg)?;
        if !package_contained(
            &self.lease.pkg,
            self.lease.user,
            self.lease.uid,
            &group,
            true,
        )? {
            return Err(io::Error::from(io::ErrorKind::WouldBlock));
        }
        // Never re-arm after the crash guardian has retired this ownership.
        let dir = c.root.join(".cgroup_leases");
        let _lock = journal_lock(&dir)?;
        if self.lease.current(&c.root)?.as_ref() != Some(&self.lease) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "uid_freezer_journal_changed",
            ));
        }
        set_bit(&self.ctrl, 1)?;
        self.confirm_frozen(&group)?;
        cgfreezer_stderr(format_args!(
            "CGFREEZER_UID_BREACH package={} uid={} refrozen=true",
            self.lease.pkg, self.lease.uid
        ));
        Ok(())
    }
}
