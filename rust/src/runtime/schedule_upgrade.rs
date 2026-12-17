//! Deployment-only handoff. No work on timer wake, app selection or transfer.
use super::*;
use speedbackup_native_rs::{pidfd_open, poll, syscall, PollFd, POLLIN, SIGTERM};
use std::os::unix::fs::MetadataExt;

fn lock_owner(locks: &str, dev: u64, ino: u64) -> Option<i32> {
    let major = (dev >> 8) & 0xfff;
    let minor = (dev & 255) | ((dev >> 12) & 0xffffff00);
    locks.lines().find_map(|row| {
        let mut fields = row.split_ascii_whitespace();
        fields.next()?;
        if fields.next()? != "FLOCK" || fields.next()? != "ADVISORY" || fields.next()? != "WRITE" {
            return None;
        }
        let pid = fields.next()?.parse::<i32>().ok()?;
        let mut key = fields.next()?.split(':');
        (pid > 1
            && u64::from_str_radix(key.next()?, 16).ok()? == major
            && u64::from_str_radix(key.next()?, 16).ok()? == minor
            && key.next()?.parse::<u64>().ok()? == ino)
            .then_some(pid)
    })
}
fn same_file(a: &fs::Metadata, b: &fs::Metadata) -> bool {
    a.dev() == b.dev() && a.ino() == b.ino()
}
fn owner(lock: &fs::Metadata) -> io::Result<i32> {
    lock_owner(&fs::read_to_string("/proc/locks")?, lock.dev(), lock.ino())
        .ok_or_else(|| io::Error::other("unverified schedule lock owner"))
}
fn same_image(old: &Path, new: &Path) -> io::Result<bool> {
    use std::io::Read;
    let mut a = fs::File::open(old)?;
    let mut b = fs::File::open(new)?;
    let (ma, mb) = (a.metadata()?, b.metadata()?);
    if same_file(&ma, &mb) {
        return Ok(true);
    }
    if ma.len() != mb.len() {
        return Ok(false);
    }
    let mut left = ma.len();
    let mut x = vec![0; 65536];
    let mut y = vec![0; 65536];
    while left > 0 {
        let n = left.min(x.len() as u64) as usize;
        a.read_exact(&mut x[..n])?;
        b.read_exact(&mut y[..n])?;
        if x[..n] != y[..n] {
            return Ok(false);
        }
        left -= n as u64;
    }
    Ok(true)
}
pub(super) fn replace_idle(base: &Path) -> io::Result<()> {
    // Launcher holds this flock across publication. Reuse that open file
    // description when inherited, otherwise take the same lock ourselves.
    let path = base.join("console/active/lock");
    let active = fs::File::open(&path)?;
    let held = fs::metadata("/proc/self/fd/9")
        .is_ok_and(|m| active.metadata().is_ok_and(|a| same_file(&a, &m)));
    if unsafe { flock(if held { 9 } else { active.as_raw_fd() }, 6) } != 0 {
        return Err(io::Error::other("console busy"));
    }
    let root = base.join("schedule");
    let _settings = schedule_lock(&root)?;
    if !root.join("current").is_file() {
        return Ok(());
    }
    let deployed = base.join("tools/speednative");
    if !same_file(&fs::metadata("/proc/self/exe")?, &fs::metadata(&deployed)?) {
        return Err(io::Error::other("superseded deployment"));
    }
    if !daemon_running() {
        return run("ensure");
    }
    let lock = fs::metadata(root.join("daemon.lock"))?;
    let pid = owner(&lock)?;
    let handle = unsafe { OwnedFd::from_raw_fd(pidfd_open(pid)?) };
    let exe = PathBuf::from(format!("/proc/{pid}/exe"));
    let expected = deployed.to_string_lossy();
    let args = fs::read(format!("/proc/{pid}/cmdline"))?;
    let target = fs::read_link(&exe)?;
    if ![
        deployed.clone(),
        PathBuf::from(format!("{expected} (deleted)")),
    ]
    .contains(&target)
        || args != format!("{expected}\0speedscan\0schedule\0listen\0").as_bytes()
        || fs::metadata(format!("/proc/{pid}"))?.uid() != 0
    {
        return Err(io::Error::other("schedule listener identity mismatch"));
    }
    if same_image(&exe, &deployed)? {
        println!("schedule unchanged pid={pid}");
        return Ok(());
    }
    probe_alarm()?;
    if owner(&lock)? != pid || base.join("schedule-due").exists() {
        return Err(io::Error::other("schedule handoff pending"));
    }
    // pidfd_send_signal on Android arm64. Never signal a recycled numeric PID.
    let fd = handle.as_raw_fd();
    if unsafe { syscall(424, fd, SIGTERM, 0usize, 0u32) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut event = PollFd {
        fd,
        events: POLLIN,
        revents: 0,
    };
    if unsafe { poll(&mut event, 1, 2000) } <= 0 && daemon_running() {
        return Err(io::Error::other("schedule exit timeout"));
    }
    run("ensure")?;
    println!("schedule replaced old={pid} new={}", owner(&lock)?);
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn owner_is_exact() {
        let locks="1: FLOCK  ADVISORY  WRITE 21672 fe:31:327490 0 EOF\n2: -> FLOCK ADVISORY WRITE 321 fe:31:327490 0 EOF";
        assert_eq!(lock_owner(locks, 65073, 327490), Some(21672));
        assert_eq!(lock_owner(locks, 65072, 327490), None);
        assert_eq!(lock_owner(locks, 65073, 32749), None);
    }
}
