//! Pin a run to the first confirmed freezer session. No caller may replace
//! an existing pin, including an incomplete one left by a killed writer.
use speedbackup_native_rs::{O_NOFOLLOW_NATIVE, O_NONBLOCK};
use std::{
    fs::{self, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
    time::{Duration, Instant},
};

fn check(condition: bool) -> io::Result<()> {
    if condition {
        Ok(())
    } else {
        Err(io::Error::other("invalid freezer pin"))
    }
}

fn store(root: &Path, reply: &[u8]) -> io::Result<()> {
    check(root.is_absolute())?;
    let dir = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW_NATIVE | O_NONBLOCK)
        .open(root)?;
    let md = dir.metadata()?;
    check(md.is_dir() && md.uid() == 0 && md.mode() & 0o077 == 0)?;
    // Serialize the short create-and-sync interval. No daemon or socket I/O
    // is performed with the directory lock held.
    let limit = Instant::now() + Duration::from_secs(2);
    loop {
        match dir.try_lock() {
            Ok(()) => break,
            Err(fs::TryLockError::WouldBlock) if Instant::now() < limit => {
                std::thread::sleep(Duration::from_millis(5))
            }
            Err(e) => return Err(e.into()),
        }
    }
    use std::os::fd::AsRawFd;
    let path =
        Path::new(&format!("/proc/self/fd/{}", dir.as_raw_fd())).join(".cgroup_integrity_pin");
    let open = || {
        let mut opts = OpenOptions::new();
        opts.read(true).custom_flags(O_NOFOLLOW_NATIVE | O_NONBLOCK);
        opts
    };
    let mut file = match open().create_new(true).write(true).mode(0o600).open(&path) {
        Ok(mut f) => {
            f.write_all(reply)?;
            f.sync_all()?;
            dir.sync_all()?;
            drop(f);
            open().open(&path)?
        }
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => open().open(&path)?,
        Err(e) => return Err(e),
    };
    let pin = file.metadata()?;
    check(
        pin.is_file()
            && pin.uid() == 0
            && pin.nlink() == 1
            && pin.mode() & 0o077 == 0
            && pin.len() == reply.len() as u64,
    )?;
    let mut bytes = Vec::new();
    Read::by_ref(&mut file).take(2049).read_to_end(&mut bytes)?;
    let after = path.symlink_metadata()?;
    let current = root.symlink_metadata()?;
    check(
        bytes == reply
            && (after.dev(), after.ino()) == (pin.dev(), pin.ino())
            && (current.dev(), current.ino()) == (md.dev(), md.ino()),
    )
}
pub(crate) fn run(socket: &str, root: &str) -> i32 {
    run_until(
        socket,
        root,
        std::time::Instant::now() + std::time::Duration::from_secs(6),
    )
}
pub(crate) fn run_until(socket: &str, root: &str, deadline: std::time::Instant) -> i32 {
    match super::bounded_root_until(
        socket,
        "cgroupFreezeIntegrity",
        &[],
        super::guard_integrity_reply,
        deadline,
    ) {
        Ok((0, body)) if store(Path::new(root), &body).is_ok() => 0,
        _ => 74,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, DirBuilderExt};
    #[test]
    fn concurrent_first_pin_cannot_be_replaced() -> io::Result<()> {
        let root = std::env::temp_dir().join(format!("sb-pin-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&root)?;
        let replies = [
            b"CGROUP_INTEGRITY_OK session=abc\n",
            b"CGROUP_INTEGRITY_OK session=xyz\n",
        ];
        let wins = std::thread::scope(|scope| {
            let dir = &root;
            let handles = replies.map(|r| scope.spawn(move || store(dir, r)));
            handles
                .into_iter()
                .filter_map(|h| h.join().ok())
                .filter(Result::is_ok)
                .count()
        });
        assert_eq!(wins, 1);
        let path = root.join(".cgroup_integrity_pin");
        let pinned = fs::read(&path)?;
        store(&root, &pinned)?;
        fs::write(&path, [])?;
        assert!(store(&root, &pinned).is_err());
        fs::remove_file(&path)?;
        symlink(root.join("absent"), &path)?;
        assert!(store(&root, &pinned).is_err());
        assert!(!root.join("absent").exists());
        fs::remove_dir_all(root)
    }
}
