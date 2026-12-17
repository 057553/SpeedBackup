//! Publish generated regular files without truncating an existing FUSE inode.
//! Attributes are adjusted only on a fresh staging inode, never on user trees.
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    os::{
        fd::{AsRawFd, IntoRawFd},
        unix::{
            ffi::OsStrExt,
            fs::{MetadataExt, OpenOptionsExt},
        },
    },
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};
extern "C" {
    fn close(fd: i32) -> i32;
    fn linkat(
        oldfd: i32,
        old: *const std::ffi::c_char,
        newfd: i32,
        new: *const std::ffi::c_char,
        flags: i32,
    ) -> i32;
    fn fchown(fd: i32, uid: u32, gid: u32) -> i32;
    fn fchmod(fd: i32, mode: u32) -> i32;
    fn fgetxattr(
        fd: i32,
        name: *const std::ffi::c_char,
        value: *mut std::ffi::c_void,
        size: usize,
    ) -> isize;
    fn fremovexattr(fd: i32, name: *const std::ffi::c_char) -> i32;
    fn fsetxattr(
        fd: i32,
        name: *const std::ffi::c_char,
        value: *const std::ffi::c_void,
        size: usize,
        flags: i32,
    ) -> i32;
}
fn checked_close(file: File) -> io::Result<()> {
    // Never retry close: an error can still release the descriptor.
    if unsafe { close(file.into_raw_fd()) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}
struct Stage {
    path: PathBuf,
    identity: (u64, u64),
    armed: bool,
}
impl Stage {
    fn matches(&self) -> bool {
        fs::symlink_metadata(&self.path)
            .map(|m| m.is_file() && (m.dev(), m.ino()) == self.identity)
            .unwrap_or(false)
    }
}
impl Drop for Stage {
    fn drop(&mut self) {
        if self.armed && self.matches() {
            let _ = fs::remove_file(&self.path);
        }
    }
}
fn regular(path: &Path) -> io::Result<()> {
    if fs::symlink_metadata(path)?.is_file() {
        Ok(())
    } else {
        Err(io::Error::other("regular file required; symlink rejected"))
    }
}
fn stamp(m: &fs::Metadata) -> (u64, u64, u64, i64, i64, i64, i64) {
    (
        m.dev(),
        m.ino(),
        m.len(),
        m.mtime(),
        m.mtime_nsec(),
        m.ctime(),
        m.ctime_nsec(),
    )
}
// Android arm64 layout checked against the NDK headers during the build.
#[repr(C)]
struct FsStat {
    kind: i64,
    block_size: i64,
    blocks: u64,
    free: u64,
    available: u64,
    files: u64,
    free_files: u64,
    fsid: [i32; 2],
    name_len: i64,
    fragment_size: i64,
    flags: i64,
    spare: [i64; 4],
}
const _: () = assert!(std::mem::size_of::<FsStat>() == 120);
extern "C" {
    fn statfs(path: *const i8, result: *mut FsStat) -> i32;
}
fn storage_magic(destination: &Path) -> io::Result<u64> {
    let parent = destination
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let name = std::ffi::CString::new(parent.as_os_str().as_bytes())?;
    let mut info = std::mem::MaybeUninit::<FsStat>::uninit();
    if unsafe { statfs(name.as_ptr().cast(), info.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { info.assume_init() }.kind as u64)
}
pub(super) fn is_emulated_storage(destination: &Path) -> io::Result<bool> {
    Ok(matches!(
        storage_magic(destination)?,
        0x65735546 | 0x5dca2df5
    ))
}
pub(crate) fn auto_preserve(destination: &Path) -> io::Result<bool> {
    match storage_magic(destination)? {
        0x65735546 | 0x5dca2df5 => Ok(false), // FUSE, sdcardfs; esdfs remains unverified
        0xef53 | 0xf2f52010 | 0x01021994 | 0x794c7630 => Ok(true), // ext4, f2fs, tmpfs, overlayfs
        kind => {
            eprintln!("PUBLISH_FS_NATURAL magic={kind:x}");
            Ok(false)
        }
    }
}
fn attribute(file: &File, name: &[u8]) -> io::Result<Option<Vec<u8>>> {
    let mut value = vec![0u8; 65536];
    let n = unsafe {
        fgetxattr(
            file.as_raw_fd(),
            name.as_ptr().cast(),
            value.as_mut_ptr().cast(),
            value.len(),
        )
    };
    if n < 0 {
        let e = io::Error::last_os_error();
        return match e.raw_os_error() {
            Some(61) | Some(95) => Ok(None),
            _ => Err(e),
        };
    }
    value.truncate(n as usize);
    Ok(Some(value))
}
pub(super) fn preserve_stage(old: &File, stage: &File, mode: u32) -> io::Result<()> {
    let m = old.metadata()?;
    if unsafe { fchown(stage.as_raw_fd(), m.uid(), m.gid()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // Preserve the access ACL and SELinux label of the existing ordinary file.
    for name in [
        b"system.posix_acl_access\0".as_slice(),
        b"security.selinux\0".as_slice(),
    ] {
        if let Some(value) = attribute(old, name)? {
            if attribute(stage, name)?.as_ref() != Some(&value)
                && unsafe {
                    fsetxattr(
                        stage.as_raw_fd(),
                        name.as_ptr().cast(),
                        value.as_ptr().cast(),
                        value.len(),
                        0,
                    )
                } != 0
            {
                return Err(io::Error::last_os_error());
            }
        } else if name == b"system.posix_acl_access\0" && attribute(stage, name)?.is_some() {
            if unsafe { fremovexattr(stage.as_raw_fd(), name.as_ptr().cast()) } != 0 {
                return Err(io::Error::last_os_error());
            }
        }
    }
    if unsafe { fchmod(stage.as_raw_fd(), mode) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
pub fn publish(
    source: &Path,
    destination: &Path,
    mode: Option<u32>,
    preserve: bool,
    owner: Option<(u32, u32)>,
) -> io::Result<u64> {
    publish_guarded(source, destination, mode, preserve, owner, &mut || Ok(()))
}
pub fn publish_guarded(
    source: &Path,
    destination: &Path,
    mode: Option<u32>,
    preserve: bool,
    owner: Option<(u32, u32)>,
    guard: &mut dyn FnMut() -> io::Result<()>,
) -> io::Result<u64> {
    publish_path(source, destination, mode, preserve, owner, guard, false)
}

pub(super) fn publish_index(source: &Path, destination: &Path) -> io::Result<u64> {
    publish_path(
        source,
        destination,
        Some(0o600),
        false,
        None,
        &mut || Ok(()),
        true,
    )
}
fn publish_path(
    source: &Path,
    destination: &Path,
    mode: Option<u32>,
    preserve: bool,
    owner: Option<(u32, u32)>,
    guard: &mut dyn FnMut() -> io::Result<()>,
    index: bool,
) -> io::Result<u64> {
    regular(source)?;
    // Linux/Android O_NOFOLLOW | O_NONBLOCK avoids racing into a symlink or FIFO.
    let input = OpenOptions::new()
        .read(true)
        .custom_flags(speedbackup_native_rs::O_NOFOLLOW_NATIVE | 0x800)
        .open(source)?;
    if !input.metadata()?.is_file() {
        return Err(io::Error::other("source is not regular"));
    }
    publish_input(
        input,
        destination,
        mode,
        preserve,
        owner,
        guard,
        if index {
            Publication::Index
        } else {
            Publication::Regular
        },
    )
}

// Generated text already has an immutable in-process source. Avoid placing a
// second mutable source inode on FUSE; destination staging/verification stays identical.
pub fn publish_bytes_guarded(
    bytes: &[u8],
    destination: &Path,
    mode: Option<u32>,
    preserve: bool,
    guard: &mut dyn FnMut() -> io::Result<()>,
) -> io::Result<u64> {
    publish_input(
        io::Cursor::new(bytes),
        destination,
        mode,
        preserve,
        None,
        guard,
        Publication::Regular,
    )
}

enum Publication {
    Regular,
    Index,
    Journal,
}

/// The journal owner performs directory sync for both removal and replacement.
pub(crate) fn publish_journal(bytes: &[u8], destination: &Path) -> io::Result<u64> {
    publish_input(
        io::Cursor::new(bytes),
        destination,
        Some(0o600),
        false,
        None,
        &mut || Ok(()),
        Publication::Journal,
    )
}
trait PublishInput: Read + Seek + Sized {
    fn snapshot(&self) -> io::Result<(u64, Option<(u64, u64, u64, i64, i64, i64, i64)>)>;
    fn finish(self) -> io::Result<()>;
}
impl PublishInput for File {
    fn snapshot(&self) -> io::Result<(u64, Option<(u64, u64, u64, i64, i64, i64, i64)>)> {
        let m = self.metadata()?;
        Ok((m.len(), Some(stamp(&m))))
    }
    fn finish(self) -> io::Result<()> {
        checked_close(self)
    }
}
impl PublishInput for io::Cursor<&[u8]> {
    fn snapshot(&self) -> io::Result<(u64, Option<(u64, u64, u64, i64, i64, i64, i64)>)> {
        Ok((self.get_ref().len() as u64, None))
    }
    fn finish(self) -> io::Result<()> {
        Ok(())
    }
}
// Use a directory FD throughout the sweep. Shared storage synthesizes file
// ownership, so only accept it for known backup metadata destinations.
pub(crate) fn prune_stale(parent: &Path) {
    sweep(parent, false)
}

fn sweep(parent: &Path, backup: bool) {
    let Ok(dir) = OpenOptions::new()
        .read(true)
        .custom_flags(
            speedbackup_native_rs::O_DIRECTORY_NATIVE | speedbackup_native_rs::O_NOFOLLOW_NATIVE,
        )
        .open(parent)
    else {
        return;
    };
    let Ok(meta) = dir.metadata() else { return };
    let parent = PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd()));
    let shared = backup && is_emulated_storage(&parent.join("app_details.json")).unwrap_or(false);
    if !shared && (meta.uid() != 0 || meta.mode() & 0o022 != 0) {
        return;
    }
    if backup {
        // Bound memory and avoid rescanning a directory on every index update.
        static SCANNED: std::sync::Mutex<std::collections::BTreeSet<(u64, u64)>> =
            std::sync::Mutex::new(std::collections::BTreeSet::new());
        if let Ok(mut set) = SCANNED.lock() {
            if set.len() >= 2048 {
                set.clear();
            }
            if !set.insert((meta.dev(), meta.ino())) {
                return;
            }
        }
    }
    let Ok(rows) = fs::read_dir(&parent) else {
        return;
    };
    for row in rows.flatten() {
        let name = row.file_name();
        let Some((pid, seq)) = name
            .to_str()
            .and_then(|s| s.strip_prefix(".speedbackup-publish-"))
            .and_then(|s| s.split_once('-'))
        else {
            continue;
        };
        let (Ok(owner), Ok(index)) = (pid.parse::<u32>(), seq.parse::<u64>()) else {
            continue;
        };
        if owner == 0 || owner.to_string() != pid || index.to_string() != seq {
            continue;
        }
        if !fs::metadata(format!("/proc/{owner}"))
            .is_err_and(|e| e.kind() == io::ErrorKind::NotFound)
        {
            continue;
        }
        let path = row.path();
        if path.symlink_metadata().is_ok_and(|m| {
            m.is_file() && (m.uid() == 0 || (shared && m.uid() == meta.uid())) && m.nlink() == 1
        }) {
            let _ = fs::remove_file(path);
        }
    }
}

#[cfg(target_os = "android")]
#[test]
fn prune_only_dead_publishers() -> io::Result<()> {
    let dir = std::env::temp_dir().join(format!("prune-pub-{}", std::process::id()));
    fs::create_dir(&dir)?;
    fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o700))?;
    let dead = dir.join(".speedbackup-publish-2147483647-1");
    let live = dir.join(format!(".speedbackup-publish-{}-1", std::process::id()));
    File::create_new(&live)?;
    File::create_new(&dead)?;
    prune_stale(&dir);
    assert!(live.exists() && !dead.exists());
    fs::remove_dir_all(dir)
}
fn publish_input<T: PublishInput>(
    mut input: T,
    destination: &Path,
    mode: Option<u32>,
    preserve: bool,
    owner: Option<(u32, u32)>,
    guard: &mut dyn FnMut() -> io::Result<()>,
    kind: Publication,
) -> io::Result<u64> {
    let index = matches!(kind, Publication::Index);
    let (expected, before) = input.snapshot()?;

    match fs::symlink_metadata(destination) {
        Ok(m)
            if m.is_file()
                && before.is_none_or(|b| (m.dev(), m.ino()) != (b.0, b.1) || owner.is_some()) =>
        {
            ()
        }
        Ok(_) => {
            return Err(io::Error::other(
                "destination must be a different regular file",
            ))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => (),
        Err(e) => return Err(e),
    }
    let old = if preserve {
        match OpenOptions::new()
            .read(true)
            .custom_flags(speedbackup_native_rs::O_NOFOLLOW_NATIVE | 0x800)
            .open(destination)
        {
            Ok(f) if f.metadata()?.is_file() => Some(f),
            Ok(_) => return Err(io::Error::other("old destination is not regular")),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(e),
        }
    } else {
        None
    };
    let mode = match (mode, old.as_ref()) {
        (Some(m), _) => m,
        (None, Some(f)) => f.metadata()?.mode() & 0o777,
        _ => 0o644,
    };
    let parent = destination
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    if matches!(
        destination.file_name().and_then(|n| n.to_str()),
        Some("appList.json" | "app_details.json")
    ) {
        sweep(parent, true);
    }
    // Repeated catalog refreshes often carry identical JSON. Compare only
    // small private files. Never follow links or skip a permissions repair.
    if index && expected <= 1024 * 1024 {
        if let Ok(mut existing) = OpenOptions::new()
            .read(true)
            .custom_flags(speedbackup_native_rs::O_NOFOLLOW_NATIVE | 0x800)
            .open(destination)
        {
            let m = existing.metadata()?;
            if m.is_file()
                && m.len() == expected
                && m.nlink() == 1
                && m.uid() == 0
                && m.gid() == 0
                && m.mode() & 0o7777 == 0o600
            {
                let mut a = vec![0; expected as usize];
                let mut b = vec![0; expected as usize];
                input.read_exact(&mut a)?;
                if existing.read_exact(&mut b).is_ok()
                    && a == b
                    && input.snapshot()? == (expected, before)
                    && fs::symlink_metadata(destination).is_ok_and(|n| stamp(&n) == stamp(&m))
                {
                    input.finish()?;
                    return Ok(expected);
                }
                input.seek(SeekFrom::Start(0))?;
            }
        }
    }
    static SEQ: AtomicU64 = AtomicU64::new(0);
    // Keep the bulk write anonymous where Linux O_TMPFILE is supported.
    // If the process aborts here, the kernel reclaims the unlinked inode.
    // Emulated storage can reject either O_TMPFILE or AT_EMPTY_PATH, so
    // retain the exclusive named-file path and visible-file verification.
    let mut anonymous = OpenOptions::new()
        .write(true)
        .custom_flags(0x400000 | speedbackup_native_rs::O_DIRECTORY_NATIVE) // O_TMPFILE
        .mode(mode)
        .open(parent)
        .ok();
    let mut buffer = vec![0u8; 65536];
    let copy = |input: &mut T, output: &mut File, buffer: &mut [u8]| -> io::Result<u64> {
        let mut total = 0;
        loop {
            let n = input.read(buffer)?;
            if n == 0 {
                return Ok(total);
            }
            output.write_all(&buffer[..n])?;
            total += n as u64;
        }
    };
    let mut total = None;
    if let Some(output) = anonymous.as_mut() {
        total = Some(copy(&mut input, output, &mut buffer)?);
        output.sync_data()?;
    }
    let mut created = None;
    for _ in 0..64 {
        let name = format!(
            ".speedbackup-publish-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        );
        let path = parent.join(name);
        let linked = if let Some(file) = anonymous.as_ref() {
            let name = std::ffi::CString::new(path.as_os_str().as_bytes())?;
            // AT_FDCWD, AT_EMPTY_PATH. linkat never replaces an existing name.
            unsafe { linkat(file.as_raw_fd(), c"".as_ptr(), -100, name.as_ptr(), 0x1000) == 0 }
        } else {
            false
        };
        let staged = if linked {
            anonymous
                .take()
                .ok_or_else(|| io::Error::other("missing anonymous stage"))
        } else {
            if anonymous.take().is_some() {
                input.seek(SeekFrom::Start(0))?;
                total = None;
            }
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(mode)
                .open(&path)
        };
        match staged {
            Ok(f) => {
                let m = f.metadata()?;
                created = Some((
                    Stage {
                        path,
                        identity: (m.dev(), m.ino()),
                        armed: true,
                    },
                    f,
                ));
                break;
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    let (mut stage, mut output) =
        created.ok_or_else(|| io::Error::other("stage names exhausted"))?;
    let total = match total {
        Some(n) => n,
        None => copy(&mut input, &mut output, &mut buffer)?,
    };
    if let Some(old) = old.as_ref() {
        preserve_stage(old, &output, mode)?;
    } else if preserve {
        // A new generated file addressed through the raw emulated-storage tree
        // inherits its immediate parent's uid/gid, not another user's Download.
        let resolved = fs::canonicalize(parent)?;
        if let Ok(rel) = resolved.strip_prefix("/data/media") {
            if rel
                .components()
                .next()
                .map(|c| {
                    c.as_os_str()
                        .to_string_lossy()
                        .chars()
                        .all(|v| v.is_ascii_digit())
                })
                .unwrap_or(false)
            {
                let m = fs::metadata(&resolved)?;
                if unsafe { fchown(output.as_raw_fd(), m.uid(), m.gid()) } != 0 {
                    return Err(io::Error::last_os_error());
                }
            }
        }
    }
    if let Some((uid, gid)) = owner {
        if unsafe { fchown(output.as_raw_fd(), uid, gid) } != 0 {
            return Err(io::Error::last_os_error());
        }
        if unsafe { fchmod(output.as_raw_fd(), mode) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    // Rebuildable JSON needs the data and length persisted. The manifest,
    // journals and all other publications retain the full metadata barrier.
    if index {
        output.sync_data()?
    } else {
        output.sync_all()?
    }
    checked_close(output)?;
    // Verify using the visible destination filesystem before publishing.
    input.seek(SeekFrom::Start(0))?;
    let mut verify = OpenOptions::new()
        .read(true)
        .custom_flags(speedbackup_native_rs::O_NOFOLLOW_NATIVE | 0x800)
        .open(&stage.path)?;
    let vm = verify.metadata()?;
    if !vm.is_file() || (vm.dev(), vm.ino()) != stage.identity {
        return Err(io::Error::other("stage replaced"));
    }
    let mut other = vec![0u8; 65536];
    loop {
        let n = input.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        verify.read_exact(&mut other[..n])?;
        if buffer[..n] != other[..n] {
            return Err(io::Error::other("stage mismatch"));
        }
    }
    if verify.read(&mut other[..1])? != 0 {
        return Err(io::Error::other("stage longer than expected"));
    }
    checked_close(verify)?;
    let (after_len, after) = input.snapshot()?;
    if after != before || after_len != expected || total != expected {
        return Err(io::Error::other(format!(
            "source changed before={before:?} after={after:?} read={total}"
        )));
    }
    input.finish()?;
    // Never permit mv-style directory semantics or replace a symlink.
    match fs::symlink_metadata(destination) {
        Ok(m) if m.is_file() && (owner.is_none() || Some(stamp(&m)) == before) => (),
        Ok(_) => return Err(io::Error::other("destination changed type")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => (),
        Err(e) => return Err(e),
    }
    if !stage.matches() {
        return Err(io::Error::other("stage replaced before rename"));
    }
    guard()?;
    fs::rename(&stage.path, destination)?;
    stage.armed = false;
    if matches!(kind, Publication::Journal) {
        return Ok(total);
    }
    // Some emulated Android filesystems do not implement directory fsync.
    if let Err(e) = File::open(parent).and_then(|f| f.sync_all()) {
        if !matches!(e.raw_os_error(), Some(22 | 95)) {
            return Err(e);
        }
    }
    Ok(total)
}
pub fn run(args: &[String]) -> i32 {
    let started = std::time::Instant::now();
    if !(2..=4).contains(&args.len()) {
        eprintln!(
            "Usage: publish-file SOURCE DESTINATION [auto|0600|0644|0700|0755] [preserve|detect]"
        );
        return 2;
    }
    let mode = match args.get(2).map(String::as_str) {
        None | Some("auto") => None,
        Some("0644") => Some(0o644),
        Some("0600") => Some(0o600),
        Some("0700") => Some(0o700),
        Some("0755") => Some(0o755),
        _ => {
            eprintln!("PUBLISH_FAIL: unsupported mode");
            return 2;
        }
    };
    let preserve = match args.get(3).map(String::as_str) {
        None => false,
        Some("preserve") => true,
        Some("detect") => match auto_preserve(Path::new(&args[1])) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("PUBLISH_FAIL: {e}");
                return 1;
            }
        },
        _ => return 2,
    };
    match publish(
        Path::new(&args[0]),
        Path::new(&args[1]),
        mode,
        preserve,
        None,
    ) {
        Ok(n) => {
            if std::env::var_os("SPEEDBACKUP_PUBLISH_TIMING").is_some() {
                eprintln!(
                    "PUBLISH_TIMING bytes={n} elapsedUs={}",
                    started.elapsed().as_micros()
                );
            }
            println!("PUBLISH_OK bytes={n}");
            0
        }
        Err(e) => {
            eprintln!("PUBLISH_FAIL: {e}");
            1
        }
    }
}
// Retain the legacy owner of four generated app lists without chowning the
// existing inode. Derived filesystems keep their natural ownership policy.
pub(crate) fn align_list_owner(path: &Path, directory: &Path) -> io::Result<bool> {
    regular(path)?;
    if !auto_preserve(path)? {
        return Ok(false);
    }
    let reference = fs::symlink_metadata(directory)?;
    if !reference.is_dir() {
        return Err(io::Error::other("owner reference must be a directory"));
    }
    let old = fs::symlink_metadata(path)?;
    let owner = (reference.uid(), reference.gid());
    if (old.uid(), old.gid()) != owner {
        publish(path, path, None, true, Some(owner))?;
    }
    Ok(true)
}
pub fn align_owner(args: &[String]) -> i32 {
    let result = (|| -> io::Result<()> {
        if args.len() != 2 {
            return Err(io::Error::other(
                "Usage: generated-list-owner FILE REFERENCE_DIRECTORY",
            ));
        }
        let path = Path::new(&args[0]);
        if !align_list_owner(path, Path::new(&args[1]))? {
            println!(
                "GENERATED_LIST_OWNER_SKIP policy=natural path={}",
                path.display()
            );
        }
        Ok(())
    })();
    match result {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("GENERATED_LIST_OWNER_FAIL: {e}");
            1
        }
    }
}

#[test]
#[ignore = "requires writable Android shared storage"]
fn backup_metadata_sweep_android() -> io::Result<()> {
    let root = Path::new("/sdcard").join(format!(".sb-publish-test-{}", std::process::id()));
    fs::create_dir(&root)?;
    let app = root.join("test.app");
    fs::create_dir(&app)?;
    for (dir, name) in [(&root, "appList.json"), (&app, "app_details.json")] {
        let dead = dir.join(".speedbackup-publish-2147483647-1");
        let live = dir.join(format!(".speedbackup-publish-{}-2", std::process::id()));
        let malformed = dir.join(".speedbackup-publish-2147483647-3.bak");
        for path in [&dead, &live, &malformed] {
            File::create_new(path)?;
        }
        publish_bytes_guarded(b"{}", &dir.join(name), None, false, &mut || Ok(()))?;
        assert!(!dead.exists() && live.exists() && malformed.exists());
        for path in [live, malformed, dir.join(name)] {
            fs::remove_file(path)?;
        }
    }
    fs::remove_dir(app)?;
    fs::remove_dir(root)
}
