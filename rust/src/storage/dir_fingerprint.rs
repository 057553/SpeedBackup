//! Order-independent metadata change detector, not a cryptographic integrity check.
//! Fixed storage per active level, capped at 128 levels. Never buffer siblings.
use crate::{O_CLOEXEC, O_DIRECTORY_NATIVE, O_NOFOLLOW_NATIVE};
use std::{
    ffi::{c_void, CStr, CString, OsStr},
    fs::{File, Metadata},
    io,
    os::{
        fd::{AsRawFd, FromRawFd, IntoRawFd},
        raw::{c_char, c_int},
        unix::{ffi::OsStrExt, fs::MetadataExt},
    },
    path::{Component, Path, PathBuf},
    ptr::NonNull,
};

pub type DirFingerprint = [u64; 6];
const MAX_DEPTH: usize = 128;
const DIR_FLAGS: i32 = O_DIRECTORY_NATIVE | O_NOFOLLOW_NATIVE | O_CLOEXEC;

#[derive(Debug)]
struct ScanError {
    path: PathBuf,
    cause: io::Error,
    changed: bool,
}
impl std::fmt::Display for ScanError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}: {}", self.path, self.cause)
    }
}
impl std::error::Error for ScanError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.cause)
    }
}
fn at(path: &Path, cause: io::Error, changed: bool) -> io::Error {
    io::Error::new(
        cause.kind(),
        ScanError {
            path: path.to_owned(),
            cause,
            changed,
        },
    )
}
fn changed(path: &Path) -> io::Error {
    at(
        path,
        io::Error::other("directory changed during scan"),
        true,
    )
}
pub fn changed_during_scan(e: &io::Error) -> bool {
    e.get_ref()
        .and_then(|e| e.downcast_ref::<ScanError>())
        .is_some_and(|e| e.changed)
}
fn vanished(err: &io::Error) -> bool {
    // ENOENT, ENOTDIR, ELOOP or ESTALE after observing this entry.
    matches!(err.raw_os_error(), Some(2 | 20 | 40 | 116))
}

#[inline]
fn mix(mut n: u64) -> u64 {
    n = n.wrapping_add(0x9e3779b97f4a7c15);
    n = (n ^ (n >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
    n = (n ^ (n >> 27)).wrapping_mul(0x94d049bb133111eb);
    n ^ (n >> 31)
}
#[derive(Clone, Copy)]
struct Hash(u64, u64);
impl Hash {
    const ROOT: Self = Self(0x243f6a8885a308d3, 0x13198a2e03707344);
    #[inline]
    fn word(self, x: u64) -> Self {
        Self(mix(self.0 ^ x), mix(self.1.wrapping_add(x.rotate_left(29))))
    }
    fn child(self, name: &[u8]) -> Self {
        // Cache each prefix. Length framing distinguishes trailing NUL padding.
        let mut h = self.word(b'/' as u64).word(name.len() as u64);
        for chunk in name.chunks(8) {
            let mut block = [0; 8];
            block[..chunk.len()].copy_from_slice(chunk);
            h = h.word(u64::from_le_bytes(block));
        }
        h
    }
    fn record(self, m: Info, out: &mut DirFingerprint) {
        let Self(x, y) = self
            .word(m.ino)
            .word(m.mode.into())
            .word(m.size)
            .word(m.mt.0 as u64)
            .word(m.mt.1 as u64)
            .word(m.ct.0 as u64)
            .word(m.ct.1 as u64);
        let [count, bytes, xor1, xor2, sum1, sum2] = out;
        *count = count.wrapping_add(1);
        if m.mode & 0o170000 == 0o100000 {
            *bytes = bytes.wrapping_add(m.size);
        }
        *xor1 ^= x;
        *xor2 ^= y;
        *sum1 = sum1.wrapping_add(x);
        *sum2 = sum2.wrapping_add(y);
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
struct Info {
    dev: u64,
    ino: u64,
    mode: u32,
    size: u64,
    mt: (i64, i64),
    ct: (i64, i64),
}
impl From<Metadata> for Info {
    fn from(m: Metadata) -> Self {
        Self {
            dev: m.dev(),
            ino: m.ino(),
            mode: m.mode(),
            size: m.size(),
            mt: (m.mtime(), m.mtime_nsec()),
            ct: (m.ctime(), m.ctime_nsec()),
        }
    }
}

// Linux LP64 dirent header. d_name is variable-length and NUL terminated.
#[repr(C)]
struct Dirent {
    ino: u64,
    off: i64,
    len: u16,
    kind: u8,
    name: [c_char; 0],
}
extern "C" {
    fn openat(fd: c_int, path: *const c_char, flags: c_int, ...) -> c_int;
    fn fdopendir(fd: c_int) -> *mut c_void;
    fn closedir(dir: *mut c_void) -> c_int;
    fn readdir(dir: *mut c_void) -> *const Dirent;
    #[cfg_attr(target_os = "android", link_name = "__errno")]
    #[cfg_attr(not(target_os = "android"), link_name = "__errno_location")]
    fn errno_ptr() -> *mut c_int;
}
fn open(parent: i32, name: &CStr, flags: i32) -> io::Result<File> {
    // SAFETY: name is terminated and neither caller uses O_CREAT.
    let fd = unsafe { openat(parent, name.as_ptr(), flags) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}
fn root(path: &Path) -> io::Result<File> {
    if path.as_os_str().is_empty() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut dir = open(
        -100,
        if path.is_absolute() { c"/" } else { c"." },
        DIR_FLAGS,
    )?;
    for part in path.components() {
        match part {
            Component::RootDir | Component::CurDir => continue,
            Component::Normal(name) => {
                dir = open(dir.as_raw_fd(), &CString::new(name.as_bytes())?, DIR_FLAGS)?
            }
            _ => return Err(io::ErrorKind::InvalidInput.into()),
        }
    }
    Ok(dir)
}

// Android arm64 NDK sys/stat.h. One fstatat per entry, no per-file open or allocation.
#[cfg(all(target_os = "android", target_arch = "aarch64"))]
fn stat(parent: i32, name: &CStr) -> io::Result<Info> {
    #[repr(C)]
    struct Stat {
        dev: u64,
        ino: u64,
        mode: u32,
        nlink: u32,
        uid: u32,
        gid: u32,
        rdev: u64,
        pad1: u64,
        size: i64,
        blksize: i32,
        pad2: i32,
        blocks: i64,
        at: [i64; 2],
        mt: [i64; 2],
        ct: [i64; 2],
        unused: [u32; 2],
    }
    const _: [(); 128] = [(); std::mem::size_of::<Stat>()];
    extern "C" {
        fn fstatat(fd: c_int, name: *const c_char, out: *mut Stat, flags: c_int) -> c_int;
    }
    let mut s = std::mem::MaybeUninit::<Stat>::zeroed();
    // SAFETY: the output matches bionic's stat, only read on success. AT_SYMLINK_NOFOLLOW.
    if unsafe { fstatat(parent, name.as_ptr(), s.as_mut_ptr(), 0x100) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let s = unsafe { s.assume_init() };
    Ok(Info {
        dev: s.dev,
        ino: s.ino,
        mode: s.mode,
        size: s.size as u64,
        mt: (s.mt[0], s.mt[1]),
        ct: (s.ct[0], s.ct[1]),
    })
}
#[cfg(not(all(target_os = "android", target_arch = "aarch64")))]
fn stat(parent: i32, name: &CStr) -> io::Result<Info> {
    Ok(
        open(parent, name, 0o10000000 | O_NOFOLLOW_NATIVE | O_CLOEXEC)?
            .metadata()?
            .into(),
    )
}

struct Reader(NonNull<c_void>);
impl Drop for Reader {
    fn drop(&mut self) {
        unsafe {
            closedir(self.0.as_ptr());
        }
    }
}
impl Reader {
    fn new(file: &File) -> io::Result<Self> {
        let fd = file.try_clone()?.into_raw_fd();
        // fdopendir takes ownership only on success.
        match NonNull::new(unsafe { fdopendir(fd) }) {
            Some(p) => Ok(Self(p)),
            None => {
                let err = io::Error::last_os_error();
                drop(unsafe { File::from_raw_fd(fd) });
                Err(err)
            }
        }
    }
    fn next(&mut self) -> io::Result<Option<&CStr>> {
        // SAFETY: the exclusive borrow prevents another readdir or closedir while
        // the returned d_name is in use. Clear thread-local errno to distinguish EOF.
        unsafe {
            *errno_ptr() = 0;
            let e = readdir(self.0.as_ptr());
            if e.is_null() {
                let n = *errno_ptr();
                return if n == 0 {
                    Ok(None)
                } else {
                    Err(io::Error::from_raw_os_error(n))
                };
            }
            Ok(Some(CStr::from_ptr(std::ptr::addr_of!((*e).name).cast())))
        }
    }
}
struct Frame {
    file: File,
    reader: Reader,
    start: Info,
    prefix: Hash,
}
impl Frame {
    fn new(file: File, start: Info, prefix: Hash) -> io::Result<Self> {
        Ok(Self {
            reader: Reader::new(&file)?,
            file,
            start,
            prefix,
        })
    }
}

pub fn snapshot_directory_state(path: &Path) -> io::Result<DirFingerprint> {
    snapshot_filtered(path, |_, _| true)
}
/// The predicate sees whether this is a direct child and the raw basename.
/// Rejected entries are neither stat'ed nor opened.
pub fn snapshot_filtered(
    path: &Path,
    include: impl Fn(bool, &[u8]) -> bool,
) -> io::Result<DirFingerprint> {
    scan(path, include, |_| {})
}
fn scan(
    path: &Path,
    include: impl Fn(bool, &[u8]) -> bool,
    mut before_close: impl FnMut(&Path),
) -> io::Result<DirFingerprint> {
    let mut here = path.to_owned();
    let file = root(path).map_err(|e| at(path, e, false))?;
    let start = Info::from(file.metadata().map_err(|e| at(path, e, false))?);
    let mut result = [0; 6];
    // Include the root so replacing even an empty directory is visible.
    Hash::ROOT.word(start.dev).record(start, &mut result);
    let mut stack = vec![Frame::new(file, start, Hash::ROOT).map_err(|e| at(path, e, false))?];
    while !stack.is_empty() {
        let direct = stack.len() == 1;
        let Some(frame) = stack.last_mut() else { break };
        let Some(name) = frame.reader.next().map_err(|e| at(&here, e, false))? else {
            before_close(&here);
            let end = Info::from(frame.file.metadata().map_err(|e| at(&here, e, false))?);
            if frame.start.ct != end.ct {
                return Err(changed(&here));
            }
            stack.pop();
            here.pop();
            continue;
        };
        let bytes = name.to_bytes();
        if bytes == b"." || bytes == b".." || !include(direct, bytes) {
            continue;
        }
        let leaf = OsStr::from_bytes(bytes);
        let fd = frame.file.as_raw_fd();
        let item = stat(fd, name).map_err(|e| {
            let lost = vanished(&e);
            at(&here.join(leaf), e, lost)
        })?;
        if item.dev != start.dev {
            continue;
        }
        let hash = frame.prefix.child(bytes);
        hash.record(item, &mut result);
        if item.mode & 0o170000 != 0o040000 {
            continue;
        }
        here.push(leaf);
        let sub = open(fd, name, DIR_FLAGS).map_err(|e| {
            let lost = vanished(&e);
            at(&here, e, lost)
        })?;
        if stack.len() >= MAX_DEPTH {
            return Err(at(&here, io::Error::other("directory depth limit"), false));
        }
        let opened = Info::from(sub.metadata().map_err(|e| at(&here, e, false))?);
        if item != opened {
            return Err(changed(&here));
        }
        stack.push(Frame::new(sub, opened, hash).map_err(|e| at(&here, e, false))?);
    }
    // Detect replacement of a path component while the original root was pinned.
    let end = root(path).and_then(|d| d.metadata()).map_err(|e| {
        let lost = vanished(&e);
        at(path, e, lost)
    })?;
    if Info::from(end) != start {
        return Err(changed(path));
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs::{self, FileTimes},
        os::unix::fs::symlink,
        time::{Duration, Instant, SystemTime},
    };
    struct Tree(PathBuf);
    impl Tree {
        fn new(tag: &str) -> io::Result<Self> {
            let root =
                std::env::temp_dir().join(format!("fingerprint-{tag}-{}", std::process::id()));
            fs::create_dir(&root)?;
            Ok(Self(root))
        }
        fn snap(&self) -> io::Result<DirFingerprint> {
            snapshot_directory_state(&self.0)
        }
    }
    impl Drop for Tree {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    #[test]
    fn fixed_size_order_and_path_boundaries() -> io::Result<()> {
        let t = Tree::new("order")?;
        let meta = Info::from(t.0.metadata()?);
        let a = Hash::ROOT.child(b"a").child(b"bc");
        let b = Hash::ROOT.child(b"ab").child(b"c");
        let mut l = [0; 6];
        let mut r = [0; 6];
        a.record(meta, &mut l);
        b.record(meta, &mut r);
        assert_ne!(l, r);
        b.record(meta, &mut l);
        a.record(meta, &mut r);
        assert_eq!(l, r);
        assert_eq!(std::mem::size_of::<DirFingerprint>(), 48);
        Ok(())
    }
    #[test]
    fn content_metadata_names_and_atime() -> io::Result<()> {
        let t = Tree::new("changes")?;
        let sub = t.0.join("sub");
        fs::create_dir(&sub)?;
        let p = sub.join("item");
        let empty = t.snap()?;
        fs::write(&p, b"123")?;
        let first = t.snap()?;
        assert_ne!(first, empty);
        assert_eq!(first[1], 3);
        assert_eq!(first, t.snap()?);
        std::thread::sleep(Duration::from_millis(25));
        fs::write(&p, b"456")?;
        let second = t.snap()?;
        assert_ne!(second, first);
        let f = File::open(&p)?;
        f.set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(123))?;
        let third = t.snap()?;
        assert_ne!(second, third);
        // utimensat also changes ctime. Establish the baseline after setting atime,
        // then exercise a real read (including mounts with relatime or noatime).
        f.set_times(FileTimes::new().set_accessed(SystemTime::UNIX_EPOCH))?;
        let before = t.snap()?;
        assert_eq!(fs::read(&p)?, b"456");
        assert_eq!(before, t.snap()?);
        let other = sub.join("other");
        fs::rename(&p, &other)?;
        let renamed = t.snap()?;
        assert_ne!(before, renamed);
        fs::remove_file(other)?;
        assert_ne!(renamed, t.snap()?);
        Ok(())
    }
    #[test]
    fn no_symlink_traversal_or_lossy_paths() -> io::Result<()> {
        let t = Tree::new("links")?;
        let outside = Tree::new("target")?;
        let link = t.0.join("link");
        symlink(&outside.0, &link)?;
        symlink(&t.0, t.0.join("cycle"))?;
        fs::write(t.0.join(OsStr::from_bytes(b"\xff")), b"x")?;
        let initial = t.snap()?;
        fs::create_dir(outside.0.join("more"))?;
        assert_eq!(initial, t.snap()?);
        assert!(snapshot_directory_state(&link.join("more")).is_err());
        let missing = t.0.join("missing");
        let e = snapshot_directory_state(&missing).expect_err("missing root");
        assert_eq!(e.kind(), io::ErrorKind::NotFound);
        assert!(e.to_string().contains("missing"));
        assert_eq!(
            e.get_ref()
                .and_then(|v| v.downcast_ref::<ScanError>())
                .and_then(|s| s.cause.raw_os_error()),
            Some(2)
        );
        Ok(())
    }
    #[test]
    fn detects_change_before_nested_eof() -> io::Result<()> {
        let t = Tree::new("race")?;
        let sub = t.0.join("nested");
        fs::create_dir(&sub)?;
        let mut write = Ok(());
        let e = scan(
            &t.0,
            |_, _| true,
            |p| {
                if p == sub {
                    std::thread::sleep(Duration::from_millis(25));
                    write = fs::write(p.join("new"), b"x");
                }
            },
        )
        .expect_err("ctime");
        write?;
        assert!(changed_during_scan(&e));
        assert!(e.to_string().contains("nested"));
        Ok(())
    }
    #[test]
    #[ignore = "isolated Android benchmark"]
    fn throughput() -> io::Result<()> {
        let t = Tree::new("bench")?;
        let mut paths = Vec::new();
        for app in 0..4 {
            let p = t.0.join(app.to_string());
            for i in 0..16 {
                let d = p.join(i.to_string());
                fs::create_dir_all(&d)?;
                for n in 0..64 {
                    fs::write(d.join(format!("entry-{n}")), b"data")?;
                }
            }
            paths.push(p);
        }
        for p in &paths {
            assert_eq!(snapshot_directory_state(p)?[1], 4096);
        }
        for threads in [1, 2, 4] {
            let mut times = [0u128; 7];
            for elapsed in &mut times {
                let start = Instant::now();
                std::thread::scope(|scope| -> io::Result<()> {
                    let mut workers = Vec::new();
                    for group in paths.chunks(4 / threads) {
                        workers.push(std::thread::Builder::new().spawn_scoped(
                            scope,
                            move || -> io::Result<()> {
                                for p in group {
                                    assert_eq!(
                                        snapshot_directory_state(p)?,
                                        snapshot_directory_state(p)?
                                    );
                                }
                                Ok(())
                            },
                        )?);
                    }
                    for w in workers {
                        w.join().map_err(|_| io::Error::other("worker failed"))??;
                    }
                    Ok(())
                })?;
                *elapsed = start.elapsed().as_micros();
            }
            times.sort_unstable();
            eprintln!(
                "DIR_FP_BENCH files=4096 scans=2 workers={threads} median_us={} samples={times:?}",
                times[3]
            );
        }
        Ok(())
    }
}
