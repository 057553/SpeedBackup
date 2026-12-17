//! Process-lifetime directory leases. App repair lives in android_policy.rs.
//! The flock serializes lease changes only; the shell's PID/start/boot identity
//! owns the directory until release or verified process death.
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::raw::{c_int, c_void};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::time::{Duration, Instant};

// Use su's own version identity, not installed packages or stale manager directories.
// Official su interfaces and Neo Backup's existing mount-master/nsenter recipes:
// https://github.com/tiann/KernelSU/blob/main/userspace/ksud/src/su.rs
// https://github.com/topjohnwu/Magisk/blob/master/docs/tools.md
// https://github.com/NeoApplications/Neo-Backup/blob/main/src/main/java/com/machiav3lli/backup/manager/handler/ShellHandler.kt
fn root_manager(version: &str) -> (&'static str, &'static str) {
    let id = version.trim().to_ascii_lowercase();
    let ksu = id.contains("kernelsu") || id.contains("sukisu") || id.contains("bakasu");
    let apatch = id.contains("apatch") || id.contains("kernelpatch");
    // A product marker describes the display only. Do not give unverified
    // implementations KernelSU / APatch mount or backup semantics.
    let product = id.rsplit(':').next().unwrap_or("").trim();
    if !ksu && !apatch && !id.contains("magisk") && !id.contains("kitsune") {
        if let Some((code, tail)) = id.split_once(' ') {
            if !code.is_empty()
                && code.bytes().all(|c| c.is_ascii_digit())
                && tail == "me.phh.superuser cm-su subind suinit"
            {
                return ("unknown", "phh Superuser");
            }
        }
        return (
            "unknown",
            match product {
                "icepatch" => "IcePatch",
                "upatch" => "UPatch",
                "supersu" => "SuperSU",
                "superuser" => "Superuser",
                "skroot" => "SKRoot",
                "skroot pro" => "SKRoot Pro",
                _ => "未辨識",
            },
        );
    }
    let magisk = id.contains("magisk") || id.contains("kitsune");
    if ksu as u8 + apatch as u8 + magisk as u8 != 1 {
        return ("unknown", "未辨識");
    }
    if ksu {
        (
            "kernelsu",
            if id.contains("bakasu") {
                "BakaSU"
            } else if id.contains("resukisu") {
                "ReSukiSU"
            } else if id.contains("sukisu nova") || id.contains("sukisu-nova") {
                "SukiSU Nova"
            } else if id.contains("sukisu ultra") || id.contains("sukisu-ultra") {
                "SukiSU Ultra"
            } else if id.contains("sukisu") {
                "SukiSU"
            } else if id.contains("kernelsu-next") || id.contains("kernelsu next") {
                "KernelSU-Next"
            } else {
                "KernelSU 相容實作（分支未辨識）"
            },
        )
    } else if apatch {
        (
            "apatch",
            if product == "apatch(folkpatch)" {
                "FolkPatch"
            } else if id.contains("apatch") {
                "APatch"
            } else {
                "KernelPatch 相容實作（管理器未辨識）"
            },
        )
    } else {
        (
            "magisk",
            if id.contains("kitsune") {
                "Kitsune Mask"
            } else {
                "Magisk 相容實作（分支未辨識）"
            },
        )
    }
}
fn mount_help_for_version(version: &str) -> String {
    let (kind, manager) = root_manager(version);
    let settings=match kind {
        "kernelsu"=>"KernelSU／Next／SukiSU／ReSukiSU／BakaSU：先在超級使用者頁允許 Root，再選擇 SpeedBackup→ Root 設定檔 → 掛載命名空間 → 全域；若正在使用預設設定，先切換為自訂並儲存。",
        "magisk"=>"Magisk／Kitsune：設定 → 超級使用者 → 掛載命名空間模式 → 全域命名空間。此設定影響其他 Root 工作階段。",
        "apatch"=>"APatch／KernelPatch：先在超級使用者頁授權 SpeedBackup，並確認其 Root 工作階段可存取全域掛載。",
        _=>"無法可靠辨識目前的 su；請先在 Root 管理器授權 SpeedBackup，並確認管理器支援全域掛載。",
    };
    format!("目前 su：{manager}。{settings} 儲存設定後重新開啟 SpeedBackup，再試一次。重試仍未通過檢查時不要繼續操作。")
}
fn su_version() -> String {
    // Pie Magisk can expose su only under /sbin, outside the worker PATH.
    // Do not extend PATH for unrelated commands or inherit caller directories.
    let program = if !std::path::Path::new("/system/bin/su").exists()
        && !std::path::Path::new("/system/xbin/su").exists()
        && std::fs::metadata("/sbin/su").is_ok_and(|m| {
            use std::os::unix::fs::MetadataExt;
            m.is_file() && m.uid() == 0 && m.mode() & 0o022 == 0
        }) {
        "/sbin/su"
    } else {
        "su"
    };
    bounded_output(program, &["-v"])
        .map(|out| out.chars().filter(|c| !c.is_control()).take(256).collect())
        .unwrap_or_default()
}
fn mount_help() -> String {
    let version = su_version();
    let info = manager_details(&version);
    format!("{} {}", info, mount_help_for_version(&version))
}
pub fn root_manager_command(args: &[String]) -> i32 {
    if !args.is_empty() {
        return 64;
    }
    match writeln!(io::stdout().lock(), "{}", manager_summary()) {
        Ok(()) => 0,
        Err(_) => 74,
    }
}

pub(crate) fn manager_summary() -> String {
    let version = su_version();
    let (kind, name) = root_manager(&version);
    let display = display_for(&version, kind, name);
    // Separate stable identity from user-facing version, no shell parsing heuristics.
    format!("{kind}\n{display}")
}

// Read-only upstream ABI, pinned source references in README. Run in a short-lived
// subprocess: kernels can block the driver acquisition syscall with SIGSYS.
// Never infer a kernel branch from its numeric version, feature support or APK inventory.
fn bounded_output(program: &str, args: &[&str]) -> Option<String> {
    let mut cmd = std::process::Command::new(program);
    cmd.args(args);
    super::command_lifecycle::parent_guard(&mut cmd);
    let (status, body) = super::applist_web::bounded_output_limit(&mut cmd, 2, 65536).ok()?;
    status.success().then_some(body)
}
#[test]
fn probe_deadline_rejects_stalled_command() {
    let start = std::time::Instant::now();
    assert!(bounded_output("/system/bin/sleep", &["8"]).is_none());
    assert!(
        start.elapsed() >= std::time::Duration::from_secs(1)
            && start.elapsed() < std::time::Duration::from_secs(7)
    );
}
fn manager_package(output: &str, appid: u32) -> Option<String> {
    let mut packages = std::collections::BTreeSet::new();
    for line in output.lines() {
        let mut parts = line.split_whitespace();
        let package = parts.next()?.strip_prefix("package:")?;
        let uid = parts.next()?.strip_prefix("uid:")?.parse::<u32>().ok()?;
        if uid != appid
            || parts.next().is_some()
            || package.is_empty()
            || !package
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_')
        {
            return None;
        }
        packages.insert(package.to_owned());
    }
    if packages.len() == 1 {
        packages.into_iter().next()
    } else {
        None
    }
}
fn package_name(package: &str) -> &str {
    match package {
        "com.sukisu.nova" => "SukiSU Nova",
        "com.sukisu.nova.pr" => "SukiSU PR",
        "com.sukisu.ultra" => "SukiSU Ultra",
        "com.rifsxd.ksunext" => "KernelSU Next",
        // BakaSU retains ReSukiSU's applicationId: the package alone cannot split them.
        "com.resukisu.resukisu" => "BakaSU／ReSukiSU",
        "me.weishu.kernelsu" => "KernelSU",
        _ => "自訂管理器",
    }
}
// The version determines the backend family. A PackageManager label is
// presentation data only, never a command, permission or package selector.
fn manager_label(frame: &str, appid: u32) -> Option<String> {
    let mut fields = frame.splitn(3, '\t');
    let uid = fields.next()?.parse::<u32>().ok()?;
    let pkg = fields.next()?;
    let label = fields.next()?;
    if uid != appid || !speedbackup_native_rs::is_valid_pkg_name(pkg) {
        return None;
    }
    let label = label.trim();
    if label.is_empty()
        || label == pkg
        || label.chars().count() > 64
        || label.chars().any(|c| {
            c.is_control()
                || matches!(c,
            '\u{061c}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' |
            '\u{2060}'..='\u{206f}' | '\u{feff}')
        })
    {
        return Some(package_name(pkg).to_owned());
    }
    Some(label.to_owned())
}

fn active_manager_label(appid: u32) -> Option<String> {
    let path = std::env::var("SB_ROOT_SOCKET").ok()?;
    let stream =
        crate::unixsock::connect_unix_socket_timeout(&path, Some(Duration::from_millis(150)))
            .ok()?;
    let body = appid.to_string();
    let request = format!("hiddenapi\nrootManagerLabel\n1\n{}\n{body}", body.len());
    let frame = super::applist_web::dex_frame(stream, request.as_bytes(), 1024, 1).ok()?;
    // A definitive negative answer must not trigger a second package query.
    if frame == "NO_UNIQUE_UID" {
        return Some(String::new());
    }
    manager_label(&frame, appid)
}

#[test]
fn phh_label_requires_a_complete_version_banner() {
    assert_eq!(
        root_manager("17 me.phh.superuser cm-su subind suinit"),
        ("unknown", "phh Superuser")
    );
    for s in [
        "1:PHH",
        "10240",
        "3.2",
        "3.0",
        "",
        "a me.phh.superuser cm-su subind suinit",
        "17 fake.me.phh.superuser cm-su subind suinit",
    ] {
        assert_eq!(root_manager(s), ("unknown", "未辨識"));
    }
}
#[test]
fn manager_names_come_from_uid_bound_labels() {
    for (pkg, label) in [
        ("com.resukisu.resukisu", "BakaSU"),
        ("com.resukisu.resukisu", "ReSukiSU"),
        ("com.sukisu.nova", "SukiSU Nova"),
        ("org.future.manager", "未来 Root β"),
    ] {
        let frame = format!("10234\t{pkg}\t{label}");
        assert_eq!(manager_label(&frame, 10234).as_deref(), Some(label));
        assert!(manager_label(&frame, 10235).is_none());
    }
    for label in ["", "fake\nsu: hacked", "abc\u{202e}def", "one\ttwo"] {
        let frame = format!("10234\tcom.resukisu.resukisu\t{label}");
        assert_eq!(
            manager_label(&frame, 10234).as_deref(),
            Some("BakaSU／ReSukiSU")
        );
    }
    assert!(manager_label("10234\tbad/path\tFake", 10234).is_none());
}

fn manager_details(version: &str) -> String {
    let (kind, name) = root_manager(version);
    display_for(version, kind, name)
}

fn display_for(version: &str, kind: &str, name: &str) -> String {
    let active = if kind == "kernelsu" {
        kernel_manager_name()
    } else {
        None
    };
    let hint = if kind == "unknown" && name == "未辨識" {
        // An explicit standalone product suffix is a hint, never an app ID.
        version.rsplit_once(':').map(|(_, s)| s.trim()).filter(|s| {
            let lower = s.to_ascii_lowercase();
            (4..=32).contains(&s.len())
                && s.as_bytes()[0].is_ascii_alphabetic()
                && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && (lower.ends_with("su") || lower.ends_with("patch"))
        })
    } else {
        None
    };
    let label = active.as_deref().or(hint).unwrap_or(name);
    let value = if version.is_empty() {
        "未取得"
    } else {
        version
    };
    format!("{label}\nsu: {value}")
}

fn kernel_manager_name() -> Option<String> {
    let Some(exe) = std::env::current_exe().ok() else {
        return None;
    };
    let Some(raw) = bounded_output(
        &exe.to_string_lossy(),
        &["speedscan", "root-manager-kernel-info"],
    ) else {
        return None;
    };
    let mut lines = raw.lines();
    let Some(appid) = lines
        .next()
        .and_then(|s| s.parse::<u32>().ok())
        .filter(|n| (10000..100000).contains(n))
    else {
        return None;
    };
    if let Some(label) = active_manager_label(appid) {
        return (!label.is_empty()).then_some(label);
    }
    let uid = appid.to_string();
    let package = bounded_output(
        "/system/bin/cmd",
        &[
            "package", "list", "packages", "-U", "--user", "0", "--uid", &uid,
        ],
    )
    .and_then(|s| manager_package(&s, appid));
    package.as_deref().map(package_name).map(str::to_owned)
}
pub fn root_manager_kernel_command(args: &[String]) -> i32 {
    if !args.is_empty() {
        return 64;
    }
    #[cfg(all(target_os = "android", target_arch = "aarch64"))]
    {
        extern "C" {
            fn ioctl(fd: c_int, request: std::os::raw::c_ulong, argp: *mut c_void) -> c_int;
        }
        // KSU_INSTALL_MAGIC*, same acquisition protocol used by upstream ksucalls.rs.
        // Invalid Linux reboot magic means this cannot reboot a non-KSU kernel.
        let mut fd: c_int = -1;
        unsafe {
            speedbackup_native_rs::syscall(
                142,
                0xDEADBEEFu32 as std::os::raw::c_ulong,
                0xCAFEBABEu32 as std::os::raw::c_ulong,
                0usize,
                &mut fd,
            );
        }
        if fd < 0 {
            return 69;
        }
        let driver = unsafe { File::from_raw_fd(fd) };
        let mut info = [0u32; 4];
        let mut appid = u32::MAX;
        unsafe {
            if ioctl(driver.as_raw_fd(), 0x80104b02u64, info.as_mut_ptr().cast()) < 0
                && ioctl(driver.as_raw_fd(), 0x80004b02u64, info.as_mut_ptr().cast()) < 0
            {
                return 69;
            }
            if info[0] == 0
                || ioctl(
                    driver.as_raw_fd(),
                    0x80004b0au64,
                    (&mut appid as *mut u32).cast(),
                ) < 0
            {
                return 69;
            }
        }
        let mut full = [0u8; 255];
        let mut tag = [0u8; 32];
        let full_ok =
            unsafe { ioctl(driver.as_raw_fd(), 0x80004b64u64, full.as_mut_ptr().cast()) } >= 0;
        let tag_ok =
            unsafe { ioctl(driver.as_raw_fd(), 0x80004b63u64, tag.as_mut_ptr().cast()) } >= 0;
        let value = if full_ok {
            clean_kernel_string(&full)
        } else if tag_ok {
            clean_kernel_string(&tag)
        } else {
            String::new()
        };
        return match writeln!(io::stdout().lock(), "{appid}\n{value}") {
            Ok(()) => 0,
            Err(_) => 74,
        };
    }
    #[cfg(not(all(target_os = "android", target_arch = "aarch64")))]
    {
        69
    }
}
fn clean_kernel_string(data: &[u8]) -> String {
    let Some(end) = data.iter().position(|b| *b == 0) else {
        return String::new();
    };
    let Ok(value) = std::str::from_utf8(&data[..end]) else {
        return String::new();
    };
    if value.chars().any(char::is_control) {
        String::new()
    } else {
        value.to_owned()
    }
}

// Root credentials alone do not escape Android's app-data mount isolation.
// Check directory identity against init's view before any backup/restore work.
pub fn app_data_namespace() -> io::Result<()> {
    let check = || -> io::Result<()> {
        for path in ["/data/data", "/data/user", "/data/user_de"] {
            let local = fs::metadata(path)
                .map_err(|e| io::Error::other(format!("無法讀取 {path}：{e}")))?;
            let global = fs::metadata(format!("/proc/1/root{path}"))
                .map_err(|e| io::Error::other(format!("無法讀取全域 {path}：{e}")))?;
            if !local.is_dir()
                || !global.is_dir()
                || local.dev() != global.dev()
                || local.ino() != global.ino()
            {
                return Err(io::Error::other(format!("應用資料掛載環境不一致：{path}")));
            }
        }
        Ok(())
    };
    check().map_err(|e| io::Error::other(format!("警告：應用資料掛載環境被隔離或無法驗證。已禁止備份、恢復與後續操作，避免漏備份或寫入錯誤目錄；請使用全域掛載環境（su --mount-master）重新啟動。原因：{e} {}",mount_help())))
}

pub fn app_data_namespace_command(args: &[String]) -> i32 {
    if !args.is_empty() {
        return 64;
    }
    match app_data_namespace() {
        Ok(()) => {
            println!("STORAGE_NAMESPACE_OK appData=global");
            0
        }
        Err(e) => {
            eprintln!("STORAGE_NAMESPACE_FAILED {e}");
            65
        }
    }
}

struct StopProcess {
    pid: u32,
    token: String,
    fd: File,
    resume: bool,
}
impl StopProcess {
    fn signal(&self, signal: i32) -> io::Result<()> {
        // pidfd pins the process, including across PID reuse. No numeric-PID fallback.
        let rc = unsafe {
            speedbackup_native_rs::syscall(
                424 as std::os::raw::c_long,
                self.fd.as_raw_fd(),
                signal,
                std::ptr::null::<c_void>(),
                0u32,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }
    fn exited(&self) -> io::Result<bool> {
        let mut p = speedbackup_native_rs::PollFd {
            fd: self.fd.as_raw_fd(),
            events: 1,
            revents: 0,
        };
        let rc = unsafe { speedbackup_native_rs::poll(&mut p, 1, 0) };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(p.revents & 1 != 0)
    }
}
impl Drop for StopProcess {
    fn drop(&mut self) {
        // A failed scan must not leave processes frozen by this controller.
        if self.resume {
            let _ = self.signal(18);
        }
    }
}
fn process_parent_state(pid: u32) -> io::Result<(u32, char)> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat"))?;
    let tail = speedbackup_native_rs::proc_stat::split(&stat)
        .ok_or(io::ErrorKind::InvalidData)?
        .1;
    let mut fields = tail.split_whitespace();
    let state = fields
        .next()
        .and_then(|x| x.chars().next())
        .ok_or(io::ErrorKind::InvalidData)?;
    let parent = fields
        .next()
        .ok_or(io::ErrorKind::InvalidData)?
        .parse()
        .map_err(|_| io::ErrorKind::InvalidData)?;
    Ok((parent, state))
}
fn stop_process(pid: u32, token: &str) -> io::Result<StopProcess> {
    let fd = speedbackup_native_rs::pidfd_open(pid as i32)?;
    let mut p = StopProcess {
        pid,
        token: token.into(),
        fd: unsafe { File::from_raw_fd(fd) },
        resume: false,
    };
    match identity(pid) {
        Ok(live) if live == token => (),
        Err(_) if p.exited()? => return Ok(p),
        Err(e) => return Err(e),
        // Reused PID. An ESRCH result lets the descendant scan skip this one
        // without swallowing real permission failures from signal delivery.
        _ => return Err(io::Error::from_raw_os_error(3)),
    }
    let state = match process_parent_state(pid) {
        Ok(v) => v.1,
        Err(_) if p.exited()? => return Ok(p),
        Err(e) => return Err(e),
    };
    if state != 'T' && state != 't' && !p.exited()? {
        p.resume = true;
        if let Err(e) = p.signal(19) {
            if !p.exited()? {
                return Err(e);
            }
        }
    }
    let start = Instant::now();
    while !p.exited()? {
        match process_parent_state(pid) {
            Ok((_, 'T' | 't')) => break,
            Ok(_) => (),
            Err(_) if p.exited()? => break,
            Err(e) => return Err(e),
        }
        if start.elapsed().as_millis() > 1000 {
            return Err(io::ErrorKind::TimedOut.into());
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    Ok(p)
}

// Legacy releases wrote only pid. Never invent an owner record for them.
// Snapshot a root-owned, non-writable lease and a verified script process before
// user confirmation, then recheck both inode and process identity at stop time.
fn legacy_lease(path: &Path) -> io::Result<(u32, u64, u64)> {
    let m = fs::symlink_metadata(path)?;
    if !m.is_dir() || m.file_type().is_symlink() || m.uid() != 0 || m.mode() & 0o022 != 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    for e in fs::read_dir(path)? {
        if e?.file_name() != "pid" {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
    }
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(speedbackup_native_rs::O_NOFOLLOW_NATIVE)
        .open(path.join("pid"))?;
    let p = f.metadata()?;
    if !p.is_file() || p.uid() != 0 || p.nlink() != 1 || p.mode() & 0o022 != 0 || p.len() > 64 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let mut raw = String::new();
    f.take(65).read_to_string(&mut raw)?;
    let pid = raw
        .trim()
        .parse::<u32>()
        .ok()
        .filter(|p| *p > 1 && *p <= i32::MAX as u32)
        .ok_or(io::ErrorKind::InvalidData)?;
    Ok((pid, m.dev(), m.ino()))
}
fn bounded_script_source(path: &Path, limit: u64) -> io::Result<String> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(speedbackup_native_rs::O_NONBLOCK | speedbackup_native_rs::O_NOFOLLOW_NATIVE)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let mut source = String::new();
    file.take(limit + 1).read_to_string(&mut source)?;
    if source.len() as u64 > limit {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(source)
}
fn legacy_entry_source_verified(script: &Path) -> io::Result<bool> {
    let source = bounded_script_source(script, 131072)?;
    if source.contains("tools.sh")
        && (source.contains("SpeedBackup") || source.contains("kill_Serve"))
    {
        return Ok(true);
    }
    // Historical wrappers have no product marker: require their exact relative
    // source invocation plus the adjacent implementation's product/lease markers.
    // This only permits a confirmation snapshot, never automatic stop or cleanup.
    if !source
        .lines()
        .any(|line| line.trim() == r#". "${0%/*}/tools/tools.sh" | tee "$logfile""#)
    {
        return Ok(false);
    }
    let tools = script
        .parent()
        .ok_or(io::ErrorKind::InvalidInput)?
        .join("tools/tools.sh");
    let body = bounded_script_source(&tools, 1048576)?;
    Ok(body.contains("# SpeedBackup tools.sh")
        && body.contains("kill_Serve()")
        && body.contains("${SPEEDBACKUP_FILES}/.backup_lock"))
}
fn legacy_script_identity(pid: u32) -> io::Result<String> {
    let token = identity(pid)?;
    if fs::metadata(format!("/proc/{pid}"))?.uid() != 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let raw = fs::read(format!("/proc/{pid}/cmdline"))?;
    if raw.len() > 65536 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let args: Vec<_> = raw.split(|b| *b == 0).filter(|s| !s.is_empty()).collect();
    let shell = args
        .first()
        .and_then(|s| std::str::from_utf8(s).ok())
        .and_then(|s| Path::new(s).file_name())
        .and_then(|s| s.to_str())
        .unwrap_or("");
    if !matches!(shell, "sh" | "bash" | "mksh") {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let script = std::str::from_utf8(args.get(1).ok_or(io::ErrorKind::InvalidData)?)
        .map_err(|_| io::ErrorKind::InvalidData)?;
    if !matches!(
        Path::new(script).file_name().and_then(|s| s.to_str()),
        Some("start.sh" | "recover.sh")
    ) {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let script = if Path::new(script).is_absolute() {
        Path::new(script).to_owned()
    } else {
        fs::read_link(format!("/proc/{pid}/cwd"))?.join(script)
    };
    if !legacy_entry_source_verified(&script)? {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    if identity(pid)? != token {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(token)
}
pub fn lock_legacy_snapshot(args: &[String]) -> i32 {
    if args.len() != 1 {
        return 2;
    }
    let result = (|| -> io::Result<String> {
        let p = Path::new(&args[0]);
        let _g = guard(p)?;
        let (pid, dev, ino) = legacy_lease(p)?;
        let token = legacy_script_identity(pid)?;
        Ok(format!("legacy:{token}:{dev}:{ino}"))
    })();
    match result {
        Ok(s) => {
            println!("{s}");
            0
        }
        Err(e) => {
            eprintln!("LOCK_LEGACY_UNVERIFIED error={e}");
            1
        }
    }
}

/// Stop only the lease snapshot selected by the user, never a replacement owner.
pub fn lock_stop(args: &[String]) -> i32 {
    lock_stop_impl(args, None)
}
fn wait_all(processes: &[StopProcess], timeout: std::time::Duration) -> io::Result<bool> {
    let start = Instant::now();
    loop {
        let mut fds = Vec::with_capacity(processes.len());
        for process in processes {
            if !process.exited()? {
                fds.push(speedbackup_native_rs::PollFd {
                    fd: process.fd.as_raw_fd(),
                    events: 1,
                    revents: 0,
                });
            }
        }
        if fds.is_empty() {
            return Ok(true);
        }
        let remaining = timeout.saturating_sub(start.elapsed());
        if remaining.is_zero() {
            return Ok(false);
        }
        let ms = remaining.as_millis().clamp(1, i32::MAX as u128) as i32;
        if unsafe { speedbackup_native_rs::poll(fds.as_mut_ptr(), fds.len() as _, ms) } < 0 {
            let e = io::Error::last_os_error();
            if e.kind() != io::ErrorKind::Interrupted {
                return Err(e);
            }
        }
    }
}

fn lock_stop_impl(args: &[String], pinned_owner: Option<&StopProcess>) -> i32 {
    if args.len() != 2 {
        return 2;
    }
    let mut stage = "guard";
    let result = (|| -> io::Result<usize> {
        let path = Path::new(&args[0]);
        let legacy = args[1].strip_prefix("legacy:");
        let mut legacy_stamp = None;
        let legacy_token;
        let expected = if let Some(raw) = legacy {
            let parts: Vec<_> = raw.split(':').collect();
            if parts.len() != 5 {
                return Err(io::ErrorKind::InvalidData.into());
            }
            legacy_token = parts[..3].join(":");
            legacy_stamp = Some((
                parts[3]
                    .parse::<u64>()
                    .map_err(|_| io::ErrorKind::InvalidData)?,
                parts[4]
                    .parse::<u64>()
                    .map_err(|_| io::ErrorKind::InvalidData)?,
            ));
            &legacy_token
        } else {
            &args[1]
        };
        let _guard = guard(path)?;
        stage = "lease_directory";
        if let Some(owner) = pinned_owner {
            if owner.token != *expected || owner.exited()? {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
        } else {
            let meta = fs::symlink_metadata(path)?;
            if !meta.is_dir() || meta.file_type().is_symlink() {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            if let Some((dev, ino)) = legacy_stamp {
                stage = "legacy_owner_identity";
                let (pid, d, i) = legacy_lease(path)?;
                if (d, i) != (dev, ino) || legacy_script_identity(pid)? != *expected {
                    return Err(io::ErrorKind::PermissionDenied.into());
                }
            } else {
                stage = "owner_record";
                if fs::read_to_string(path.join("owner"))?.trim() != expected {
                    return Err(io::ErrorKind::PermissionDenied.into());
                }
            }
        }
        let pid_raw = if let Some(owner) = pinned_owner {
            owner.pid.to_string()
        } else {
            match fs::read_to_string(path.join("pid")) {
                Ok(value) => value,
                Err(e) if e.kind() == io::ErrorKind::NotFound => expected
                    .split(':')
                    .next()
                    .ok_or(io::ErrorKind::InvalidData)?
                    .to_owned(),
                Err(e) => return Err(e),
            }
        };
        let pid: u32 = pid_raw
            .trim()
            .parse()
            .map_err(|_| io::ErrorKind::InvalidData)?;
        stage = "owner_process_identity";
        if pid <= 1 || pid > i32::MAX as u32 || identity(pid)? != *expected {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        // Never terminate this controller, or a parent whose death could kill it.
        stage = "controller_ancestors";
        let mut ancestor = std::process::id();
        for _ in 0..256 {
            if ancestor == pid {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            if ancestor <= 1 {
                break;
            }
            ancestor = process_parent_state(ancestor)?.0;
        }
        stage = "freeze_owner";
        let mut processes = vec![stop_process(pid, expected)?];
        stage = "scan_freeze_descendants";
        let started = Instant::now();
        loop {
            let before = processes.len();
            for entry in fs::read_dir("/proc")? {
                let entry = entry?;
                let child = match entry.file_name().to_string_lossy().parse::<u32>() {
                    Ok(p) if p > 1 => p,
                    _ => continue,
                };
                if processes.iter().any(|p| p.pid == child) {
                    continue;
                }
                let (parent, _) = match process_parent_state(child) {
                    Ok(v) => v,
                    Err(e)
                        if e.raw_os_error() == Some(3) || e.kind() == io::ErrorKind::NotFound =>
                    {
                        continue
                    }
                    Err(e) => return Err(e),
                };
                if !processes.iter().any(|p| {
                    p.pid == parent && identity(parent).ok().as_deref() == Some(p.token.as_str())
                }) {
                    continue;
                }
                let token = match identity(child) {
                    Ok(t) => t,
                    Err(e)
                        if e.raw_os_error() == Some(3) || e.kind() == io::ErrorKind::NotFound =>
                    {
                        continue
                    }
                    Err(e) => return Err(e),
                };
                match stop_process(child, &token) {
                    Ok(p) => processes.push(p),
                    Err(e)
                        if e.raw_os_error() == Some(3) || e.kind() == io::ErrorKind::NotFound => {}
                    Err(e) => return Err(e),
                }
            }
            if processes.len() == before {
                break;
            }
            if processes.len() > 4096 || started.elapsed().as_secs() >= 8 {
                return Err(io::ErrorKind::TimedOut.into());
            }
        }
        // Frozen parents cannot create new workers. Kill children before their owner.
        stage = "kill_pinned_processes";
        for p in processes.iter().rev() {
            if !p.exited()? {
                if let Err(e) = p.signal(9) {
                    if !p.exited()? {
                        return Err(e);
                    }
                }
            }
        }
        stage = "wait_pidfd_exit";
        if !wait_all(&processes, std::time::Duration::from_secs(5))? {
            return Err(io::ErrorKind::TimedOut.into());
        }
        let legacy_matches =
            legacy_stamp.is_some_and(|(dev, ino)| legacy_lease(path).ok() == Some((pid, dev, ino)));
        if legacy_matches
            || (legacy_stamp.is_none()
                && fs::read_to_string(path.join("owner"))
                    .ok()
                    .as_deref()
                    .map(str::trim)
                    == Some(expected.as_str()))
        {
            stage = "remove_verified_lease";
            remove_owned(path)?;
        } else if pinned_owner.is_none() {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(processes.len())
    })();
    match result {
        Ok(count) => {
            println!("LOCK_STOP_OK processes={count}");
            0
        }
        Err(e) if e.raw_os_error() == Some(38) => {
            if stage == "freeze_owner"
                && pinned_owner.is_none()
                && args.len() == 2
                && args[0] == speedbackup_native_rs::host_path!("/.backup_lock")
            {
                let path = Path::new(&args[0]);
                let expected = &args[1];
                let stopped = super::applist_web::stop_supervised(|parent| {
                    let _lease = guard(path)?;
                    let pid: u32 = expected
                        .split(':')
                        .next()
                        .unwrap_or("")
                        .parse()
                        .map_err(|_| io::ErrorKind::InvalidInput)?;
                    if !fs::symlink_metadata(path)?.is_dir()
                        || fs::read_to_string(path.join("owner"))?.trim() != expected
                        || identity(pid)? != *expected
                        || process_parent_state(pid)?.0 != parent
                    {
                        return Err(io::ErrorKind::PermissionDenied.into());
                    }
                    Ok(())
                });
                if stopped.is_ok()
                    && fs::symlink_metadata(path)
                        .is_err_and(|e| e.kind() == io::ErrorKind::NotFound)
                {
                    println!("LOCK_STOP_OK mode=owned-session");
                    return 0;
                }
            }
            eprintln!("LOCK_STOP_UNSUPPORTED reason=pidfd_unavailable owner_preserved=true");
            3
        }
        Err(e) => {
            eprintln!("LOCK_STOP_REFUSED_OR_INCOMPLETE stage={stage} error={e}");
            1
        }
    }
}

/// Graceful Ctrl+C-style cancellation for the supervisor's isolated worker
/// process group. Only the supervisor retaining its unreaped child may use the ENOSYS branch.
/// Return 0 for graceful exit, 10 for forced exit, 1 for refusal/incomplete.
#[cfg(test)]
pub fn lock_cancel(args: &[String], grace: std::time::Duration) -> i32 {
    cancel_owned(args, grace, |pid| {
        cancel_unreaped_session(pid, &args[1], grace)
    })
}
// Caller retains the direct Child (console WNOWAIT + worker lock, or
// test Fixture) for this whole operation. Even a zombie pins the PGID.
// Never use this for a foreign lock owner or after releasing the child.
pub(super) fn cancel_unreaped_session(
    pid: u32,
    expected: &str,
    grace: Duration,
) -> io::Result<i32> {
    fn checked_state(pid: u32, expected: &str) -> io::Result<bool> {
        let stat = fs::read_to_string(format!("/proc/{pid}/stat"))?;
        let field = |n| {
            speedbackup_native_rs::proc_stat::field(&stat, n).and_then(|s| s.parse::<u32>().ok())
        };
        if pid <= 1
            || pid > i32::MAX as u32
            || field(1) != Some(std::process::id())
            || field(2) != Some(pid)
            || field(3) != Some(pid)
            || identity(pid)? != expected
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(matches!(
            speedbackup_native_rs::proc_stat::field(&stat, 0),
            Some("X" | "Z")
        ))
    }
    let send = |sig| -> io::Result<()> {
        checked_state(pid, expected)?;
        if unsafe { kill(-(pid as i32), sig) } != 0 {
            let e = io::Error::last_os_error();
            if e.raw_os_error() != Some(3) {
                return Err(e);
            }
        }
        Ok(())
    };
    let live_members = || -> io::Result<bool> {
        for item in fs::read_dir("/proc")? {
            let item = item?;
            if !item
                .file_name()
                .as_encoded_bytes()
                .iter()
                .all(u8::is_ascii_digit)
            {
                continue;
            }
            let stat = match fs::read(item.path().join("stat")) {
                Ok(b) => b,
                Err(e) if e.kind() == io::ErrorKind::NotFound || e.raw_os_error() == Some(3) => {
                    continue
                }
                Err(e) => return Err(e),
            };
            let s = String::from_utf8_lossy(&stat);
            if speedbackup_native_rs::proc_stat::field(&s, 2).and_then(|v| v.parse::<u32>().ok())
                == Some(pid)
                && !matches!(
                    speedbackup_native_rs::proc_stat::field(&s, 0),
                    Some("X" | "Z")
                )
            {
                return Ok(true);
            }
        }
        Ok(false)
    };
    send(2)?;
    let start = Instant::now();
    let mut done = checked_state(pid, expected)?;
    while !done && start.elapsed() < grace {
        std::thread::sleep(Duration::from_millis(12));
        done = checked_state(pid, expected)?;
    }
    if done && !live_members()? {
        return Ok(0);
    }
    send(9)?;
    let forced = Instant::now();
    while live_members()? {
        if forced.elapsed() > Duration::from_secs(5) {
            return Err(io::ErrorKind::TimedOut.into());
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    Ok(if done { 0 } else { 10 })
}
pub fn cancel_owned(
    args: &[String],
    grace: std::time::Duration,
    interrupt: impl FnOnce(u32) -> io::Result<i32>,
) -> i32 {
    let result = (|| -> io::Result<i32> {
        if args.len() != 2 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let path = Path::new(&args[0]);
        let expected = &args[1];
        let lease = guard(path)?;
        let meta = fs::symlink_metadata(path)?;
        if !meta.is_dir()
            || meta.file_type().is_symlink()
            || fs::read_to_string(path.join("owner"))?.trim() != expected
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let pid: u32 = expected
            .split(':')
            .next()
            .unwrap_or("")
            .parse()
            .map_err(|_| io::ErrorKind::InvalidData)?;
        if pid <= 1 || identity(pid)? != *expected {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        fn group(pid: u32) -> io::Result<u32> {
            speedbackup_native_rs::proc_stat::field(
                &fs::read_to_string(format!("/proc/{pid}/stat"))?,
                2,
            )
            .ok_or(io::ErrorKind::InvalidData)?
            .parse()
            .map_err(|_| io::ErrorKind::InvalidData.into())
        }
        // console-service creates this private group via setsid before exec.
        if group(pid)? != pid || group(std::process::id())? == pid {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let mut ancestor = std::process::id();
        for _ in 0..256 {
            if ancestor == pid {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            if ancestor <= 1 {
                break;
            }
            ancestor = process_parent_state(ancestor)?.0;
        }
        let mut processes = match stop_process(pid,expected) {
            Ok(p)=>vec![p],
            Err(e) if e.raw_os_error()==Some(38) /* ENOSYS */=>{
                if process_parent_state(pid)?.0!=std::process::id(){return Err(io::ErrorKind::PermissionDenied.into());}
                // setsid makes the direct child the unique session and group leader.
                // Refuse if the ROM could not isolate any cleanup service.
                for entry in fs::read_dir("/proc")? {
                    let Ok(member)=entry?.file_name().to_string_lossy().parse::<u32>() else{continue};
                    if group(member).ok()==Some(pid) && is_cleanup_helper(member){
                        return Err(io::ErrorKind::PermissionDenied.into());
                    }
                }
                drop(lease);
                let rc=interrupt(pid)?;
                if rc==10 {
                    // The original owner may have released the lease in its EXIT handler.
                    // Never remove a successor's lease, even if the path was reused.
                    use std::os::unix::fs::MetadataExt;
                    let _guard=guard(path)?;
                    match fs::symlink_metadata(path) {
                        Ok(now) if now.is_dir() && (now.dev(),now.ino())==(meta.dev(),meta.ino())=>{
                            if fs::read_to_string(path.join("owner"))?.trim()==expected{remove_owned(path)?}
                        }
                        Ok(_)=>(),
                        Err(e) if e.kind()==io::ErrorKind::NotFound=>(),
                        Err(e)=>return Err(e),
                    }
                }
                return Ok(rc);
            }
            Err(e)=>return Err(e),
        };
        let started = Instant::now();
        // Freeze briefly while snapshotting so foreground commands cannot fork
        // past the interrupt. This is done only on explicit cancellation.
        loop {
            let before = processes.len();
            for entry in fs::read_dir("/proc")? {
                let entry = entry?;
                let Ok(child) = entry.file_name().to_string_lossy().parse::<u32>() else {
                    continue;
                };
                if child <= 1
                    || processes.iter().any(|p| p.pid == child)
                    || group(child).ok() != Some(pid)
                {
                    continue;
                }
                let Ok(token) = identity(child) else {
                    continue;
                };
                match stop_process(child, &token) {
                    Ok(p) => processes.push(p),
                    Err(e)
                        if e.raw_os_error() == Some(3) || e.kind() == io::ErrorKind::NotFound => {}
                    Err(e) => return Err(e),
                }
            }
            if before == processes.len() {
                break;
            }
            if processes.len() > 4096 || started.elapsed().as_secs() >= 3 {
                return Err(io::ErrorKind::TimedOut.into());
            }
        }
        // Cleanup needs to release this lease: never hold its flock while waiting.
        drop(lease);
        fn is_cleanup_helper(pid: u32) -> bool {
            let Ok(raw) = fs::read(format!("/proc/{pid}/cmdline")) else {
                return false;
            };
            let cmd = String::from_utf8_lossy(&raw);
            cmd.contains("SpeedBackupRootDaemon")
                || cmd.contains("DaemonSupervisorUtil")
                || cmd.contains("WifiConnectionWatch")
                || cmd.contains("remote-health")
                || (cmd.contains("cgfreezer") && cmd.contains("daemon"))
        }
        // Keep cleanup-owned resident helpers alive during the leader's EXIT
        // trap so the shell does not cold-restart daemons just to clean up.
        for (idx, p) in processes.iter().enumerate().rev() {
            if idx > 0 && is_cleanup_helper(p.pid) {
                continue;
            }
            if !p.exited()? {
                if let Err(e) = p.signal(2) {
                    if !p.exited()? {
                        return Err(e);
                    }
                }
            }
        }
        for p in processes.iter_mut().rev() {
            if p.resume {
                let _ = p.signal(18);
                p.resume = false;
            }
        }
        // Wait for the session leader to finish its graceful EXIT cleanup.
        // Once the leader has exited, do not burn the remaining 20s grace
        // waiting on lingering background helpers that ignore SIGINT.
        if wait_all(&processes[..1], grace)? {
            if processes.len() > 1
                && !wait_all(&processes[1..], std::time::Duration::from_millis(300))?
            {
                for p in processes[1..].iter().rev() {
                    if !p.exited()? {
                        if let Err(e) = p.signal(9) {
                            if !p.exited()? {
                                return Err(e);
                            }
                        }
                    }
                }
                if !wait_all(&processes[1..], std::time::Duration::from_secs(5))? {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "lingering helpers did not exit",
                    ));
                }
            }
            println!("LOCK_CANCEL_GRACEFUL processes={}", processes.len());
            return Ok(0);
        }
        println!("LOCK_CANCEL_ESCALATE grace_ms={}", grace.as_millis());
        if !processes[0].exited()? {
            // Revalidate the lease and rescan descendants, including helpers
            // created by cleanup or running in a different process group.
            if lock_stop(args) != 0 {
                eprintln!("LOCK_CANCEL_ESCALATE_PINNED lease released or changed; rescan original pinned owner only");
                if !processes[0].exited()? {
                    let _ = lock_stop_impl(args, Some(&processes[0]));
                }
            }
        }
        // A parent can exit leaving an ignored-INT child. These are old pinned
        // recipients, never a new lease owner or a numeric PID fallback.
        for p in processes.iter().rev() {
            if !p.exited()? {
                if let Err(e) = p.signal(9) {
                    if !p.exited()? {
                        return Err(e);
                    }
                }
            }
        }
        if !wait_all(&processes, std::time::Duration::from_secs(5))? {
            return Err(io::ErrorKind::TimedOut.into());
        }
        println!("LOCK_CANCEL_FORCED");
        Ok(10)
    })();
    match result {
        Ok(rc) => rc,
        Err(e) => {
            eprintln!("LOCK_CANCEL_REFUSED_OR_INCOMPLETE {e}");
            1
        }
    }
}

extern "C" {
    fn flock(fd: c_int, op: c_int) -> c_int;
    fn kill(pid: c_int, sig: c_int) -> c_int;
}

fn identity(pid: u32) -> io::Result<String> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat"))?;
    let tail = speedbackup_native_rs::proc_stat::split(&stat)
        .ok_or(io::ErrorKind::InvalidData)?
        .1;
    let start = tail
        .split_whitespace()
        .nth(19)
        .ok_or(io::ErrorKind::InvalidData)?;
    let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
    Ok(format!("{}:{}:{}", pid, start, boot.trim()))
}
fn guard(path: &Path) -> io::Result<File> {
    let mut name = path.as_os_str().to_os_string();
    name.push(".guard");
    let f = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(speedbackup_native_rs::O_NOFOLLOW_NATIVE)
        .open(name)?;
    let meta = f.metadata()?;
    if !meta.is_file() || meta.uid() != 0 || meta.nlink() != 1 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
    while unsafe { flock(f.as_raw_fd(), 2 | 4) } != 0 {
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::WouldBlock || std::time::Instant::now() >= deadline {
            return Err(error);
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    Ok(f)
}
fn remove_owned(path: &Path) -> io::Result<()> {
    for name in ["owner", "pid"] {
        match fs::remove_file(path.join(name)) {
            Ok(()) => (),
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            Err(e) => return Err(e),
        }
    }
    fs::remove_dir(path)
}
fn acquire(path: &Path, pid: u32) -> io::Result<String> {
    let token = identity(pid)?;
    let _guard = guard(path)?;
    if path.exists() {
        let meta = fs::symlink_metadata(path)?;
        if !meta.is_dir() || meta.file_type().is_symlink() {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let old_raw = match fs::read_to_string(path.join("pid")) {
            Ok(value) => value,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                // Old releases could die between mkdir/owner/pid. Never age out a
                // live owner; only remove a trusted incomplete lease under flock.
                if meta.uid() != 0 {
                    return Err(io::ErrorKind::PermissionDenied.into());
                }
                match fs::read_to_string(path.join("owner")) {
                    Ok(owner) => {
                        let old = owner
                            .trim()
                            .split(':')
                            .next()
                            .and_then(|x| x.parse::<u32>().ok())
                            .filter(|x| *x > 1 && *x <= i32::MAX as u32)
                            .ok_or(io::ErrorKind::InvalidData)?;
                        if identity(old)
                            .map(|live| live == owner.trim())
                            .unwrap_or(true)
                        {
                            // A missing process is distinguishable from unreadable /proc.
                            if unsafe { kill(old as i32, 0) } == 0
                                || io::Error::last_os_error().raw_os_error() != Some(3)
                            {
                                return Err(io::ErrorKind::AlreadyExists.into());
                            }
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::NotFound => (),
                    Err(e) => return Err(e),
                }
                // Refuse unknown contents instead of recursive deletion.
                for entry in fs::read_dir(path)? {
                    if entry?.file_name() != "owner" {
                        return Err(io::ErrorKind::InvalidData.into());
                    }
                }
                remove_owned(path)?;
                return publish_lease(path, pid, &token);
            }
            Err(e) => return Err(e),
        };
        let old = old_raw
            .trim()
            .parse::<u32>()
            .map_err(|_| io::ErrorKind::InvalidData)?;
        if old <= 1 || old > i32::MAX as u32 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let recorded = fs::read_to_string(path.join("owner")).ok();
        if let Some(ref value) = recorded {
            let fields: Vec<_> = value.trim().split(':').collect();
            if fields.len() != 3
                || fields[0].parse::<u32>().ok() != Some(old)
                || fields[1].parse::<u64>().is_err()
                || fields[2].len() != 36
                || !fields[2]
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() || b == b'-')
            {
                return Err(io::ErrorKind::InvalidData.into());
            }
        }
        if let Ok(live) = identity(old) {
            if recorded.as_ref().map(|x| x.trim() == live).unwrap_or(true) {
                return Err(io::ErrorKind::AlreadyExists.into());
            }
        } else if unsafe { kill(old as i32, 0) } == 0
            || io::Error::last_os_error().raw_os_error() == Some(1)
        {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        remove_owned(path)?;
    }
    publish_lease(path, pid, &token)
}

fn publish_lease(path: &Path, pid: u32, token: &str) -> io::Result<String> {
    let parent = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
    let nonce = fs::read_to_string("/proc/sys/kernel/random/uuid")?;
    let stage = parent.join(format!(".backup-lease-{}", nonce.trim()));
    fs::DirBuilder::new().mode(0o700).create(&stage)?;
    let result = (|| -> io::Result<String> {
        for (name, value) in [("owner", token.to_owned()), ("pid", pid.to_string())] {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(stage.join(name))?;
            file.write_all(value.as_bytes())?;
            file.sync_all()?;
        }
        File::open(&stage)?.sync_all()?;
        // All participants hold the same flock. No visible half-written lease.
        let parent = File::open(parent)?;
        fs::rename(&stage, path)?;
        // The live lease is already authoritative. Never lose its release token.
        if let Err(e) = parent.sync_all() {
            eprintln!("LEASE_DIRECTORY_SYNC_FAILED {e}");
        }
        Ok(token.to_owned())
    })();
    if stage.exists() {
        let _ = remove_owned(&stage);
    }
    result
}
pub fn lock(args: &[String], release: bool) -> i32 {
    if args.len() != 2 {
        return 2;
    }
    let path = Path::new(&args[0]);
    if release {
        let result = (|| -> io::Result<()> {
            let _guard = guard(path)?;
            if !path.exists() {
                return Ok(());
            }
            let m = fs::symlink_metadata(path)?;
            if !m.is_dir() || m.file_type().is_symlink() {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            if fs::read_to_string(path.join("owner"))?.trim() != args[1] {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            remove_owned(path)
        })();
        if let Err(error) = result {
            eprintln!("LEASE_RELEASE_FAILED {error}");
            return 1;
        }
        return 0;
    }
    let pid = match args[1].parse::<u32>() {
        Ok(p) if p > 1 && p <= i32::MAX as u32 => p,
        _ => return 2,
    };
    match acquire(path, pid) {
        Ok(token) => {
            println!("{token}");
            0
        }
        Err(_) => {
            eprintln!("LOCK_BUSY_OR_UNVERIFIED");
            1
        }
    }
}

#[cfg(test)]
mod cancellation_tests {
    use super::*;
    use std::os::unix::process::CommandExt;
    use std::process::{Child, Command, Stdio};
    use std::time::Duration;
    unsafe extern "C" {
        fn setsid() -> i32;
        fn signal(sig: i32, handler: usize) -> usize;
    }
    struct Fixture {
        path: std::path::PathBuf,
        child: Child,
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
            let _ = fs::remove_dir_all(&self.path);
        }
    }
    fn observed_exit(pid: u32, token: &str) -> io::Result<bool> {
        match identity(pid) {
            Ok(t) if t == token => match process_parent_state(pid) {
                Ok((_, state)) => Ok(matches!(state, 'Z' | 'X')),
                Err(e) if e.kind() == io::ErrorKind::NotFound || e.raw_os_error() == Some(3) => {
                    Ok(true)
                }
                Err(e) => Err(e),
            },
            Ok(_) => Ok(true),
            Err(e) if e.kind() == io::ErrorKind::NotFound || e.raw_os_error() == Some(3) => {
                Ok(true)
            }
            Err(e) => Err(e),
        }
    }
    fn fixture(script: &str) -> Fixture {
        let path = std::path::PathBuf::from(format!(
            "/data/local/tmp/sb-cancel-test-{}",
            fs::read_to_string("/proc/sys/kernel/random/uuid")
                .unwrap()
                .trim()
        ));
        fs::create_dir(&path).unwrap();
        fs::write(path.join("fixture.sh"), script).unwrap();
        let mut cmd = Command::new("/system/bin/sh");
        cmd.arg("fixture.sh")
            .current_dir(&path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        unsafe {
            cmd.pre_exec(|| {
                signal(2, 0);
                if setsid() < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let child = cmd.spawn().unwrap();
        let f = Fixture { path, child };
        let start = Instant::now();
        while !f.path.join("ready").exists() {
            assert!(start.elapsed() < Duration::from_secs(3));
            std::thread::sleep(Duration::from_millis(5));
        }
        f
    }
    #[test]
    fn sigint_runs_cleanup_without_grace_delay() {
        let mut f=fixture("trap 'trap \"\" INT; echo INT > signal; exit 130' INT; trap 'ec=$?; sleep 0.15; echo cleaned > cleanup; exit \"$ec\"' EXIT; echo ready > ready; while :; do sleep 30; done");
        let lock = f.path.join("lease");
        let token = acquire(&lock, f.child.id()).unwrap();
        let start = Instant::now();
        assert_eq!(
            lock_cancel(
                &[lock.to_string_lossy().into(), token],
                Duration::from_secs(2)
            ),
            0
        );
        assert!(start.elapsed() < Duration::from_secs(2));
        assert_eq!(f.child.wait().unwrap().code(), Some(130));
        assert!(f.path.join("signal").exists());
        assert!(f.path.join("cleanup").exists());
    }
    #[test]
    fn ignored_sigint_escalates_and_wrong_owner_is_refused() {
        let mut f = fixture("trap '' INT; echo ready > ready; while :; do sleep 30; done");
        let lock = f.path.join("lease");
        let token = acquire(&lock, f.child.id()).unwrap();
        assert_eq!(
            lock_cancel(
                &[lock.to_string_lossy().into(), format!("{token}-wrong")],
                Duration::from_millis(100)
            ),
            1
        );
        assert!(f.child.try_wait().unwrap().is_none());
        let start = Instant::now();
        assert_eq!(
            lock_cancel(
                &[lock.to_string_lossy().into(), token],
                Duration::from_millis(150)
            ),
            10
        );
        assert!(start.elapsed() >= Duration::from_millis(150));
        assert!(start.elapsed() < Duration::from_secs(6));
        assert!(!f.child.wait().unwrap().success());
        assert!(!lock.exists());
    }
    #[test]
    fn native_interrupt_preserves_cancel_status() {
        use super::super::command_lifecycle::SignalWake;
        if std::env::var_os("SB_CANCEL_TEST_CHILD").is_some() {
            let wake = SignalWake::install().unwrap();
            let fd = wake.fd();
            assert!(SignalWake::install().is_err());
            assert!(SignalWake::install().is_err());
            drop(wake);
            let reused = fs::File::open("/dev/null").unwrap();
            assert_ne!(std::os::fd::AsRawFd::as_raw_fd(&reused), fd);
            let wake = SignalWake::install().unwrap();
            assert_eq!(wake.fd(), fd);
            fs::write("ready", "ok").unwrap();
            while SignalWake::received() == 0 {
                super::super::command_lifecycle::wait_activity(
                    &[],
                    &[wake.fd()],
                    Duration::from_secs(2),
                    10,
                )
                .unwrap();
            }
            std::process::exit(130)
        }
        let path = std::path::PathBuf::from(format!(
            "/data/local/tmp/sb-cancel-test-{}",
            fs::read_to_string("/proc/sys/kernel/random/uuid")
                .unwrap()
                .trim()
        ));
        fs::create_dir(&path).unwrap();
        let mut cmd = Command::new(std::env::current_exe().unwrap());
        cmd.arg("native_interrupt_preserves_cancel_status")
            .env("SB_CANCEL_TEST_CHILD", "1")
            .current_dir(&path);
        unsafe {
            cmd.pre_exec(|| {
                signal(2, 0);
                if setsid() < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut f = Fixture {
            path,
            child: cmd.spawn().unwrap(),
        };
        let start = Instant::now();
        while !f.path.join("ready").exists() {
            assert!(start.elapsed() < Duration::from_secs(3));
            std::thread::sleep(Duration::from_millis(5));
        }
        let lease = f.path.join("lease");
        let token = acquire(&lease, f.child.id()).unwrap();
        assert_eq!(
            lock_cancel(
                &[lease.to_string_lossy().into(), token],
                Duration::from_secs(3)
            ),
            0
        );
        assert_eq!(f.child.wait().unwrap().code(), Some(130));
    }
    #[test]
    fn removed_lease_does_not_prevent_forcing_pinned_worker() {
        let mut f=fixture("trap 'exit 130' INT; trap 'trap \"\" INT; sleep 30 & echo $! > cleanup_pid; echo cleaning > cleaning; wait' EXIT; echo ready > ready; while :; do sleep 30; done");
        let lease = f.path.join("lease");
        let token = acquire(&lease, f.child.id()).unwrap();
        let path = f.path.clone();
        let args = vec![lease.to_string_lossy().into_owned(), token];
        let t = std::thread::spawn(move || lock_cancel(&args, Duration::from_millis(300)));
        let start = Instant::now();
        while !path.join("cleaning").exists() {
            assert!(start.elapsed() < Duration::from_secs(2));
            std::thread::sleep(Duration::from_millis(5));
        }
        {
            let _g = guard(&lease).unwrap();
            remove_owned(&lease).unwrap();
        }
        let replacement = acquire(&lease, std::process::id()).unwrap();
        let cleanup_pid: u32 = fs::read_to_string(path.join("cleanup_pid"))
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        let pinned = identity(cleanup_pid).unwrap();
        assert_eq!(t.join().unwrap(), 10);
        assert!(!f.child.wait().unwrap().success());
        assert!(observed_exit(cleanup_pid, &pinned).unwrap());
        assert_eq!(
            fs::read_to_string(lease.join("owner")).unwrap(),
            replacement
        );
    }
    #[test]
    fn async_subshell_can_receive_sigint_and_cleanup() {
        let mut f=fixture("trap 'wait; exit 130' INT; (trap 'exit 130' INT; trap 'ec=$?; echo cleaned > child_cleanup; exit \"$ec\"' EXIT; echo ready > ready; while :; do sleep 30; done) & wait");
        let lease = f.path.join("lease");
        let token = acquire(&lease, f.child.id()).unwrap();
        assert_eq!(
            lock_cancel(
                &[lease.to_string_lossy().into(), token],
                Duration::from_secs(2)
            ),
            0
        );
        let _ = f.child.wait();
        assert!(f.path.join("child_cleanup").exists());
    }
    #[test]
    fn lease_guard_available_during_cleanup() {
        let mut f=fixture("trap 'exit 130' INT; trap 'ec=$?; echo cleaning > cleaning; while [ ! -f released ]; do sleep 0.02; done; echo cleaned > cleanup; exit \"$ec\"' EXIT; echo ready > ready; while :; do sleep 30; done");
        let lock = f.path.join("lease");
        let token = acquire(&lock, f.child.id()).unwrap();
        let path = f.path.clone();
        let args = vec![lock.to_string_lossy().into_owned(), token];
        let t = std::thread::spawn(move || lock_cancel(&args, Duration::from_secs(2)));
        let start = Instant::now();
        while !path.join("cleaning").exists() {
            assert!(start.elapsed() < Duration::from_secs(2));
            std::thread::sleep(Duration::from_millis(5));
        }
        {
            let _g = guard(&lock).expect("cleanup must be able to acquire lease");
            remove_owned(&lock).unwrap();
        }
        fs::write(path.join("released"), b"ok").unwrap();
        assert_eq!(t.join().unwrap(), 0);
        assert_eq!(f.child.wait().unwrap().code(), Some(130));
        assert!(path.join("cleanup").exists());
    }
    #[test]
    fn leader_exit_reaps_lingering_helper_without_full_grace() {
        let mut f=fixture("trap 'exit 130' INT; trap 'echo cleaned > cleanup; exit 130' EXIT; (trap '' INT; sleep 30) & echo $! > helper_pid; echo ready > ready; while :; do sleep 30; done");
        let lock = f.path.join("lease");
        let token = acquire(&lock, f.child.id()).unwrap();
        let helper_pid: u32 = fs::read_to_string(f.path.join("helper_pid"))
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        let helper = identity(helper_pid).unwrap();
        let start = Instant::now();
        assert_eq!(
            lock_cancel(
                &[lock.to_string_lossy().into(), token],
                Duration::from_secs(10)
            ),
            0
        );
        assert!(start.elapsed() < Duration::from_secs(3));
        assert_eq!(f.child.wait().unwrap().code(), Some(130));
        assert!(f.path.join("cleanup").exists());
        assert!(observed_exit(helper_pid, &helper).unwrap());
    }
}

#[cfg(test)]
mod mount_guidance_tests {
    use super::*;
    #[test]
    fn authoritative_package_mapping() {
        assert_eq!(
            manager_package("package:com.sukisu.ultra uid:10234\n", 10234).as_deref(),
            Some("com.sukisu.ultra")
        );
        for text in [
            "package:com.sukisu.ultra uid:10235",
            "package:com.sukisu.ultra uid:10234\npackage:other.app uid:10234",
            "garbage",
            "",
        ] {
            assert!(manager_package(text, 10234).is_none());
        }
        assert_eq!(package_name("com.resukisu.resukisu"), "BakaSU／ReSukiSU");
        assert_eq!(package_name("com.rifsxd.ksunext"), "KernelSU Next");
        assert_eq!(package_name("com.fake.sukisu"), "自訂管理器");
        assert_eq!(clean_kernel_string(b"v4.3-abc@main\0"), "v4.3-abc@main");
        for bytes in [b"unterminated".as_slice(), b"line\nbreak\0", b"\xff\0"] {
            assert!(clean_kernel_string(bytes).is_empty());
        }
    }
    #[test]
    fn su_identity_guidance() {
        for (v, kind, name) in [
            ("1.0:KernelSU", "kernelsu", "分支未辨識"),
            ("1.0:KernelSU-Next", "kernelsu", "KernelSU-Next"),
            ("SukiSU-Ultra:KernelSU", "kernelsu", "SukiSU"),
            ("ReSukiSU:KernelSU", "kernelsu", "ReSukiSU"),
            ("BakaSU:KernelSU", "kernelsu", "BakaSU"),
            ("28.0:MAGISKSU", "magisk", "Magisk"),
            ("Kitsune Mask:MAGISKSU", "magisk", "Kitsune"),
            ("1:APatch(FolkPatch)", "apatch", "FolkPatch"),
            ("123:IcePatch", "unknown", "IcePatch"),
            ("10240", "unknown", "未辨識"),
            ("2.82:SUPERSU", "unknown", "SuperSU"),
            ("APatch 11000", "apatch", "APatch"),
            ("KernelPatch 0.12", "apatch", "KernelPatch"),
            ("unknown", "unknown", "未辨識"),
            ("", "unknown", "未辨識"),
            ("KernelSU MAGISKSU", "unknown", "未辨識"),
        ] {
            assert_eq!(root_manager(v).0, kind);
            assert!(root_manager(v).1.contains(name));
            let text = mount_help_for_version(v);
            assert!(text.contains("SpeedBackup"));
            assert!(!text.contains("start.sh"));
        }
    }
}

#[cfg(test)]
mod legacy_entry_tests {
    use super::*;
    #[test]
    fn historical_wrapper_requires_adjacent_product_and_lease_markers() {
        let dir = std::env::temp_dir().join(format!("sb-legacy-source-{}", std::process::id()));
        fs::create_dir_all(dir.join("tools")).unwrap();
        let script = dir.join("start.sh");
        fs::write(
            &script,
            r#"#!/system/bin/sh
. "${0%/*}/tools/tools.sh" | tee "$logfile"
"#,
        )
        .unwrap();
        let tools = dir.join("tools/tools.sh");
        fs::write(&tools, "echo unrelated").unwrap();
        assert!(!legacy_entry_source_verified(&script).unwrap());
        fs::write(&tools,"# SpeedBackup tools.sh\nkill_Serve() { local LOCK_DIR=\"${SPEEDBACKUP_FILES}/.backup_lock\"; }\n").unwrap();
        assert!(legacy_entry_source_verified(&script).unwrap());
        fs::write(&script, "echo tools.sh").unwrap();
        assert!(!legacy_entry_source_verified(&script).unwrap());
        fs::remove_file(&tools).unwrap();
        std::os::unix::fs::symlink(&script, &tools).unwrap();
        assert!(bounded_script_source(&tools, 1048576).is_err());
        fs::remove_file(&tools).unwrap();
        fs::remove_file(&script).unwrap();
        fs::remove_dir(dir.join("tools")).unwrap();
        fs::remove_dir(dir).unwrap();
    }
}
