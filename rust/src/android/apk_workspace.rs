//! Journal the external APK scratch root before writing any package bytes.
//! Only a direct, private child of /data/local/tmp is eligible for cleanup.
use super::{child_name, private, read, receipt, require, run_dir, temporary};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};
const RECORD: &str = ".apk_work_root";
const PREFIX: &str = ".speedbackup_apk_";
fn area() -> &'static Path {
    Path::new("/data/local/tmp")
}
fn check(p: &Path) -> io::Result<()> {
    require(
        p.parent() == Some(area())
            && child_name(p, PREFIX)
            && p.file_name().is_some_and(|v| v.len() == PREFIX.len() + 8),
    )
}
fn fingerprint(file: &File) -> io::Result<String> {
    let m = file.metadata()?;
    Ok(format!("{}:{}", m.dev(), m.ino()))
}
fn known(path: &Path, line: &str) -> bool {
    line == "SELinux: Loaded file context from:"
        || line
            == format!(
                "SELinux: Skipping restorecon on directory({})",
                path.display()
            )
        || ["system", "system_ext", "product", "vendor", "odm"]
            .iter()
            .any(|p| {
                let name = if *p == "system" { "plat" } else { p };
                line == format!("\t\t/{p}/etc/selinux/{name}_file_contexts")
            })
}
fn append(log: &str, data: &[u8]) {
    if log.is_empty() || log == "/dev/null" {
        return;
    }
    if let Ok(mut f) = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags(speedbackup_native_rs::O_NOFOLLOW_NATIVE | speedbackup_native_rs::O_NONBLOCK)
        .open(log)
    {
        if f.metadata()
            .is_ok_and(|m| m.is_file() && m.uid() == 0 && m.nlink() == 1)
        {
            let _ = f.write_all(data);
        }
    }
}
fn relabel(p: &Path, log: &str) -> io::Result<()> {
    // libselinux restorecon cannot be interrupted in-process. Keep the
    // 60-second kill/reap boundary before handing the directory to pm.
    let mut cmd = Command::new(std::env::current_exe()?);
    cmd.args(["speedscan", "selinux-restore"]).arg(p).arg("4");
    let (code, out, full, err) =
        crate::pm_process::capture_both(&mut cmd, Duration::from_secs(60))?;
    append(log, &out);
    append(log, &err);
    for line in String::from_utf8_lossy(&err).lines() {
        if code != 0 || !known(p, line) {
            eprintln!("{line}");
        }
    }
    require(full && code == 0)
}
fn cleanup(scope: &Path, current: &str) -> io::Result<()> {
    let marker = scope.join(RECORD);
    let stamp = scope.join(".apk_work_identity");
    let root = match read(&marker) {
        Ok(v) => v,
        Err(e) if e.kind() == io::ErrorKind::NotFound && current.is_empty() => return Ok(()),
        Err(e) => return Err(e),
    };
    require(current.is_empty() || root == current)?;
    let path = Path::new(&root);
    check(path)?;
    match path.symlink_metadata() {
        Ok(_) => {
            let dir = private(path)?;
            // Older receipts contain only the path.
            match read(&stamp) {
                Ok(saved) => require(fingerprint(&dir)? == saved)?,
                Err(e) if e.kind() == io::ErrorKind::NotFound => (),
                Err(e) => return Err(e),
            }
            require(fingerprint(&private(path)?)? == fingerprint(&dir)?)?;
            fs::remove_dir_all(path)?;
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => (),
        Err(e) => return Err(e),
    }
    if stamp.try_exists()? {
        fs::remove_file(stamp)?;
    }
    fs::remove_file(marker)?;
    private(scope)?.sync_all()
}
fn prepare(
    scope: &Path,
    current: &str,
    init: impl FnOnce(&Path) -> io::Result<()>,
) -> io::Result<PathBuf> {
    let marker = scope.join(RECORD);
    let stamp = scope.join(".apk_work_identity");
    if !current.is_empty() {
        let p = Path::new(current);
        check(p)?;
        require(read(&marker)? == current && fingerprint(&private(p)?)? == read(&stamp)?)?;
        private(&p.join("work"))?;
        private(&p.join("stage"))?;
        return Ok(p.to_owned());
    }
    require(!marker.try_exists()? && !stamp.try_exists()?)?;
    let p = temporary(area(), PREFIX)?;
    let dest = p.to_str().ok_or(io::ErrorKind::InvalidData)?;
    if let Err(e) = receipt(&marker, dest) {
        let _ = fs::remove_dir(&p);
        return Err(e);
    }
    let result = (|| {
        receipt(&stamp, &fingerprint(&private(&p)?)?)?;
        private(scope)?.sync_all()?;
        for k in ["work", "stage"] {
            fs::DirBuilder::new().mode(0o700).create(p.join(k))?;
        }
        init(&p)
    })();
    if let Err(e) = result {
        let _ = cleanup(scope, dest);
        return Err(e);
    }
    Ok(p)
}
pub(super) fn root(scope: &Path, log: &str) -> io::Result<PathBuf> {
    let lock = run_dir(scope)?;
    lock.try_lock().map_err(|_| io::ErrorKind::WouldBlock)?;
    let current = match read(&scope.join(RECORD)) {
        Ok(v) => v,
        Err(e) if e.kind() == io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(e),
    };
    prepare(scope, &current, |path| relabel(path, log))
}
pub(super) fn execute(scope: &Path, args: &[String]) -> io::Result<()> {
    let lock = run_dir(scope)?;
    lock.try_lock().map_err(|_| io::ErrorKind::WouldBlock)?;
    match args {
        [op, current, log] if op == "prepare" => {
            let root = prepare(scope, current, |p| relabel(p, log))?;
            println!("{}", root.display());
            Ok(())
        }
        [op, current] if op == "cleanup" => cleanup(scope, current),
        _ => Err(io::ErrorKind::InvalidInput.into()),
    }
}
#[test]
fn registration_rollback_and_stale_owner() -> io::Result<()> {
    let scope = temporary(&std::env::temp_dir(), "apk_scope_")?;
    assert!(prepare(&scope, "", |_| Err(io::ErrorKind::InvalidData.into())).is_err());
    assert!(!scope.join(RECORD).exists());
    let root = prepare(&scope, "", |_| Ok(()))?;
    let path = root.to_str().ok_or(io::ErrorKind::InvalidData)?;
    assert_eq!(
        prepare(&scope, path, |_| Err(io::ErrorKind::InvalidData.into()))?,
        root
    );
    let stamp = scope.join(".apk_work_identity");
    let id = read(&stamp)?;
    fs::write(&stamp, "1:2")?;
    assert!(cleanup(&scope, path).is_err());
    assert!(root.exists());
    fs::write(&stamp, id)?;
    cleanup(&scope, "")?;
    assert!(!root.exists());
    assert!(check(Path::new("/data/local/tmp/.speedbackup_apk_12/child")).is_err());
    fs::remove_dir(scope)
}
