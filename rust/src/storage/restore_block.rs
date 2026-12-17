//! Durable rollback for a package which repeatedly restarts during restore.
use super::{require, run_dir};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};

#[derive(Clone, Debug, Eq, PartialEq)]
struct State {
    enabled: u8,
    path: String,
    stamp: String,
}
fn valid(user: &str, pkg: &str) -> bool {
    user.parse::<u32>()
        .is_ok_and(|v| v.to_string() == user && v <= i32::MAX as u32)
        && pkg.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
        && pkg.contains('.')
        && pkg
            .split('.')
            .all(|s| !s.is_empty() && s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_'))
}
fn parse(body: &str, user: &str, pkg: &str) -> Option<State> {
    if !valid(user, pkg) {
        return None;
    }
    let expected = format!("[{pkg}]");
    let key = format!("{user}:");
    let mut target = false;
    let mut path = None;
    let mut active = None;
    let mut found = None;
    for line in body.lines() {
        let mut words = line.split_ascii_whitespace();
        let Some(first) = words.next() else { continue };
        if first == "Package" {
            target = words.next() == Some(expected.as_str());
            path = None;
            active = None;
            continue;
        }
        if !target {
            continue;
        }
        if let Some(base) = first.strip_prefix("codePath=") {
            path = Some(base);
            continue;
        }
        if first == "User" {
            active = None;
            if words.next() != Some(key.as_str()) {
                continue;
            }
            let mut installed = false;
            let mut enabled = None;
            for field in words {
                if field == "installed=true" {
                    installed = true
                }
                if let Some(v) = field.strip_prefix("enabled=") {
                    enabled = v.parse::<u8>().ok().filter(|v| *v <= 4);
                }
            }
            if installed {
                active = enabled
            }
            continue;
        }
        if let Some(date) = first.strip_prefix("firstInstallTime=") {
            let Some(enabled) = active.take() else {
                continue;
            };
            let path = path?;
            if !path.starts_with('/') || date.is_empty() || found.is_some() {
                return None;
            }
            found = Some(State {
                enabled,
                path: path.into(),
                stamp: format!("{date}_{}", words.next()?),
            });
        }
    }
    found
}
fn output(bin: &str, args: &[&str]) -> io::Result<String> {
    let mut command = Command::new(bin);
    command.args(args);
    let (rc, body, complete, _) =
        crate::pm_process::capture_both(&mut command, Duration::from_secs(12))?;
    require(rc == 0 && complete)?;
    String::from_utf8(body).map_err(io::Error::other)
}
fn package(args: &[&str]) -> io::Result<String> {
    let mut argv = vec!["package"];
    argv.extend(args);
    output("/system/bin/cmd", &argv)
}
fn state(user: &str, pkg: &str) -> io::Result<State> {
    require(valid(user, pkg))?;
    parse(
        &output("/system/bin/dumpsys", &["package", pkg])?,
        user,
        pkg,
    )
    .ok_or(io::ErrorKind::InvalidData.into())
}
fn uid_for<'a>(body: &'a str, pkg: &str) -> Option<&'a str> {
    let name = format!("package:{pkg}");
    let mut matches = body.lines().filter_map(|s| {
        let mut fields = s.split_whitespace();
        if fields.next()? != name {
            return None;
        }
        fields.next()?.strip_prefix("uid:")?.parse::<u32>().ok()?;
        s.split_whitespace().nth(1)?.strip_prefix("uid:")
    });
    let uid = matches.next()?;
    matches.next().is_none().then_some(uid)
}
fn restore_action(old: &State, now: &State) -> Option<&'static str> {
    if now.enabled != 3 || old.path != now.path || old.stamp != now.stamp {
        return None;
    }
    match old.enabled {
        0 => Some("default-state"),
        1 => Some("enable"),
        _ => None,
    }
}
fn release(file: &Path) -> io::Result<()> {
    let root = file.parent().ok_or(io::ErrorKind::InvalidInput)?;
    let input = OpenOptions::new()
        .read(true)
        .custom_flags(super::O_NOFOLLOW_NATIVE | super::O_NONBLOCK)
        .open(file)?;
    let meta = input.metadata()?;
    require(meta.is_file() && meta.uid() == 0 && meta.nlink() == 1 && meta.len() <= 8192)?;
    let mut body = String::new();
    input.take(8193).read_to_string(&mut body)?;
    let parts = body.split_ascii_whitespace().collect::<Vec<_>>();
    let [user, pkg, old, path, stamp] = parts.as_slice() else {
        return Err(io::ErrorKind::InvalidData.into());
    };
    require(
        valid(user, pkg)
            && matches!(*old, "0" | "1")
            && file == root.join(format!(".restore-block.{user}.{pkg}")),
    )?;
    let before = State {
        enabled: u8::from(*old == "1"),
        path: path.to_string(),
        stamp: stamp.to_string(),
    };
    let now = state(user, pkg)?;
    if now.enabled == 3 {
        // An update can retain the disabled state. Keep the evidence but do
        // not enable a package whose installation identity has changed.
        let action = restore_action(&before, &now).ok_or(io::ErrorKind::InvalidData)?;
        package(&[action, "--user", user, pkg])?;
        require(state(user, pkg)? == before)?;
    }
    let current = file.symlink_metadata()?;
    require(current.dev() == meta.dev() && current.ino() == meta.ino())?;
    fs::remove_file(file)?;
    File::open(root)?.sync_all()
}
pub(in crate::speedscan) fn release_all(root: &Path) -> io::Result<()> {
    let mut failed = false;
    for item in fs::read_dir(root)? {
        let item = item?;
        if item
            .file_name()
            .to_string_lossy()
            .starts_with(".restore-block.")
            && run_dir(root).and_then(|_| release(&item.path())).is_err()
        {
            failed = true;
            eprintln!("RESTORE_BLOCK_RELEASE_FAILED record={:?}", item.file_name());
        }
    }
    require(!failed)
}
struct Rollback(Option<PathBuf>);
impl Drop for Rollback {
    fn drop(&mut self) {
        if let Some(path) = self.0.take() {
            let _ = release(&path);
        }
    }
}
pub(in crate::speedscan) fn begin(
    root: &Path,
    user: &str,
    pkg: &str,
    stop: impl FnOnce() -> bool,
) -> io::Result<()> {
    let dir = run_dir(root)?;
    let before = state(user, pkg)?;
    require(matches!(before.enabled, 0 | 1))?;
    let body = package(&["list", "packages", "-3", "-U", "--user", user, pkg])?;
    let uid = uid_for(&body, pkg).ok_or(io::ErrorKind::InvalidData)?;
    require(
        package(&["list", "packages", "-U", "--user", user, "--uid", uid])?.trim()
            == format!("package:{pkg} uid:{uid}"),
    )?;
    let file = root.join(format!(".restore-block.{user}.{pkg}"));
    let mut receipt = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&file)?;
    writeln!(
        receipt,
        "{user} {pkg} {} {} {}",
        before.enabled, before.path, before.stamp
    )?;
    receipt.sync_all()?;
    dir.sync_all()?;
    if state(user, pkg).as_ref().ok() != Some(&before) {
        fs::remove_file(file)?;
        dir.sync_all()?;
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut rollback = Rollback(Some(file));
    package(&["disable-user", "--user", user, pkg])?;
    require(restore_action(&before, &state(user, pkg)?).is_some() && stop())?;
    // Deliberately leave the lease in the run journal until AppState is complete.
    rollback.0 = None;
    Ok(())
}

#[test]
fn restore_block_records_bind_the_user_and_install() -> io::Result<()> {
    let raw="Package [org.test] (1):\ncodePath=/data/app/a\nUser 10: installed=true enabled=1\nfirstInstallTime=2026-01-15 12:34:56\nUser 0: installed=true enabled=0\nfirstInstallTime=2025-01-01 03:04:05\n";
    assert!(parse(raw, "10", "org.other").is_none());
    assert!(parse(raw, "01", "org.test").is_none());
    assert!(parse(
        &raw.replace("installed=true", "installed=false"),
        "0",
        "org.test"
    )
    .is_none());
    for (user, action) in [("10", "enable"), ("0", "default-state")] {
        let old = parse(raw, user, "org.test").ok_or(io::ErrorKind::InvalidData)?;
        let mut current = old.clone();
        assert_eq!(restore_action(&old, &current), None);
        current.enabled = 3;
        assert_eq!(restore_action(&old, &current), Some(action));
        current.stamp.push('x');
        assert_eq!(restore_action(&old, &current), None);
        current.stamp = old.stamp.clone();
        current.path.push('x');
        assert_eq!(restore_action(&old, &current), None);
    }
    assert_eq!(
        uid_for(
            "package:org.other uid:1\npackage:org.test uid:12001",
            "org.test"
        ),
        Some("12001")
    );
    assert_eq!(uid_for("package:org.test.extra uid:123", "org.test"), None);
    Ok(())
}
