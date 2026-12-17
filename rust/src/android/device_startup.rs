//! Startup probes and diagnostic reports. The launcher owns interactive selection.
use super::applist_web::terminal_text;
use std::{
    fs::{self, OpenOptions},
    io::{self, Write},
    os::unix::fs::OpenOptionsExt,
    path::Path,
};
fn account(id: &str) -> Option<&str> {
    id.parse::<u32>()
        .ok()
        .filter(|i| i.to_string() == id)
        .map(|_| id)
}
fn from_backup<'a>(path: &'a str, regen: &'a str) -> Option<&'a str> {
    for part in path.rsplit('/') {
        if let Some(rest) = part
            .strip_prefix("Backup_zstd_")
            .or_else(|| part.strip_prefix("Backup_tar_"))
        {
            let id = if part.starts_with("Backup_zstd_") && !regen.is_empty() {
                regen
            } else {
                rest.split(|c: char| !c.is_ascii_digit()).next()?
            };
            return account(id);
        }
    }
    None
}
// Android Pie can expose user 0 as a system-owned alias. Never follow arbitrary user links.
fn primary_user_alias(path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    path.as_os_str() == "/data/user/0"
        && fs::symlink_metadata(path).is_ok_and(|m| m.is_symlink() && m.uid() == 0)
        && fs::read_link(path).is_ok_and(|p| p.as_os_str() == "/data/data")
        && fs::symlink_metadata("/data/data").is_ok_and(|m| m.is_dir())
}
#[test]
fn primary_alias_is_limited_to_user_zero() {
    assert!(!primary_user_alias(Path::new("/data/user/10")));
    if fs::read_link("/data/user/0").is_ok_and(|p| p.as_os_str() == "/data/data") {
        assert!(primary_user_alias(Path::new("/data/user/0")));
    }
}
fn users(entry: &str, script: &str, regen: &str, configured: &str) -> Option<String> {
    if Path::new(entry).join("app_details.json").is_file() {
        return Some(format!("single\t{}", from_backup(script, regen)?));
    }
    let mut ids = fs::read_dir("/data/user")
        .ok()?
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().into_string().ok()?;
            if !e.file_type().ok()?.is_dir() && !primary_user_alias(&e.path()) {
                return None;
            }
            account(&name).map(str::to_owned)
        })
        .collect::<Vec<_>>();
    ids.sort();
    let selected = if !configured.is_empty() {
        account(configured)?
    } else if ids.len() == 1 {
        ids.first()?
    } else {
        "choose"
    };
    let labels = ids
        .iter()
        .map(|id| {
            terminal_text(&format!(
                "{} {id}",
                if id == "0" {
                    "主使用者"
                } else {
                    "分身使用者"
                }
            ))
        })
        .collect::<Vec<_>>();
    if labels.is_empty() {
        return None;
    }
    Some(format!("{selected}\t{}", labels.join("\n")))
}
fn device(socket: &str, dir: &str) -> Option<String> {
    let reply = crate::unixsock::root_daemon_client::Client { socket }
        .args("hiddenapi", "deviceFacts", &[])
        .ok()?;
    if reply.code != 0 {
        return None;
    }
    let text = std::str::from_utf8(&reply.body).ok()?;
    let fields = super::profile::device_frame(text).ok()?;
    if fields.len() != 6 {
        return None;
    }
    if Path::new(dir).is_absolute() && Path::new(dir).is_dir() {
        let _ = save(Path::new(dir), "device_facts.json", false, text);
    }
    Some(fields.join("\x1f"))
}
fn save(dir: &Path, file: &str, append: bool, text: &str) -> io::Result<()> {
    let mut f = OpenOptions::new()
        .create(true)
        .write(true)
        .append(append)
        .truncate(!append)
        .mode(0o600)
        .custom_flags(speedbackup_native_rs::O_NOFOLLOW_NATIVE)
        .open(dir.join(file))?;
    f.write_all(text.as_bytes())
}
fn first_package(socket: &str, user: &str) -> String {
    let mut pids: Vec<_> = fs::read_dir("/proc")
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| e.file_name().to_str()?.parse::<u32>().ok())
        .collect();
    pids.sort_unstable();
    for pid in pids {
        if let Ok(data) = fs::read(format!("/proc/{pid}/cmdline")) {
            let Some(first) = data
                .split(|b| *b == 0)
                .next()
                .and_then(|s| std::str::from_utf8(s).ok())
            else {
                continue;
            };
            if super::process_helpers::is_dotted_pkg(first)
                && !matches!(first, "com.android.shell" | "com.android.systemui")
            {
                return first.to_owned();
            }
        }
    }
    if let Ok(r) = (crate::unixsock::root_daemon_client::Client { socket }).args(
        "hiddenapi",
        "appInventorySnapshot",
        &[user.into(), "pkgName".into(), "all".into()],
    ) {
        if r.code == 0 {
            if let Some(pkg) = String::from_utf8_lossy(&r.body)
                .lines()
                .find(|s| super::process_helpers::is_dotted_pkg(s))
            {
                return pkg.into();
            }
        }
    }
    "android".into()
}
fn run(args: &[String]) -> Option<String> {
    let (op, tail) = args.split_first()?;
    match (op.as_str(), tail) {
        ("users", [entry, script, regen, configured]) => users(entry, script, regen, configured),
        ("choose", [labels, index]) => account(
            labels
                .lines()
                .nth(index.parse::<usize>().ok()?.checked_sub(1)?)?
                .rsplit_once(' ')?
                .1,
        )
        .map(str::to_owned),
        ("facts", [socket, dir]) => device(socket, dir),
        ("begin", [socket, dir, user, script, tools, level]) => {
            let dir = Path::new(dir);
            let target = first_package(socket, user);
            for file in [
                "dex_full_test.log",
                "dex_full_test.summary",
                "dex_full_test_human.log",
            ] {
                save(dir, file, false, "").ok()?
            }
            let date = crate::speedscan::local_clock::stamp().unwrap_or_default();
            save(dir,"dex_full_test.info",false,&format!("time={date}\ntarget={target}\nuser={user}\nscript={script}\ntools_path={tools}\nmode={level}\n")).ok()?;
            if !Path::new(script).is_file() {
                save(
                    dir,
                    "dex_full_test.summary",
                    true,
                    "FAIL dex_selftest script_not_found\n",
                )
                .ok()?;
                return None;
            }
            Some(target)
        }
        ("finish", [dir, script, level, rc]) => {
            let dir = Path::new(dir);
            let log = fs::read_to_string(dir.join("dex_check.log")).unwrap_or_default();
            save(
                dir,
                "dex_full_test.log",
                true,
                &format!("===== DEX SELFTEST script={script} level={level} rc={rc} =====\n{log}"),
            )
            .ok()?;
            let state = if rc == "0" { "ok" } else { "failed" };
            save(
                dir,
                "dex_full_test.summary",
                true,
                &format!("SELFTEST state={state} rc={rc} script={script} level={level}\n"),
            )
            .ok()?;
            let text = fs::read_to_string(dir.join("dex_full_test.summary")).ok()?;
            let count = |prefix: &str| text.lines().filter(|s| s.starts_with(prefix)).count();
            Some(format!("{} {}", count("OK "), count("FAIL ")))
        }
        _ => None,
    }
}
pub(super) fn command(args: &[String]) -> i32 {
    match run(args) {
        Some(s) => i32::from(writeln!(io::stdout().lock(), "{s}").is_err()),
        None => 1,
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn restore_user() {
        assert_eq!(
            from_backup("/a/Backup_zstd_10_suffix/pkg/run", ""),
            Some("10")
        );
        assert_eq!(from_backup("/Backup_tar_0/x", "7"), Some("0"));
        assert_eq!(from_backup("/Backup_zstd_0/x", "7"), Some("7"));
        assert!(from_backup("/Backup_zstd_x/x", "").is_none());
    }
}
