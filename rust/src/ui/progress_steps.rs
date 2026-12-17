//! App count and prescan progress. Compression keeps its own byte reader.
use super::applist_web::terminal_text;
use speedbackup_native_rs::handoff::progress;
use std::{
    fs::OpenOptions,
    io::{self, Read, Seek, Write},
    os::{fd::AsRawFd, unix::fs::OpenOptionsExt},
    path::Path,
};
fn label(tag: &str) -> &'static str {
    match tag {
        s if s.starts_with("appstate_batch_") => "AppState批量恢復",
        "remote_uninstalled_scan" => "掃描遠端已卸載應用",
        "remote_json_health_download" => "下載遠端JSON",
        "prepare_appstate_prescan" => "預掃應用狀態",
        "prepare_dir_size_speedscan" | "prepare_dir_size_fallback" => "預掃數據大小",
        "prepare_remote_bundle_map" => "預掃遠端JSON bundle",
        "prepare_remote_fast_skip_map" => "比對遠端變更",
        "prepare_local_fast_skip_map" => "比對本地變更",
        "webdav_prepare_app_dirs" => "WebDAV建立遠端目錄",
        "appdetails_bundle_preupload_json"
        | "remote_json_health_verify"
        | "stream_json_health_verify"
        | "nonstream_json_health_verify"
        | "post_json_health_verify"
        | "json_structure_check" => "JSON健全度檢查",
        "process_observer_batch_stop" => "批量喚醒守護",
        "restore_post_kill_before_thaw" => "高風險App守護",
        "process_observer_stop_all" => "解除程序守護",
        "uid_netblock_stop_all" => "解除網路阻斷",
        "cgroup_freezer_stop_all" => "解除cgroup守護",
        _ => "",
    }
}
// Reporters in parallel workers share a run directory. Serialize the
// read/compare/publish so the same notification isn't sent twice.
fn publish(file: &Path, next: &str, accept: impl FnOnce(&str) -> bool) -> io::Result<bool> {
    unsafe extern "C" {
        fn flock(fd: i32, op: i32) -> i32;
    }
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(speedbackup_native_rs::O_NOFOLLOW_NATIVE | 0x800)
        .open(file)?;
    if !file.metadata()?.is_file() || unsafe { flock(file.as_raw_fd(), 2) } != 0 {
        return Err(io::Error::other("progress state"));
    }
    let mut last = String::new();
    Read::by_ref(&mut file)
        .take(100)
        .read_to_string(&mut last)?;
    if !accept(last.trim_end_matches('\n')) {
        return Ok(false);
    }
    file.rewind()?;
    file.set_len(0)?;
    writeln!(file, "{next}")?;
    Ok(true)
}
fn notify(
    dir: &Path,
    tag: &str,
    current: u64,
    total: u64,
    pct: &str,
    small: u64,
    step: u64,
) -> bool {
    if !matches!(
        tag,
        "prepare_appstate_prescan"
            | "prepare_dir_size_speedscan"
            | "prepare_dir_size_fallback"
            | "prepare_remote_fast_skip_map"
            | "webdav_prepare_app_dirs"
            | "appdetails_bundle_preupload_json"
            | "remote_json_health_verify"
            | "stream_json_health_verify"
            | "nonstream_json_health_verify"
            | "post_json_health_verify"
            | "json_structure_check"
    ) || current == 0
        || current >= total
    {
        return true;
    }
    if total <= small {
        return false;
    }
    let n = pct.parse::<u64>().unwrap_or(0);
    publish(
        &dir.join(format!(".progress_notify_pct_{tag}_")),
        pct,
        |s| s.parse::<u64>().unwrap_or(0).saturating_add(step) <= n,
    )
    .unwrap_or(true)
}
pub(super) fn fields(
    dir: &Path,
    cur: &str,
    all: &str,
    tag: &str,
    settings: &str,
) -> Option<String> {
    let mut p = settings.split(':');
    let mode = p.next()?;
    let small = p.next()?.parse().unwrap_or(20);
    let step = p.next()?.parse().unwrap_or(10);
    let enabled = p.next()? == "1";
    let total = all.parse::<u64>().unwrap_or(0);
    let current = cur.parse::<u64>().unwrap_or(0).min(total);
    let text = progress(&current.to_string(), &total.to_string(), mode);
    let (pct, bar) = text.split_once('|')?;
    let send = enabled && notify(dir, tag, current, total, pct, small, step);
    Some(format!(
        "{current}|{total}|{pct}|{bar}|{}|{}",
        u8::from(send),
        terminal_text(label(tag))
    ))
}
pub(super) fn app(dir: &Path, cur: &str, total: &str) -> String {
    let total = total.parse::<u64>().unwrap_or(1).max(1);
    let current = cur.parse::<u64>().unwrap_or(1).clamp(1, total);
    let key = format!("{current}/{total}");
    let pct = progress(&current.to_string(), &total.to_string(), "pct");
    if publish(&dir.join(".restore_appcount_notify_idx"), &key, |last| {
        last != key
    })
    .unwrap_or(true)
    {
        format!("{current} {total} {pct}")
    } else {
        "skip".into()
    }
}
pub(super) fn command(args: &[String]) -> i32 {
    let result = match args {
        [dir, cur, total, tag, options] => fields(Path::new(dir), cur, total, tag, options),
        [dir, cur, total] => Some(app(Path::new(dir), cur, total)),
        _ => None,
    };
    match result {
        Some(s) => i32::from(writeln!(io::stdout().lock(), "{s}").is_err()),
        None => 2,
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn limits() {
        let dir = Path::new(".");
        assert!(fields(dir, "33", "12", "none", "compact:10:10:0")
            .unwrap()
            .starts_with("12|12|100||0|"));
        assert!(!notify(
            dir,
            "prepare_appstate_prescan",
            5,
            10,
            "50",
            20,
            10
        ));
        assert!(notify(
            dir,
            "prepare_appstate_prescan",
            10,
            10,
            "100",
            20,
            10
        ));
    }
}
