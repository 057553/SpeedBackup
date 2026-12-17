use std::collections::HashSet;
use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, BufReader, BufWriter, Write};
use std::path::Path;

pub(crate) fn handles(cmd: &str) -> bool {
    matches!(
        cmd,
        "restore-extract-result"
            | "restore-apk-clear"
            | "web-select-meta"
            | "telephony-prune-plan"
            | "webui-overlay-icon"
            | "restore-session-parse-line"
            | "restore-manifest-has-row"
            | "webdav-classified-filter"
            | "bg-apps-parse"
    )
}

pub(crate) fn run(args: &[String]) -> i32 {
    match args.first().map(String::as_str) {
        Some("restore-extract-result") => extract_result(&args[1..]),
        Some("restore-apk-clear") if args.len() == 3 => {
            i32::from(clear_apk(Path::new(&args[1]), Path::new(&args[2])).is_err())
        }
        Some("web-select-meta") => cmd_web_select_meta(&args[1..]),
        Some("telephony-prune-plan") => cmd_telephony_prune_plan(&args[1..]),
        Some("webui-overlay-icon") => cmd_webui_overlay_icon(&args[1..]),
        Some("restore-session-parse-line") => cmd_restore_session_parse_line(&args[1..]),
        Some("restore-manifest-has-row") => cmd_restore_manifest_has_row(&args[1..]),
        Some("webdav-classified-filter") => cmd_webdav_classified_filter(&args[1..]),
        Some("bg-apps-parse") => cmd_bg_apps_parse(&args[1..]),
        _ => 2,
    }
}

#[derive(Debug, PartialEq)]
pub(super) enum Extract {
    Finish(u8),
    Retry(u8),
}

// Source 75 is reserved by _extract_input for a confirmed transient GET.
// A short byte count is retryable only if the producer itself completed.
pub(super) fn extract_policy(
    source: u8,
    size: u8,
    sink: u8,
    bound: bool,
    gated: bool,
    apk: bool,
    attempt: u8,
) -> Extract {
    if matches!(sink, 65 | 73 | 74 | 124 | 130) {
        return Extract::Finish(sink);
    }
    let failure = match (source, size) {
        (75, _) => 75,
        (0, 75) => 76,
        (0, 0) => return Extract::Finish(sink),
        _ => return Extract::Finish(69),
    };
    if !bound || attempt >= 5 {
        return Extract::Finish(failure);
    }
    if !apk && !gated {
        return Extract::Finish(1);
    }
    Extract::Retry(failure)
}

fn extract_result(args: &[String]) -> i32 {
    let [source, size, sink, bound, gate, top, attempt, root, dest] = args else {
        return 2;
    };
    let (Ok(source), Ok(size), Ok(sink), Ok(attempt)) =
        (source.parse(), size.parse(), sink.parse(), attempt.parse())
    else {
        return 2;
    };
    if !(1..=5).contains(&attempt) {
        return 2;
    }
    let apk = top == "@apk";
    match extract_policy(source, size, sink, bound == "1", gate == "1", apk, attempt) {
        Extract::Finish(code) => i32::from(code),
        Extract::Retry(code) => {
            if apk && clear_apk(Path::new(root), Path::new(dest)).is_err() {
                return 1;
            }
            let mut out = BufWriter::new(io::stdout().lock());
            i32::from(writeln!(out, "{code}").and_then(|_| out.flush()).is_err())
        }
    }
}

pub(super) fn clear_apk(root: &Path, dest: &Path) -> io::Result<()> {
    use speedbackup_native_rs::{O_NOFOLLOW_NATIVE, O_NONBLOCK};
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let unsafe_path = || io::Error::other("unsafe APK work directory");
    let private = |dir: &Path| -> io::Result<File> {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(O_NOFOLLOW_NATIVE | O_NONBLOCK)
            .open(dir)?;
        let meta = file.metadata()?;
        if !meta.is_dir() || meta.uid() != 0 || meta.mode() & 0o777 != 0o700 {
            return Err(unsafe_path());
        }
        Ok(file)
    };
    let slot = |name: &str, prefix: &str| {
        name.strip_prefix(prefix)
            .is_some_and(|s| s.len() == 8 && s.bytes().all(|b| b.is_ascii_alphanumeric()))
    };
    if root.parent() != Some(Path::new("/data/local/tmp"))
        || !root
            .file_name()
            .and_then(|x| x.to_str())
            .is_some_and(|s| slot(s, ".speedbackup_apk_"))
    {
        return Err(unsafe_path());
    }
    let pinned = |f: &File| Path::new("/proc/self/fd").join(f.as_raw_fd().to_string());
    let parent = private(root)?;
    let target = if dest == root.join("work") {
        private(&pinned(&parent).join("work"))?
    } else {
        let next = dest
            .parent()
            .and_then(Path::file_name)
            .and_then(|x| x.to_str())
            .ok_or_else(unsafe_path)?;
        if !slot(next, "next.") || dest != root.join(next).join("tree") {
            return Err(unsafe_path());
        }
        let stage = private(&pinned(&parent).join(next))?;
        private(&pinned(&stage).join("tree"))?
    };
    for row in std::fs::read_dir(pinned(&target))? {
        let row = row?;
        if row.file_type()?.is_dir() {
            std::fs::remove_dir_all(row.path())?;
        } else {
            std::fs::remove_file(row.path())?;
        }
    }
    Ok(())
}

fn read_lines_lossy(path: &Path) -> io::Result<Vec<String>> {
    let file = File::open(path)?;
    let mut reader = BufReader::new(file);
    let mut lines = Vec::new();
    let mut buf = Vec::new();
    loop {
        buf.clear();
        let n = reader.read_until(b'\n', &mut buf)?;
        if n == 0 {
            break;
        }
        if buf.last() == Some(&b'\n') {
            buf.pop();
        }
        lines.push(String::from_utf8_lossy(&buf).into_owned());
    }
    Ok(lines)
}

fn read_stdin_lines_lossy() -> io::Result<Vec<String>> {
    let stdin = io::stdin();
    let mut reader = BufReader::new(stdin.lock());
    let mut lines = Vec::new();
    let mut buf = Vec::new();
    loop {
        buf.clear();
        let n = reader.read_until(b'\n', &mut buf)?;
        if n == 0 {
            break;
        }
        if buf.last() == Some(&b'\n') {
            buf.pop();
        }
        lines.push(String::from_utf8_lossy(&buf).into_owned());
    }
    Ok(lines)
}

/// Replaces `_speedbackup_web_select` 25-line awk menu metadata classifier.
/// Args: mode (reads commands_data from stdin)
fn cmd_web_select_meta(args: &[String]) -> i32 {
    let mode = args.first().map(String::as_str).unwrap_or("");
    let lines = match read_stdin_lines_lossy() {
        Ok(v) => v,
        Err(_) => return 1,
    };
    match menu_metadata(mode, &lines).and_then(|s| io::stdout().lock().write_all(s.as_bytes())) {
        Ok(()) => 0,
        Err(_) => 1,
    }
}
pub(crate) fn menu_metadata(mode: &str, lines: &[String]) -> io::Result<String> {
    let mut out = Vec::new();
    for (idx, line) in lines.iter().enumerate() {
        let nr = idx + 1;
        let s = line.as_str();
        if matches!(s, "Stats_Dispatch" | "Json_refresh_menu" | "Check_json") {
            let _ = writeln!(out, "SOURCE\t{nr}\tdetails");
        }
        if s.starts_with("ssaid_mode") {
            let _ = writeln!(out, "SOURCE\t{nr}\tssaid");
        }
        if s == "convert" {
            let _ = writeln!(out, "SOURCE\t{nr}\tapps");
        }
        if s == "Restore" || s.starts_with("Restore;") {
            let _ = writeln!(out, "SOURCE\t{nr}\trestore");
        }
        if s == "Restore3" || s.starts_with("Restore3;") {
            let _ = writeln!(out, "SOURCE\t{nr}\tmedia");
        }
        if s == "recover_wifi" || s.starts_with("recover_wifi ") {
            let _ = writeln!(out, "SOURCE\t{nr}\twifi");
        }
        if mode == "backup" && matches!(s, "check_file" | "Check_json" | "convert") {
            let _ = writeln!(out, "REMOTE\t{nr}\tlocal");
        }
        if s == "check_file" {
            let _ = writeln!(out, "SOURCE\t{nr}\tarchive");
        }
        if s.starts_with("remote_download_restore") {
            let _ = writeln!(out, "ICON\t{nr}\tdownload-restore");
        }
        if s == "_select_local_backup" {
            let _ = writeln!(out, "UI\t{nr}\t1");
            let _ = writeln!(out, "REMOTE\t{nr}\tlocal");
        }
        if s == "remote_network_diagnostics" {
            let _ = writeln!(out, "REMOTE\t{nr}\tsetup");
        }
        if s.starts_with("upload_current_backup")
            || s.starts_with("delete_remote_uninstalled_apps")
            || s.starts_with("remote_download_restore")
            || s.starts_with("remote_stream_restore")
            || s.starts_with("remote_list_backups")
        {
            let _ = writeln!(out, "REMOTE\t{nr}\tonly");
        }
        if s == "backup"
            || s.starts_with("backup;")
            || (s == "backup_update_apk" || s.starts_with("backup_update_apk;"))
            || (s == "backup_media" || s.starts_with("backup_media;"))
            || (s == "wifi" || s.starts_with("wifi;"))
            || s == "Stats_Dispatch"
            || s == "Json_refresh_menu"
        {
            let _ = writeln!(out, "REMOTE\t{nr}\tbackup");
        }
        let is_edit_br_as = matches!(
            s,
            "Edit_backup_apps"
                | "Edit_backup_settings"
                | "Edit_restore_apps"
                | "Edit_restore_settings"
        );
        if matches!(
            s,
            "Debug_logs"
                | "speedtest_open"
                | "remote_network_diagnostics"
                | "Edit_remote_backups"
                | "Json_refresh_menu"
                | "Edit_app_list_web"
                | "Edit_remote_restore_list"
                | "Edit_media_restore_list"
        ) || is_edit_br_as
            || s == "backup"
            || s.starts_with("backup;")
            || (s == "backup_update_apk" || s.starts_with("backup_update_apk;"))
            || (s == "Restore" || s.starts_with("Restore;"))
            || (s == "Restore3" || s.starts_with("Restore3;"))
            || s.starts_with("ssaid_mode")
            || s.starts_with("remote_stream_restore")
            || s.starts_with("remote_download_restore")
        {
            let _ = writeln!(out, "UI\t{nr}\t1");
        }
        if matches!(
            s,
            "Edit_backup_settings" | "Edit_restore_settings" | "Debug_logs"
        ) {
            let _ = writeln!(out, "SETTING\t{nr}\t1");
            let icon = match s {
                "Debug_logs" => "logs",
                "Edit_backup_settings" => "backup-settings",
                _ => "restore-settings",
            };
            let _ = writeln!(out, "ICON\t{nr}\t{icon}");
        }
        if s == "Edit_remote_backups" {
            let _ = writeln!(out, "SOURCE\t{nr}\tmanage");
            let _ = writeln!(out, "REMOTE\t{nr}\tbackup");
            let _ = writeln!(out, "ICON\t{nr}\tlist-location");
            continue;
        }
        if s == "_schedule_configure" {
            let _ = writeln!(out, "UI\t{nr}\t1");
            continue;
        }
        if matches!(s, "Edit_backup_apps" | "Edit_backup_settings") {
            continue;
        }
        let (g, key) = if s.starts_with("Getlist")
            || s.starts_with("backup")
            || s.starts_with("wifi")
            || s.starts_with("upload_current_backup")
        {
            ("備份", "backup")
        } else if s.starts_with("_select_local_backup")
            || s.starts_with("dumpname")
            || s.starts_with("Restore")
            || s.starts_with("ssaid_mode")
            || s.starts_with("recover_wifi")
            || s.starts_with("remote_stream_restore")
            || s.starts_with("remote_download_restore")
            || s.starts_with("Edit_remote_restore_list")
            || s.starts_with("Edit_media_restore_list")
            || s.starts_with("Edit_restore_apps")
            || s.starts_with("Edit_restore_settings")
        {
            ("恢復", "restore")
        } else if s.starts_with("remote_network_diagnostics")
            || s.starts_with("remote_list_backups")
            || s.starts_with("delete_remote_uninstalled_apps")
        {
            ("網路連線", "network")
        } else {
            ("工具", "tools")
        };
        let _ = writeln!(out, "GROUP\t{nr}\t{g}");
        let _ = writeln!(out, "GROUPID\t{nr}\t{key}");
    }
    String::from_utf8(out).map_err(io::Error::other)
}

pub(super) fn parse_telephony_gen(kind: &str, name: &str) -> Option<(String, u64)> {
    let parts: Vec<&str> = name.split('.').collect();
    if parts.len() != 5 {
        return None;
    }
    if parts[0] != kind || parts[4] != "sbcomm" {
        return None;
    }
    if !matches!(parts[0], "messages" | "calls") {
        return None;
    }
    if parts[1].is_empty()
        || parts[2].is_empty()
        || parts[3].is_empty()
        || !parts[1].bytes().all(|b| b.is_ascii_digit())
        || !parts[2].bytes().all(|b| b.is_ascii_digit())
        || !parts[3].bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let epoch = parts[1].parse::<u64>().ok()?;
    Some((parts[1].to_string(), epoch))
}

pub(super) fn prune_generations<'a>(
    kind: &str,
    current: &str,
    lines: &'a [String],
) -> Vec<&'a str> {
    let mut best_epoch: Option<(String, u64)> = None;
    for line in lines {
        let Some(fname) = line.strip_prefix("communications/") else {
            continue;
        };
        if fname == current {
            continue;
        }
        if let Some((epoch_str, epoch_num)) = parse_telephony_gen(kind, fname) {
            if best_epoch.as_ref().map_or(true, |(_, b)| epoch_num > *b) {
                best_epoch = Some((epoch_str, epoch_num));
            }
        }
    }
    let keep_str = best_epoch.as_ref().map(|(s, _)| s.as_str()).unwrap_or("");

    let mut to_drop: Vec<&str> = Vec::new();
    for line in lines {
        let Some(fname) = line.strip_prefix("communications/") else {
            continue;
        };
        let Some((epoch_str, _)) = parse_telephony_gen(kind, fname) else {
            continue;
        };
        if fname == current || (!keep_str.is_empty() && epoch_str == keep_str) {
            continue;
        }
        to_drop.push(line.as_str());
    }

    to_drop
}

/// Replaces `_telephony_generations_cleanup` keep-epoch awk + drop-list loop.
/// Args: kind current list_file drop_file
fn cmd_telephony_prune_plan(args: &[String]) -> i32 {
    if args.len() < 4 {
        return 2;
    }
    let kind = &args[0];
    let current = &args[1];
    let list_path = Path::new(&args[2]);
    let drop_path = Path::new(&args[3]);

    let lines = match read_lines_lossy(list_path) {
        Ok(v) => v,
        Err(_) => return 1,
    };

    let to_drop = prune_generations(kind, current, &lines);
    if !to_drop.is_empty() {
        let mut out = match OpenOptions::new().create(true).append(true).open(drop_path) {
            Ok(f) => BufWriter::new(f),
            Err(_) => return 1,
        };
        for rel in to_drop {
            if writeln!(out, "{rel}").is_err() {
                return 1;
            }
        }
        if out.flush().is_err() {
            return 1;
        }
    }
    0
}

/// Replaces `_webui_overlay_item` awk extraction of `icon_png_base64`.
/// Args: json_file
fn cmd_webui_overlay_icon(args: &[String]) -> i32 {
    if args.is_empty() {
        return 2;
    }
    if let Some(ic) = overlay_icon(std::path::Path::new(&args[0])) {
        println!("{ic}");
    }
    0
}
pub(super) fn overlay_icon(path: &std::path::Path) -> Option<String> {
    let text = std::fs::read_to_string(path).ok()?;
    fn find_icon(v: &serde_json::Value) -> Option<&str> {
        match v {
            serde_json::Value::Object(map) => {
                if let Some(serde_json::Value::String(s)) = map.get("icon_png_base64") {
                    if s.len() > 32 && s.len() <= 65536 {
                        return Some(s.as_str());
                    }
                }
                for (_, child) in map {
                    if let Some(found) = find_icon(child) {
                        return Some(found);
                    }
                }
                None
            }
            serde_json::Value::Array(arr) => {
                for child in arr {
                    if let Some(found) = find_icon(child) {
                        return Some(found);
                    }
                }
                None
            }
            _ => None,
        }
    }
    let v = serde_json::from_str::<serde_json::Value>(&text).ok()?;
    find_icon(&v)
        .filter(|s| {
            s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(&b))
        })
        .map(str::to_owned)
}

fn is_pkg_token(t: &str) -> bool {
    let mut parts = t.split('.');
    let Some(first) = parts.next() else {
        return false;
    };
    let mut count = 1usize;
    if first.is_empty()
        || !first
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return false;
    }
    for p in parts {
        if p.is_empty() || !p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return false;
        }
        count += 1;
    }
    count >= 2
}

fn clean_restore_token(tok: &str) -> &str {
    let s = tok.trim_start_matches(|c| matches!(c, '!' | '！' | '(' | '（'));
    s.trim_end_matches(|c| matches!(c, ')' | '）' | ',' | ';'))
}

/// Replaces `_process_observer_restore_session_build_spec` double awk per line.
/// Args: work_line
/// Prints `pkg\tname` (or empty if no package token found).
fn cmd_restore_session_parse_line(args: &[String]) -> i32 {
    if args.is_empty() {
        return 2;
    }
    if let Some((pkg, name)) = session_identity(&args[0]) {
        println!("{pkg}\t{name}");
    }
    0
}
pub(super) fn session_identity(line: &str) -> Option<(String, String)> {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    let mut found_idx: Option<usize> = None;
    let mut found_pkg = "";
    for (idx, tok) in tokens.iter().enumerate() {
        let cleaned = clean_restore_token(tok);
        if is_pkg_token(cleaned) {
            found_idx = Some(idx);
            found_pkg = cleaned;
            break;
        }
    }
    if let Some(idx) = found_idx {
        let name = if idx > 0 {
            tokens[..idx].join(" ")
        } else {
            found_pkg.to_string()
        };
        return Some((found_pkg.to_owned(), name));
    }
    None
}

/// Replaces `_restore_prescan_show_summary` manifest check awk.
/// Args: scope manifest_file
fn cmd_restore_manifest_has_row(args: &[String]) -> i32 {
    if args.len() < 2 {
        return 2;
    }
    let scope = &args[0];
    let lines = match read_lines_lossy(Path::new(&args[1])) {
        Ok(v) => v,
        Err(_) => return 1,
    };
    for line in lines {
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() != 10 {
            continue;
        }
        if scope != "@apk" {
            return 0;
        }
        let c1 = cols[1];
        let c2_num = cols[2].trim().parse::<f64>().unwrap_or(0.0);
        if (c1 == "0" || c1 == "7") && c2_num > 0.0 {
            return 0;
        }
    }
    1
}

/// Replaces 4 WebDAV classified snapshot awk calls (`sizes`, `rels`, `count`).
/// Args: mode in_file [out_file]
pub(super) fn cmd_webdav_classified_filter(args: &[String]) -> i32 {
    if args.len() < 2 {
        return 2;
    }
    let mode = args[0].as_str();
    let in_path = Path::new(&args[1]);
    let lines = match read_lines_lossy(in_path) {
        Ok(v) => v,
        Err(_) => return 1,
    };
    match mode {
        "count" => {
            let mut n = 0u64;
            for line in &lines {
                let mut cols = line.split('\t');
                let c0 = cols.next().unwrap_or("");
                let c1 = cols.next().unwrap_or("");
                if c0 != "DIR" && !c1.is_empty() {
                    n += 1;
                }
            }
            println!("{n}");
            0
        }
        "rels" | "sizes" => {
            let mut out: Box<dyn Write> = if let Some(p) = args.get(2) {
                match File::create(p) {
                    Ok(f) => Box::new(BufWriter::new(f)),
                    Err(_) => return 1,
                }
            } else {
                Box::new(BufWriter::new(io::stdout()))
            };
            for line in &lines {
                let mut cols = line.split('\t');
                let c0 = cols.next().unwrap_or("");
                let c1 = cols.next().unwrap_or("");
                let c2 = cols.next().unwrap_or("");
                if c0 == "DIR" || c1.is_empty() {
                    continue;
                }
                if mode == "rels" {
                    if writeln!(out, "{c1}").is_err() {
                        return 1;
                    }
                } else if !c2.is_empty() && c2.bytes().all(|b| b.is_ascii_digit()) {
                    if writeln!(out, "{c1}\t{c2}").is_err() {
                        return 1;
                    }
                }
            }
            if out.flush().is_err() {
                return 1;
            }
            0
        }
        _ => 2,
    }
}

/// Replaces `Background_application_list` dumpsys/am stack awk parsers.
/// Args: mode uid (reads stdin)
fn cmd_bg_apps_parse(args: &[String]) -> i32 {
    if args.is_empty() {
        return 2;
    }
    let mode = args[0].as_str();
    let uid = args.get(1).map(String::as_str).unwrap_or("");
    let lines = match read_stdin_lines_lossy() {
        Ok(v) => v,
        Err(_) => return 1,
    };
    let stdout = io::stdout();
    let mut out = BufWriter::new(stdout.lock());
    let mut seen: HashSet<String> = HashSet::new();

    match mode {
        "activities" => {
            for line in &lines {
                if !line.contains("ActivityRecord{") {
                    continue;
                }
                let fields: Vec<&str> = line.split_whitespace().collect();
                let u_raw = fields.get(2).copied().unwrap_or("");
                let comp = fields.get(3).copied().unwrap_or("");
                let pkg = comp.split('/').next().unwrap_or("");
                let Some(u_num) = u_raw.strip_prefix('u') else {
                    continue;
                };
                if u_num.is_empty() || !u_num.bytes().all(|b| b.is_ascii_digit()) {
                    continue;
                }
                if pkg.contains('/') {
                    continue;
                }
                if uid.is_empty() || u_num == uid {
                    let key = format!("{u_num},{pkg}");
                    if seen.insert(key) {
                        let _ = writeln!(out, "{pkg}");
                    }
                }
            }
        }
        "stack" => {
            for line in &lines {
                if !line.contains("taskId") || line.contains("unknown") {
                    continue;
                }
                let fields: Vec<&str> = line.split_whitespace().collect();
                let comp = fields.get(1).copied().unwrap_or("");
                let pkg = comp.split('/').next().unwrap_or("");
                let mut row_user = "unknown";
                for f in &fields {
                    if let Some(v) = f.strip_prefix("userId=") {
                        row_user = v;
                        break;
                    }
                }
                if uid.is_empty() || row_user == uid {
                    if seen.insert(pkg.to_string()) {
                        let _ = writeln!(out, "{pkg}");
                    }
                }
            }
        }
        _ => return 2,
    }
    if out.flush().is_err() {
        return 1;
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extraction_failure_priority_and_retry_limit() {
        for code in [65, 73, 74, 124, 130] {
            assert_eq!(
                extract_policy(75, 75, code, true, true, false, 1),
                Extract::Finish(code)
            );
        }
        assert_eq!(
            extract_policy(75, 75, 66, true, true, false, 1),
            Extract::Retry(75)
        );
        assert_eq!(
            extract_policy(0, 75, 66, true, false, true, 4),
            Extract::Retry(76)
        );
        assert_eq!(
            extract_policy(0, 75, 66, true, false, true, 5),
            Extract::Finish(76)
        );
        assert_eq!(
            extract_policy(75, 0, 66, true, false, false, 1),
            Extract::Finish(1)
        );
        assert_eq!(
            extract_policy(1, 75, 66, true, true, false, 1),
            Extract::Finish(69)
        );
        assert_eq!(
            extract_policy(0, 0, 66, true, true, false, 1),
            Extract::Finish(66)
        );
        assert_eq!(
            extract_policy(75, 0, 66, false, true, false, 1),
            Extract::Finish(75)
        );
    }

    #[test]
    fn clear_apk_is_scoped_to_owned_slots() -> io::Result<()> {
        use std::fs;
        use std::os::unix::fs::{symlink, DirBuilderExt};
        let root = Path::new("/data/local/tmp")
            .join(format!(".speedbackup_apk_{:08}", std::process::id()));
        let mkdir = |dir: &Path| fs::DirBuilder::new().mode(0o700).create(dir);
        mkdir(&root)?;
        let work = root.join("work");
        let next = root.join("next.12345678");
        mkdir(&work)?;
        mkdir(&next)?;
        mkdir(&next.join("tree"))?;
        fs::write(root.join("keep"), "ok")?;
        symlink(&root, work.join("link"))?;
        fs::write(work.join(".partial"), "partial")?;
        assert!(clear_apk(&root, &root).is_err());
        assert!(clear_apk(&root, &root.join("work/..")).is_err());
        clear_apk(&root, &work)?;
        clear_apk(&root, &next.join("tree"))?;
        assert!(work.is_dir() && fs::read_dir(&work)?.next().is_none());
        assert_eq!(fs::read_to_string(root.join("keep"))?, "ok");
        fs::remove_dir_all(root)
    }

    #[test]
    fn test_restore_session_parse_line() {
        assert!(is_pkg_token("com.example.app_1"));
        assert!(!is_pkg_token("single"));
        assert_eq!(clean_restore_token("！（com.foo.bar）"), "com.foo.bar");
    }

    #[test]
    fn test_telephony_gen() {
        assert_eq!(
            parse_telephony_gen("messages", "messages.1700000000.123.1.sbcomm"),
            Some(("1700000000".to_string(), 1700000000))
        );
        assert_eq!(
            parse_telephony_gen("calls", "messages.1700000000.123.1.sbcomm"),
            None
        );
    }
}
