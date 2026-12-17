use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::Path;

pub(crate) fn handles(cmd: &str) -> bool {
    matches!(
        cmd,
        "backup-stats"
            | "backup-plan-unstarted"
            | "backup-entry-fast-batch"
            | "backup-plan-differences"
            | "backup-done-append-dedup"
            | "backup-merge-finished-list"
            | "restore-framework-facts-split"
            | "orphan-backup-scan"
            | "orphan-backup-preview"
            | "orphan-backup-delete"
            | "tar-payloads-extract"
            | "dedupe-lines-ordered"
            | "select-updated-input"
            | "media-skip-names-csv"
            | "noncomment-nth"
            | "noncomment-lines"
            | "noncomment-words-csv"
            | "device-list-dedupe"
            | "device-list-parse-append"
            | "col-extract-sort-uniq"
    )
}

pub(crate) fn run(args: &[String]) -> i32 {
    match args.first().map(String::as_str) {
        Some("backup-stats") if args.len() == 2 => stats_output(|w| {
            let stats = local_stats(Path::new(&args[1]))?;
            stats.report(w, false)
        }),
        Some("backup-plan-unstarted") => cmd_backup_plan_unstarted(&args[1..]),
        Some("backup-entry-fast-batch") => cmd_backup_entry_fast_batch(&args[1..]),
        Some("backup-plan-differences") => cmd_backup_plan_differences(&args[1..]),
        Some("backup-done-append-dedup") => cmd_backup_done_append_dedup(&args[1..]),
        Some("backup-merge-finished-list") => cmd_backup_merge_finished_list(&args[1..]),
        Some("restore-framework-facts-split") => cmd_restore_framework_facts_split(&args[1..]),
        Some("orphan-backup-preview" | "orphan-backup-delete") if args.len() == 8 => {
            stats_output(|out| orphan_action(args, out))
        }
        Some("orphan-backup-scan") => cmd_orphan_backup_scan(&args[1..]),
        Some("tar-payloads-extract") => cmd_tar_payloads_extract(&args[1..]),
        Some("dedupe-lines-ordered") => cmd_dedupe_lines_ordered(&args[1..]),
        Some("select-updated-input") => cmd_select_updated_input(&args[1..]),
        Some("media-skip-names-csv") => cmd_media_skip_names_csv(&args[1..]),
        Some("noncomment-nth") => cmd_noncomment_nth(&args[1..]),
        Some("noncomment-lines") => cmd_noncomment_lines(&args[1..]),
        Some("noncomment-words-csv") => cmd_noncomment_words_csv(&args[1..]),
        Some("device-list-dedupe") => cmd_device_list_dedupe(&args[1..]),
        Some("device-list-parse-append") => cmd_device_list_parse_append(&args[1..]),
        Some("col-extract-sort-uniq") => cmd_col_extract_sort_uniq(&args[1..]),
        _ => 2,
    }
}

use speedbackup_native_rs::{walk_no_follow, ScanResult, O_NOFOLLOW_NATIVE, O_NONBLOCK};
use std::io;
use std::os::unix::fs::OpenOptionsExt;

#[derive(Default)]
pub(super) struct BackupStats {
    pub apps: usize,
    pub media: usize,
    pub custom: usize,
    pub valid: usize,
    pub ssaid: usize,
    pub files: u64,
    pub bytes: u64,
}

pub(super) fn stats_output(f: impl FnOnce(&mut dyn Write) -> io::Result<()>) -> i32 {
    let mut out = BufWriter::new(io::stdout().lock());
    match f(&mut out).and_then(|_| out.flush()) {
        Ok(()) => 0,
        Err(e) => {
            let _ = writeln!(io::stderr().lock(), "backup stats: {e}");
            1
        }
    }
}

// Only the public CLI serializes rows. In-process consumers retain field boundaries.
pub(super) trait ReportSink {
    fn row(&mut self, tag: &'static str, message: std::fmt::Arguments<'_>) -> io::Result<()>;
}
impl<W: Write + ?Sized> ReportSink for W {
    fn row(&mut self, tag: &'static str, message: std::fmt::Arguments<'_>) -> io::Result<()> {
        writeln!(self, "{tag}\t{message}")
    }
}
impl BackupStats {
    pub(super) fn card(&self, remote: bool) {
        crate::speedscan::applist_web::tool_result(
            "Stats_Dispatch",
            serde_json::json!({
             "apps":self.apps,"media":self.custom.max(self.media),"files":self.files,"bytes":self.bytes,"size":super::shell_helpers::format_human_bytes(self.bytes as f64),
             "ssaid":self.ssaid,"valid":self.valid,"total":self.apps+if remote{0}else{self.media}
            }),
        );
    }

    pub(super) fn report(
        &self,
        out: &mut (impl ReportSink + ?Sized),
        remote: bool,
    ) -> io::Result<()> {
        if self.apps == 0 && self.media == 0 {
            return Ok(());
        }
        let total = self.apps + if remote { 0 } else { self.media };
        let size = super::shell_helpers::format_human_bytes(self.bytes as f64);
        out.row("2", format_args!("應用數量: {} 個", self.apps))?;
        if self.media > 0 {
            out.row("2", format_args!("媒體/自訂資料夾: {} 個", self.media))?;
        }
        out.row("2", format_args!("檔案總數: {} 個", self.files))?;
        out.row("2", format_args!("備份總大小: {size}"))?;
        out.row("2", format_args!("含SSAID的應用: {} 個", self.ssaid))?;
        let valid = self.valid;
        if total == 0 {
            out.row(
                "2",
                format_args!("JSON有效率: 0/0 (沒有應用 JSON，僅媒體/自訂資料夾 metadata)"),
            )
        } else if valid == total {
            out.row("1", format_args!("JSON有效率: {valid}/{total} (全數正常)"))
        } else {
            let suffix = if remote { "或無法解析" } else { "" };
            out.row(
                "0",
                format_args!(
                    "JSON有效率: {valid}/{total} (有 {} 個損壞{suffix})",
                    total - valid
                ),
            )
        }
    }
}

pub(super) fn read_details(path: &Path) -> io::Result<Vec<u8>> {
    use io::Read;
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW_NATIVE | O_NONBLOCK)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::other("invalid app_details file"));
    }
    let mut data = Vec::new();
    file.read_to_end(&mut data)?;
    Ok(data)
}

pub(super) fn local_stats(root: &Path) -> io::Result<BackupStats> {
    if !root.symlink_metadata()?.is_dir() {
        return Err(io::Error::other("invalid backup directory"));
    }
    let mut scan = ScanResult::default();
    let mut stats = BackupStats::default();
    // Index depth 2, file count depth 3, logical bytes at every depth.
    walk_no_follow(
        root,
        root,
        0,
        None,
        &mut scan,
        &mut |path, meta, depth, _| {
            if !meta.is_file() || depth > 3 {
                return Ok(());
            }
            stats.files += 1;
            if path
                .strip_prefix(root)
                .is_ok_and(|p| p.starts_with("Media"))
                && path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(super::applist_web::is_custom_archive_name)
            {
                stats.custom += 1;
            }
            if depth > 2 || !path.file_name().is_some_and(|n| n == "app_details.json") {
                return Ok(());
            }
            if path
                .parent()
                .and_then(Path::file_name)
                .is_some_and(|n| n == "Media")
            {
                stats.media += 1;
            } else {
                stats.apps += 1;
            }
            let body = read_details(path)?;
            if let Some(has_ssaid) = std::str::from_utf8(&body)
                .ok()
                .and_then(super::profile::local_stats_ssaid)
            {
                stats.valid += 1;
                stats.ssaid += usize::from(has_ssaid);
            }
            Ok(())
        },
    )?;
    if scan.errors != 0 {
        return Err(io::Error::other("incomplete backup scan"));
    }
    stats.bytes = scan.bytes;
    Ok(stats)
}

fn read_lines_lossy(path: &Path) -> Result<Vec<String>, std::io::Error> {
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

/// Replaces `_backup_plan_unstarted` awk + temp file + cat.
/// Args: events_file plan_file app state rc reason now
/// Prints number of appended rows to stdout.
pub(super) fn unstarted(
    events_path: &Path,
    plan_path: &Path,
    app_filter: &str,
    state: &str,
    rc: &str,
    reason: &str,
    now: &str,
) -> io::Result<usize> {
    let events_lines = read_lines_lossy(events_path)?;
    let plan_lines = read_lines_lossy(plan_path)?;
    let mut seen: HashSet<String> = HashSet::new();
    for line in &events_lines {
        let mut cols = line.split('\t');
        let c0 = cols.next().unwrap_or("");
        let c4 = cols.nth(3).unwrap_or("");
        if c4 != "consider" {
            seen.insert(c0.to_string());
        }
    }

    let mut to_append: Vec<String> = Vec::new();
    for line in &plan_lines {
        let cols: Vec<&str> = line.split('\t').collect();
        let p_app = cols.get(1).copied().unwrap_or("");
        let p_kind = cols.get(3).copied().unwrap_or("");
        if app_filter.is_empty() || p_app == app_filter {
            let key = format!("{p_app}/{p_kind}");
            if !seen.contains(&key) {
                to_append.push(format!(
                    "{key}\t{p_app}\t{p_kind}\t0\t{state}\t-\t-\tunknown\tunknown\t{now}\t{rc}\t{reason}\n"
                ));
            }
        }
    }

    let count = to_append.len();
    if count > 0 {
        let mut out = BufWriter::new(
            OpenOptions::new()
                .create(true)
                .append(true)
                .open(events_path)?,
        );
        for row in to_append {
            out.write_all(row.as_bytes())?;
        }
        out.flush()?;
    }
    Ok(count)
}

fn cmd_backup_plan_unstarted(args: &[String]) -> i32 {
    if args.len() < 7 {
        return 2;
    }
    let events_path = Path::new(&args[0]);
    let plan_path = Path::new(&args[1]);
    let app_filter = &args[2];
    let state = &args[3];
    let rc = &args[4];
    let reason = &args[5];
    let now = &args[6];

    let Ok(count) = unstarted(events_path, plan_path, app_filter, state, rc, reason, now) else {
        return 1;
    };
    println!("{count}");
    0
}

/// Replaces `_backup_entry_fast_batch` awk.
/// Args: skipped_file black_file selected_file events_file normal nodata blocked codec source now
fn cmd_backup_entry_fast_batch(args: &[String]) -> i32 {
    append_fast_batch(args, false)
}

pub(crate) fn append_fast_batch(args: &[String], existing: bool) -> i32 {
    use std::os::unix::fs::MetadataExt;
    if args.len() < 10 {
        return 2;
    }
    let skipped_path = Path::new(&args[0]);
    let black_path = Path::new(&args[1]);
    let selected_path = Path::new(&args[2]);
    let events_path = Path::new(&args[3]);
    let normal = &args[4];
    let nodata = &args[5];
    let blocked = &args[6];
    let codec = &args[7];
    let source = &args[8];
    let now = &args[9];

    let skipped_lines = match read_lines_lossy(skipped_path) {
        Ok(v) => v,
        Err(_) => return 1,
    };
    let mut skipped: HashMap<String, String> = HashMap::new();
    for line in &skipped_lines {
        let mut cols = line.split('\t');
        let c0 = cols.next().unwrap_or("");
        let c1 = cols.next().unwrap_or("");
        if !c0.is_empty() && !c1.is_empty() {
            skipped.insert(c1.to_string(), c0.to_string());
        }
    }

    let mut black: HashSet<String> = HashSet::new();
    if args[1] != "/dev/null" && args[1] != "-" {
        if let Ok(lines) = read_lines_lossy(black_path) {
            for line in lines {
                let c0 = line.split('\t').next().unwrap_or("");
                if !c0.is_empty() {
                    black.insert(c0.to_string());
                }
            }
        }
    }

    let selected_lines = match read_lines_lossy(selected_path) {
        Ok(v) => v,
        Err(_) => return 1,
    };

    let mut seen: HashSet<String> = HashSet::new();
    let mut out_rows: Vec<String> = Vec::new();
    for line in &selected_lines {
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() < 4 {
            continue;
        }
        let app = cols[0];
        let pkg = cols[1];
        let nodata_flag = cols[2];
        if skipped.get(pkg).map(String::as_str) != Some(app) {
            continue;
        }
        let mask = if black.contains(pkg) {
            blocked.as_str()
        } else if nodata_flag == "1" || pkg == "bin.mt.plus" {
            nodata.as_str()
        } else {
            normal.as_str()
        };
        for kind in mask.split('|') {
            if kind.is_empty() {
                continue;
            }
            let key = format!("{app}/{kind}");
            if seen.insert(key.clone()) {
                out_rows.push(format!(
                    "{key}\t{app}\t{kind}\t0\tskipped\t-\t-\t{codec}\t{source}\t{now}\t0\twhole_app_fastskip\n"
                ));
            }
        }
    }

    // A blocked package can legitimately have an empty payload mask. Even
    // then the active run must still own a regular, single-link event file.
    if existing || !out_rows.is_empty() {
        let mut out = match OpenOptions::new()
            .create(!existing)
            .append(true)
            .custom_flags(O_NOFOLLOW_NATIVE | O_NONBLOCK)
            .open(events_path)
        {
            Ok(f) if f.metadata().is_ok_and(|m| m.is_file() && m.nlink() == 1) => BufWriter::new(f),
            _ => return 1,
        };
        for row in &out_rows {
            if out.write_all(row.as_bytes()).is_err() {
                return 1;
            }
        }
        if out.flush().is_err() {
            return 1;
        }
    }
    0
}

/// Replaces `_backup_payload_plan_differences_log` awk.
/// Args: file
fn cmd_backup_plan_differences(args: &[String]) -> i32 {
    if args.is_empty() {
        return 2;
    }
    let lines = match read_lines_lossy(Path::new(&args[0])) {
        Ok(v) => v,
        Err(_) => return 1,
    };
    let stdout = std::io::stdout();
    let mut out = BufWriter::new(stdout.lock());
    for (idx, line) in lines.iter().enumerate() {
        if idx < 2 {
            continue;
        }
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.get(11).copied() == Some("1") {
            let k = cols.first().copied().unwrap_or("");
            let planned = cols.get(3).copied().unwrap_or("");
            let actual = cols.get(4).copied().unwrap_or("");
            if writeln!(
                out,
                "BACKUP_PLAN_ENTRY_DIFFERENCE key={k} planned={planned} actual={actual} basis=pre-guard-prescan reason=undetermined"
            )
            .is_err()
            {
                return 1;
            }
        }
    }
    if out.flush().is_err() {
        return 1;
    }
    0
}

/// Replaces `_stream_fast_skip_collapse_applist` awk dedup append to `.backup_done`.
/// Args: done_file skip2_file
fn cmd_backup_done_append_dedup(args: &[String]) -> i32 {
    let (path, rows) = match args {
        [path, source] => match read_lines_lossy(Path::new(source)) {
            Ok(rows) => (path, rows),
            Err(_) => return 1,
        },
        [path, name, pkg]
            if !name.is_empty()
                && !pkg.is_empty()
                && !name.contains(['\n', '\r'])
                && !pkg.contains(['\n', '\r']) =>
        {
            (path, vec![format!("{name} {pkg}")])
        }
        _ => return 2,
    };
    i32::from(append_done(Path::new(path), rows).is_err())
}
pub(super) fn append_done(path: &Path, rows: Vec<String>) -> io::Result<()> {
    use std::os::{fd::AsRawFd, unix::fs::OpenOptionsExt};
    unsafe extern "C" {
        fn flock(fd: i32, operation: i32) -> i32;
    }
    let mut file = OpenOptions::new()
        .read(true)
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags(speedbackup_native_rs::O_NOFOLLOW_NATIVE | speedbackup_native_rs::O_NONBLOCK)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while unsafe { flock(file.as_raw_fd(), 2 | 4) } != 0 {
        let err = io::Error::last_os_error();
        if !matches!(
            err.kind(),
            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
        ) {
            return Err(err);
        }
        if std::time::Instant::now() >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let mut seen = HashSet::new();
    for line in BufReader::new(&file).lines() {
        if let Some(pkg) = line?.split_whitespace().nth(1) {
            seen.insert(pkg.to_owned());
        }
    }
    let mut output = String::new();
    for line in rows {
        let mut parts = line.split_whitespace();
        if let (Some(name), Some(pkg)) = (parts.next(), parts.next()) {
            if seen.insert(pkg.to_owned()) {
                output.push_str(&format!("{name} {pkg}\n"));
            }
        }
    }
    file.write_all(output.as_bytes())
}
#[test]
fn concurrent_done_records() -> io::Result<()> {
    let dir = std::env::temp_dir().join(format!("backup-done-{}", std::process::id()));
    fs::create_dir(&dir)?;
    let file = dir.join("done");
    std::thread::scope(|scope| -> io::Result<()> {
        let worker = scope.spawn(|| append_done(&file, vec!["A com.a".into()]));
        append_done(&file, vec!["A com.a".into(), "B com.b".into()])?;
        worker.join().map_err(|_| io::Error::other("worker"))?
    })?;
    assert_eq!(fs::read_to_string(&file)?, "A com.a\nB com.b\n");
    fs::remove_file(file)?;
    fs::remove_dir(dir)
}

/// Replaces `_backup_merge_finished_list` awk.
/// Args: old_file done_file out_file
fn publish_lines(path: &Path, data: &[u8]) -> std::io::Result<()> {
    crate::speedscan::publish_file::publish_bytes_guarded(
        data,
        path,
        Some(0o600),
        false,
        &mut || Ok(()),
    )
    .map(drop)
}

fn cmd_backup_merge_finished_list(args: &[String]) -> i32 {
    if args.len() < 3 {
        return 2;
    }
    let old_arg = &args[0];
    let done_path = Path::new(&args[1]);
    let out_path = Path::new(&args[2]);

    let mut inputs: Vec<String> = Vec::new();
    if old_arg != "/dev/null" && old_arg != "-" {
        let old_p = Path::new(old_arg);
        if old_p.exists() {
            match read_lines_lossy(old_p) {
                Ok(v) => inputs.extend(v),
                Err(_) => return 1,
            }
        }
    }
    match read_lines_lossy(done_path) {
        Ok(v) => inputs.extend(v),
        Err(_) => return 1,
    }

    let out_lines = merge_finished(inputs);
    let mut out = Vec::new();
    for line in &out_lines {
        if out.write_all(line.as_bytes()).is_err() || out.write_all(b"\n").is_err() {
            return 1;
        }
    }
    if publish_lines(out_path, &out).is_err() {
        return 1;
    }
    0
}

pub(crate) fn merge_finished(inputs: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut out_lines: Vec<String> = Vec::new();
    let mut slot: HashMap<String, usize> = HashMap::new();
    for line in inputs {
        let trimmed = line.trim_start();
        let is_comment = trimmed.starts_with('#') || trimmed.starts_with('＃');
        let mut ws = line.split_whitespace();
        let _c0 = ws.next();
        let c1 = ws.next();
        if is_comment || c1.is_none() {
            out_lines.push(line);
        } else if let Some(pkg) = c1 {
            if let Some(&idx) = slot.get(pkg) {
                out_lines[idx] = line;
            } else {
                slot.insert(pkg.to_string(), out_lines.len());
                out_lines.push(line);
            }
        }
    }

    out_lines
}

/// Replaces `_restore_framework_facts_prefetch` awk splitter.
/// Args: in_file scope
fn cmd_restore_framework_facts_split(args: &[String]) -> i32 {
    if args.len() < 2 {
        return 2;
    }
    let in_path = Path::new(&args[0]);
    let scope = &args[1];

    let lines = match read_lines_lossy(in_path) {
        Ok(v) => v,
        Err(_) => return 1,
    };
    if lines.is_empty() || lines[0] != "#schema\tspeedbackup.restore_framework_facts.v1" {
        return 2;
    }

    let mut seen: HashSet<String> = HashSet::new();
    let mut active: Option<(String, Vec<u8>)> = None;

    for line in &lines[1..] {
        let mut cols = line.split('\t');
        let c0 = cols.next().unwrap_or("");
        if c0 == "#section" {
            if let Some((path, bytes)) = active.take() {
                if publish_lines(Path::new(&path), &bytes).is_err() {
                    return 1;
                }
            }
            let sec = cols.next().unwrap_or("");
            if matches!(
                sec,
                "default_role_facts"
                    | "storage_media_facts"
                    | "storage_volume_facts"
                    | "home_ime_launcher_facts"
            ) && seen.insert(sec.to_string())
            {
                let dst = format!("{scope}.{sec}");
                active = Some((dst, Vec::new()));
            }
            continue;
        }
        if let Some((_, w)) = active.as_mut() {
            if w.write_all(line.as_bytes()).is_err() || w.write_all(b"\n").is_err() {
                return 1;
            }
        }
    }
    if let Some((path, bytes)) = active.take() {
        if publish_lines(Path::new(&path), &bytes).is_err() {
            return 1;
        }
    }
    0
}

fn json_first_pkg_name(text: &str) -> Option<String> {
    let v: serde_json::Value = serde_json::from_str(text).ok()?;
    fn from_obj(map: &serde_json::Map<String, serde_json::Value>) -> Option<String> {
        if let Some(val) = map.get("PackageName") {
            let s = match val {
                serde_json::Value::String(s) => s.as_str(),
                _ => return None,
            };
            let cleaned: String = s
                .chars()
                .filter(|c| !matches!(c, ' ' | '\t' | '\r' | '\n'))
                .collect();
            if !cleaned.is_empty() {
                return Some(cleaned);
            }
        }
        None
    }
    match &v {
        serde_json::Value::Object(map) => {
            if let Some(p) = from_obj(map) {
                return Some(p);
            }
            for (_, child) in map {
                if let serde_json::Value::Object(cmap) = child {
                    if let Some(p) = from_obj(cmap) {
                        return Some(p);
                    }
                }
            }
            None
        }
        serde_json::Value::Array(arr) => {
            for item in arr {
                if let serde_json::Value::Object(cmap) = item {
                    if let Some(p) = from_obj(cmap) {
                        return Some(p);
                    }
                }
            }
            None
        }
        _ => None,
    }
}

fn orphan_rows(
    base_dir: &Path,
    installed_path: &Path,
    hint_arg: &str,
) -> io::Result<Vec<(String, String, String)>> {
    let installed_lines = fs::read_to_string(installed_path)?;
    let mut installed: HashSet<String> = HashSet::with_capacity(installed_lines.len());
    for line in installed_lines.lines() {
        let s = line.trim_end_matches('\r');
        if !s.is_empty() {
            installed.insert(s.to_string());
        }
    }

    if installed.is_empty() {
        return Err(io::Error::other("empty package inventory"));
    }
    let mut entries: Vec<(String, std::path::PathBuf)> = Vec::new();
    {
        for ent in fs::read_dir(base_dir)? {
            let ent = ent?;
            let path = ent.path();
            let is_real_dir = fs::symlink_metadata(&path)
                .map(|m| m.is_dir())
                .unwrap_or(false);
            if !is_real_dir {
                continue;
            }
            let Ok(name) = ent.file_name().into_string() else {
                continue;
            };
            if name.is_empty()
                || name.starts_with('.')
                || matches!(
                    name.as_str(),
                    "tools" | "wifi" | "communications" | "Media" | "log"
                )
            {
                continue;
            }
            entries.push((name, path));
        }
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    let mut rows: Vec<(String, String, String)> = Vec::new();
    let mut seen: HashSet<(String, String)> = HashSet::new();

    for (name, dir_path) in entries {
        let json_path = dir_path.join("app_details.json");
        let text = match read_details(&json_path)
            .and_then(|b| String::from_utf8(b).map_err(io::Error::other))
        {
            Ok(s) if !s.is_empty() => s,
            _ => continue,
        };
        let pkg = match json_first_pkg_name(&text) {
            Some(p) => p,
            None => continue,
        };
        if installed.contains(&pkg) {
            continue;
        }
        let dir_str = dir_path.to_string_lossy().into_owned();
        seen.insert((pkg.clone(), dir_str.clone()));
        rows.push((name, pkg, dir_str));
    }

    if !hint_arg.is_empty() && hint_arg != "-" {
        let hint_p = Path::new(hint_arg);
        if let Ok(hlines) = read_lines_lossy(hint_p) {
            for line in hlines {
                let mut cols = line.split('\t');
                let name = cols.next().unwrap_or("");
                let pkg = cols.next().unwrap_or("");
                let dir = cols.next().unwrap_or("");
                if name.is_empty() || pkg.is_empty() || dir.is_empty() {
                    continue;
                }
                if installed.contains(pkg) {
                    continue;
                }
                let key = (pkg.to_string(), dir.to_string());
                if !seen.insert(key) {
                    continue;
                }
                rows.push((name.to_string(), pkg.to_string(), dir.to_string()));
            }
        }
    }

    Ok(rows)
}

#[derive(Debug)]
struct Orphan {
    name: String,
    package: String,
    identity: (u64, u64, i64, i64),
}

fn orphan_identity(dir: &Path, package: &str) -> io::Result<(u64, u64, i64, i64)> {
    use std::os::unix::fs::MetadataExt;
    let m = dir.symlink_metadata()?;
    if !m.is_dir() {
        return Err(io::Error::other("orphan path is not a directory"));
    }
    let data = read_details(&dir.join("app_details.json"))?;
    let text = std::str::from_utf8(&data).map_err(io::Error::other)?;
    if json_first_pkg_name(text).as_deref() != Some(package) {
        return Err(io::Error::other("orphan package mismatch"));
    }
    Ok((m.dev(), m.ino(), m.ctime(), m.ctime_nsec()))
}

fn verified_orphans(base: &Path, installed: &Path, hint: &str) -> io::Result<Vec<Orphan>> {
    if !base.is_absolute() || base.parent().is_none() || !base.symlink_metadata()?.is_dir() {
        return Err(io::Error::other("unsafe backup root"));
    }
    let mut verified = Vec::new();
    for (name, package, path) in orphan_rows(base, installed, hint)? {
        if name.is_empty()
            || name.starts_with('.')
            || name.contains(['/', '\\', '\n', '\t', '\r'])
            || matches!(
                name.as_str(),
                "tools" | "wifi" | "communications" | "Media" | "log"
            )
            || !speedbackup_native_rs::is_valid_pkg_name(&package)
            || base.join(&name).as_os_str() != std::ffi::OsStr::new(&path)
        {
            continue;
        }
        // Hints are advisory. They cannot authorize a missing or mismatched manifest.
        if let Ok(identity) = orphan_identity(Path::new(&path), &package) {
            verified.push(Orphan {
                name,
                package,
                identity,
            });
        }
    }
    Ok(verified)
}

pub(super) fn orphan_action(args: &[String], out: &mut dyn Write) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::MetadataExt;
    let [cmd, base, installed, hint, context, report, list, proof] = args else {
        return Err(io::Error::other("invalid cleanup arguments"));
    };
    let root = Path::new(base);
    let handle = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW_NATIVE | O_NONBLOCK)
        .open(root)?;
    let meta = handle.metadata()?;
    let rows = verified_orphans(root, Path::new(installed), hint)?;
    let token = super::sha256_reader_hex(
        format!("{base:?}:{list:?}:{}:{}:{rows:?}", meta.dev(), meta.ino()).as_bytes(),
    )?;
    if cmd == "orphan-backup-preview" {
        if rows.is_empty() {
            return Ok(());
        }
        if proof != "membership" {
            if let Some(parent) = Path::new(report).parent() {
                fs::create_dir_all(parent)?;
            }
            let mut log = OpenOptions::new()
                .append(true)
                .create(true)
                .mode(0o600)
                .custom_flags(O_NOFOLLOW_NATIVE | O_NONBLOCK)
                .open(report)?;
            if !log.metadata()?.is_file() {
                return Err(io::Error::other("invalid orphan report"));
            }
            writeln!(
                log,
                "===== ORPHAN_BACKUP_SCAN {proof} =====\ncontext={context}\nbase={base}\ncount={}",
                rows.len()
            )?;
            for row in &rows {
                writeln!(
                    log,
                    "orphan app={} package={} dir={base}/{}",
                    row.name, row.package, row.name
                )?;
            }
        }
        writeln!(out, "count\t{}\t{token}", rows.len())?;
        for row in rows {
            writeln!(out, "item\t{} [{}]", row.name, row.package)?;
        }
        return Ok(());
    }
    if cmd != "orphan-backup-delete" || proof != &token || rows.is_empty() {
        return Err(io::Error::other(
            "orphan inventory changed after confirmation",
        ));
    }
    let mut log = OpenOptions::new()
        .append(true)
        .custom_flags(O_NOFOLLOW_NATIVE | O_NONBLOCK)
        .open(report)?;
    if !log.metadata()?.is_file() {
        return Err(io::Error::other("invalid orphan report"));
    }
    // Keep the approved parent open even if its pathname is replaced.
    let pinned = Path::new("/proc/self/fd").join(handle.as_raw_fd().to_string());
    let mut removed = 0;
    let mut packages = std::collections::BTreeSet::new();
    let mut events = Vec::new();
    for row in &rows {
        let path = pinned.join(&row.name);
        let result = orphan_identity(&path, &row.package).and_then(|id| {
            if id != row.identity {
                return Err(io::Error::other("orphan changed"));
            }
            fs::remove_dir_all(&path)
        });
        let (level, action, label) = if result.is_ok() {
            removed += 1;
            packages.insert(row.package.as_str());
            ("1", "OK", "已刪除孤兒備份")
        } else {
            ("0", "FAIL", "刪除孤兒備份失敗")
        };
        writeln!(events, "{level}\t{label}: {} [{}]", row.name, row.package)?;
        writeln!(
            events,
            "log\tORPHAN_BACKUP_DELETE_{action} context={context} app={} package={} dir={base}/{}",
            row.name, row.package, row.name
        )?;
    }
    let failed = rows.len() - removed;
    let list_path = Path::new(list);
    let prune = if list_path.is_file() && !packages.is_empty() {
        super::applist_web::prune_keys(list_path, "apps", &packages)
    } else {
        Ok(())
    };
    writeln!(
        log,
        "delete_removed={removed}\ndelete_failed={failed}\nappList={list}"
    )?;
    writeln!(events, "log\tORPHAN_BACKUP_CLEANUP_DONE context={context} removed={removed} failed={failed} appList={list}")?;
    writeln!(
        events,
        "1\t孤兒備份清理完成: 已刪除 {removed} 個，失敗 {failed} 個"
    )?;
    out.write_all(&events)?;
    prune?;
    if failed != 0 {
        return Err(io::Error::other("partial orphan cleanup"));
    }
    Ok(())
}

/// Replaces `_orphan_backup_cleanup_dir` scan + hint merge + dedup + count.
/// Args: base_dir installed_pkgs_file hint_file out_list out_pkgs out_seen
/// Prints orphan count to stdout.
fn cmd_orphan_backup_scan(args: &[String]) -> i32 {
    if args.len() < 6 {
        return 2;
    }
    let base_dir = Path::new(&args[0]);
    let installed_path = Path::new(&args[1]);
    let hint_arg = &args[2];
    let out_list_path = Path::new(&args[3]);
    let out_pkgs_path = Path::new(&args[4]);
    let out_seen_path = Path::new(&args[5]);

    let Ok(verified) = verified_orphans(base_dir, installed_path, hint_arg) else {
        return 1;
    };
    let rows: Vec<_> = verified
        .into_iter()
        .map(|row| {
            let dir = base_dir.join(&row.name).to_string_lossy().into_owned();
            (row.name, row.package, dir)
        })
        .collect();
    let write_outputs = || -> Result<(), std::io::Error> {
        let mut flist = Vec::new();
        let mut fpkgs = Vec::new();
        let mut fseen = Vec::new();
        for (name, pkg, dir) in &rows {
            writeln!(flist, "{name}\t{pkg}\t{dir}")?;
            writeln!(fpkgs, "{pkg}")?;
            writeln!(fseen, "{pkg}\t{dir}")?;
        }
        publish_lines(out_list_path, &flist)?;
        publish_lines(out_pkgs_path, &fpkgs)?;
        publish_lines(out_seen_path, &fseen)?;
        Ok(())
    };
    if write_outputs().is_err() {
        return 1;
    }
    stats_output(|out| writeln!(out, "{}", rows.len()))
}

/// Replaces `_speedscan_tar_payloads` `awk -F '\t' '$1=="tar_payload"{print $2}' | sort > out`.
/// Args: idx_file out_file
fn cmd_tar_payloads_extract(args: &[String]) -> i32 {
    if args.len() < 2 {
        return 2;
    }
    let lines = match read_lines_lossy(Path::new(&args[0])) {
        Ok(v) => v,
        Err(_) => return 1,
    };
    let mut payloads: Vec<String> = Vec::new();
    for line in lines {
        let mut cols = line.split('\t');
        let c0 = cols.next().unwrap_or("");
        let c1 = cols.next().unwrap_or("");
        if c0 == "tar_payload" {
            payloads.push(c1.to_string());
        }
    }
    payloads.sort();
    let mut out = Vec::new();
    for p in &payloads {
        if writeln!(out, "{p}").is_err() {
            return 1;
        }
    }
    if publish_lines(Path::new(&args[1]), &out).is_err() {
        return 1;
    }
    0
}

/// Replaces `awk '!seen[$0]++'` and `awk 'NF && !seen[$0]++'`.
/// Args: [--nonempty] in_file_or_dash [out_file]
fn cmd_dedupe_lines_ordered(args: &[String]) -> i32 {
    let mut nonempty = false;
    let mut pos: Vec<&str> = Vec::new();
    for a in args {
        if a == "--nonempty" {
            nonempty = true;
        } else {
            pos.push(a.as_str());
        }
    }
    if pos.is_empty() {
        return 2;
    }
    let lines = if pos[0] == "-" {
        let stdin = std::io::stdin();
        let mut reader = BufReader::new(stdin.lock());
        let mut v = Vec::new();
        let mut buf = Vec::new();
        loop {
            buf.clear();
            match reader.read_until(b'\n', &mut buf) {
                Ok(0) => break,
                Ok(_) => {
                    if buf.last() == Some(&b'\n') {
                        buf.pop();
                    }
                    v.push(String::from_utf8_lossy(&buf).into_owned());
                }
                Err(_) => return 1,
            }
        }
        v
    } else {
        match read_lines_lossy(Path::new(pos[0])) {
            Ok(v) => v,
            Err(_) => return 1,
        }
    };
    let mut out = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for line in lines {
        if nonempty && line.trim().is_empty() {
            continue;
        }
        if seen.insert(line.clone()) {
            if writeln!(out, "{line}").is_err() {
                return 1;
            }
        }
    }
    let result = match pos.get(1) {
        Some(path) => publish_lines(Path::new(path), &out),
        None => std::io::stdout().lock().write_all(&out),
    };
    if result.is_err() {
        return 1;
    }
    0
}

/// Replaces `_backup_select_updated_apps` `awk 'NF>=2 && $0 !~ /^[[:space:]]*[#＃!！]/ {print $1, $2}'`.
/// Args: in_file out_file
fn cmd_select_updated_input(args: &[String]) -> i32 {
    if args.len() < 2 {
        return 2;
    }
    let lines = match read_lines_lossy(Path::new(&args[0])) {
        Ok(v) => v,
        Err(_) => return 1,
    };
    let mut out = Vec::new();
    for line in lines {
        let trimmed = line.trim_start();
        if trimmed.starts_with('#')
            || trimmed.starts_with('＃')
            || trimmed.starts_with('!')
            || trimmed.starts_with('！')
        {
            continue;
        }
        let mut ws = line.split_whitespace();
        let Some(c0) = ws.next() else { continue };
        let Some(c1) = ws.next() else { continue };
        if writeln!(out, "{c0} {c1}").is_err() {
            return 1;
        }
    }
    if publish_lines(Path::new(&args[1]), &out).is_err() {
        return 1;
    }
    0
}

/// Replaces `_restore_media_space_skip_names` awk.
/// Args: file
fn cmd_media_skip_names_csv(args: &[String]) -> i32 {
    if args.is_empty() {
        return 2;
    }
    let lines = match read_lines_lossy(Path::new(&args[0])) {
        Ok(v) => v,
        Err(_) => return 1,
    };
    let mut seen: HashSet<String> = HashSet::new();
    let mut names: Vec<String> = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let c0 = line.split('\t').next().unwrap_or("");
        if seen.insert(c0.to_string()) {
            names.push(c0.to_string());
        }
    }
    let stdout = std::io::stdout();
    let mut out = BufWriter::new(stdout.lock());
    if writeln!(out, "{}", names.join(",")).is_err() || out.flush().is_err() {
        return 1;
    }
    0
}

fn read_lines_or_stdin(arg: &str) -> Result<Vec<String>, std::io::Error> {
    if arg == "-" {
        let stdin = std::io::stdin();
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
            if buf.last() == Some(&b'\r') {
                buf.pop();
            }
            lines.push(String::from_utf8_lossy(&buf).into_owned());
        }
        Ok(lines)
    } else {
        read_lines_lossy(Path::new(arg))
    }
}

pub(super) fn is_noncomment_nonempty(line: &str) -> bool {
    let trimmed = line.trim_start();
    !trimmed.is_empty() && !trimmed.starts_with('#') && !trimmed.starts_with('＃')
}

/// Replaces `awk -v n=$N '!/^[[:space:]]*[#＃]/ && NF{c++} c==n{print $0; exit}' file`.
/// Args: n_1based file_or_dash
fn cmd_noncomment_nth(args: &[String]) -> i32 {
    if args.len() < 2 {
        return 2;
    }
    let target: usize = match args[0].parse() {
        Ok(n) if n >= 1 => n,
        _ => return 0,
    };
    let lines = match read_lines_or_stdin(&args[1]) {
        Ok(v) => v,
        Err(_) => return 1,
    };
    let mut count = 0usize;
    let stdout = std::io::stdout();
    let mut out = BufWriter::new(stdout.lock());
    for line in lines {
        if is_noncomment_nonempty(&line) {
            count += 1;
            if count == target {
                if writeln!(out, "{line}").is_err() || out.flush().is_err() {
                    return 1;
                }
                return 0;
            }
        }
    }
    0
}

/// Replaces `awk '!/^[[:space:]]*[#＃]/ && NF'`.
/// Args: [file_or_dash]
fn cmd_noncomment_lines(args: &[String]) -> i32 {
    let src = args.first().map(String::as_str).unwrap_or("-");
    let lines = match read_lines_or_stdin(src) {
        Ok(v) => v,
        Err(_) => return 1,
    };
    let stdout = std::io::stdout();
    let mut out = BufWriter::new(stdout.lock());
    for line in lines {
        if is_noncomment_nonempty(&line) {
            if writeln!(out, "{line}").is_err() {
                return 1;
            }
        }
    }
    if out.flush().is_err() {
        return 1;
    }
    0
}

/// Replaces `_getlist_rust_impl` `awk '{for(i=1;i<=NF;i++) if($i !~ /^[#＃]/) print $i}' | sort -u | paste -sd, -`.
/// Args: [file_or_dash]
fn cmd_noncomment_words_csv(args: &[String]) -> i32 {
    let src = args.first().map(String::as_str).unwrap_or("-");
    let lines = match read_lines_or_stdin(src) {
        Ok(v) => v,
        Err(_) => return 1,
    };
    let mut set = std::collections::BTreeSet::new();
    for line in lines {
        for word in line.split_whitespace() {
            if !word.starts_with('#') && !word.starts_with('＃') {
                set.insert(word.to_string());
            }
        }
    }
    let joined: Vec<String> = set.into_iter().collect();
    if !joined.is_empty() {
        let stdout = std::io::stdout();
        let mut out = BufWriter::new(stdout.lock());
        if writeln!(out, "{}", joined.join(",")).is_err() || out.flush().is_err() {
            return 1;
        }
    }
    0
}

/// Replaces `Device_List` `awk -F '"' 'NF>=4 && !seen[$2]++' in_file > out_file`.
/// Args: in_file out_file
fn cmd_device_list_dedupe(args: &[String]) -> i32 {
    if args.len() < 2 {
        return 2;
    }
    let lines = match read_lines_lossy(Path::new(&args[0])) {
        Ok(v) => v,
        Err(_) => return 1,
    };
    let mut out = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for line in lines {
        let cols: Vec<&str> = line.split('"').collect();
        if cols.len() >= 4 && seen.insert(cols[1].to_string()) {
            if writeln!(out, "{line}").is_err() {
                return 1;
            }
        }
    }
    if publish_lines(Path::new(&args[1]), &out).is_err() {
        return 1;
    }
    0
}

/// Replaces `_device_list_httputil_sharded_download` per-line `grep | sed | sed | while { awk; grep | awk | head }`.
/// Parses `` `model`:desc `` tokens from `body_file`, deduplicates by `model` against existing `out_file`,
/// and appends `"model" "desc"` lines in O(N).
/// Args: body_file out_file
fn cmd_device_list_parse_append(args: &[String]) -> i32 {
    if args.len() < 2 {
        return 2;
    }
    let body_path = Path::new(&args[0]);
    let out_path = Path::new(&args[1]);

    let mut seen: HashSet<String> = HashSet::new();
    if let Ok(existing) = read_lines_lossy(out_path) {
        for line in existing {
            if let Some(model) = line.split('"').nth(1) {
                if !model.is_empty() {
                    seen.insert(model.to_string());
                }
            }
        }
    }

    let body_lines = match read_lines_lossy(body_path) {
        Ok(v) => v,
        Err(_) => return 1,
    };

    let mut data = String::new();
    append_models(body_lines, &mut seen, &mut data);
    if !data.is_empty() {
        let mut out = match OpenOptions::new().create(true).append(true).open(out_path) {
            Ok(f) => BufWriter::new(f),
            Err(_) => return 1,
        };
        if out
            .write_all(data.as_bytes())
            .and_then(|_| out.flush())
            .is_err()
        {
            return 1;
        }
    }
    0
}

pub(super) fn append_models(
    body_lines: impl IntoIterator<Item = String>,
    seen: &mut HashSet<String>,
    to_append: &mut String,
) {
    for line in body_lines {
        let mut rest = line.as_str();
        while let Some(start) = rest.find('`') {
            let after_open = &rest[start + 1..];
            let Some(end) = after_open.find('`') else {
                break;
            };
            let model = &after_open[..end];
            let after_close = &after_open[end + 1..];
            if let Some(after_colon) = after_close.strip_prefix(':') {
                let next_tick = after_colon.find('`').unwrap_or(after_colon.len());
                let raw_desc = &after_colon[..next_tick];
                // Matches `sed -E 's/: /:/g'` followed by `sed -E 's/`([^`]+)`:(.*)/"\1" "\2"/'`.
                let desc = raw_desc
                    .strip_prefix(' ')
                    .unwrap_or(raw_desc)
                    .replace(": ", ":");
                let clean_model = model.replace(": ", ":");
                if !clean_model.is_empty() && seen.insert(clean_model.clone()) {
                    to_append.push_str(&format!("\"{clean_model}\" \"{desc}\"\n"));
                }
                rest = &after_colon[next_tick..];
            } else {
                rest = after_close;
            }
        }
    }
}

/// Replaces `awk 'NF>=2{print $2}' | sort -u`, `awk -F'\t' '$2!=""{print $2}' | sort -u`,
/// and `awk 'NF && $1~/^[0-9]+$/{print $1}' | sort -n | uniq`.
/// Args: mode (`ws-col2` | `tsv-col2` | `uint-col1`) in_file_or_dash [out_file]
fn cmd_col_extract_sort_uniq(args: &[String]) -> i32 {
    if args.len() < 2 {
        return 2;
    }
    let mode = args[0].as_str();
    let lines = match read_lines_or_stdin(&args[1]) {
        Ok(v) => v,
        Err(_) => return 1,
    };
    let mut out = Vec::new();
    match mode {
        "ws-col2" => {
            let mut set = std::collections::BTreeSet::new();
            for line in lines {
                if let Some(c1) = line.split_whitespace().nth(1) {
                    set.insert(c1.to_string());
                }
            }
            for item in set {
                if writeln!(out, "{item}").is_err() {
                    return 1;
                }
            }
        }
        "tsv-col2" => {
            let mut set = std::collections::BTreeSet::new();
            for line in lines {
                if let Some(c1) = line.split('\t').nth(1) {
                    if !c1.is_empty() {
                        set.insert(c1.to_string());
                    }
                }
            }
            for item in set {
                if writeln!(out, "{item}").is_err() {
                    return 1;
                }
            }
        }
        "uint-col1" => {
            let mut set = std::collections::BTreeSet::new();
            for line in lines {
                if let Some(c0) = line.split_whitespace().next() {
                    if !c0.is_empty() && c0.bytes().all(|b| b.is_ascii_digit()) {
                        if let Ok(n) = c0.parse::<u64>() {
                            set.insert(n);
                        }
                    }
                }
            }
            for n in set {
                if writeln!(out, "{n}").is_err() {
                    return 1;
                }
            }
        }
        _ => return 2,
    }
    let published = match args.get(2) {
        Some(path) => publish_lines(Path::new(path), &out),
        None => io::stdout().lock().write_all(&out),
    };
    if published.is_err() {
        return 1;
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!("sb_backup_helpers_{tag}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn local_stats_depth_media_and_invalid_json() -> io::Result<()> {
        let root = temp_dir("stats");
        let mut out = Vec::new();
        local_stats(&root)?.report(&mut out, false)?;
        assert!(out.is_empty());
        let mut bytes = 0;
        for (rel, text) in [
            ("A B/app_details.json", r#"{"a":{"Ssaid":"legacy"}}"#),
            (
                "C/app_details.json",
                r#"{"c":{"app_state":{"ssaid":"new"}}}"#,
            ),
            ("Media/app_details.json", "{}"),
            ("D/app_details.json", "false"),
            ("E/app_details.json", "{"),
            ("A B/sub/app_details.json", "{}"),
            ("A B/sub/deep/blob", "data"),
        ] {
            let path = root.join(rel);
            fs::create_dir_all(path.parent().unwrap())?;
            fs::write(path, text)?;
            bytes += text.len() as u64;
        }
        std::os::unix::fs::symlink(root.join("C"), root.join("alias"))?;
        assert!(local_stats(&root.join("alias")).is_err());
        let stats = local_stats(&root)?;
        assert_eq!(
            (stats.apps, stats.media, stats.valid, stats.ssaid),
            (4, 1, 3, 2)
        );
        assert_eq!((stats.files, stats.bytes), (6, bytes));
        stats.report(&mut out, false)?;
        assert!(String::from_utf8(out)
            .unwrap()
            .contains("0\tJSON有效率: 3/5 (有 2 個損壞)"));
        fs::remove_dir_all(root)
    }

    #[test]
    fn test_backup_plan_unstarted() {
        let d = temp_dir("plan_unstarted");
        let events = d.join("events");
        let plan = d.join("plan");
        fs::write(
            &events,
            "AppA/apk\tAppA\tapk\t1\tconsider\t-\t-\tzstd\tlocal\t10\t0\tselected\n\
             AppA/user\tAppA\tuser\t1\tsuccess\t10\t5\tzstd\tlocal\t11\t0\tvalidated\n",
        )
        .unwrap();
        fs::write(
            &plan,
            "1\tAppA\tcom.a\tapk\n2\tAppA\tcom.a\tuser\n3\tAppB\tcom.b\tapk\n",
        )
        .unwrap();
        let rc = cmd_backup_plan_unstarted(&[
            events.to_string_lossy().into(),
            plan.to_string_lossy().into(),
            "AppA".into(),
            "blocked".into(),
            "9".into(),
            "fatal".into(),
            "123".into(),
        ]);
        assert_eq!(rc, 0);
        let out = fs::read_to_string(&events).unwrap();
        assert!(out
            .contains("AppA/apk\tAppA\tapk\t0\tblocked\t-\t-\tunknown\tunknown\t123\t9\tfatal\n"));
        assert!(!out.contains("AppA/user\tAppA\tuser\t0\tblocked"));
        assert!(!out.contains("AppB/apk"));
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn test_backup_entry_fast_batch() {
        let d = temp_dir("fast_batch");
        let skipped = d.join("skipped");
        let black = d.join("black");
        let selected = d.join("selected");
        let events = d.join("events");
        fs::write(&skipped, "AppA\tcom.a\nAppB\tcom.b\n").unwrap();
        fs::write(&black, "com.b\n").unwrap();
        fs::write(&selected, "AppA\tcom.a\t0\t1\nAppB\tcom.b\t0\t1\n").unwrap();
        fs::write(&events, "").unwrap();
        let inputs = [
            skipped.to_string_lossy().into(),
            black.to_string_lossy().into(),
            selected.to_string_lossy().into(),
            events.to_string_lossy().into(),
            "|apk|user|".into(),
            "|apk|".into(),
            "|".into(),
            "zstd".into(),
            "webdav".into(),
            "999".into(),
        ];
        fs::remove_file(&events).unwrap();
        assert_eq!(append_fast_batch(&inputs, true), 1);
        assert!(!events.exists());
        std::os::unix::fs::symlink(&selected, &events).unwrap();
        assert_eq!(append_fast_batch(&inputs, true), 1);
        fs::remove_file(&events).unwrap();
        fs::hard_link(&selected, &events).unwrap();
        assert_eq!(append_fast_batch(&inputs, true), 1);
        fs::remove_file(&events).unwrap();
        fs::write(&events, "").unwrap();
        assert_eq!(append_fast_batch(&inputs, true), 0);
        let out = fs::read_to_string(&events).unwrap();
        assert!(out.contains(
            "AppA/apk\tAppA\tapk\t0\tskipped\t-\t-\tzstd\twebdav\t999\t0\twhole_app_fastskip\n"
        ));
        assert!(out.contains(
            "AppA/user\tAppA\tuser\t0\tskipped\t-\t-\tzstd\twebdav\t999\t0\twhole_app_fastskip\n"
        ));
        assert!(!out.contains("AppB/"));
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn test_backup_merge_finished_list() {
        let d = temp_dir("merge_list");
        let old = d.join("old");
        let done = d.join("done");
        let out = d.join("out");
        fs::write(&old, "# header\nOldA com.a\nOldB com.b\n").unwrap();
        fs::write(&done, "NewA com.a\nNewC com.c\n").unwrap();
        let rc = cmd_backup_merge_finished_list(&[
            old.to_string_lossy().into(),
            done.to_string_lossy().into(),
            out.to_string_lossy().into(),
        ]);
        assert_eq!(rc, 0);
        assert_eq!(
            fs::read_to_string(&out).unwrap(),
            "# header\nNewA com.a\nOldB com.b\nNewC com.c\n"
        );
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn test_restore_framework_facts_split() {
        let d = temp_dir("facts_split");
        let inp = d.join("in");
        let scope = d.join("scope");
        fs::write(
            &inp,
            "#schema\tspeedbackup.restore_framework_facts.v1\n\
             #section\tdefault_role_facts\n\
             OK\trole1\n\
             #section\tignored_sec\n\
             NO\tbad\n\
             #section\tstorage_volume_facts\n\
             VOLUME\tv1\n",
        )
        .unwrap();
        let rc = cmd_restore_framework_facts_split(&[
            inp.to_string_lossy().into(),
            scope.to_string_lossy().into(),
        ]);
        assert_eq!(rc, 0);
        assert_eq!(
            fs::read_to_string(format!("{}.default_role_facts", scope.to_string_lossy())).unwrap(),
            "OK\trole1\n"
        );
        assert_eq!(
            fs::read_to_string(format!("{}.storage_volume_facts", scope.to_string_lossy()))
                .unwrap(),
            "VOLUME\tv1\n"
        );
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn orphan_delete_is_bound_to_confirmed_children() -> io::Result<()> {
        let dir = temp_dir("confirm");
        let base = dir.join("backup");
        for name in ["A B", "tools", "Media", "Keep", "Outside"] {
            let path = if name == "Outside" {
                dir.join(name)
            } else {
                base.join(name)
            };
            fs::create_dir_all(&path)?;
            let pkg = if name == "Keep" {
                "com.keep"
            } else {
                "com.drop"
            };
            fs::write(
                path.join("app_details.json"),
                format!(r#"{{"PackageName":"{pkg}"}}"#),
            )?;
        }
        std::os::unix::fs::symlink(dir.join("Outside"), base.join("Link"))?;
        fs::write(dir.join("installed"), "com.keep\n")?;
        fs::write(dir.join("hint"), format!("Link\tcom.drop\t{0}/Link\n../Outside\tcom.drop\t{0}/../Outside\ntools\tcom.drop\t{0}/tools\n", base.display()))?;
        let arg = |s| dir.join(s).to_string_lossy().into_owned();
        let mut args = [
            "orphan-backup-preview".into(),
            arg("backup"),
            arg("installed"),
            arg("hint"),
            "test".into(),
            arg("report"),
            arg("absent"),
            "now".into(),
        ];
        let mut out = Vec::new();
        orphan_action(&args, &mut out)?;
        let preview = String::from_utf8(out).unwrap();
        assert!(preview.starts_with("count\t1\t"));
        args[0] = "orphan-backup-delete".into();
        args[7] = preview
            .lines()
            .next()
            .unwrap()
            .split('\t')
            .nth(2)
            .unwrap()
            .into();
        fs::write(dir.join("installed"), "com.keep\ncom.drop\n")?;
        assert!(orphan_action(&args, &mut Vec::new()).is_err());
        assert!(base.join("A B").exists());
        fs::write(dir.join("installed"), "com.keep\n")?;
        orphan_action(&args, &mut Vec::new())?;
        assert!(!base.join("A B").exists());
        for name in ["tools", "Media", "Link", "Keep"] {
            assert!(base.join(name).exists());
        }
        assert!(dir.join("Outside/app_details.json").exists());
        assert!(fs::read_to_string(dir.join("report"))?.contains("delete_removed=1"));
        fs::remove_dir_all(dir)
    }

    #[test]
    fn orphan_inventory_required() -> io::Result<()> {
        let dir = temp_dir("orphan-membership");
        fs::create_dir_all(&dir)?;
        let inventory = dir.join("installed");
        assert!(orphan_rows(&dir, &inventory, "-").is_err());
        fs::write(&inventory, "\n")?;
        assert!(orphan_rows(&dir, &inventory, "-").is_err());
        fs::remove_dir_all(dir)
    }
    #[test]
    fn test_orphan_backup_scan() {
        let d = temp_dir("orphan_scan");
        let base = d.join("backup");
        fs::create_dir_all(base.join("AppKeep")).unwrap();
        fs::create_dir_all(base.join("AppOrphan")).unwrap();
        fs::create_dir_all(base.join("tools")).unwrap();
        fs::write(
            base.join("AppKeep/app_details.json"),
            r#"{"AppKeep":{"PackageName":"com.keep"}}"#,
        )
        .unwrap();
        fs::write(
            base.join("AppOrphan/app_details.json"),
            r#"{"AppOrphan":{"PackageName":"com.orphan"}}"#,
        )
        .unwrap();
        let inst = d.join("installed");
        fs::write(&inst, "com.keep\n").unwrap();
        let hint = d.join("hint");
        fs::write(&hint, "HintApp\tcom.hint\t/tmp/HintApp\n").unwrap();
        let ol = d.join("list");
        let op = d.join("pkgs");
        let os = d.join("seen");
        let rc = cmd_orphan_backup_scan(&[
            base.to_string_lossy().into(),
            inst.to_string_lossy().into(),
            hint.to_string_lossy().into(),
            ol.to_string_lossy().into(),
            op.to_string_lossy().into(),
            os.to_string_lossy().into(),
        ]);
        assert_eq!(rc, 0);
        let list_txt = fs::read_to_string(&ol).unwrap();
        assert!(list_txt.contains("AppOrphan\tcom.orphan\t"));
        assert!(!list_txt.contains("HintApp"));
        assert_eq!(list_txt.lines().count(), 1);
        assert!(!list_txt.contains("com.keep"));
        let _ = fs::remove_dir_all(&d);
    }
}
