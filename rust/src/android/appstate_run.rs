//! AppState run controller. Dex owns per-package reconciliation and receipts.
//! Each attempt has immutable input/output names, including single-app retries.
use super::super::super::{profile, shell_helpers};
use super::*;
use crate::unixsock::root_daemon_client::application;
const QUEUE: &str = ".batch_appstate_ndjson";
fn save(path: &Path, data: impl AsRef<[u8]>) -> Result {
    publish_file::publish_bytes_guarded(data.as_ref(), path, Some(0o600), true, &mut || Ok(()))
        .map(drop)
}
fn suffix(p: &Path, ext: &str) -> PathBuf {
    let mut path = p.as_os_str().to_owned();
    path.push(ext);
    path.into()
}
#[derive(Debug)]
struct Counts {
    ok: u64,
    vendor: u64,
    warn: u64,
    failed: u64,
    ssaid: [u64; 4],
}
fn parse(body: &str, kind: &str, total: usize) -> Result<Counts> {
    let mut cols = body.strip_suffix('\n').ok_or_else(invalid)?.split('\t');
    for expected in ["SBRESULT", "1", &format!("appstate-{kind}")] {
        if cols.next() != Some(expected) {
            return Err(invalid());
        }
    }
    if !matches!(cols.next(), Some("ok" | "partial" | "failed")) {
        return Err(invalid());
    }
    let mut values = [0u64; 10];
    for n in &mut values {
        let s = cols.next().ok_or_else(invalid)?;
        if !s.bytes().all(|c| c.is_ascii_digit()) {
            return Err(invalid());
        }
        *n = s.parse().map_err(|_| invalid())?;
    }
    // BatchResultFiles.summary: code precedes total. Per-package status is authoritative.
    let [_dex_code, count, ok, vendor, warn, failed, restored, same, bad, checked] = values;
    if cols.next().is_some()
        || count == 0
        || count != total as u64
        || [ok, vendor, warn, failed]
            .into_iter()
            .try_fold(0u64, u64::checked_add)
            != Some(count)
    {
        return Err(invalid());
    }
    Ok(Counts {
        ok,
        vendor,
        warn,
        failed,
        ssaid: [restored, same, bad, checked],
    })
}
fn counts(path: &Path, kind: &str, total: usize) -> Result<Counts> {
    if !present(path)
        || ![".issues", ".ssaid"].iter().all(|ext| {
            suffix(path, ext)
                .symlink_metadata()
                .is_ok_and(|m| m.is_file())
        })
    {
        return Err(error("missing AppState results"));
    }
    parse(&read(&suffix(path, ".summary"))?, kind, total)
}
fn debug_stream(root: &Path, kind: &str, part: &str) -> PathBuf {
    let prefix = if kind == "verify" { "verify_" } else { "" };
    root.join(format!("{prefix}app_state_{part}.log"))
}
fn aggregate(root: &Path, kind: &str, id: usize, input: &Path, out: &Path) -> Result {
    for (part, path) in [("stdin", input), ("output", out)] {
        if !path.is_file() {
            continue;
        }
        let mut dest = fs::OpenOptions::new()
            .append(true)
            .create(true)
            .mode(0o600)
            .custom_flags(speedbackup_native_rs::O_NOFOLLOW_NATIVE)
            .open(debug_stream(root, kind, part))?;
        let title = format!("{kind} chunk {id:03} {part}");
        writeln!(dest, "\n===== {title} BEGIN =====")?;
        io::copy(&mut fs::File::open(path)?, &mut dest)?;
        writeln!(dest, "===== {title} END =====")?;
    }
    Ok(())
}
struct Batch<'a> {
    dir: &'a Path,
    debug: Option<&'a Path>,
    request: String,
}
impl Batch<'_> {
    fn invoke(&mut self, kind: &str, input: &Path, out: &Path) -> Result<u8> {
        let command = if kind == "restore" {
            "restoreAppStateBatch"
        } else {
            "verifyAppStateBatch"
        };
        let (rc, _) = application(command, text(input)?, text(out)?, "")?;
        if !out.try_exists()? {
            save(out, b"")?
        }
        self.request
            .push_str(&format!("{kind}\t{}\t{}\t{rc}\n", text(input)?, text(out)?));
        Ok(rc)
    }
    fn attempt(&mut self, id: usize, key: &str, rows: &[&str]) -> Result {
        let input = self.dir.join(format!("chunk_{key}"));
        let restore = self.dir.join(format!("restore_{key}"));
        let verify = self.dir.join(format!("verify_{key}"));
        save(&input, rows.join("\n") + "\n")?;
        if self.invoke("restore", &input, &restore)? == 0
            && counts(&restore, "restore", rows.len()).is_ok()
        {
            self.invoke("verify", &input, &verify)?;
        } else if rows.len() > 1 {
            for (i, row) in rows.iter().enumerate() {
                self.attempt(
                    id * 1000 + i + 1,
                    &format!("{key}.{}", i + 1),
                    std::slice::from_ref(row),
                )?;
            }
            return Ok(());
        }
        if let Some(debug) = self.debug {
            let _ = aggregate(debug, "restore", id, &input, &restore);
            let _ = aggregate(debug, "verify", id, &input, &verify);
        }
        Ok(())
    }
}
fn ssaid(j: &Session, restore: &Path, queue: &Path, counts: [u64; 4], debug: bool) -> Result {
    let file = suffix(restore, ".ssaid");
    let mut labels = Vec::new();
    profile::ssaid_labels(
        text(&file)?,
        text(&j.tmp.join(".appstate_label_map"))?,
        text(queue)?,
        &mut labels,
    )
    .map_err(io::Error::other)?;
    let mut names = std::str::from_utf8(&labels)
        .map_err(io::Error::other)?
        .lines();
    let actions = ["restored", "same", "failed", "checked"];
    let mut seen = [0u64; 4];
    let mut buckets: [String; 4] = Default::default();
    let mut report = String::new();
    for row in read(&file)?.lines() {
        let parts: Vec<_> = row.splitn(5, '\t').collect();
        let [action, pkg, expected, actual, msg] = parts.as_slice() else {
            return Err(invalid());
        };
        let idx = actions
            .iter()
            .position(|a| a == action)
            .ok_or_else(invalid)?;
        let label = names
            .next()
            .ok_or_else(invalid)?
            .replace(['\x1c', '\r', '\t'], " ");
        seen[idx] += 1;
        buckets[idx].push_str(&format!("{label} ({pkg})\n"));
        report.push_str(&format!(
            "{action}\t{pkg}\t{label}\t{expected}\t{actual}\t{msg}\n"
        ));
    }
    if seen != counts || names.next().is_some() {
        return Err(error("SSAID receipt mismatch"));
    }
    let [restored, same, failed, checked] = counts;
    for (action, body) in actions.iter().zip(&buckets) {
        save(&j.tmp.join(format!(".appstate_ssaid_{action}")), body)?
    }
    let path = j.tmp.join(".appstate_ssaid_report");
    save(&path, &report)?;
    if debug && !report.is_empty() {
        j.diagnostic(&path, "ssaid_restore_report.tsv")
    }
    if restored > 0 {
        ui("1", &format!("本輪SSAID已寫回: {restored} 個"))?;
        for line in buckets[0].lines().take(20) {
            ui_raw("2", line)?
        }
        if restored > 20 {
            ui(
                "2",
                &format!(
                    "其餘 {} 個見 speed_debug/ssaid_restore_report.tsv",
                    restored - 20
                ),
            )?
        }
        ui(
            "3",
            "SSAID 已寫回。恢復完成後可退出 SpeedBackup。建議儘快重新啟動手機，讓系統載入還原值。",
        )?;
    }
    if same > 0 {
        ui("2", &format!("SSAID已相同跳過: {same} 個"))?
    }
    if checked > 0 {
        ui(
            "2",
            &format!("SSAID其他狀態已檢查: {checked} 個（詳情見speed_debug）"),
        )?
    }
    if failed > 0 {
        ui(
            "0",
            &format!("SSAID恢復失敗: {failed} 個（詳情見speed_debug）"),
        )?
    }
    Ok(())
}

fn chunk_size(s: &str) -> usize {
    s.parse::<usize>()
        .ok()
        .filter(|n| *n > 0 && s.bytes().all(|b| b.is_ascii_digit()))
        .unwrap_or(30)
}
pub(super) fn stage_states(job: &Session, rows: &str) -> Result {
    save(&job.tmp.join(QUEUE), rows)
}
pub(super) fn run(j: &Session, args: &[String]) -> Result {
    if let [op, rest @ ..] = args {
        match (op.as_str(), rest) {
            ("foreground", [pkg]) => return foreground(j, pkg),
            ("facts", [kind, user, action, debug]) => {
                return facts(j, kind, user, action, debug == "1")
            }
            ("caps", [bin, debug]) => return capabilities(j, bin, debug == "1", None).map(drop),
            ("explain", [action, stage, kind, detail, hint]) => {
                return explain(action, stage, kind, detail, hint)
            }
            ("enqueue", args) => return enqueue(j, args),
            ("ssaid-queue", [list, user]) => {
                let packages = read(&j.tmp.join(".installed_pkgs"))?;
                let pkgs = BTreeSet::from_iter(packages.lines());
                let records = collect_states(&read(Path::new(list))?, user, Some(&pkgs))?;
                return save(&j.tmp.join(QUEUE), records);
            }
            _ => (),
        }
    }
    if let [verb, old, new, human] = args {
        if verb == "diff" {
            return diff(j, old, new, human);
        }
    }
    let [path, size, debug_flag] = args else {
        return Err(invalid());
    };
    let queue = j.tmp.join(QUEUE);
    if !present(&queue) {
        return Ok(());
    }
    let dir = Path::new(path);
    if !dir.is_absolute() || path.contains('\t') || !clean(path) {
        return Err(invalid());
    }
    fs::DirBuilder::new().mode(0o700).create(dir)?;
    apply_queue(j, &queue, dir, size, *debug_flag == "1")
}

fn allocate_evidence(base: &Path) -> Result<PathBuf> {
    if !base.is_absolute()
        || !base.symlink_metadata()?.is_dir()
        || !clean(text(base)?)
        || text(base)?.contains('\t')
    {
        return Err(invalid());
    }
    for sequence in 1..=4096 {
        let dir = base.join(format!("appstate_run_{}_{sequence}", std::process::id()));
        match fs::DirBuilder::new().mode(0o700).create(&dir) {
            Ok(()) => return Ok(dir),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(error("AppState evidence slots exhausted"))
}

#[test]
fn retries_never_reuse_appstate_receipts() -> Result {
    let scope = Scope::child(&std::env::temp_dir(), "appstate-evidence")?;
    let first = allocate_evidence(&scope.0)?;
    fs::write(first.join("queue"), b"prior")?;
    let alias = scope
        .0
        .join(format!("appstate_run_{}_2", std::process::id()));
    std::os::unix::fs::symlink(&first, &alias)?;
    let next = allocate_evidence(&scope.0)?;
    assert!(!next.join("queue").exists());
    assert_eq!(fs::read(first.join("queue"))?, b"prior");
    assert!(allocate_evidence(&alias).is_err());
    Ok(())
}

pub(super) fn flush(j: &Session, size: &str) -> Result {
    use crate::native_ui::env;
    let debug = env("SPEED_DEBUG_RUN_DIR");
    let enabled =
        env("SPEED_DEBUG_ENABLE") != "0" && !debug.is_empty() && Path::new(&debug) == j.debug;
    let worker = env("LOCAL_POOL_JOB_DIR");
    let evidence = if worker.is_empty() {
        j.debug.to_owned()
    } else {
        let index = Path::new(&worker)
            .file_name()
            .and_then(|v| v.to_str())
            .unwrap_or_default();
        if index.is_empty()
            || !index.bytes().all(|b| b.is_ascii_digit())
            || j.tmp != Path::new(&worker)
        {
            return Err(invalid());
        }
        j.debug.join(format!("local-restore-{index}"))
    };
    let target = if enabled && j.debug.symlink_metadata().is_ok_and(|m| m.is_dir()) {
        match allocate_evidence(&evidence) {
            Ok(path) => path,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::PermissionDenied
                        | io::ErrorKind::NotFound
                        | io::ErrorKind::ReadOnlyFilesystem
                ) =>
            {
                allocate_evidence(j.tmp)?
            }
            Err(e) => return Err(e),
        }
    } else {
        allocate_evidence(j.tmp)?
    };
    apply_queue(
        j,
        &j.tmp.join(QUEUE),
        &target,
        size,
        enabled && target.parent() != Some(j.tmp),
    )
}
fn apply_queue(j: &Session, queue: &Path, dir: &Path, size: &str, debug_enabled: bool) -> Result {
    let snapshot = dir.join("queue");
    profile::queue(text(&queue)?, text(&snapshot)?).map_err(io::Error::other)?;
    let raw = read(&snapshot)?;
    let rows: Vec<_> = raw.lines().collect();
    let count = rows.len();
    if count == 0 {
        return Err(error("empty AppState queue"));
    }
    verified_features(j)?;
    let debug = (debug_enabled && j.debug.is_dir()).then_some(j.debug);
    if let Some(root) = debug {
        for kind in ["restore", "verify"] {
            for part in ["stdin", "output"] {
                let _ = save(&debug_stream(root, kind, part), b"");
            }
        }
    }
    let mut batch = Batch {
        dir,
        debug,
        request: format!("{}\n", text(&snapshot)?),
    };
    let mut done = 0;
    for (idx, chunk) in rows.chunks(chunk_size(size)).enumerate() {
        let num = idx + 1;
        progress_step(
            true,
            [
                &done.to_string(),
                &count.to_string(),
                &format!("正在處理 AppState 批次 {num}（本批 {} 個）", chunk.len()),
                "appstate_batch_chunk",
            ],
        )?;
        batch.attempt(num, &num.to_string(), chunk)?;
        done += chunk.len();
        progress_step(
            true,
            [
                &done.to_string(),
                &count.to_string(),
                "AppState 批次已完成",
                "appstate_batch_chunk_done",
            ],
        )?;
    }
    let request = dir.join("request");
    save(&request, batch.request)?;
    if application(
        "appstateRunResults",
        text(&request)?,
        text(&dir.join("final.receipt"))?,
        text(&dir.join("final"))?,
    )?
    .0 != 0
    {
        return fail("AppState整輪摘要產生失敗，未將缺失結果視為成功");
    }
    let restore = dir.join("final.restore");
    let verify = dir.join("final.verify");
    let r = counts(&restore, "restore", count)?;
    if r.ssaid[0] > 0 {
        save(&j.tmp.join(".ssaid_changed_for_reboot"), b"")?
    }
    match read(&suffix(&restore, ".power")).as_deref() {
        Ok("0\n") => (),
        Ok(_) => {
            operation_problem("restore_appstate_incomplete")?;
        }
        Err(_) => {
            operation_problem("restore_appstate_result_missing")?;
        }
    }
    let v = counts(&verify, "verify", count)?;
    log(&format!(
        "SSAID_VERIFY_SUMMARY ok={} failed={}",
        v.ssaid[1], v.ssaid[2]
    ))?;
    if v.warn > 0 {
        let path = crate::native_ui::env("_UI_FAILURE_FILE");
        if !path.is_empty() && !present(Path::new(&path)) {
            let msg = tr(&format!(
                "AppState 驗證發現 {} 個 App 的還原設定與備份不一致，請捲動查看還原摘要。",
                v.warn
            ));
            if crate::native_ui::record_first(&path, &msg).is_err() {
                let _ = log("APPSTATE_MISMATCH_NOTICE_FAILED");
            }
        }
    }
    ui(
        "2",
        &format!(
            "AppState恢復摘要: 成功={} 部分={} 失敗={}",
            r.ok, r.warn, r.failed
        ),
    )?;
    let mismatch = v.warn > 0 || v.failed > 0;
    let title = format!("AppState驗證摘要: 一致={}", v.ok);
    if mismatch {
        ui(
            "0",
            &format!(
                "{title} 疑似系統限制={} 不一致={} 失敗={}（詳情見speed_debug）",
                v.vendor, v.warn, v.failed
            ),
        )?
    } else if v.vendor > 0 {
        ui(
            "3",
            &format!(
                "{title} 疑似系統限制={}（仍有設定差異，詳情見speed_debug）",
                v.vendor
            ),
        )?
    } else {
        ui("1", &title)?
    }
    let (vi, ri) = (suffix(&verify, ".issues"), suffix(&restore, ".issues"));
    for line in shell_helpers::appstate_format_issues(&vi, &ri)? {
        for part in line.lines() {
            ui("2", &part.replace('\x1c', " "))?
        }
    }
    ssaid(j, &restore, &snapshot, r.ssaid, debug.is_some())?;
    if debug.is_some() {
        for (file, name) in [
            (&vi, "appstate_verify_issues.log"),
            (&ri, "appstate_restore_issues.log"),
        ] {
            if present(file) {
                j.diagnostic(file, name)
            }
        }
    }
    fs::remove_file(queue)?;
    if mismatch || r.failed > 0 {
        return Err(error("AppState restore incomplete"));
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn receipt_must_cover_chunk() {
        let line = "SBRESULT\t1\tappstate-restore\tpartial\t0\t2\t1\t0\t1\t0\t0\t0\t0\t0\n";
        assert!(parse(line, "restore", 2).is_ok());
        assert!(parse(line, "verify", 2).is_err());
        assert!(parse(line, "restore", 1).is_err());
        assert!(parse(line.trim_end(), "restore", 2).is_err());
        assert!(parse(
            &line.replace("\t1\t0\t1\t0", "\t18446744073709551615\t0\t1\t0"),
            "restore",
            2
        )
        .is_err());
    }
    #[test]
    fn chunks_always_advance() {
        for input in ["0", "00", "-2", "3x", "", "+7"] {
            assert_eq!(chunk_size(input), 30)
        }
        assert_eq!(chunk_size("15"), 15);
    }
}

pub(super) fn publish_snapshot(j: &Session, source: &Path) -> Result {
    let (states, errors) = profile::snapshot_maps(&read(source)?).map_err(io::Error::other)?;
    let staged_errors = j.root.join("snapshot.errors");
    let staged_states = j.root.join("snapshot.states");
    save(&staged_errors, errors)?;
    save(&staged_states, states)?;
    let out = j.tmp.join(".appstate_snapshot_errors");
    fs::rename(staged_errors, &out)?;
    if let Err(e) = fs::rename(staged_states, j.tmp.join(".pkg_appstate")) {
        let _ = fs::remove_file(out);
        return Err(e);
    }
    Ok(())
}
fn boolean(raw: &str) -> &str {
    match raw {
        "true" | "1" => "是",
        "false" | "0" => "否",
        "null" | "" => "未設定",
        "missing" => "已移除",
        _ => raw,
    }
}
fn flag(raw: &str) -> &str {
    match raw {
        "missing" => "已移除",
        "null" => "未設定",
        _ => raw,
    }
}
fn battery(key: &str) -> &str {
    match key {
        "RUN_IN_BACKGROUND" | "BATTERY:RUN_IN_BACKGROUND" => "背景執行",
        "RUN_ANY_IN_BACKGROUND" | "BATTERY:RUN_ANY_IN_BACKGROUND" => "任意背景執行",
        "deviceidleWhitelist" | "BATTERY:deviceidle_whitelist" => "Doze白名單",
        _ => key,
    }
}
type Labels = std::collections::HashMap<(String, String), String>;
fn describe(row: [&str; 8], labels: &Labels) -> Result<String> {
    let [kind, key, a, b, c, d, e, f] = row;
    let name = |t: &str, v: &str| {
        labels
            .get(&(t.to_owned(), v.to_owned()))
            .cloned()
            .unwrap_or_else(|| {
                if t == "mode" {
                    format!("模式{v}")
                } else {
                    v.to_owned()
                }
            })
    };
    let modes = |x, y| format!("{}→{}", name("mode", x), name("mode", y));
    let bools = || format!("{}→{}", boolean(a), boolean(b));
    Ok(match kind {
        "PERMISSION" => {
            let mut changes = Vec::new();
            if a != b {
                changes.push(format!("授予:{}", bools()))
            }
            if c != d {
                changes.push(format!("AppOps:{}", modes(c, d)))
            }
            if e != f {
                changes.push(format!("flags:{}→{}", flag(e), flag(f)))
            }
            format!("{}: {}", name("perm", key), changes.join("  "))
        }
        "APPOP" => format!("{}: {}", name("perm", key), modes(a, b)),
        "SPECIAL" => format!("{}: AppOps {}", name("special", key), modes(a, b)),
        "BATTERY" => format!(
            "{}: {}",
            battery(key),
            if key == "deviceidleWhitelist" {
                bools()
            } else {
                modes(a, b)
            }
        ),
        "SSAID" => "SSAID已變更".to_owned(),
        _ => return Err(invalid()),
    })
}
fn diff(j: &Session, old: &str, new: &str, human: &str) -> Result {
    diff_text(j, &read(Path::new(old))?, &read(Path::new(new))?, human)
}
pub(super) fn diff_text(j: &Session, old: &str, new: &str, human: &str) -> Result {
    let raw = profile::diff_records(old, new).map_err(io::Error::other)?;
    if raw.is_empty() {
        return Ok(());
    }
    let mut rows = Vec::new();
    let mut requests = String::new();
    let mut seen = BTreeSet::new();
    for line in &raw {
        let row: [&str; 8] = line
            .split('\t')
            .collect::<Vec<_>>()
            .try_into()
            .map_err(|_| invalid())?;
        rows.push(row);
        let [kind, key, a, b, c, d, _, _] = row;
        let mut ask = |typ: &str, v: &str| {
            if !v.is_empty() && seen.insert(format!("{typ}\t{v}")) {
                requests.push_str(&format!("{typ}\t{v}\n"))
            }
        };
        match kind {
            "PERMISSION" => {
                ask("perm", key);
                if c != d {
                    ask("mode", c);
                    ask("mode", d)
                }
            }
            "SPECIAL" | "APPOP" => {
                ask(if kind == "SPECIAL" { "special" } else { "perm" }, key);
                ask("mode", a);
                ask("mode", b)
            }
            "BATTERY" if key != "deviceidleWhitelist" => {
                ask("mode", a);
                ask("mode", b)
            }
            _ => (),
        }
    }
    let mut labels = Labels::new();
    if !requests.is_empty() {
        let input = j.root.join("localize.in");
        let output = j.root.join("localize.out");
        save(&input, requests)?;
        if application("localizebatch", text(&input)?, text(&output)?, "")?.0 == 0
            && present(&output)
        {
            for line in read(&output)?.lines() {
                if let [kind, key, value] = line.split('\t').collect::<Vec<_>>().as_slice() {
                    if !key.is_empty() && !value.is_empty() && clean(value) {
                        labels
                            .entry((kind.to_string(), key.to_string()))
                            .or_insert_with(|| value.to_string());
                    }
                }
            }
        }
    }
    ui("2", &format!("AppState狀態變更 {} 項", rows.len()))?;
    for row in rows {
        ui(
            if row[0] == "SSAID" { "2" } else { "" },
            &describe(row, &labels)?.replace('\x1c', " "),
        )?
    }
    if !human.is_empty() {
        if let Ok(mut f) = fs::OpenOptions::new()
            .create(true)
            .mode(0o600)
            .append(true)
            .custom_flags(speedbackup_native_rs::O_NOFOLLOW_NATIVE)
            .open(human)
        {
            let _ = writeln!(f, "{}", raw.join("\n"));
        }
    }
    Ok(())
}
#[cfg(test)]
mod diff_tests {
    use super::*;
    #[test]
    fn changes_localize_without_disclosing_ssaid() -> Result {
        let old = r#"{"schemaVersion":2,"ssaid":"old","permissions":[{"name":"camera","granted":false}]}"#;
        let new = r#"{"schemaVersion":2,"ssaid":"secret","permissions":[{"name":"camera","granted":true}]}"#;
        let rows = profile::diff_records(old, new).map_err(io::Error::other)?;
        assert_eq!(rows.len(), 2);
        assert!(!rows.join("").contains("secret"));
        let labels = Labels::from([(("perm".into(), "camera".into()), "相機".into())]);
        let line = describe(
            rows[0]
                .split('\t')
                .collect::<Vec<_>>()
                .try_into()
                .map_err(|_| invalid())?,
            &labels,
        )?;
        assert!(line.contains("相機: 授予:否→是"));
        Ok(())
    }
    #[test]
    fn summary_required_before_publication() -> Result {
        let row = r#"{"recordType":"snapshot","packageName":"com.a","result":{"name":"PARTIAL"}}"#;
        let summary = r#"{"recordType":"summary","command":"snapshotAppStateBatch","schemaVersion":2,"result":{"name":"PARTIAL"}}"#;
        assert!(profile::snapshot_maps(row).is_err());
        let (a, b) =
            profile::snapshot_maps(&format!("{row}\n{summary}\n")).map_err(io::Error::other)?;
        assert!(a.starts_with("com.a\t") && b.starts_with("com.a\tPARTIAL"));
        Ok(())
    }
}

fn pkg_valid(s: &str) -> bool {
    s.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
        && s.contains('.')
        && !s.ends_with('.')
        && !s.contains("..")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.'))
}
fn user_id(s: &str) -> Result {
    if !s.bytes().all(|b| b.is_ascii_digit()) || s.parse::<u32>().is_err() {
        return Err(invalid());
    }
    Ok(())
}
pub(super) fn collect_states(
    list: &str,
    user: &str,
    installed: Option<&BTreeSet<&str>>,
) -> Result<String> {
    let mut out = String::new();
    if installed.is_some() {
        user_id(user)?;
    }
    for line in list.lines() {
        let path = line.trim_matches([' ', '\t']);
        let file = Path::new(path);
        if !present(file) {
            continue;
        }
        if let Some(pkgs) = installed {
            let Ok(body) = read(file) else { continue };
            let Ok((entry, pkg)) = profile::regen_identity(&body) else {
                continue;
            };
            if entry.is_empty() || !pkgs.contains(pkg.as_str()) {
                continue;
            }
            let Ok(record) = profile::state_record(&body, path, &entry, &pkg, user, true) else {
                continue;
            };
            out.push_str(&record);
        } else {
            let Ok(Some(pkg)) = profile::backup_ssaid_package(file) else {
                continue;
            };
            let Some(label) = file
                .parent()
                .and_then(Path::file_name)
                .and_then(|p| p.to_str())
            else {
                continue;
            };
            if pkg_valid(&pkg) && clean(label) && !label.contains('\t') {
                out.push_str(&format!("{label} {pkg}\n"))
            }
        }
    }
    Ok(out)
}
fn append(path: &Path, body: &str) -> Result {
    let mut out = fs::OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .custom_flags(speedbackup_native_rs::O_NOFOLLOW_NATIVE)
        .open(path)?;
    out.write_all(body.as_bytes())
}
pub(super) fn enqueue(j: &Session, args: &[String]) -> Result {
    let [path, entry, pkg, user, mode] = args else {
        return Err(invalid());
    };
    let queue = j.tmp.join(QUEUE);
    user_id(user)?;
    if entry.is_empty() || pkg.is_empty() || !clean(pkg) || pkg.contains('\t') {
        return Err(invalid());
    }
    let record = profile::state_record(&read(Path::new(path))?, path, entry, pkg, user, false)
        .map_err(io::Error::other)?;
    if record.is_empty() {
        return Err(invalid());
    }
    if mode == "1" {
        append(&queue, &record)?
    } else {
        save(&queue, &record)?
    }
    let _ = append(
        &j.tmp.join(".appstate_label_map"),
        &format!("{pkg}\t{}\n", entry.replace(['\t', '\n', '\r'], " ")),
    );
    Ok(())
}
#[cfg(test)]
mod queue_tests {
    use super::*;
    #[test]
    fn reject_invalid_android_user() {
        for user in ["", "-1", "+1", "1.2", "4294967296"] {
            assert!(user_id(user).is_err())
        }
        assert!(user_id("0").is_ok() && user_id("10").is_ok());
    }
    #[test]
    fn ssaid_preserves_full_state_and_ignores_uninstalled() -> Result {
        let root = Scope::child(&std::env::temp_dir(), "as-queue")?;
        let file = root.0.join("app_details.json");
        save(
            &file,
            r#"{"Example":{"PackageName":"pkg.test","app_state":{"schemaVersion":2,"recordType":"snapshot","packageName":"pkg.test","permissions":[{"name":"camera","granted":true}],"ssaid":"0123"}}}"#,
        )?;
        let list = text(&file)?;
        assert!(collect_states(list, "", None)?.ends_with(" pkg.test\n"));
        assert!(collect_states(list, "", Some(&BTreeSet::new())).is_err());
        assert!(collect_states(list, "0", Some(&BTreeSet::new()))?.is_empty());
        let queue = collect_states(list, "0", Some(&BTreeSet::from(["pkg.test"])))?;
        assert!(queue.contains("camera") && queue.contains("0123"));
        Ok(())
    }
}

use super::super::super::applist_web::bounded_output;
use std::process::Command;
fn system_output(bin: &str, args: &[&str]) -> Option<String> {
    let (status, out) = bounded_output(Command::new(bin).args(args), 5).ok()?;
    status.success().then_some(out)
}
fn role_package(pkg: &str) -> bool {
    pkg.contains('.')
        && !pkg.starts_with("com.android.internal.app")
        && pkg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}
fn fallback_home(user: &str) -> Option<String> {
    let role = system_output(
        "/system/bin/cmd",
        &["role", "holders", "--user", user, "android.app.role.HOME"],
    )
    .unwrap_or_default();
    if let Some(pkg) = role
        .lines()
        .map(str::trim)
        .find(|s| !s.is_empty())
        .filter(|s| role_package(s))
    {
        return Some(pkg.into());
    }
    let resolve = system_output(
        "/system/bin/cmd",
        &[
            "package",
            "resolve-activity",
            "--user",
            user,
            "--brief",
            "-a",
            "android.intent.action.MAIN",
            "-c",
            "android.intent.category.HOME",
        ],
    )?;
    let raw = resolve
        .lines()
        .rev()
        .map(str::trim)
        .find(|s| !s.is_empty())?
        .split('/')
        .next()?;
    let pkg = raw.strip_prefix("package:").unwrap_or(raw);
    role_package(pkg).then(|| pkg.to_owned())
}
pub(super) fn upload_home(j: &Session) -> String {
    let cached = crate::native_ui::env("_DEFAULT_HOME_PKG_CACHE");
    if role_package(&cached) {
        return cached;
    }
    let user = crate::native_ui::env("SB_ROOT_USER");
    let debug = !crate::native_ui::env("SPEED_DEBUG_RUN_DIR").is_empty();
    // Ordering is advisory. Failure to read HOME must never drop an upload.
    j.isolated("upload-role", |scope| {
        query_role(scope, "home", &user, "", debug)
    })
    .ok()
    .flatten()
    .map(|(pkg, _, _)| pkg)
    .unwrap_or_default()
}
pub(super) fn facts(j: &Session, kind: &str, user: &str, action: &str, debug: bool) -> Result {
    if let Some((pkg, _, _)) = query_role(j, kind, user, action, debug)? {
        if !pkg.is_empty() && !role_package(&pkg) {
            return Err(invalid());
        }
        writeln!(io::stdout().lock(), "{pkg}")?;
    }
    Ok(())
}
pub(super) fn protected_role(j: &Session, kind: &str) -> Result<String> {
    let key = match kind {
        "home" => "_DEFAULT_HOME_PKG_CACHE",
        "ime" => "_DEFAULT_IME_PKG_CACHE",
        _ => return Err(invalid()),
    };
    if let Some(roles) = j.restore_docs.roles.get() {
        let pkg = &roles[usize::from(kind == "ime")];
        if role_package(pkg) {
            return Ok(pkg.clone());
        }
    }
    let cached = crate::native_ui::env(key);
    if role_package(&cached) {
        return Ok(cached);
    }
    let user = startup::user()?;
    let debug = !crate::native_ui::env("SPEED_DEBUG_RUN_DIR").is_empty();
    let pkg = j
        .isolated("guard-role", |scope| {
            query_role(scope, kind, &user, "", debug)
        })?
        .map(|(pkg, _, _)| pkg)
        .unwrap_or_default();
    if pkg.is_empty() || role_package(&pkg) {
        Ok(pkg)
    } else {
        Err(invalid())
    }
}
fn query_role(
    j: &Session,
    kind: &str,
    user: &str,
    action: &str,
    debug: bool,
) -> Result<Option<(String, String, String)>> {
    if kind != "foreground"
        && (user.is_empty()
            || !user.bytes().all(|v| v.is_ascii_digit())
            || user.parse::<u32>().is_err()
            || user != crate::unixsock::root_daemon_client::current_user())
    {
        return Err(invalid());
    }
    let (command, op) = match kind {
        "ime" => ("defaultIme", "ime-fields"),
        "home" => ("defaultHome", "home-fields"),
        "foreground" => ("foregroundListJson", "foreground-display"),
        _ => return Err(invalid()),
    };
    let input = j.root.join("empty");
    let out = j.root.join("facts");
    save(&input, b"")?;
    let responded = application(command, text(&input)?, text(&out)?, "")?.0 == 0;
    let mut fields = Vec::new();
    if responded {
        if debug {
            let file = if kind == "foreground" {
                let key: String = action
                    .chars()
                    .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || ('一'..='龥').contains(c))
                    .collect();
                format!(
                    "foreground_list_{}.json",
                    if key.is_empty() { "action" } else { &key }
                )
            } else {
                format!("default_{kind}_last.json")
            };
            j.diagnostic(&out, &file);
        }
        if let Ok(body) = read(&out) {
            fields = profile::system_facts(&body, op).unwrap_or_default()
        }
    }
    if kind == "foreground" {
        if let Some((label, pkg)) = fields
            .first()
            .and_then(|line| line.split_once('\n'))
            .and_then(|(_, v)| v.split_once('\t'))
        {
            let label = if label.is_empty() { pkg } else { label };
            if clean(label) && clean(pkg) {
                ui_raw(
                    "1",
                    &format!("{text0}{label} ({pkg})", text0 = tr("前台應用：")),
                )?
            }
        }
        return log(&format!(
            "ACTION_FOREGROUND_DEX_DISPLAY action={action} responded={responded}"
        ))
        .map(|_| None);
    }
    let field = |n: usize| {
        fields
            .get(n)
            .filter(|v| clean(v))
            .cloned()
            .unwrap_or_default()
    };
    let (mut pkg, mut label, mut source) = (field(0), field(1), field(2));
    if !role_package(&pkg) {
        pkg.clear();
        if kind == "ime" {
            let raw = crate::android_settings::default_ime(
                &crate::native_ui::env("SB_ROOT_SOCKET"),
                user,
            )
            .unwrap_or_default();
            if let Some(value) = raw.split('/').next().filter(|s| role_package(s)) {
                pkg = value.to_owned();
                label = pkg.clone();
                source = "settings_secure_fallback".into()
            } else {
                label.clear();
                source.clear()
            }
        } else if responded {
            if let Some(home) = fallback_home(user) {
                pkg = home;
                if label.is_empty() {
                    label = pkg.clone()
                }
                if source.is_empty() {
                    source = "dex_empty".into()
                }
                source.push_str("+cmd_fallback")
            }
        }
    } else if kind == "ime" {
        if label.is_empty() {
            label = pkg.clone()
        }
        if source.is_empty() {
            source = "dex_exec_settings".into()
        }
    }
    log(&format!(
        "DEFAULT_{}_DEX user={user} pkg={pkg} source={source} responded={responded}",
        kind.to_ascii_uppercase()
    ))?;
    Ok(Some((pkg, label, source)))
}
fn diagnostic_text(s: &str) -> String {
    s.chars()
        .filter(|c| *c != '\0')
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(700)
        .collect()
}
fn diagnose(j: &Session, bin: &str) -> (&'static str, String, &'static str) {
    let version = system_output(bin, &["unixsock", "--version"]);
    let caps = system_output(bin, &["unixsock", "capabilities"]).unwrap_or_default();
    let supported = [
        "unixsock.stream_relay.v1",
        "unixsock.plain_response_eof.v1",
        "unixsock.root_request_framing.v1",
        "unixsock.root_request_snapshot.v1",
    ]
    .iter()
    .all(|k| caps.split_whitespace().any(|v| v == *k));
    if version.is_none() || !supported {
        return (
            "native_binary",
            format!(
                "unixsock={} version={}",
                diagnostic_text(bin),
                diagnostic_text(version.as_deref().unwrap_or("unavailable"))
            ),
            "請檢查 unixsock、SHA、ABI、執行權限、SELinux 與 relay 能力",
        );
    }
    let mut lines = Vec::new();
    for path in [
        j.debug.join("root_daemon_stderr.log"),
        j.tmp.join(".speedbackup_root_daemon_out"),
    ] {
        if let Ok(mut file) = fs::File::open(path) {
            use std::io::{Seek, SeekFrom};
            let mut tail = Vec::new();
            let offset = file
                .metadata()
                .map(|m| m.len().saturating_sub(8192))
                .unwrap_or(0);
            if file.seek(SeekFrom::Start(offset)).is_ok()
                && file.take(8192).read_to_end(&mut tail).is_ok()
            {
                lines.extend(String::from_utf8_lossy(&tail).lines().map(str::to_owned))
            }
        }
    }
    let detail = diagnostic_text(&lines[lines.len().saturating_sub(20)..].join(" "));
    if [
        "CANNOT LINK EXECUTABLE",
        "GNU RELRO",
        "Out of memory",
        "Permission denied",
        "not executable",
        "No such file or directory",
        "Exec format error",
    ]
    .iter()
    .any(|s| detail.contains(s))
    {
        (
            "native_binary",
            format!("rootdaemon_native_error={detail}"),
            "請檢查 app_process、配套二進制與 debug/root_daemon_stderr.log",
        )
    } else {
        (
            "dex_runtime",
            format!("unixsock=ok rootdaemon=not-ready rc=125 {detail}"),
            "請檢查 classes.dex、RootDaemon 啟動與 AppState namespace",
        )
    }
}
// Each native controller binds one daemon and one run. Cache only an
// accepted contract. A negative capability bit is a supported relay mode.
static FEATURES: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
pub(super) fn verified_features(j: &Session) -> Result<bool> {
    use crate::native_ui::env;
    if let Some(&features) = FEATURES.get() {
        return Ok(features);
    }
    j.isolated("appstate-caps", |scope| {
        capabilities(
            scope,
            &env("EVENT_UNIXSOCK_BIN"),
            !env("SPEED_DEBUG_RUN_DIR").is_empty(),
            None,
        )
    })
}
pub(super) fn capabilities(
    j: &Session,
    bin: &str,
    debug: bool,
    action: Option<&str>,
) -> Result<bool> {
    let input = j.root.join("request");
    let out = j.root.join("response");
    save(&input, b"")?;
    let (rc, status) = application("capabilities", text(&input)?, text(&out)?, "")?;
    let (stage, (kind, detail, hint)) = match rc {
        0 => {
            let caps = read(&out)
                .ok()
                .and_then(|s| profile::state_capabilities(&s).ok());
            if let Some([contract, direct, single, telemetry, _, _]) = &caps {
                if contract == "true" {
                    if debug {
                        j.diagnostic(&out, "appstate_capabilities.json")
                    }
                    log(&format!("APPSTATE_CAPABILITIES_OK schema=2 directFiles={direct} directSinglePass={single} directTelemetryV2={telemetry}"))?;
                    let enabled = [direct, single, telemetry]
                        .iter()
                        .all(|v| v.as_str() == "true");
                    let _ = FEATURES.set(enabled);
                    return Ok(enabled);
                }
            }
            if debug {
                j.diagnostic(&out, "appstate_capabilities_invalid.json")
            }
            let info = caps
                .map(|v| {
                    format!(
                        "dex={} missing={}",
                        diagnostic_text(&v[4]),
                        diagnostic_text(&v[5])
                    )
                })
                .unwrap_or_else(|| "invalid capabilities JSON".to_owned());
            (
                "contract",
                (
                    "dex_contract",
                    info,
                    "請確認 classes.dex 版本與能力，詳見 appstate_capabilities_invalid.json",
                ),
            )
        }
        125 => ("transport", diagnose(j, bin)),
        _ => (
            "appstate",
            (
                "dex_appstate",
                format!("{status} rc={rc}"),
                "RootDaemon 有回應，請檢查 AppState 執行錯誤或 Dex 混版",
            ),
        ),
    };
    log(&format!(
        "APPSTATE_CAPABILITIES_DIAG stage={stage} kind={kind} detail={detail} hint={hint}"
    ))?;
    if let Some(action) = action {
        explain(action, stage, kind, &detail, hint)?;
    }
    Err(error("AppState capability check failed"))
}
fn explain(action: &str, stage: &str, kind: &str, detail: &str, hint: &str) -> Result {
    let title = match kind {
        "native_binary" => "配套 native 二進制 / AF_UNIX relay 不可用",
        "dex_runtime" => "Dex RootDaemon / AppState transport 啟動失敗",
        "dex_appstate" => "Dex AppState 執行錯誤",
        "dex_contract" => "Dex/AppState capability 契約不匹配",
        _ => "Dex/AppState 能力檢查失敗",
    };
    ui("0", &format!("{title}，已中止應用{action}"))?;
    ui("3",&format!("檢查階段 {stage}，詳見 speed_debug 內 APPSTATE_CAPABILITIES_DIAG 與 root_daemon_stderr.log"))?;
    if !detail.is_empty() {
        ui_raw("3", &format!("{text0}{detail}", text0 = tr("診斷：")))?
    }
    if !hint.is_empty() {
        ui("3", &format!("建議：{hint}"))?
    }
    ui("3","需要 AppInventory、snapshot/restore/verify、foreground/defaultHome、ProcessObserver/cgroup freezer、display power、WebDAV/SMB 等核心 capability")
}

fn foreground(j: &Session, pkg: &str) -> Result {
    // 0 active, 1 inactive, 2 unavailable. An IPC error must never imply inactive.
    let status = match query_active(j, pkg) {
        Ok(true) => 0,
        Ok(false) => 1,
        Err(_) => 2,
    };
    session_code(&status.to_string())
}

fn query_active(j: &Session, pkg: &str) -> Result<bool> {
    let env = crate::native_ui::env;
    let socket = env("SB_ROOT_SOCKET");
    let user = startup::user()?;
    let debug = env("SPEED_DEBUG_RUN_DIR");
    let query = || crate::unixsock::foreground_state(&socket, &user, pkg, &debug);
    let active = match query() {
        Err(125) => {
            startup::ensure_root(j.tmp, true)?;
            query()
        }
        result => result,
    }
    .map_err(|_| error("foreground query failed"))?;
    log(&format!(
        "FOREGROUND_STATE_BATCH_DAEMON pkg={pkg} active={active}"
    ))?;
    Ok(active)
}

pub(super) fn protect_active(j: &Session, pkg: &str, enabled: bool) -> Result<bool> {
    if !enabled || crate::native_ui::env("activity") == "false" {
        return Ok(false);
    }
    match query_active(j, pkg) {
        Ok(active) => Ok(active),
        Err(_) => {
            ui_raw(
                "0",
                &format!("{} {pkg}", tr("無法確認應用活動狀態，已略過")),
            )?;
            Ok(true)
        }
    }
}
