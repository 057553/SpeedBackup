//! Maps Timeline sidecar. Validate every account before writes, preserve
//! per-account transaction boundaries and defer only uncommitted rows.
use super::super::super::{command_lifecycle, profile, publish_file};
use super::*;
use std::os::unix::fs::MetadataExt;
use std::process::Command;

fn hex(v: &str) -> bool {
    v.len() == 64
        && v.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}
fn archive_name(s: &str) -> bool {
    s.strip_prefix("timeline_")
        .and_then(|s| s.strip_suffix(".sbtimeline"))
        .is_some_and(|id| {
            id.len() == 36
                && id
                    .bytes()
                    .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c) || c == b'-')
        })
}
fn valid_mode(mode: &str) -> bool {
    matches!(mode, "match" | "account" | "merge" | "cross")
}
fn item(s: &str) -> bool {
    !s.contains('/') && safe_relative(s)
}
fn fields(p: &Path, name: &str) -> Result<(String, String)> {
    profile::timeline_fields(&read(p)?, name).map_err(io::Error::other)
}
fn note(level: &str, s: &str) -> Result {
    ui(level, s)?;
    crate::speedscan::applist_web::session_note(&tr(s));
    Ok(())
}
fn problem(s: &str) -> Result {
    operation_problem(s)
}
fn sync_file(p: &Path, data: &str) -> Result {
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(p)?;
    f.write_all(data.as_bytes())?;
    f.sync_all()
}
struct Dex<'a> {
    exe: &'a str,
    base: &'a str,
    user: &'a str,
    home: &'a Path,
    classpath: Option<&'a str>,
}
impl Dex<'_> {
    fn pending(&self) -> bool {
        [".speedbackup_timeline", ".speedbackup/timeline"]
            .iter()
            .any(|dir| {
                let path = self
                    .home
                    .join(dir)
                    .join(format!("pending-{}.json", self.user));
                !matches!(path.symlink_metadata(),Err(e) if e.kind()==io::ErrorKind::NotFound)
            })
    }
    fn run(
        &self,
        op: &str,
        args: &[&str],
        account: Option<(&str, &str, &str)>,
    ) -> Result<(u8, String)> {
        let (mode, source, target) = account.unwrap_or(("match", "", ""));
        let mut command = Command::new(self.exe);
        if let Some(cp) = self.classpath {
            command.env("CLASSPATH", cp);
        }
        command
            .arg(self.base)
            .arg("com.xayah.dex.TimelineUtil")
            .arg(op)
            .arg(self.user)
            .args(args)
            .env("SPEEDBACKUP_TIMELINE_MODE", mode)
            .env_remove("SPEEDBACKUP_TIMELINE_ACCOUNT_SHA256")
            .env_remove("SPEEDBACKUP_TIMELINE_SOURCE_SHA256");
        if !source.is_empty() {
            command
                .env("SPEEDBACKUP_TIMELINE_SOURCE_SHA256", source)
                .env("SPEEDBACKUP_TIMELINE_ACCOUNT_SHA256", target);
        }
        command_lifecycle::parent_guard(&mut command);
        use std::os::unix::process::CommandExt;
        // SAFETY: only change the child mask before exec, never the controller's.
        unsafe {
            command.pre_exec(|| {
                unsafe extern "C" {
                    fn umask(mask: u32) -> u32;
                }
                umask(0o077);
                Ok(())
            });
        }
        use std::process::Stdio;
        command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = command_lifecycle::OwnedChild::spawn(&mut command)?;
        fn drain(mut input: impl std::io::Read) -> io::Result<Vec<u8>> {
            let mut bytes = Vec::new();
            let mut block = [0; 16384];
            let limit: usize = 16 * 1024 * 1024;
            loop {
                let n = input.read(&mut block)?;
                if n == 0 {
                    break;
                }
                bytes.extend_from_slice(&block[..n.min((limit + 1).saturating_sub(bytes.len()))]);
            }
            if bytes.len() > limit {
                return Err(io::Error::other("timeline output limit"));
            }
            Ok(bytes)
        }
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| io::Error::other("timeline stdout"))?;
        let stderr = child
            .stderr
            .take()
            .ok_or_else(|| io::Error::other("timeline stderr"))?;
        let out = std::thread::Builder::new().spawn(move || drain(stdout))?;
        let err = std::thread::Builder::new().spawn(move || drain(stderr))?;
        let status = command_lifecycle::wait_checked(
            &mut child,
            std::time::Duration::from_secs(1800),
            || Ok(()),
        )?;
        let output = std::process::Output {
            status,
            stdout: out
                .join()
                .map_err(|_| io::Error::other("timeline stdout"))??,
            stderr: err
                .join()
                .map_err(|_| io::Error::other("timeline stderr"))??,
        };
        let rc = output
            .status
            .code()
            .and_then(|v| u8::try_from(v).ok())
            .unwrap_or(1);
        let mut reason = "";
        let err = String::from_utf8_lossy(&output.stderr);
        for line in err.lines() {
            if let Some(v) = line.strip_prefix("TIMELINE_FAILED reason=") {
                reason = v
            }
            if rc == 0
                && (matches!(
                    line,
                    "TIMELINE_RESTORE_OK"
                        | "TIMELINE_RECOVERY_OK"
                        | "TIMELINE_RESTORE_PREFLIGHT_OK"
                        | "TIMELINE_BACKUP_ABSENT"
                ) || line.starts_with("TIMELINE_MERGE_READY"))
            {
                if clean(line) {
                    let _ = crate::speedscan::debug_archive::session_info(line);
                }
            } else {
                let _ = writeln!(io::stderr().lock(), "{line}");
            }
        }
        let body = String::from_utf8(output.stdout).map_err(io::Error::other)?;
        if account.is_some() {
            for line in body.lines() {
                if clean(line) {
                    let _ = crate::native_ui::plain(line);
                }
            }
            if rc != 0 {
                if reason.starts_with("snapshot_schema_mismatch_") {
                    note(
                        "0",
                        "Google 地圖時間軸匯入失敗：備份與手機的資料庫結構不同。",
                    )?
                } else if reason == "timeline_destination_changed_retry" {
                    ui(
                        "0",
                        "合併準備期間，手機上的時間軸已更新；本次未寫入，請重新恢復。",
                    )?
                } else if reason.starts_with("timeline_merge_") && reason.contains("reference")
                    || matches!(
                        reason,
                        "timeline_identity_reference_unsupported"
                            | "timeline_origin_reference_unsupported"
                    )
                {
                    ui(
                        "0",
                        "時間軸紀錄存在無法安全重映射的關聯；本次未寫入，請保留備份與錯誤日誌。",
                    )?
                } else if reason.ends_with("space_insufficient") {
                    ui("0", "時間軸恢復所需的暫存空間不足；請釋放空間後重試。")?
                }
            }
        }
        Ok((rc, body))
    }
    fn query(&self, op: &str, args: &[&str]) -> Result<String> {
        let (rc, out) = self.run(op, args, None)?;
        if rc != 0 {
            return Err(error(&format!("timeline {op} rc={rc}")));
        }
        Ok(out)
    }
}
#[derive(Debug, Default)]
struct Plan {
    rows: Vec<(String, String)>,
    unmatched: usize,
    unselected: usize,
}
fn identifiers(s: &str) -> impl Iterator<Item = &str> {
    s.lines()
        .filter_map(|line| line.split('\t').next())
        .filter(|id| !id.is_empty())
}
fn valid_pair(source: &str, target: &str) -> bool {
    hex(target) && source.split(',').all(hex)
}
fn plan(
    mode: &str,
    target: &str,
    selected: &str,
    sources: &str,
    accounts: &str,
    aliases: &str,
) -> Result<Plan> {
    if !valid_mode(mode) || mode != "match" && !hex(target) {
        return Err(invalid());
    }
    let mut plan = Plan::default();
    if matches!(mode, "merge" | "cross") {
        let mut unique = BTreeSet::new();
        if !valid_pair(selected, target)
            || !selected
                .split(',')
                .all(|s| unique.insert(s) && identifiers(sources).any(|x| x == s))
        {
            return Err(invalid());
        }
        plan.rows.push((selected.into(), target.into()));
        return Ok(plan);
    }
    let mut seen = BTreeSet::new();
    for id in identifiers(sources) {
        if mode == "account" && !aliases.lines().any(|v| v == id) {
            plan.unselected += 1;
            continue;
        }
        match identifiers(accounts).filter(|v| *v == id).count() {
            0 => {
                plan.unmatched += 1;
                continue;
            }
            1 if hex(id) && seen.insert(id) => plan.rows.push((id.into(), id.into())),
            _ => return Err(invalid()),
        }
    }
    Ok(plan)
}
fn execute(
    d: &Dex,
    mode: &str,
    path: &Path,
    rows: &[(String, String)],
) -> Result<(u8, usize, bool)> {
    if rows.is_empty() || !valid_mode(mode) || rows.iter().any(|(s, t)| !valid_pair(s, t)) {
        return Err(invalid());
    }
    let file = text(path)?;
    for op in ["check-archive", "restore-archive"] {
        let checking = op == "check-archive";
        if checking && rows.len() == 1 {
            continue;
        }
        for (i, (s, t)) in rows.iter().enumerate() {
            let (rc, _) = d.run(op, &[file], Some((mode, s, t)))?;
            if rc != 0 {
                return Ok((rc, if checking { 0 } else { i }, checking));
            }
        }
    }
    Ok((0, rows.len(), false))
}
struct Deferred(PathBuf);
// App timelines may enqueue only on the thread owning the restore batch.
// The archive and plan remain durable. Only their owner handle is in memory.
enum Slot {
    Idle,
    Available,
    Queued(Deferred),
}
thread_local! {static SLOT:std::cell::RefCell<Slot>=const{std::cell::RefCell::new(Slot::Idle)};}
pub(super) struct Batch(std::marker::PhantomData<std::rc::Rc<()>>);
impl Batch {
    pub(super) fn begin() -> Result<Self> {
        SLOT.with_borrow_mut(|s| {
            if !matches!(s, Slot::Idle) {
                return Err(invalid());
            }
            *s = Slot::Available;
            Ok(Self(std::marker::PhantomData))
        })
    }
    pub(super) fn pending(&self) -> bool {
        SLOT.with_borrow(|s| matches!(s, Slot::Queued(_)))
    }
    pub(super) fn retry(&self, j: &Session) -> Result {
        let Slot::Queued(stage) = SLOT.replace(Slot::Available) else {
            return Err(invalid());
        };
        retry(j, text(&stage.0)?)
    }
}
impl Drop for Batch {
    fn drop(&mut self) {
        if let Slot::Queued(_stage) = SLOT.replace(Slot::Idle) {
            let _ = problem("timeline_deferred_unfinished");
            let _ = ui(
                "0",
                "時間軸未完成：批次結束前未能執行延後重試，原始備份仍保留。",
            );
        }
    }
}
fn defer(stage: Deferred) -> Result {
    SLOT.with_borrow_mut(|s| {
        if !matches!(s, Slot::Available) {
            return Err(invalid());
        }
        *s = Slot::Queued(stage);
        Ok(())
    })
}
#[test]
fn timeline_ownership_is_limited_to_one_batch() -> Result {
    let root = Scope::child(&std::env::temp_dir(), "timeline-queue")?;
    let stage = |name: &str| -> Result<Deferred> {
        let dir = root.0.join(name);
        fs::create_dir(&dir)?;
        fs::write(dir.join("plan"), "plan")?;
        Ok(Deferred(dir))
    };
    assert!(defer(stage("before")?).is_err());
    assert!(!root.0.join("before").exists());
    let owner = Batch::begin()?;
    assert!(Batch::begin().is_err());
    defer(stage("first")?)?;
    assert!(owner.pending() && defer(stage("other")?).is_err());
    assert!(!root.0.join("other").exists());
    let Slot::Queued(first) = SLOT.replace(Slot::Available) else {
        return Err(invalid());
    };
    drop(first);
    drop(owner);
    assert!(!root.0.join("first").exists());
    assert!(!Batch::begin()?.pending());
    Ok(())
}
impl Drop for Deferred {
    fn drop(&mut self) {
        if self.0.symlink_metadata().is_ok_and(|m| m.is_dir()) {
            for name in ["archive.sbtimeline", "plan", "mode"] {
                let _ = fs::remove_file(self.0.join(name));
            }
            let _ = fs::remove_dir(&self.0);
        }
    }
}
fn queue(
    j: &Session,
    d: &Dex,
    archive: &Path,
    mode: &str,
    remaining: &[(String, String)],
) -> Result {
    if d.pending() || !SLOT.with_borrow(|s| matches!(s, Slot::Available)) || remaining.is_empty() {
        return Err(invalid());
    }
    let dir = j.tmp.join(format!(
        ".timeline_deferred_{}",
        read(Path::new("/proc/sys/kernel/random/uuid"))?.trim()
    ));
    fs::DirBuilder::new().mode(0o700).create(&dir)?;
    let stage = Deferred(dir);
    let output = stage.0.join("archive.sbtimeline");
    publish_file::publish(archive, &output, Some(0o600), false, None)?;
    let mut body = String::new();
    for (source, target) in remaining {
        body.push_str(&format!("{source}\t{target}\n"));
    }
    sync_file(&stage.0.join("plan"), &body)?;
    sync_file(&stage.0.join("mode"), &format!("{mode}\n"))?;
    fs::File::open(&stage.0)?.sync_all()?;
    fs::File::open(j.tmp)?.sync_all()?;
    defer(stage)
}
fn retry(j: &Session, path: &str) -> Result {
    let env = crate::native_ui::env;
    let exe = env("DEX_APP_PROCESS_BIN");
    let base = env("DEX_APP_PROCESS_BASE");
    let home = env("SPEEDBACKUP_FILES");
    let user = startup::user()?;
    let cp = connection::tool("classes.dex")?;
    if cp.is_empty()
        || !Path::new(&exe).is_absolute()
        || !Path::new(&home).is_absolute()
        || user.parse::<u32>().is_err()
    {
        return Err(invalid());
    }
    let d = Dex {
        exe: &exe,
        base: &base,
        user: &user,
        home: Path::new(&home),
        classpath: Some(&cp),
    };
    flush(j, &d, path, false, true)
}
fn flush(j: &Session, d: &Dex, path: &str, discard: bool, owned: bool) -> Result {
    let dir = Path::new(path);
    if dir.parent() != Some(j.tmp)
        || !dir
            .file_name()
            .and_then(|v| v.to_str())
            .is_some_and(|s| s.starts_with(".timeline_deferred_"))
        || !dir
            .symlink_metadata()
            .is_ok_and(|m| m.is_dir() && m.mode() & 0o077 == 0)
    {
        problem("timeline_deferred_path_invalid")?;
        return Err(invalid());
    }
    let _guard = (!owned).then(|| Deferred(dir.into()));
    if discard {
        return Ok(());
    }
    ui("3", "重試尚未完成的 Google 地圖時間軸...")?;
    let result = (|| -> Result<_> {
        let mode = read(&dir.join("mode"))?;
        let archive = dir.join("archive.sbtimeline");
        if d.pending() || !present(&archive) {
            return Err(invalid());
        }
        let body = read(&dir.join("plan"))?;
        if !body.ends_with('\n') {
            return Err(invalid());
        }
        let mut used = BTreeSet::new();
        let rows = body
            .lines()
            .map(|row| {
                let (s, t) = row.split_once('\t').ok_or_else(invalid)?;
                if !used.insert(t) {
                    return Err(invalid());
                }
                Ok((s.to_owned(), t.to_owned()))
            })
            .collect::<Result<Vec<_>>>()?;
        execute(d, mode.trim_end(), &archive, &rows)
    })();
    let (rc, n, _) = result.unwrap_or((1, 0, false));
    log(&format!("TIMELINE_DEFERRED_RESULT completed={n} rc={rc}"))?;
    if rc == 0 {
        return ui("1", &format!("Google 地圖時間軸延後恢復完成：{n} 個帳號。"));
    }
    problem("timeline_deferred_restore_failed")?;
    session_code(&rc.to_string())?;
    fail(if rc == 75 {
        "時間軸未完成：GMS 主時間軸資料庫仍未初始化。請先開啟 Google 地圖時間軸完成初始化，再重試恢復；未對缺失的資料庫執行寫入。"
    } else {
        "Google 地圖時間軸延後恢復失敗，請查看錯誤與回滾紀錄。"
    })
}

fn restore(j: &Session, d: &Dex, args: &[String]) -> Result {
    let [name, folder, meta, choice, stream, base] = args else {
        return Err(invalid());
    };
    if !item(name) {
        return Err(invalid());
    }
    let (file, _) = fields(Path::new(meta), name)?;
    if matches!(file.as_str(), "" | "none" | "null") {
        return Ok(());
    }
    if !archive_name(&file) {
        return fail("時間軸附加備份索引無效。");
    }
    let chosen = if choice.is_empty() {
        String::new()
    } else {
        read(Path::new(choice))?
    };
    let (mode, target, sources) = if choice.is_empty() {
        ("match", "", "")
    } else {
        let mut rows = chosen.lines();
        let mut head = rows.next().ok_or_else(invalid)?.split('\t');
        let mode = head.next().ok_or_else(invalid)?;
        let target = head.next().unwrap_or_default();
        let ids = head.next().unwrap_or_default();
        if !valid_mode(mode)
            || head.next().is_some()
            || rows.next() != Some(format!("{}\t{file}", d.user).as_str())
        {
            return fail("時間軸選擇所對應的使用者或備份已變更，請重新選擇後再恢復。");
        }
        (mode, target, ids)
    };
    let archive = if stream == "1" {
        let path = j.root.join(&file);
        if j.download_file(&format!("{base}/{name}/{file}"), &path)
            .is_err()
        {
            return fail("Google 地圖時間軸下載失敗，未寫入時間軸。");
        }
        path
    } else {
        Path::new(folder).join(&file)
    };
    if !present(&archive) {
        return fail("Google 地圖時間軸附加檔遺失。");
    }
    ui(
        "1",
        "恢復前請記得開啟目的 Google 帳號的時間軸，否則恢復後可能看不到歷史紀錄。",
    )?;
    let ids = d.query("sources", &[text(&archive)?])?;
    let accounts = d.query("accounts", &[])?;
    let aliases = if mode == "match" {
        String::new()
    } else {
        if !hex(target) {
            return Err(invalid());
        }
        match d.query("aliases", &[target]) {
            Ok(v) => v,
            Err(_) => {
                problem("timeline_account_validation_failed")?;
                return fail("無法驗證指定的 Google 帳號，可能已登出或帳號讀取失敗；本次未寫入，請重新選擇帳號。");
            }
        }
    };
    let Plan {
        rows,
        unmatched,
        unselected,
    } = match plan(mode, target, sources, &ids, &accounts, &aliases) {
        Ok(p) => p,
        Err(_) => return fail("時間軸來源或目的帳號無效或重複，已停止匯入。"),
    };
    let n = rows.len();
    let skipped = unmatched + unselected;
    log(&format!("TIMELINE_RESTORE_PLAN mode={mode} planned={n} unmatched={unmatched} unselected={unselected}"))?;
    if unselected > 0 {
        note(
            "3",
            &format!("Google 地圖時間軸：已略過 {unselected} 個不屬於指定帳號的來源。"),
        )?
    }
    if unmatched > 0 {
        note("3",&format!("Google 地圖時間軸：已略過 {unmatched} 個來源，未能與此裝置的 Google 帳號識別碼配對。"))?
    }
    if n == 0 {
        if mode == "match" {
            return log(&format!(
                "TIMELINE_RESTORE_SKIPPED reason=no_matching_logged_in_account skipped={skipped}"
            ));
        }
        problem("timeline_account_source_unmatched")?;
        return fail("指定帳號在此備份中沒有可對應的時間軸；本次未寫入，請重新選擇恢復方式。");
    }
    ui("3", "隨 Google 地圖恢復時間軸...")?;
    if d.pending() {
        d.query("recover", &[])?;
    }
    let (rc, done, checking) = execute(d, mode, &archive, &rows)?;
    log(&format!("TIMELINE_RESTORE_ACCOUNTS planned={n} completed={done} skipped={skipped} rc={rc} identityMatch=selector"))?;
    if rc == 0 {
        return ui(
            "1",
            &format!("Google 地圖時間軸恢復完成：{done} 個帳號，略過 {skipped} 個來源。"),
        );
    }
    if rc == 75 && queue(j, d, &archive, mode, &rows[done..]).is_ok() {
        return ui(
            "3",
            "Google 地圖資料已恢復；時間軸主資料庫尚未初始化，時間軸待批次收尾重試，目前不算完成。",
        );
    }
    if d.classpath.is_none() {
        session_code(&rc.to_string())?;
    }
    if checking {
        problem("timeline_plan_validation_failed")?;
        return fail("時間軸整份恢復計畫預先驗證失敗；尚未開始本輪匯入，請查看錯誤日誌。");
    }
    problem("timeline_restore_incomplete")?;
    ui("0",&format!("時間軸已完成 {done} / {n} 個帳號，已略過 {skipped} 個來源；失敗帳號請依回滾狀態處理，後續帳號未寫入。已完成帳號為獨立交易，不會整批回滾。"))?;
    fail(if d.pending() {
        "Google 地圖時間軸恢復未完成，待修復快照仍保留。"
    } else {
        "Google 地圖時間軸恢復未完成，目前沒有待回滾交易；請查看錯誤紀錄。"
    })
}
fn bytes(body: &str, stored: u64) -> Option<&str> {
    let cells = body.strip_suffix('\n')?.split('\t').collect::<Vec<_>>();
    let ["SBRESULT", "1", "timeline-backup-bytes", input, output] = cells.as_slice() else {
        return None;
    };
    (input.len() <= 15
        && output.len() <= 15
        && input.bytes().all(|v| v.is_ascii_digit())
        && input.parse::<u64>().ok()? > 0
        && *output == stored.to_string())
    .then_some(*input)
}
fn append(path: &Path, s: &str) -> Result {
    let mut file = fs::OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .custom_flags(speedbackup_native_rs::O_NOFOLLOW_NATIVE)
        .open(path)?;
    file.write_all(s.as_bytes())?;
    file.sync_all()
}
fn retire(j: &Session, name: &str, folder: &Path, old: &str, stream: bool) -> Result {
    if !old.starts_with("timeline_") {
        return Ok(());
    }
    if !archive_name(old) {
        return Err(invalid());
    }
    if !j.protocol.is_empty() {
        append(
            &j.tmp.join(".timeline_retired"),
            &format!("{name}\t{old}\n"),
        )?
    }
    if !stream {
        match fs::remove_file(folder.join(old)) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => (),
        }
    }
    Ok(())
}
fn cleanup(j: &mut Session, base: &str) -> Result {
    let path = j.tmp.join(".timeline_retired");
    if !present(&path) {
        return Ok(());
    }
    if !safe_relative(base) || !matches!(j.protocol.as_str(), "smb" | "webdav") {
        return Err(invalid());
    }
    j.dir = base.into();
    let original = read(&path)?;
    let mut retry = String::new();
    for line in original.lines() {
        if let Some((app, file)) = line.split_once('\t') {
            if item(app) && archive_name(file) && j.delete(&format!("{app}/{file}"), false)? {
                continue;
            }
        }
        retry.push_str(line);
        retry.push('\n')
    }
    publish_file::publish_bytes_guarded(retry.as_bytes(), &path, Some(0o600), false, &mut || {
        if read(&path)? == original {
            Ok(())
        } else {
            Err(invalid())
        }
    })?;
    if !retry.is_empty() {
        ui("2", "舊時間軸檔案清理未完成，新備份仍已發布。")?;
        return Err(invalid());
    }
    Ok(())
}
struct TempFile(Option<PathBuf>);
impl Drop for TempFile {
    fn drop(&mut self) {
        if let Some(path) = self.0.take() {
            let _ = fs::remove_file(path);
        }
    }
}
use super::backup::ledger::Journal;
fn backup(j: &Session, journal: &Journal<'_>, d: &Dex, args: &[String]) -> Result {
    let [name, dir, meta, stream] = args else {
        return Err(invalid());
    };
    if !item(name) {
        return Err(invalid());
    }
    let stream = stream == "1";
    if stream && j.protocol.is_empty() {
        return Err(invalid());
    }
    let folder = Path::new(dir);
    fs::create_dir_all(folder)?;
    if !folder.symlink_metadata()?.is_dir() {
        return Err(invalid());
    }
    let old = if present(Path::new(meta)) {
        fields(Path::new(meta), name)?.0
    } else {
        String::new()
    };
    let file = format!(
        "timeline_{}.sbtimeline",
        read(Path::new("/proc/sys/kernel/random/uuid"))?.trim()
    );
    let archive = folder.join(&file);
    if !archive_name(&file) || archive.try_exists()? || archive.is_symlink() {
        return Err(invalid());
    }
    let mut stage = TempFile(Some(archive.clone()));
    let path = text(&archive)?;
    ui("3", "順手備份 Google 地圖時間軸...")?;
    let (rc, receipt) = d.run("backup-archive", &[path], None)?;
    let failure = |code: u8, why: &str, msg: &str| -> Result {
        if stream {
            append(&j.tmp.join(".stream_failed"), &format!("{name}\n"))?;
        }
        session_code(&code.to_string())?;
        journal.reason(why);
        fail(msg)
    };
    if rc != 0 {
        return failure(
            rc,
            "timeline_snapshot_failed",
            "Google 地圖時間軸備份失敗，保留舊備份並繼續其他應用。",
        );
    }
    let length = match archive.symlink_metadata() {
        Ok(m) if m.is_file() => m.len(),
        Err(e) if e.kind() == io::ErrorKind::NotFound => 0,
        _ => return Err(invalid()),
    };
    let mark = || -> Result {
        journal.changed()?;
        if retire(j, name, folder, &old, stream).is_err() {
            problem("timeline_retire_failed")?
        }
        Ok(())
    };
    if length == 0 {
        if old != "none" {
            backup_metadata::update(
                Path::new(meta),
                backup_metadata::Edit::Timeline {
                    label: name,
                    sources: None,
                    archive: "none",
                },
            )?;
            mark()?
        }
        journal.skipped("no_timeline_history")?;
        return ui("2", "Google 地圖尚無時間軸紀錄，略過附加備份。");
    }
    journal.begin()?;
    let input = bytes(&receipt, length).unwrap_or("-");
    log(&format!("TIMELINE_BACKUP_BYTES input={input} stored={length} basis=snapshot-files-plus-collection-index compressedPartsCountedOnce=1"))?;
    let Ok(sources) = d.query("sources", &[path]) else {
        return failure(
            1,
            "timeline_source_index_failed",
            "時間軸來源索引讀取失敗，保留原備份。",
        );
    };
    if stream
        && !transfer::staged(
            j,
            &backup_directory()?,
            &format!("{name}/{file}"),
            Path::new(path),
        )?
    {
        return failure(
            1,
            "timeline_upload_failed",
            "Google 地圖時間軸上傳失敗，未更新附加備份索引。",
        );
    }
    if backup_metadata::update(
        Path::new(meta),
        backup_metadata::Edit::Timeline {
            label: name,
            sources: Some(sources.trim_end_matches('\n')),
            archive: &file,
        },
    )
    .is_err()
    {
        return failure(1, "timeline_metadata_failed", "時間軸索引更新失敗。");
    }
    if !stream {
        stage.0 = None;
    }
    mark()?;
    journal.success(input, &length.to_string())?;
    ui("1", "Google 地圖時間軸已隨應用備份。")
}

pub(super) fn retire_published(j: &Session, base: &str) -> Result {
    if !present(&j.tmp.join(".timeline_retired")) {
        return Ok(());
    }
    let stage = Scope::child(j.root, "retired-timeline")?;
    let mut task = Session {
        tmp: j.tmp,
        root: &stage.0,
        work: j.work,
        debug: j.debug,
        protocol: j.protocol.clone(),
        dir: base.into(),
        accounting: Default::default(),
        sizes: Default::default(),
        resume: Default::default(),
        roots: Default::default(),
        restore_docs: Default::default(),
        dav_delete: Default::default(),
    };
    cleanup(&mut task, base)
}

pub(super) fn app(
    j: &Session,
    name: &str,
    folder: &Path,
    journal: Option<&Journal<'_>>,
    stream: bool,
) -> Result {
    let restore_mode = journal.is_none();
    let env = crate::native_ui::env;
    let exe = env("DEX_APP_PROCESS_BIN");
    let base = env("DEX_APP_PROCESS_BASE");
    let home = env("SPEEDBACKUP_FILES");
    let user = startup::user()?;
    if !Path::new(&exe).is_absolute()
        || !Path::new(&home).is_absolute()
        || user.parse::<u32>().is_err()
    {
        return Err(invalid());
    }
    let cp = connection::tool("classes.dex")?;
    if cp.is_empty() {
        return Err(invalid());
    }
    let d = Dex {
        exe: &exe,
        base: &base,
        user: &user,
        home: Path::new(&home),
        classpath: Some(&cp),
    };
    let mut args = vec![
        name.into(),
        text(folder)?.into(),
        text(&folder.join("app_details.json"))?.into(),
    ];
    if restore_mode {
        args.push(env("_MAPS_TIMELINE_CHOICE_FILE"));
    }
    args.push(u8::from(stream).to_string());
    let stage = Scope::child(j.root, "app-timeline")?;
    let task = Session {
        tmp: j.tmp,
        root: &stage.0,
        work: j.work,
        debug: j.debug,
        protocol: j.protocol.clone(),
        dir: j.dir.clone(),
        accounting: Default::default(),
        sizes: Default::default(),
        resume: Default::default(),
        roots: Default::default(),
        restore_docs: Default::default(),
        dav_delete: Default::default(),
    };
    if restore_mode {
        args.push(env("_RESTORE_SUBDIR"));
        restore(&task, &d, &args)
    } else {
        backup(&task, journal.ok_or_else(invalid)?, &d, &args)
    }
}

pub(super) fn picker(j: &Session, mode: &str, list: &str, report: &Path, root: &str) -> Result {
    let exe = std::env::var("DEX_APP_PROCESS_BIN").map_err(io::Error::other)?;
    let base = std::env::var("DEX_APP_PROCESS_BASE").map_err(io::Error::other)?;
    let home = std::env::var("SPEEDBACKUP_FILES").map_err(io::Error::other)?;
    let user = startup::user()?;
    if user.parse::<u32>().is_err() {
        return Err(invalid());
    }
    let d = Dex {
        exe: &exe,
        base: &base,
        user: &user,
        home: Path::new(&home),
        classpath: None,
    };
    selection(j, &d, mode, list, report, root)
}
fn selection(j: &Session, d: &Dex, mode: &str, list: &str, dir: &Path, root: &str) -> Result {
    list_session::report_dir(j, dir)?;
    let cache = dir.join("timeline-metadata.json");
    let cached = dir.join("timeline-metadata-name");
    let saving = !root.is_empty();
    if saving {
        for file in [&cache, &cached] {
            match fs::remove_file(file) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
                _ => (),
            }
        }
    }
    let Some((entry, path)) = crate::speedscan::applist_web::timeline_entry(Path::new(list), mode)?
    else {
        return Ok(());
    };
    let name = entry.as_str();
    let meta = text(&path)?;
    if !item(name) {
        return Err(invalid());
    }
    if saving {
        let folder = Path::new(root).join(name);
        if !folder.symlink_metadata()?.is_dir() {
            return Err(invalid());
        }
        sync_file(&cache, &read(&folder.join("app_details.json"))?)?;
        return sync_file(&cached, &format!("{name}\n"));
    }
    let metadata = if mode == "remote" {
        if read(&cached)? != format!("{name}\n") {
            return Err(invalid());
        }
        cache.as_path()
    } else {
        Path::new(meta)
    };
    let (file, mut sources) = fields(metadata, name)?;
    if matches!(file.as_str(), "" | "none" | "null") {
        return Ok(());
    }
    if !archive_name(&file) {
        return Err(invalid());
    }
    if matches!(sources.as_str(), "" | "none" | "null") {
        let archive = if mode == "remote" {
            let archive = dir.join("timeline.sbtimeline");
            transfer::single(
                j,
                &format!("{}/{name}/{file}", backup_directory()?),
                &archive,
            )?;
            archive
        } else {
            metadata.with_file_name(&file)
        };
        sources = d.query("sources", &[text(&archive)?])?
    }
    for name in [
        "timeline-context",
        "timeline-sources",
        "timeline-targets",
        "timeline.json",
        "timeline-choice",
    ] {
        match fs::remove_file(dir.join(name)) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => (),
        }
    }
    let input = dir.join("timeline-sources");
    sync_file(
        &dir.join("timeline-context"),
        &format!("{}\t{file}\n", d.user),
    )?;
    sync_file(&input, &format!("{}\n", sources.trim_end_matches('\n')))?;
    let options = d.query(
        "options",
        &[text(&input)?, text(&dir.join("timeline-targets"))?],
    )?;
    sync_file(&dir.join("timeline.json"), &options)
}
pub(super) fn run(j: &mut Session, args: &[String]) -> Result {
    let [exe, base, user, home, op, rest @ ..] = args else {
        return Err(invalid());
    };
    if user.parse::<u32>().is_err() {
        return Err(invalid());
    }
    let d = Dex {
        exe,
        base,
        user,
        home: Path::new(home),
        classpath: None,
    };
    match (op.as_str(), rest) {
        ("restore", args) => restore(j, &d, args),
        ("backup", [name, _, _, stream]) => {
            if super::backup::entry(
                j,
                "com.google.android.apps.maps",
                name,
                "timeline",
                stream == "1",
                |journal| backup(j, journal, &d, rest),
            )? {
                Ok(())
            } else {
                Err(invalid())
            }
        }
        ("flush" | "discard", [path]) => flush(j, &d, path, op == "discard", false),
        ("cleanup", [base]) => cleanup(j, base),
        ("selection", [mode, list, report, root]) => {
            selection(j, &d, mode, list, Path::new(report), root)
        }
        _ => Err(invalid()),
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn no_ambiguous_destination() -> Result {
        let a = "a".repeat(64);
        let b = "b".repeat(64);
        let sources = format!("{a}\tA\n{b}\tB\n");
        let p = plan("match", "", "", &sources, &a, "")?;
        assert_eq!((p.rows.len(), p.unmatched), (1, 1));
        assert!(plan("match", "", "", &sources, &format!("{a}\n{a}"), "").is_err());
        assert!(plan("match", "", "", &format!("{a}\n{a}"), &sources, "").is_err());
        assert!(plan("merge", &a, &format!("{a},{b}"), &sources, &a, &a).is_ok());
        assert!(plan("cross", &a, &b, &a, &a, &a).is_err());
        assert_eq!(
            plan("account", &a, "", &sources, &sources, &a)?.unselected,
            1
        );
        Ok(())
    }
    #[test]
    fn exact_receipt() {
        let r = "SBRESULT\t1\ttimeline-backup-bytes\t32\t21\n";
        assert_eq!(bytes(r, 21), Some("32"));
        assert_eq!(bytes(r, 22), None);
        assert_eq!(bytes(&format!("{r}\n"), 21), None);
        assert!(!archive_name("timeline_../../bad.sbtimeline"));
    }
}
