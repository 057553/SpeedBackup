//! Backup plan, execution and coverage reports. All totals stay in the native
//! controller. Only the plan, run ledger and diagnostic evidence are persisted.
use super::super::super::{
    backup_run, prescan_totals, shell_helpers::format_human_bytes, PrescanTotals,
};
use super::*;
use speedbackup_native_rs::{parse_app_line, safe_name_for_backup, tsv_sanitize};
use std::collections::HashMap;
fn human(v: u128) -> String {
    format_human_bytes(v as f64)
}
fn selected(apps: Vec<String>, black: Vec<String>, full: bool) -> Vec<String> {
    let excluded: BTreeSet<_> = black
        .into_iter()
        .filter(|s| !s.starts_with('#') && s.as_bytes().first() != Some(&0xef))
        .collect();
    apps.iter()
        .filter_map(|line| {
            let (name, pkg, nodata) = parse_app_line(line)?;
            let hit = excluded.contains(&pkg);
            let name = if hit && full {
                name
            } else {
                safe_name_for_backup(&name, &pkg)
            };
            let (name, pkg) = (tsv_sanitize(&name), tsv_sanitize(&pkg));
            Some(if hit && full {
                format!("EXCLUDED\t{name}\t{pkg}")
            } else {
                format!("APP\t{name}\t{pkg}\t{}", u8::from(nodata || hit))
            })
        })
        .collect()
}
fn apk_sizes(path: &Path) -> Result<Vec<String>> {
    let mut rows = Vec::new();
    if present(path) {
        for line in read(path)?.lines() {
            let mut parts = line.split('\t');
            if let (Some(pkg), Some(apk)) = (parts.next(), parts.next()) {
                if !pkg.is_empty() && apk.ends_with(".apk") {
                    if let Ok(meta) = fs::symlink_metadata(apk) {
                        if meta.is_file() {
                            rows.push(format!("{pkg}\t{}", meta.len()))
                        }
                    }
                }
            }
        }
    }
    Ok(rows)
}
fn fields(body: &str) -> HashMap<&str, &str> {
    body.lines().filter_map(|s| s.split_once('\t')).collect()
}
fn value(map: &HashMap<&str, &str>, name: &str) -> Result<u64> {
    map.get(name)
        .filter(|s| s.bytes().all(|b| b.is_ascii_digit()))
        .ok_or_else(invalid)?
        .parse()
        .map_err(|_| invalid())
}
fn exact(j: &Session, single: bool, stream: &str, debug: bool, full: bool) -> Result<u64> {
    let plan = j.tmp.join(".backup_run.plan");
    if let Err(e) = fs::remove_file(&plan) {
        if e.kind() != io::ErrorKind::NotFound {
            return Err(e);
        }
    }
    if single {
        return Err(invalid());
    }
    let mode = if stream == "1" && !j.protocol.is_empty() {
        "remote"
    } else if stream != "1" && matches!(j.protocol.as_str(), "" | "none" | "local") {
        "local"
    } else {
        return Err(invalid());
    };
    let details = j.root.join("backup_prescan_exact_details.tsv");
    let stats = j.root.join("backup_prescan_exact_stats.tsv");
    let native = j.root.join("backup_prescan_exact_native.log");
    let policy = if full {
        "|apk|user|user_de|data|obb|media|"
    } else {
        "|apk|"
    };
    let rows = crate::speedscan::prescan_rows::generate_with_policy(
        mode,
        j.tmp,
        full,
        Some((policy, "|apk|")),
    )?;
    let mut out = fs::File::create(&native)?;
    let code = crate::speedscan::cmd_backup_prescan_exact_input(
        "in-memory",
        "in-memory",
        text(&j.tmp.join(".pkg_apk_paths"))?,
        text(&details)?,
        text(&stats)?,
        Some(rows),
        &mut out,
    );
    if code != 0 {
        return Err(error("invalid prescan exact plan"));
    }
    drop(out);
    let raw = read(&stats)?;
    let map = fields(&raw);
    let bytes = value(&map, "bytes")?;
    let count = value(&map, "archives")?;
    let keys = map
        .get("cacheKeys")
        .copied()
        .filter(|s| !s.is_empty())
        .unwrap_or("|");
    if !clean(keys) {
        return Err(invalid());
    }
    publish_file::publish(&details, &plan, Some(0o600), false, None)?;
    if debug {
        for file in [&details, &stats, &native] {
            if let Some(name) = file.file_name().and_then(|s| s.to_str()) {
                j.diagnostic(file, name)
            }
        }
    }
    if bytes != 0 {
        crate::native_ui::archive_event(&format!("WEBUI_EVENT OVERLAY_TOTAL\t{bytes}\n"));
        if !crate::native_ui::env("SPEEDBACKUP_WEB_PROGRESS_FIFO").is_empty()
            && crate::speedscan::shell_helpers::display_cache_valid(&plan).unwrap_or(false)
        {
            if let Some(id) = fs::read_to_string("/proc/uptime")
                .ok()
                .and_then(|v| v.split_whitespace().next().map(str::to_owned))
            {
                crate::native_ui::archive_event(&format!(
                    "WEBUI_EVENT ARCHIVE_PLAN\t{id}\t{bytes}\t{count}\n"
                ));
                j.accounting.plan(id)?;
            }
        }
    }
    log(&format!("BACKUP_PRESCAN_EXACT_INPUT_READY bytes={bytes} archives={count} rustCoreMs={} source=speedscan-batch+dir-size-map-fused no-content-read perEntryForks=0",map.get("elapsedMs").copied().unwrap_or("0")))?;
    Ok(bytes)
}
#[derive(Default, Debug, PartialEq)]
pub(super) struct Estimate {
    expected: u64,
    exact: Option<u64>,
}
impl Estimate {
    pub(super) fn finish(&self, j: &Session) -> Result {
        let debug = !crate::native_ui::env("SPEED_DEBUG_RUN_DIR").is_empty();
        let root = if debug
            && j.debug.is_absolute()
            && j.debug.symlink_metadata().is_ok_and(|m| m.is_dir())
            && crate::native_ui::env("SPEED_DEBUG_ENABLE") != "0"
        {
            j.debug
        } else {
            j.tmp
        };
        let args = [
            text(&root.join("backup_run"))?.to_owned(),
            self.expected.to_string(),
            self.exact.map_or_else(|| "-".into(), |n| n.to_string()),
            u8::from(debug).to_string(),
        ];
        let result = final_report(j, &args);
        if result.is_err() {
            ui("2", "本輪統計資料無法完整驗證，未計算整體壓縮率")?;
        }
        result
    }
}
pub(super) fn preview(
    j: &Session,
    args: &[String],
    selection: &str,
    excluded: &str,
    full: bool,
) -> Result<Estimate> {
    let [stream, black, single, debug] = args else {
        return Err(invalid());
    };
    let begin = std::time::Instant::now();
    ui("3", "正在合併預掃結果並計算本輪實際處理量...")?;
    let apps = selected(
        selection.lines().map(str::to_owned).collect(),
        excluded.lines().map(str::to_owned).collect(),
        matches!(black.as_str(), "true" | "1"),
    );
    let apk = apk_sizes(&j.tmp.join(".pkg_apk_paths"))?;
    let skip = |name: &str| {
        let file = j.tmp.join(name);
        if present(&file) {
            file.to_string_lossy().into_owned()
        } else {
            "-".to_owned()
        }
    };
    let totals = prescan_totals(
        apps,
        Some(apk),
        text(&j.tmp.join(".dir_sizes"))?,
        &skip(".remote_fast_skip_ok"),
        &skip(".local_fast_skip_ok"),
        stream,
        &j.protocol,
    )?;
    let plan = exact(j, single == "1", stream, debug == "1", full).ok();
    let PrescanTotals {
        app_count,
        apk,
        appdata,
        ext,
        media_total,
        cache_total,
        total,
        remote_skip,
        local_skip,
        expected,
        partial_media,
        ..
    } = totals;
    let covered = plan.filter(|_| media_total == 0 && partial_media == 0);
    let actual = covered.unwrap_or(expected);
    let desc = if covered.is_some() {
        "實際處理"
    } else {
        "預計實際處理"
    };
    let note = if partial_media == 1 {
        "（媒體/自訂路徑未進入本輪預掃，已略過以避免摘要阻塞）"
    } else {
        ""
    };
    let [a, d, e, m, c, t, r, v, l] = [
        apk,
        appdata,
        ext,
        media_total,
        cache_total,
        total,
        remote_skip,
        actual,
        local_skip,
    ]
    .map(|n| human(n.into()));
    ui("3",&format!("本輪備份預掃完成\\n App：{app_count} 個\\n APK：{a}\\n App 資料：{d}\\n 外部資料 / OBB：{e}\\n 媒體 / 自訂資料夾：{m}{note}\\n 排除快取：{c}\\n 壓縮前總量：{t}\\n 遠端可跳過：{r}\\n {desc}：{v}"))?;
    if local_skip != 0 {
        ui("2", &format!("本地無變化可跳過：{l}"))?
    }
    log(&format!(
        "BACKUP_PRESCAN_SUMMARY_FULL_TIMING elapsedMs={} globalCoverage={} expected={actual}",
        begin.elapsed().as_millis(),
        covered.is_some()
    ))?;
    Ok(Estimate {
        expected: actual,
        exact: covered,
    })
}

fn final_report(j: &Session, args: &[String]) -> Result {
    let [prefix, expected, exact, debug] = args else {
        return Err(invalid());
    };
    let plan = j.tmp.join(".backup_run.plan");
    let events = j.tmp.join(".backup_run.events");
    if !present(&plan) && !present(&events) {
        return log("BACKUP_PAYLOAD_STATS_SUMMARY_SKIP reason=no-successful-payload");
    }
    if debug == "1" {
        j.diagnostic(&events, "backup_run.events");
        j.diagnostic(&plan, "backup_run.plan")
    }
    let report = backup_run::report(
        text(&plan)?,
        text(&events)?,
        text(&j.tmp.join(".backup_payload_smb_post_size_map.tsv"))?,
        prefix,
        expected,
        exact,
    )?;
    let t = report.totals;
    let (rows, failed, incomplete) = (t.success, t.failed, t.incomplete);
    if failed != 0 || incomplete != 0 {
        operation_problem("backup_summary_incomplete")?;
    }
    log(&format!(
        "BACKUP_PAYLOAD_STATS_PLAN_RECONCILE {}",
        report.scoped
    ))?;
    if exact != "-" {
        log(&format!("BACKUP_PAYLOAD_STATS_GLOBAL_PLAN_RECONCILE scope=all-payload planned={exact} actual={} match={} archivesPlanned={} source=zstd-exact",t.actual,report.matched,t.entries-t.skipped))?
    }
    if t.mismatch > 0 {
        for line in &report.differences {
            if clean(line) {
                log(line)?
            }
        }
        ui(
            "2",
            &format!("預掃與實際封裝大小有 {} 項差異，詳見本輪日誌", t.mismatch),
        )?
    }
    ui("2",&format!("本輪項目：應用={} 項目={} 成功={rows} 跳過={} 失敗={failed} 未完成={incomplete} 差異={}",report.apps,t.entries,t.skipped,t.mismatch))?;
    let partial = failed != 0 || incomplete != 0 || t.pending_bytes > 0;
    let state = if partial { "partial" } else { "ok" };
    log(&format!("BACKUP_PAYLOAD_STATS_SUMMARY state={state} rows={rows} known={} pending={} originPending={} storedPending={} originalKnown={} storedKnown={} zstdRows={} tarRows={} expected={expected} originBasis=tar-stream-exact",rows-t.pending_bytes,t.pending_bytes,t.input_unknown,t.output_unknown,t.actual,t.output,t.zstd,t.tar))?;
    if rows == 0 && !partial {
        return ui("2", "本輪沒有實際重新封裝項目，未計算壓縮率");
    }
    let origin = human(t.actual);
    if partial {
        let known = if t.input_unknown > 0 { "已知" } else { "" };
        ui("2",&format!("本輪實際處理統計\\n 成功 archive：{rows} 個\\n {known}實際封裝 / 壓縮輸入：{origin}\\n 統計未完整：{} 個 archive（原始大小未知 {}、final bytes 未知 {}）\\n 未計算整體壓縮率",t.pending_bytes,t.input_unknown,t.output_unknown))?;
        return if failed != 0 || incomplete != 0 {
            Err(error("incomplete backup entries"))
        } else {
            Ok(())
        };
    }
    let label = if t.output > t.actual {
        "增加空間"
    } else {
        "節省空間"
    };
    ui("3",&format!("本輪實際處理統計\\n 成功 archive：{rows} 個\\n 實際封裝 / 壓縮輸入：{origin}\\n 壓縮後實際保存 / 傳輸：{}\\n {label}：{}\\n 整體壓縮率：{}%\\n 壓縮比：{}:1",human(t.output),human(t.actual.abs_diff(t.output)),report.rate,report.ratio))?;
    if report.expected != 0 {
        let (title, when, matching) = if exact == "-" {
            ("預掃預計處理", "實際", "與實際一致")
        } else {
            ("預掃實際處理", "封裝時", "與實際封裝一致")
        };
        let change = if report.expected == t.actual {
            matching.to_owned()
        } else {
            let sign = if t.actual > report.expected {
                "多"
            } else {
                "少"
            };
            format!("{when}{sign} {}", human(report.expected.abs_diff(t.actual)))
        };
        ui(
            "2",
            &format!("{title}：{}（{change}）", human(report.expected)),
        )?;
    }
    Ok(())
}
pub(super) fn run(j: &Session, args: &[String]) -> Result {
    let Some((mode, args)) = args.split_first() else {
        return Err(invalid());
    };
    match mode.as_str() {
        "check" => {
            let [root, zstd, tar] = args else {
                return Err(invalid());
            };
            check(root, zstd, tar)
        }
        "space" => space(j, args, &session_rows(SessionInput::Selection)?.join("\n")),
        "manifest" => manifest(j, args),
        "preview" => preview(
            j,
            args,
            &descriptor_lines(SessionInput::Selection)?,
            &descriptor_lines(SessionInput::Extra)?,
            crate::native_ui::env("Backup_Mode") == "true",
        )
        .map(drop),
        "finish" => final_report(j, args),
        _ => Err(invalid()),
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn blacklist_exclusion_and_nodata() {
        let apps = vec!["A org.test.a".to_owned(), "#B org.test.b".to_owned()];
        let black = vec!["org.test.a".to_owned()];
        assert_eq!(
            selected(apps.clone(), black.clone(), true),
            ["EXCLUDED\tA\torg.test.a"]
        );
        assert_eq!(selected(apps, black, false), ["APP\tA\torg.test.a\t1"]);
    }
    #[test]
    fn reject_partial_plan() {
        let data = fields("bytes\t9\narchives\t1x\n");
        assert_eq!(value(&data, "bytes").ok(), Some(9));
        assert!(value(&data, "archives").is_err());
    }
}

use super::super::super::{
    restore_summary::{capacity_rows, Space},
    workflow,
};
pub(super) fn manifest(j: &Session, args: &[String]) -> Result {
    let [root, base, stream, compression, strict] = args else {
        return Err(invalid());
    };
    let path = j.tmp.join(".backup_manifest");
    if !present(&path) {
        return Ok(());
    }
    let original = read(&path)?;
    let mut seen = BTreeSet::new();
    let expected: Vec<_> = original
        .lines()
        .filter(|s| !s.is_empty() && seen.insert(*s))
        .collect();
    if expected.iter().any(|s| !workflow::safe(s) || !clean(s)) {
        return Err(invalid());
    }
    let remote = stream == "1";
    let mode = if remote { "remote" } else { "local" };
    let ext = if matches!(compression.as_str(), "Zstd" | "ZSTD" | "zstd") {
        ".tar.zst"
    } else {
        ".tar"
    };
    let mut hard = false;
    let mut probe = false;
    ui("3", "—————— 最終檔案計數核驗 ——————")?;
    let mut files = std::collections::HashSet::new();
    let mut receipts = std::collections::HashSet::new();
    let listing = j.root.join("files");
    if remote {
        if j.protocol == "webdav" {
            match transfer::verify_sizes(j, base) {
                Ok(true) => (),
                Ok(false) => {
                    log("VERIFY_MANIFEST_REMOTE_SIZE_UNAVAILABLE action=presence-fallback")?
                }
                _ => {
                    hard = true;
                    log("VERIFY_MANIFEST_REMOTE_SIZE_HARD_FAIL action=continue-presence-check")?
                }
            }
        }
        if transfer::interrupted(j.tmp, "verify_manifest_enter", "verify_manifest", true)?
            || j.failed_transfer()?
        {
            return fail("遠端串流已中斷，跳過最終遠端檔案計數核驗");
        }
        let cache = j.tmp.join(".remote_files");
        if !matches!(
            strict.as_str(),
            "1" | "true" | "TRUE" | "yes" | "YES" | "on" | "ON"
        ) && cache.is_file()
        {
            ui("3", "核驗遠端檔案 (快速: 本輪上傳成功記錄)...")?;
            files = workflow::lines(text(&cache)?)?
        } else {
            ui("3", "核驗遠端檔案 (單次列表)...")?;
            probe = true;
            if j.list(base, &listing).is_ok() {
                files = workflow::lines(text(&listing)?)?
            }
        }
    } else {
        let notes = j.tmp.join(".nonstream_uploaded_files");
        if !j.protocol.is_empty() && present(&notes) {
            receipts = workflow::lines(text(&notes)?)?;
            if j.list(base, &listing).is_ok() {
                files = workflow::lines(text(&listing)?)?
            }
        }
    }
    let mut missing = Vec::new();
    for item in &expected {
        if [".tar.zst", ".tar"].iter().any(|suffix| {
            workflow::present(
                mode,
                &format!("{item}{suffix}"),
                &files,
                &receipts,
                Path::new(root),
            )
        }) {
            continue;
        }
        let rel = format!("{item}{ext}");
        if probe {
            let other = if ext == ".tar" { ".tar.zst" } else { ".tar" };
            if j.live_file(&format!("{base}/{rel}"), None).unwrap_or(false)
                || j.live_file(&format!("{base}/{item}{other}"), None)
                    .unwrap_or(false)
            {
                continue;
            }
        }
        missing.push(rel)
    }
    let total = expected.len();
    if missing.is_empty() {
        ui("1", &format!("✅ 應有 {total} 個檔案, 實際存在 {total} 個"))?
    } else {
        ui(
            "0",
            &format!(
                "⚠️ 應有 {total} 個檔案, 實際存在 {} 個, 缺失 {} 個:",
                total - missing.len(),
                missing.len()
            ),
        )?;
        for file in &missing {
            ui_raw("0", file)?
        }
    }
    if read(&path)? != original {
        return Err(error("manifest changed during verification"));
    }
    if hard || !missing.is_empty() {
        return Err(error("payload integrity failed"));
    }
    fs::remove_file(path)
}
fn scope_matches(rel: &str, scope: &str) -> bool {
    let Some((dir, name)) = rel.split_once('/') else {
        return false;
    };
    if !clean(dir) || matches!(dir, "" | "." | "..") {
        return false;
    }
    match name {
        "apk.tar.zst" => scope == "@apk",
        "data.tar.zst" | "media.tar.zst" | "obb.tar.zst" => {
            scope.contains('.')
                && !scope.ends_with('.')
                && !scope.contains("..")
                && scope
                    .as_bytes()
                    .first()
                    .is_some_and(u8::is_ascii_alphabetic)
                && scope
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_'))
        }
        _ => false,
    }
}
#[test]
fn capacity_probe_rejects_out_of_scope() {
    assert!(scope_matches("App A/apk.tar.zst", "@apk"));
    assert!(scope_matches("App A/data.tar.zst", "com.example"));
    assert!(scope_matches("App A/obb.tar.zst", "com.example"));
    assert!(!scope_matches("App A/obb.tar.zst", "@apk"));
    for path in [
        "../apk.tar.zst",
        "x/y/apk.tar.zst",
        "App/data.tar.zst",
        "App/user.tar.zst",
    ] {
        assert!(!scope_matches(path, "@apk"));
    }
}
fn measure(
    j: &Session,
    rel: &str,
    remote: bool,
    root: &str,
    base: &str,
    single: bool,
    scope: &str,
) -> Result<u64> {
    use crate::speedscan::{archive_pipeline, tar_source};
    use std::os::fd::OwnedFd;
    if !scope_matches(rel, scope) {
        return Err(invalid());
    }
    let unpack = |source: fs::File| -> Result<u64> {
        let mut cmd = speedbackup_native_rs::archive_command("zstd")?;
        cmd.arg("-dc").stdin(source);
        let mut bytes = None;
        let rc = archive_pipeline::decode(
            cmd,
            |data| {
                bytes = tar_source::measure(data, scope).ok();
                if bytes.is_some() {
                    0
                } else {
                    65
                }
            },
            archive_pipeline::timeout(),
        )?;
        bytes.filter(|_| rc == 0).ok_or_else(invalid)
    };
    if !remote {
        let src = Path::new(root).join(if single {
            rel.split_once('/').ok_or_else(invalid)?.1
        } else {
            rel
        });
        if !src
            .parent()
            .ok_or_else(invalid)?
            .symlink_metadata()?
            .is_dir()
        {
            return Err(invalid());
        }
        return unpack(crate::speedscan::workflow::read_regular(&src)?);
    }
    let name = format!("{base}/{rel}");
    if j.failed_transfer()? || transfer::interrupted(j.tmp, "stream_download_enter", &name, false)?
    {
        return Err(invalid());
    }
    std::thread::scope(|threads| {
        let (reader, writer) = io::pipe()?;
        let worker = std::thread::Builder::new().spawn_scoped(threads, move || {
            unpack(fs::File::from(OwnedFd::from(reader)))
        })?;
        let status = j.read_remote(&name, fs::File::from(OwnedFd::from(writer)))?;
        let measured = worker.join().map_err(|_| invalid())?;
        if status.0 != 0 {
            return Err(invalid());
        }
        measured
    })
}
pub(super) fn space(j: &Session, args: &[String], selection: &str) -> Result {
    estimate(j, args, selection, &mut Vec::new())
}
pub(super) fn estimate(
    j: &Session,
    args: &[String],
    selection: &str,
    plan: &mut Vec<u128>,
) -> Result {
    let [mode, root, base, single, recovery, user, media, selected, ready, count] = args else {
        return Err(invalid());
    };
    let remote = mode == "remote";
    let mut files = "-".to_owned();
    let mut map = "-".to_owned();
    let mut installed = "-".to_owned();
    let mut skip = "0";
    if remote {
        if j.tmp.join(".remote_filelist_ok").is_file()
            && j.inventory_context("context", base).is_ok()
        {
            files = text(&j.tmp.join(".remote_files"))?.into()
        }
        if let Ok(sizes) = j.sizes_for(base) {
            map = text(&sizes)?.into();
        }
        if recovery == "true" && j.tmp.join(".installed_pkgs").is_file() {
            installed = text(&j.tmp.join(".installed_pkgs"))?.into();
            skip = "1"
        }
    }
    let mut listfile = "-".to_owned();
    if media == "true" && single == "0" {
        if remote {
            if ready != "1" || !present(Path::new(selected)) {
                return fail("無法確認已選媒體清單，請刷新後重試");
            }
            listfile = selected.clone()
        } else if !selected.is_empty() {
            listfile = selected.clone()
        } else if Path::new(root).join("mediaList.json").is_file() {
            let dest = j.root.join("media");
            let lines = crate::speedscan::applist_web::backup_media_lines(
                &Path::new(root).join("mediaList.json"),
            )?;
            list_session::commit(&dest, None, &lines)?;
            listfile = text(&dest)?.into()
        } else if Path::new(root).join("mediaList.txt").is_file() {
            listfile = text(&Path::new(root).join("mediaList.txt"))?.into()
        }
        if listfile != "-" && (user.is_empty() || !user.bytes().all(|b| b.is_ascii_digit())) {
            return fail("無法確認媒體恢復的目標使用者，已停止");
        }
    }
    let input = [
        root.as_str(),
        "-",
        mode,
        &files,
        &map,
        base,
        single,
        &installed,
        skip,
        "/data",
        &listfile,
        user,
        "-",
    ]
    .map(str::to_owned);
    let mut measured = std::collections::BTreeMap::new();
    for pass in 0..2 {
        match capacity_rows(&input, selection, Some(&measured))? {
            Space::Missing(keys) if pass == 0 => {
                for key in keys {
                    let (rel, scope) = key.split_once('\t').unwrap_or((&key, "@apk"));
                    ui_raw(
                        "3",
                        &format!("{text0}{rel}", text0 = tr("清冊缺少展開大小，正在核對：")),
                    )?;
                    let Ok(bytes) =
                        measure(j, rel, remote, root, base, single == "1", scope).map(u128::from)
                    else {
                        return fail_raw(&format!("{text0}{rel}", text0 = tr("無法驗證封存：")));
                    };
                    if bytes == 0 || measured.insert(rel.to_owned(), bytes).is_some() {
                        return fail_raw(&format!("{text0}{rel}", text0 = tr("無法驗證封存：")));
                    }
                }
            }
            Space::Missing(_) => return Err(invalid()),
            Space::Blocked(need, free) => {
                let deficit = need.saturating_sub(free);
                let _=crate::speedscan::session_log(&format!("RESTORE_SPACE_BLOCKED requiredBytes={need} availableBytes={free} shortfallBytes={deficit}"));
                let msg=format!("恢復空間不足，已停止。所選資料預估需要 {}，目標分割區可用 {}，還差 {}。請減少勾選項目或釋放空間後再試。",human(need),human(free),human(deficit));
                ui("0", &msg)?;
                return Err(std::io::Error::new(
                    std::io::ErrorKind::StorageFull,
                    tr(&msg).to_string(),
                ));
            }
            Space::Ready {
                apps,
                archives,
                bytes,
                unknown,
                remaining,
            } => {
                if remaining.len()
                    != count
                        .parse::<usize>()
                        .map_err(|_| error("invalid selection count"))?
                {
                    return fail("恢復清單已改變，已停止");
                }
                *plan = remaining;
                let (label, basis) = if remote {
                    ("預計下載量", "遠端備份檔大小")
                } else {
                    ("預計恢復量", "解封裝資料流，包含封裝標頭")
                };
                let value = if unknown == 0 {
                    human(bytes)
                } else {
                    format!("已知 {}，另有 {unknown} 項大小未知", human(bytes))
                };
                ui(
                    "3",
                    &format!("恢復預掃：{apps} 個應用，{archives} 個備份檔"),
                )?;
                ui("2", &format!("{label}：{value}（{basis}）"))?;
                return ui("2","範圍：所選應用 APK／資料；不含獨立媒體、通訊與 Wi-Fi。實際量依版本與恢復結果調整。");
            }
        }
    }
    Err(invalid())
}

use super::super::super::{check_archives, storage_capacity};
fn check(root: &str, zstd: &str, tar: &str) -> Result {
    let started = std::time::Instant::now();
    ui("3", "正在平行校驗壓縮檔完整性（4 執行緒）...")?;
    let mut previous = String::new();
    let mut failures = Vec::new();
    let outcome = check_archives(
        root,
        zstd,
        tar,
        Some("4"),
        |done, total| {
            crate::native_ui::archive_event(&format!(
                "WEBUI_EVENT OVERLAY_ITEM\tarchive_check\t{done}/{total}\t-\t{}\n",
                tr("壓縮檔完整性檢查")
            ));
            if done == 0 || done == total {
                let _ = log(&format!(
                    "CHECK_ARCHIVE_PROGRESS completed={done} total={total}"
                ));
            }
        },
        |status, folder, path| {
            let clean_path = path.replace('\x1c', "_");
            if status == "SCAN_ERROR" {
                return ui_raw("0", &format!("{}{clean_path}", tr("無法完整掃描：")));
            }
            if previous != folder {
                previous = folder.to_owned();
                ui_raw(
                    "",
                    &format!("{}{}", tr("校驗:"), folder.replace('\x1c', "_")),
                )?;
            }
            if status != "OK" {
                ui_raw(
                    "0",
                    &format!(
                        "{}{}",
                        tr("校驗失敗: "),
                        clean_path.rsplit('/').next().unwrap_or("")
                    ),
                )?;
                failures.push(clean_path);
            }
            Ok(())
        },
    );
    show_elapsed("校驗", started)?;
    let Ok((folders, checked, failed)) = outcome else {
        return fail("封存掃描未回傳完整結果");
    };
    log(&format!("CHECK_ARCHIVE_BATCH_DONE backend=speedscan-check-archive-batch folders={folders} checked={checked} failed={failed}"))?;
    if failed > 0 {
        ui(
            "0",
            &format!("校驗未通過或掃描失敗，已檢查 {checked} 個檔案"),
        )?;
        for path in failures {
            ui_raw("0", &format!("{}{path}", tr("失敗檔案：")))?
        }
        return Err(error("archive check failed"));
    }
    if checked == 0 {
        return fail("沒有可校驗的壓縮檔，未執行完整性校驗");
    }
    ui("", &format!("恭喜~~全數校驗通過（{checked} 個檔案）"))
}
pub(super) fn partition(
    path: &str,
    label: &str,
    size: &str,
    display: &str,
    stream: bool,
) -> Result<Option<String>> {
    let bytes = if size.is_empty() {
        0
    } else {
        size.parse::<u128>().map_err(io::Error::other)?
    };
    let (shown, note) = match display {
        "-" => (bytes, ""),
        "" => (bytes, "(目錄總量，大小未知)"),
        _ => (
            display.parse::<u128>().map_err(io::Error::other)?,
            "(預估封裝)",
        ),
    };
    let binary = speedbackup_native_rs::display_size::binary;
    let mut line = format!(
        " {label}{}{}{}",
        tr("大小:"),
        binary(shown as f64),
        tr(note)
    );
    let mut reason = "";
    let mut usage = None;
    if !stream {
        let Ok((_, _, avail, pct)) = storage_capacity(path) else {
            return Err(error("storage query failed"));
        };
        let free = binary(avail as f64);
        line.push_str(&format!(" {}{free}", tr("剩餘大小:")));
        if bytes > u128::from(avail) {
            reason = "insufficient_space"
        }
        usage = Some(format!("{free} {pct}%"));
    }
    let _ = crate::native_ui::plain(&line);
    if !reason.is_empty() {
        ui_raw("0", &format!("{label}{}", tr("備份大小將超出rom可用大小")))?;
        return Err(error("insufficient_space"));
    }
    Ok(usage)
}
