//! Backup reports, remote management snapshots and cleanup policy.
//! Network and interactive operations use the existing transport and UI adapters.
use super::{applist_web, publish_file, sha256_file_hex, sha256_reader_hex};
use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{self, BufWriter, Read, Write};
use std::path::Path;

#[path = "remote_ops_session.rs"]
mod session;
pub(crate) use session::quiesce;
pub(crate) use session::system_session::telephony;
pub(super) use session::Scope;
pub(crate) use session::{read_result, InventoryScan};

pub(super) fn handles(cmd: &str) -> bool {
    matches!(
        cmd,
        "remote-cleanup-summary"
            | "remote-stats-list"
            | "remote-stats-bundle"
            | "remote-stats-report"
    )
}

pub(super) fn run(args: &[String]) -> i32 {
    let Some((cmd, rest)) = args.split_first() else {
        return 2;
    };
    match cmd.as_str() {
        "session" => session::run(rest),
        "scan" => stats_output(|out| session::scan(rest, out)),
        "remote-cleanup-summary" if rest.len() == 11 => {
            stats_output(|out| cleanup_summary(rest, out))
        }
        "remote-stats-list" if rest.len() == 3 => stats_output(|out| {
            let (files, bundle, _) = stats_list(Path::new(&rest[0]), &rest[1], &rest[2])?;
            writeln!(out, "{files}\t{bundle}")
        }),
        "remote-stats-bundle" if rest.len() == 2 => stats_output(|out| {
            let stats = remote_stats_bundle(Path::new(&rest[0]), Path::new(&rest[1]))?;
            writeln!(out, "{}", summary(&stats))
        }),
        "remote-stats-report" if rest.len() == 4 => stats_output(|out| {
            let mut stats = remote_stats_bundle(Path::new(&rest[0]), Path::new(&rest[1]))?;
            stats.files = rest[2].parse().map_err(io::Error::other)?;
            stats.bytes = rest[3].parse().map_err(io::Error::other)?;
            if stats.apps + stats.media > 0 {
                render(&stats, &rest[0], out)?;
            }
            Ok(())
        }),
        _ => stats_output(|out| dispatch(cmd, rest, out)),
    }
}

use super::backup_helpers::{read_details, stats_output, BackupStats, ReportSink};
use serde_json::Value;

fn stats_list<'a>(
    file: &Path,
    current: &'a str,
    legacy: &'a str,
) -> io::Result<(u64, &'a str, usize)> {
    let mut custom = 0;
    use io::{BufRead, BufReader};
    let mut files = 0;
    let mut bundle = "";
    for row in BufReader::new(File::open(file)?).split(b'\n') {
        let row = row?;
        if row.is_empty() {
            continue;
        }
        files += 1;
        if row
            .strip_prefix(b"Media/")
            .and_then(|s| std::str::from_utf8(s).ok())
            .is_some_and(super::applist_web::is_custom_archive_name)
        {
            custom += 1;
        }
        if bundle.is_empty() {
            let first = row
                .split(|b| b.is_ascii_whitespace())
                .find(|s| !s.is_empty());
            if first == Some(current.as_bytes()) {
                bundle = current;
            } else if first == Some(legacy.as_bytes()) {
                bundle = legacy;
            }
        }
    }
    Ok((files, bundle, custom))
}

fn summary(stats: &BackupStats) -> String {
    format!(
        "entries={} app={} media={} valid={} total={} ssaid={}",
        stats.apps + stats.media,
        stats.apps,
        stats.media,
        stats.valid,
        stats.apps,
        stats.ssaid
    )
}

fn appdetails_required_meta_ok(v: &Value) -> bool {
    let Some(map) = v.as_object() else {
        return false;
    };
    map.values().any(|entry| {
        entry.as_object().is_some_and(|o| {
            o.get("PackageName").is_some_and(|x| !x.is_null())
                && o.get("apk_version").is_some_and(|x| !x.is_null())
        })
    })
}

fn appdetails_has_any_ssaid(v: &Value) -> bool {
    let objs: Vec<&serde_json::Map<String, Value>> = match v {
        Value::Object(map) => map.values().filter_map(Value::as_object).collect(),
        Value::Array(arr) => arr.iter().filter_map(Value::as_object).collect(),
        _ => return false,
    };
    if objs.iter().any(|o| {
        o.get("app_state")
            .is_some_and(|s| !s.is_null() && !s.is_object())
    }) {
        return false;
    }
    objs.iter().any(|o| {
        let nested = o
            .get("app_state")
            .and_then(Value::as_object)
            .and_then(|s| s.get("ssaid"))
            .is_some_and(|x| !x.is_null());
        let legacy = o.get("Ssaid").is_some_and(|x| !x.is_null());
        nested || legacy
    })
}

fn render(stats: &BackupStats, root: &str, out: &mut (impl ReportSink + ?Sized)) -> io::Result<()> {
    out.row(
        "log",
        format_args!(
            "REMOTE_STATS_BUNDLE_READY count={} root={} source=rust",
            stats.apps + stats.media,
            root.replace(['\n', '\r'], " ")
        ),
    )?;
    out.row("log",format_args!("REMOTE_STATS_BUNDLE_SUMMARY app={} media={} valid={} total={} ssaid={} files={} size={}",
                         stats.apps, stats.media, stats.valid, stats.apps, stats.ssaid, stats.files, stats.bytes))?;
    stats.report(out, true)
}
fn scan_bundle(root: &Path) -> io::Result<(BackupStats, Vec<String>)> {
    if !root.symlink_metadata()?.is_dir() {
        return Err(io::Error::other("invalid bundle root"));
    }
    let mut stats = BackupStats::default();
    let mut bad = Vec::new();
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        if !entry.file_type()?.is_dir() {
            continue;
        }
        let path = entry.path().join("app_details.json");
        match path.symlink_metadata() {
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
            Ok(m) if !m.is_file() => return Err(io::Error::other("invalid bundle entry")),
            Ok(_) => {}
        }
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| io::Error::other("invalid bundle name"))?;
        if name.contains(['\r', '\n']) {
            return Err(io::Error::other("invalid bundle line"));
        }
        if name == "Media" {
            stats.media += 1;
            continue;
        }
        stats.apps += 1;
        let data = read_details(&path)?;
        if data.is_empty() {
            bad.push(format!("{name}: bundle app_details.json 缺失或為空"));
            continue;
        }
        let Ok(parsed) = serde_json::from_slice::<Value>(&data) else {
            bad.push(format!("{name}: bundle json 格式損壞或無法解析"));
            continue;
        };
        if !appdetails_required_meta_ok(&parsed) {
            bad.push(format!("{name}: 缺 PackageName 或 apk_version"));
            continue;
        }
        stats.valid += 1;
        stats.ssaid += usize::from(appdetails_has_any_ssaid(&parsed));
    }
    bad.sort_unstable();
    Ok((stats, bad))
}
fn remote_stats_bundle(root: &Path, bad_out: &Path) -> io::Result<BackupStats> {
    let (stats, bad) = scan_bundle(root)?;
    let mut writer = BufWriter::new(File::create(bad_out)?);
    for line in bad {
        writeln!(writer, "{line}")?;
    }
    writer.flush()?;
    Ok(stats)
}

fn enabled(value: &str) -> bool {
    matches!(value, "1" | "true" | "TRUE" | "yes" | "YES" | "on" | "ON")
}

fn cleanup_summary(args: &[String], out: &mut (impl ReportSink + ?Sized)) -> io::Result<()> {
    use super::shell_helpers::{format_commas_u128, format_human_bytes};
    use std::collections::BTreeSet;
    let [work, manage, mode, before, after, sent, rows, map, remote, trusted, deep] = args else {
        return Err(io::Error::other("remote cleanup arguments"));
    };
    let work = Path::new(work);
    let fast = mode == "fast";
    let after = after.parse::<u128>().map_err(io::Error::other)?;
    let uploaded = if fast {
        sent.parse::<u128>().map_err(io::Error::other)?
    } else {
        0
    };
    let full = |n: u128| {
        format!(
            "{} ({} 位元組)",
            format_human_bytes(n as f64),
            format_commas_u128(n)
        )
    };
    if after > 0 || uploaded > 0 {
        let before = before.parse::<u128>().map_err(io::Error::other)?;
        let diff = after.abs_diff(before);
        let delta = if after < before {
            format!("-{diff}")
        } else {
            diff.to_string()
        };
        out.row("folder", format_args!("1"))?;
        out.row("3", format_args!("遠端備份總體大小{}", full(after)))?;
        if uploaded > 0 {
            out.row("3", format_args!("本次串流上傳總量{}", full(uploaded)))?;
        }
        let fields = format!("before={before} after={after} delta={delta}");
        if fast {
            let present = fs::metadata(map).is_ok_and(|m| m.len() > 0);
            let rows = rows.parse::<u64>().unwrap_or_default();
            out.row("fast",format_args!("{fields} uploaded={uploaded} rows={rows} beforeMap={} mode=stream-post100-fastmap-bigint-safe", u8::from(present)))?;
        } else {
            out.row("deep", format_args!("{fields}"))?;
        }
        let removed = work.join(".remote_orphan_cleanup_removed");
        let label = if fs::metadata(&removed).is_ok_and(|m| m.len() > 0) {
            let count = fs::read_to_string(removed)?
                .trim()
                .parse::<u64>()
                .unwrap_or_default();
            out.row("log",format_args!("REMOTE_TOTAL_DELTA_LABEL mode=remote_orphan_cleanup removed={count} delta={delta}"))?;
            "遠端孤兒備份清理後總大小"
        } else if work.join(".stream_all_apps_fast_skipped").is_file()
            && !work
                .join(".changed_apps")
                .metadata()
                .is_ok_and(|m| m.len() > 0)
        {
            out.row(
                "log",
                format_args!(
                    "REMOTE_TOTAL_DELTA_LABEL mode=infra_only_all_apps_fast_skip delta={delta}"
                ),
            )?;
            "遠端基礎檔案更新後總大小"
        } else {
            "本次備份"
        };
        if diff == 0 {
            out.row("3", format_args!("檔案大小未改變"))?;
        } else {
            let verb = if after < before { "減少" } else { "增加" };
            out.row(
                "3",
                format_args!("{label}{verb} {}", format_human_bytes(diff as f64)),
            )?;
        }
    } else if fast {
        out.row("folder", format_args!("1"))?;
        out.row("2", format_args!("遠端總大小快速統計不可用；未做深度遍歷"))?;
        out.row("unavailable",format_args!("mode=stream-post100-fastmap-bigint-safe env=SPEEDBACKUP_STREAM_REMOTE_TOTAL_DEEP_VERIFY"))?;
    }

    let receipt = Path::new(manage).join(".appdetails_bundle_preupload_json_ok");
    if receipt.try_exists()? {
        let text = fs::read_to_string(receipt)?;
        if let Ok(count) = text.trim().parse::<u64>() {
            out.row("log",format_args!("STREAM_JSON_HEALTH_SKIP reason=appdetails-bundle-preupload-checked count={count} mode=single-stage"))?;
            return out.row(
                "1",
                format_args!("JSON健全度檢查已於 索引上傳前通過 {count}/{count}"),
            );
        }
    }
    let changed = work.join(".changed_apps");
    if !changed.try_exists()? || changed.metadata()?.len() == 0 {
        return Ok(());
    }
    let text = fs::read_to_string(changed)?;
    let apps: BTreeSet<_> = text.lines().filter(|line| !line.is_empty()).collect();
    let count = apps.len();
    out.row("3", format_args!("—————— 備份後 JSON 結構驗證 ——————"))?;
    let strict = enabled(remote)
        || enabled(deep)
        || matches!(
            trusted.as_str(),
            "0" | "false" | "FALSE" | "no" | "NO" | "off" | "OFF" | "disable" | "DISABLE"
        );
    if strict {
        out.row("verify", format_args!("{count}"))?;
        for app in apps {
            out.row("app", format_args!("{app}"))?;
        }
    } else {
        out.row("log",format_args!("STREAM_JSON_HEALTH_TRUSTED_FAST_BATCH_OK total={count} source=appdetails-bundle mode=no-parse-no-stat bundle=app_details_bundle.tar.zst"))?;
        out.row("1", format_args!("JSON健全度檢查快速通過 {count}/{count}"))?;
        out.row("trusted", format_args!("{count}"))?;
    }
    Ok(())
}

fn invalid() -> io::Error {
    io::Error::other("invalid remote management input")
}

fn local_root(base: &str, output: &str, leaf: &str, selected: &str) -> std::path::PathBuf {
    if !selected.is_empty() {
        return selected.into();
    }
    let root = Path::new(base)
        .join(output.strip_suffix('/').unwrap_or(output))
        .join(leaf);
    if root.is_dir() {
        root
    } else {
        base.into()
    }
}

fn hint(
    target: &str,
    base: &str,
    suffix: &str,
    dirs: &str,
    out: &mut (impl ReportSink + ?Sized),
) -> io::Result<()> {
    let tail = target
        .strip_prefix(base)
        .filter(|s| !s.is_empty() && !suffix.is_empty())
        .ok_or_else(invalid)?;
    let (alt, example) = if let Some(rest) = tail.strip_prefix('_') {
        (
            format!("{base}{rest}"),
            format!(
                "多了開頭底線 \"_\"；請在設定頁移除開頭 \"_\"（例如: {}）",
                suffix.strip_prefix('_').unwrap_or(suffix)
            ),
        )
    } else {
        (
            format!("{base}_{tail}"),
            format!("不會自動補底線；請在設定頁於後綴開頭加上 \"_\"（例如: _{suffix}）"),
        )
    };
    if !dirs.lines().any(|d| d == alt) {
        return Err(invalid());
    }
    out.row("3", format_args!("偵測到僅差底線分隔符的備份資料夾: {alt}"))?;
    out.row("3", format_args!("備份後綴 (Backup_suffix) {example}"))
}

const GROUPS: [&str; 3] = ["communications", "wifi", "Media"];
fn snapshot(text: &str, mode: &str, base: &str, out: &mut dyn Write) -> io::Result<()> {
    let bundle = super::orphan_plan::listed_bundle(text, mode, base)?;
    let mut present = [false; 3];
    for line in text.lines() {
        let name = if mode == "webdav" {
            let Some(row) = line.strip_prefix("DIR\t") else {
                continue;
            };
            row.split('\t').next().ok_or_else(invalid)?
        } else {
            line.split('/').next().ok_or_else(invalid)?
        };
        if let Some(i) = GROUPS.iter().position(|g| *g == name) {
            present[i] = true
        }
    }
    let groups: Vec<_> = GROUPS
        .into_iter()
        .zip(present)
        .filter_map(|(g, p)| p.then_some(g))
        .collect();
    writeln!(out, "{bundle}:{}", groups.join(" "))
}

fn safe_leaf(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('.')
        && !name.contains("..")
        && !name
            .chars()
            .any(|c| c.is_control() || "/\\*?[]".contains(c))
}
fn media_stem(name: &str) -> Option<&str> {
    if !safe_leaf(name) {
        return None;
    }
    super::restore_item::archive_stem(name)
}
fn comm(name: &str, kind: &str) -> bool {
    safe_leaf(name)
        && name.strip_prefix(kind).is_some_and(|s| {
            s == ".current" || (s.starts_with('.') && s.ends_with(".sbcomm") && s.len() >= 8)
        })
}

#[derive(Default)]
struct Extras {
    calls: bool,
    messages: bool,
    wifi: bool,
    media: BTreeSet<String>,
}
impl Extras {
    fn add(&mut self, group: &str, rel: &str) {
        if rel.is_empty() {
            return;
        }
        match group {
            "communications" => {
                self.calls |= comm(rel, "calls");
                self.messages |= comm(rel, "messages");
            }
            "wifi" => self.wifi = true,
            "Media" if media_stem(rel).is_some() => {
                self.media.insert(rel.to_owned());
            }
            _ => {}
        }
    }
    fn emit(&self, out: &mut dyn Write) -> io::Result<()> {
        if self.calls {
            writeln!(out, "通話紀錄\t@manage:calls")?
        }
        if self.messages {
            writeln!(out, "訊息（簡訊／多媒體訊息）\t@manage:messages")?
        }
        if self.wifi {
            writeln!(out, "Wi-Fi 設定\t@manage:wifi")?
        }
        for name in &self.media {
            let stem = media_stem(name).ok_or_else(invalid)?;
            writeln!(out, "{stem}\t@manage:media:{name}")?;
        }
        Ok(())
    }
}

fn delete_plan(id: &str, listing: &str, out: &mut dyn Write) -> io::Result<()> {
    match id {
        "@manage:wifi" => writeln!(out, "dir\twifi"),
        "@manage:calls" | "@manage:messages" => {
            let kind = id.strip_prefix("@manage:").ok_or_else(invalid)?;
            let names: BTreeSet<_> = listing.lines().filter(|n| comm(n, kind)).collect();
            for name in names {
                writeln!(out, "file\tcommunications/{name}")?
            }
            Ok(())
        }
        _ => {
            let name = id
                .strip_prefix("@manage:media:")
                .filter(|n| media_stem(n).is_some())
                .ok_or_else(invalid)?;
            writeln!(out, "file\tMedia/{name}")
        }
    }
}

fn digest(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

fn view_key(roots: &Path, archive: &Path, mut context: Vec<u8>) -> io::Result<String> {
    if !context.ends_with(&[0])
        || context.split(|b| *b == 0).count() != 9
        || context.starts_with(&[0])
        || archive.symlink_metadata()?.len() == 0
    {
        return Err(invalid());
    }
    let text = fs::read_to_string(roots)?;
    let mut lines: Vec<_> = text.split_terminator('\n').collect();
    lines.sort_unstable();
    let hash = sha256_reader_hex(lines.join("\n").as_bytes())?;
    // Session-only cache. Bind the complete connection without credentials in argv.
    context.extend_from_slice(hash.as_bytes());
    context.extend_from_slice(sha256_file_hex(archive)?.as_bytes());
    sha256_reader_hex(&context[..])
}

pub(super) fn view_store(cache: &Path, key: &str, rows: &Path, json: &Path) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    let tmp = std::env::var_os("TMPDIR").ok_or_else(invalid)?;
    if cache != Path::new(&tmp).join(".remote-manage-view") || !digest(key) {
        return Err(invalid());
    }
    if !cache.try_exists()? {
        fs::DirBuilder::new().mode(0o700).create(cache)?
    }
    if !cache.symlink_metadata()?.is_dir() {
        return Err(invalid());
    }
    let ready = cache.join("ready");
    let dest = cache.join("rows");
    let picker = cache.join("remote_delete.json");
    for path in [&ready, &dest, &picker] {
        match path.symlink_metadata() {
            Ok(m) if m.is_file() => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            _ => return Err(invalid()),
        }
    }
    if ready.try_exists()? {
        fs::remove_file(&ready)?
    }
    publish_file::publish(rows, &dest, Some(0o600), false, None)?;
    publish_file::publish(json, &picker, Some(0o600), false, None)?;
    let icons = applist_web::copy_remote_delete_icon_map(json, &picker)?;
    let hash = sha256_file_hex(&dest)?;
    let value = format!("{key} {hash} {icons}\n");
    publish_file::publish_bytes_guarded(value.as_bytes(), &ready, Some(0o600), false, &mut || {
        Ok(())
    })?;
    Ok(())
}

fn view_load(cache: &Path, key: &str, output: &Path) -> io::Result<String> {
    let tmp = std::env::var_os("TMPDIR").ok_or_else(invalid)?;
    if cache != Path::new(&tmp).join(".remote-manage-view") {
        return Err(invalid());
    }
    load_verified_rows(cache, key, output)
}

fn load_verified_rows(cache: &Path, key: &str, output: &Path) -> io::Result<String> {
    if !cache.symlink_metadata()?.is_dir() || !digest(key) {
        return Err(invalid());
    }
    let ready = cache.join("ready");
    let rows = cache.join("rows");
    if !ready.symlink_metadata()?.is_file()
        || !rows.symlink_metadata()?.is_file()
        || rows.metadata()?.len() == 0
    {
        return Err(invalid());
    }
    let value = fs::read_to_string(ready)?;
    let parts: Vec<_> = value.split_ascii_whitespace().collect();
    let [stored, hash, icons] = parts.as_slice() else {
        return Err(invalid());
    };
    if *stored != key || !digest(hash) || !digest(icons) || sha256_file_hex(&rows)? != *hash {
        return Err(invalid());
    }
    publish_file::publish(&rows, output, Some(0o600), false, None)?;
    if sha256_file_hex(output)? != *hash {
        return Err(invalid());
    }
    Ok((*icons).to_owned())
}

// Render and execute the very same validated rows, even if a selection file
// changes during the two interactive confirmations.
fn preview(rows: &str, selected: bool, out: &mut dyn Write) -> io::Result<()> {
    let mut items = Vec::new();
    let mut seen = BTreeSet::new();
    for row in rows.lines() {
        let (label, id) = row.split_once('\t').ok_or_else(invalid)?;
        if !super::orphan_plan::valid_delete_candidate(label, id) || !seen.insert((label, id)) {
            return Err(invalid());
        }
        let display = if id.starts_with("@manage:") {
            if !selected {
                return Err(invalid());
            }
            match id {
                "@manage:wifi" if label != "Wi-Fi 設定" => return Err(invalid()),
                "@manage:calls" if label != "通話紀錄" => return Err(invalid()),
                "@manage:messages" if label != "訊息（簡訊／多媒體訊息）" => {
                    return Err(invalid())
                }
                _ => label.to_owned(),
            }
        } else {
            format!("{label} [{id}]")
        };
        items.push((label, id, display));
    }
    writeln!(out, "{}", items.len())?;
    for (name, id, text) in items {
        writeln!(out, "{name}\t{id}\t{text}")?
    }
    Ok(())
}

fn input() -> io::Result<String> {
    let mut text = String::new();
    io::stdin().lock().read_to_string(&mut text)?;
    Ok(text)
}

fn stats_rows(
    cmd: &str,
    args: &[String],
    custom: usize,
    out: &mut (impl ReportSink + ?Sized),
) -> io::Result<()> {
    match (cmd, args) {
        ("report", [root, files, bytes, debug]) => {
            let (mut stats, bad) = scan_bundle(Path::new(root))?;
            stats.custom = custom;
            stats.files = files.parse().map_err(io::Error::other)?;
            stats.bytes = bytes.parse().map_err(io::Error::other)?;
            if stats.apps + stats.media + stats.custom == 0 {
                return Ok(());
            }
            stats.card(true);
            render(&stats, root, out)?;
            if !bad.is_empty() {
                out.row("0", format_args!("遠端 JSON 異常清單:"))?;
                for (i, row) in bad.iter().enumerate() {
                    out.row("0", format_args!("{}. {}", i + 1, row))?
                }
                if !debug.is_empty() && Path::new(debug).is_dir() {
                    let dest = Path::new(debug).join("remote_stats_json_bad.log");
                    let data = format!("{}\n", bad.join("\n"));
                    if publish_file::publish_bytes_guarded(
                        data.as_bytes(),
                        &dest,
                        Some(0o600),
                        false,
                        &mut || Ok(()),
                    )
                    .is_err()
                    {
                        out.row("log", format_args!("REMOTE_STATS_BAD_LOG_WRITE_FAILED"))?;
                    }
                }
            }
            Ok(())
        }
        ("local", [base, output, leaf, selected]) => {
            let root = local_root(base, output, leaf, selected);
            let stats = super::backup_helpers::local_stats(&root)?;
            stats.card(false);
            if stats.apps == 0 && stats.media == 0 {
                return out.row(
                    "0",
                    format_args!(
                        "找不到任何備份 (無 app_details.json, 已搜尋: {})",
                        root.display().to_string().replace(['\r', '\n'], " ")
                    ),
                );
            }
            stats.report(out, false)
        }
        _ => Err(invalid()),
    }
}
fn dispatch(cmd: &str, args: &[String], out: &mut dyn Write) -> io::Result<()> {
    match (cmd, args) {
        ("report" | "local", _) => stats_rows(cmd, args, 0, out),
        ("view-key", [roots, archive]) => writeln!(
            out,
            "{}",
            view_key(Path::new(roots), Path::new(archive), input()?.into_bytes())?
        ),
        ("view-store", [cache, key, rows, json]) => {
            view_store(Path::new(cache), key, Path::new(rows), Path::new(json))
        }
        _ => Err(invalid()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn tmp_dir(prefix: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("{prefix}_{}_{nanos}", std::process::id()));
        fs::create_dir_all(&dir).expect("mkdir");
        dir
    }

    #[test]
    fn cleanup_precision_priority_and_strict_health() -> io::Result<()> {
        let dir = tmp_dir("cleanup_summary");
        let base = dir.to_str().unwrap();
        let mut args = [
            base,
            base,
            "fast",
            "18446744073709551619",
            "18446744073709551617",
            "45",
            "4",
            "-",
            "0",
            "1",
            "0",
        ]
        .map(String::from);
        let report = |a: &[String]| -> io::Result<String> {
            let mut out = Vec::new();
            cleanup_summary(a, &mut out)?;
            String::from_utf8(out).map_err(io::Error::other)
        };
        fs::write(dir.join(".changed_apps"), "Z\nA B\nZ\n")?;
        fs::write(dir.join(".remote_orphan_cleanup_removed"), "1")?;
        let mut invalid = args.clone();
        invalid[4] = "partial".into();
        assert!(report(&invalid).is_err());
        let fast = report(&args)?;
        assert!(fast.contains("delta=-2 uploaded=45"));
        assert!(fast.contains("遠端孤兒備份清理後總大小減少"));
        assert!(fast.contains("trusted\t2"));
        args[2] = "deep".into();
        args[8] = "1".into();
        let strict = report(&args)?;
        assert!(strict.contains("verify\t2\napp\tA B\napp\tZ\n"));
        assert!(!strict.contains("uploaded="));
        fs::write(dir.join(".appdetails_bundle_preupload_json_ok"), "3\n")?;
        assert!(report(&args)?.contains("索引上傳前通過 3/3"));
        fs::remove_dir_all(dir)
    }

    #[test]
    fn remote_stats_bundle_validates_and_counts_ssaid() {
        let dir = tmp_dir("sb_remote_stats");
        let bad_out = dir.join("bad.log");
        fs::create_dir_all(dir.join("QQ")).expect("mkdir");
        fs::write(
            dir.join("QQ/app_details.json"),
            r#"{"QQ":{"PackageName":"com.tencent.mobileqq","apk_version":"9.0","app_state":{"ssaid":"abc"}}}"#,
        )
        .expect("write");
        fs::create_dir_all(dir.join("Broken")).expect("mkdir");
        fs::write(dir.join("Broken/app_details.json"), "{bad json").expect("write");
        fs::create_dir_all(dir.join("Media")).expect("mkdir");
        fs::write(dir.join("Media/app_details.json"), "{}").expect("write");

        let got = remote_stats_bundle(&dir, &bad_out).expect("ok");
        assert_eq!(
            summary(&got),
            "entries=3 app=2 media=1 valid=1 total=2 ssaid=1"
        );
        let bad = fs::read_to_string(&bad_out).expect("read bad");
        assert!(bad.contains("Broken: bundle json 格式損壞或無法解析"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn remote_stats_listing_and_media_only() -> io::Result<()> {
        let dir = tmp_dir("sb_stats_listing");
        let list = dir.join("files");
        fs::write(&list, b"not-index\n\nold\t20\nnew\n\xff")?;
        assert_eq!(stats_list(&list, "new", "old")?, (4, "old", 0));
        assert_eq!(stats_list(&list, "missing", "absent")?, (4, "", 0));
        fs::write(
            &list,
            b"Media/photos.tar.zst\nMedia/Downloads.tar\nMedia/app_details.json\npkg/user.tar\n",
        )?;
        assert_eq!(stats_list(&list, "new", "old")?, (4, "", 2));
        fs::create_dir(dir.join("Media"))?;
        fs::write(dir.join("Media/app_details.json"), "{}")?;
        let mut report = Vec::new();
        remote_stats_bundle(&dir, &dir.join("bad"))?.report(&mut report, true)?;
        assert!(String::from_utf8(report)
            .unwrap()
            .contains("JSON有效率: 0/0"));
        fs::create_dir(dir.join("Bad"))?;
        std::os::unix::fs::symlink(&list, dir.join("Bad/app_details.json"))?;
        assert!(remote_stats_bundle(&dir, &dir.join("bad")).is_err());
        fs::remove_dir_all(dir)
    }

    #[test]
    fn snapshot_rejects_mixed_roots_before_output() -> io::Result<()> {
        let mut out = Vec::new();
        snapshot("DIR\twifi\tB/wifi\nDIR\tMedia\tB/Media\nBUNDLE\tapp_details_bundle.tar\tB/app_details_bundle.tar","webdav","B",&mut out)?;
        assert_eq!(out, b"app_details_bundle.tar:wifi Media\n");
        out.clear();
        assert!(snapshot(
            "DIR\tMedia\tB/Media\nDIR\twifi\tA/wifi",
            "webdav",
            "B",
            &mut out
        )
        .is_err());
        assert!(out.is_empty());
        snapshot(
            "communications/messages.current\nwifi/wifi.json\nMedia/Album.tar.zst\n",
            "smb",
            "B",
            &mut out,
        )?;
        assert_eq!(out, b":communications wifi Media\n");
        Ok(())
    }

    #[test]
    fn extras_and_delete_are_scoped() -> io::Result<()> {
        let mut items = Extras::default();
        for name in [
            "A B.tar",
            "nested/file.tar",
            "a*.tar",
            "A B.tar",
            ".hidden.tar",
            "bad\t.tar",
            "../bad.tar",
        ] {
            items.add("Media", name);
        }
        items.add("communications", "messages.current");
        let mut out = Vec::new();
        items.emit(&mut out)?;
        assert_eq!(
            out,
            "訊息（簡訊／多媒體訊息）\t@manage:messages\nA B\t@manage:media:A B.tar\n".as_bytes()
        );
        out.clear();
        delete_plan(
            "@manage:calls",
            "a/calls.current\nmessages.current\ncalls.current\ncalls.9.sbcomm\ncalls.9.sbcomm",
            &mut out,
        )?;
        assert_eq!(
            out,
            b"file\tcommunications/calls.9.sbcomm\nfile\tcommunications/calls.current\n"
        );
        out.clear();
        delete_plan("@manage:calls", "messages.current", &mut out)?;
        assert!(out.is_empty());
        for id in [
            "@manage:media:../a.tar",
            "@manage:media:*.tar",
            "@manage:media:wifi.json",
            "@manage:unknown",
        ] {
            assert!(delete_plan(id, "", &mut Vec::new()).is_err());
        }
        Ok(())
    }

    #[test]
    fn session_binds_connection_and_archive() -> io::Result<()> {
        let d = tmp_dir("picker");
        let roots = d.join("roots");
        let archive = d.join("archive");
        let context = b"key\0smb\0url\0user\0pass\0dir\0bundle\0uid\0".to_vec();
        fs::write(&roots, "b\na\n")?;
        fs::write(&archive, "v1")?;
        let key = view_key(&roots, &archive, context.clone())?;
        fs::write(&roots, "a\nb\n")?;
        assert_eq!(view_key(&roots, &archive, context.clone())?, key);
        fs::write(&archive, "v2")?;
        assert_ne!(view_key(&roots, &archive, context)?, key);
        assert!(view_key(&roots, &archive, Vec::new()).is_err());
        fs::write(d.join("rows"), "verified")?;
        let hash = sha256_file_hex(&d.join("rows"))?;
        fs::write(d.join("ready"), format!("{key} {hash} {hash}\n"))?;
        assert_eq!(load_verified_rows(&d, &key, &d.join("copy"))?, hash);
        fs::write(d.join("rows"), "tampered")?;
        assert!(view_load(&d, &key, &d.join("out")).is_err());
        assert!(load_verified_rows(&d, &key, &d.join("out")).is_err());
        assert!(!d.join("out").exists());
        fs::remove_dir_all(d)
    }

    #[test]
    fn changed_apps_and_root_choice() -> io::Result<()> {
        let d = tmp_dir("changed");
        fs::create_dir_all(d.join("relative/B"))?;
        let base = d.to_str().ok_or_else(invalid)?;
        assert_eq!(local_root(base, "relative/", "B", ""), d.join("relative/B"));
        assert_eq!(local_root(base, "missing", "B", ""), d);
        assert_eq!(
            local_root(base, "relative", "B", "/selected"),
            Path::new("/selected")
        );
        fs::write(d.join("changed"), "A a.home\nZ z.other\nZ z.other\n")?;
        let plan = super::super::remote_maps::changed_apps(&format!("{base}/changed"), "a.home")?;
        assert_eq!(plan.count, 2);
        assert_eq!(plan.display, "A a.home Z z.other ");
        assert_eq!(plan.sorted, "Z z.other\nA a.home\n");
        fs::remove_dir_all(d)
    }

    #[test]
    fn catalog_requires_matching_media_index() -> io::Result<()> {
        let d = tmp_dir("catalog");
        let base = d.to_str().ok_or_else(invalid)?;
        fs::write(d.join("listing"), "D Media\nD App\n")?;
        fs::write(d.join("media"), "A.tar.zst\nB.tar\n")?;
        fs::write(d.join("dest"), "old")?;
        let run = |keys: &str| {
            applist_web::selection_plan::build_remote_catalog(
                &format!("{base}/listing"),
                "-",
                &format!("{base}/media"),
                keys,
                &format!("{base}/dest"),
            )
        };
        assert!(run("").is_err());
        assert_eq!(fs::read_to_string(d.join("dest"))?, "old");
        run("A\n")?;
        let text = fs::read_to_string(d.join("dest"))?;
        assert!(text.contains("A.tar.zst") && !text.contains("B.tar"));
        fs::remove_dir_all(d)
    }

    #[test]
    fn preview_validates_all_rows_before_emitting_any() -> io::Result<()> {
        let mut out = Vec::new();
        let rows = "Demo\tcom.demo\n通話紀錄\t@manage:calls\n";
        assert!(preview(rows, false, &mut out).is_err());
        assert!(preview("Demo\tcom.demo\nDemo\t@manage:wifi", true, &mut out).is_err());
        assert!(preview("Demo\tcom.demo\n../bad\tcom.bad", true, &mut out).is_err());
        assert!(out.is_empty());
        preview(rows, true, &mut out)?;
        assert_eq!(
            out,
            "2\nDemo\tcom.demo\tDemo [com.demo]\n通話紀錄\t@manage:calls\t通話紀錄\n".as_bytes()
        );
        Ok(())
    }
}
