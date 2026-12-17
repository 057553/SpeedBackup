//! Metadata index lifecycle. Absence is different from failed reads.
//! Use the same seed, coverage and manifest engines as the standalone CLI.
use super::super::super::{
    appdetails_bundle_audit_report, appdetails_bundle_manifest_report,
    appdetails_seed_index_report, archive_pipeline, upload_ledger,
};
use super::*;
use std::collections::BTreeSet;
const STAGE: &str = ".stream_appdetails_bundle";
const DIRTY: &str = ".appdetails_bundle_dirty";
const BASE: &str = ".appdetails_seed_baseline.tsv";
const SEED: &str = ".appdetails_bundle_seed_apps.lst";
const STATE: &str = ".appdetails_bundle_seed_state";
const COUNT: &str = ".appdetails_bundle_seed_count";
const MISS: &str = ".appdetails_bundle_remote_missing";
const PRE: &str = ".appdetails_bundle_preupload_json_ok";
const JSON: &str = "app_details.json";
fn write(path: &Path, data: &[u8]) -> Result {
    publish_file::publish_bytes_guarded(data, path, Some(0o600), false, &mut || Ok(())).map(drop)
}
fn copy(src: &Path, dest: &Path) -> Result {
    publish_file::publish(src, dest, Some(0o600), false, None).map(drop)
}
fn remove(path: &Path) -> Result {
    match fs::remove_file(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        res => res,
    }
}
fn dir(p: &Path) -> Result {
    fs::create_dir_all(p)?;
    if p.symlink_metadata()?.is_dir() {
        Ok(())
    } else {
        Err(invalid())
    }
}
pub(super) fn leaf(name: &str) -> bool {
    !name.is_empty()
        && !matches!(name, "." | "..")
        && !name.contains(['/', '\\'])
        && !name.chars().any(char::is_control)
}
pub(super) fn ready(work: &Path) -> bool {
    !work.join(MISS).exists() && labels(&work.join(STAGE)).is_ok_and(|entries| !entries.is_empty())
}
fn labels(root: &Path) -> Result<Vec<String>> {
    let mut entries = Vec::new();
    for ent in fs::read_dir(root)? {
        let ent = ent?;
        let name = ent.file_name().into_string().map_err(|_| invalid())?;
        if !leaf(&name) || ent.file_type()?.is_symlink() {
            return Err(invalid());
        }
        if !name.starts_with('.') && ent.file_type()?.is_dir() && present(&ent.path().join(JSON)) {
            entries.push(name)
        }
    }
    entries.sort();
    Ok(entries)
}
pub(super) fn merge(stage: &Path, dest: &Path, mode: &str, items: &str) -> Result {
    let selected = if items.is_empty() {
        None
    } else {
        Some(read(Path::new(items))?)
    };
    let choices: BTreeSet<_> = selected
        .as_deref()
        .unwrap_or("")
        .lines()
        .map(str::trim)
        .collect();
    let media = choices
        .iter()
        .any(|s| leaf(s) && (s.ends_with(".tar") || s.ends_with(".tar.zst")));
    let mut files = Vec::new();
    dir(dest)?;
    for name in labels(stage)? {
        if matches!(name.as_str(), "log" | "tools" | "wifi" | "communications")
            || (mode == "download-commit" && name == "Media")
        {
            continue;
        }
        if selected.is_some() && !choices.contains(name.as_str()) && !(media && name == "Media") {
            continue;
        }
        let out = dest.join(&name);
        dir(&out)?;
        files.push((stage.join(&name).join(JSON), out.join(JSON)));
    }
    // Different spellings may refer to the same directory on shared storage.
    // Copy distinct destinations only, and publish the manifest after the join.
    use std::os::unix::fs::MetadataExt;
    let mut seen = BTreeSet::new();
    let mut independent = true;
    for (_, target) in &files {
        let m = target.parent().ok_or_else(invalid)?.symlink_metadata()?;
        if !m.is_dir() {
            return Err(invalid());
        }
        independent &= seen.insert((m.dev(), m.ino()));
    }
    if independent {
        for result in speedbackup_native_rs::ordered_io_limit(
            &files,
            speedbackup_native_rs::metadata_workers(),
            |(src, dst)| publish_file::publish_index(src, dst),
        )? {
            result?;
        }
    } else {
        for (src, dst) in &files {
            copy(src, dst)?;
        }
    }
    if selected.is_none() {
        if files.is_empty() {
            return Err(error("no app metadata to merge"));
        }
        if present(&stage.join("manifest.tsv")) {
            copy(&stage.join("manifest.tsv"), &dest.join("manifest.tsv"))?
        }
    }
    Ok(())
}
#[test]
fn parallel_index_reuses_private_json_and_rejects_links() -> Result {
    use std::os::unix::fs::{symlink, MetadataExt};
    let root = std::env::temp_dir().join(format!("sb-merge-{}", std::process::id()));
    fs::create_dir(&root)?;
    let stage = root.join("stage");
    let dest = root.join("dest");
    fs::create_dir(&stage)?;
    fs::create_dir(&dest)?;
    let start = std::time::Instant::now();
    for i in 0..208 {
        let dir = stage.join(format!("app{i}"));
        fs::create_dir(&dir)?;
        fs::write(dir.join(JSON), format!("{{\"number\":{i}}}"))?;
    }
    fs::write(stage.join("manifest.tsv"), "first")?;
    let cold = start.elapsed();
    merge(&stage, &dest, "download-commit", "")?;
    let warm = start.elapsed();
    let file = dest.join("app9").join(JSON);
    let before = file.metadata()?;
    merge(&stage, &dest, "download-commit", "")?;
    eprintln!(
        "index workers={} first={:?} repeated={:?}",
        speedbackup_native_rs::metadata_workers(),
        warm - cold,
        start.elapsed() - warm
    );
    if before.uid() == 0 && before.gid() == 0 && before.mode() & 0o7777 == 0o600 {
        assert_eq!(file.metadata()?.ino(), before.ino());
    }
    fs::write(stage.join("app9").join(JSON), "new")?;
    merge(&stage, &dest, "download-commit", "")?;
    assert_eq!(fs::read(&file)?, b"new");
    fs::remove_file(&file)?;
    symlink(stage.join("app9").join(JSON), &file)?;
    fs::write(stage.join("manifest.tsv"), "second")?;
    assert!(merge(&stage, &dest, "download-commit", "").is_err());
    assert_eq!(fs::read(dest.join("manifest.tsv"))?, b"first");
    fs::remove_dir_all(root)?;
    Ok(())
}
fn reset(j: &Session) -> Result {
    for name in [STATE, COUNT, SEED, BASE, MISS] {
        remove(&j.work.join(name))?
    }
    Ok(())
}
fn state(j: &Session, status: &str, count: &str) -> Result {
    let base = j.work.join(BASE);
    if !base.try_exists()? {
        write(&base, b"")?
    }
    write(&j.work.join(COUNT), format!("{count}\n").as_bytes())?;
    write(&j.work.join(STATE), format!("{status}\n").as_bytes())
}
fn options(known: &str) -> Result<Vec<&str>> {
    match known {
        "" | CANON => Ok(vec![CANON, LEGACY]),
        LEGACY => Ok(vec![LEGACY, CANON]),
        _ => Err(invalid()),
    }
}
pub(super) fn catalog_index(j: &Session, base: &str, name: &str, dest: &Path) -> Result {
    let exe = std::env::current_exe()?;
    let bin = exe.parent().ok_or_else(invalid)?;
    let ix = Index { j, bin };
    ix.fetch(base, dest, name, "direct")?
        .ok_or_else(|| error("missing catalog bundle"))?;
    Ok(())
}
pub(super) fn download_stage(
    j: &Session,
    bin: &Path,
    bundle: &Path,
    dest: &Path,
    list: &str,
) -> Result {
    let stage = j.root.join("stage");
    Index { j, bin }.replace_stage(&stage, Some(bundle))?;
    merge(&stage, dest, "remote-download-merge", list)
}
struct Index<'a> {
    j: &'a Session<'a>,
    bin: &'a Path,
}
impl Index<'_> {
    fn replace_stage(&self, stage: &Path, archive: Option<&Path>) -> Result<bool> {
        let parent = stage.parent().ok_or_else(invalid)?;
        if !stage.is_absolute()
            || stage.file_name().is_none()
            || stage == self.j.tmp
            || stage == self.j.work
            || stage
                .components()
                .any(|c| c == std::path::Component::ParentDir)
        {
            return Err(invalid());
        }
        let mut ancestor = parent;
        while !ancestor.try_exists()? {
            ancestor = ancestor.parent().ok_or_else(invalid)?;
        }
        let real = ancestor.canonicalize()?;
        if ![self.j.tmp, self.j.work]
            .iter()
            .any(|r| r.canonicalize().is_ok_and(|r| real.starts_with(r)))
        {
            return Err(error("index destination outside workspace"));
        }
        dir(parent)?;
        let workspace = Scope::child(parent, "index")?;
        let fresh = workspace.0.join("ready");
        dir(&fresh)?;
        let mut empty = false;
        if let Some(file) = archive {
            if !present(file) {
                return Err(invalid());
            }
            archive_pipeline::extract_index(self.bin, file, &fresh, &workspace.0.join("listing"))?;
            empty = labels(&fresh)?.is_empty();
            if empty && !orphan_plan::empty_bundle(&fresh)? {
                return Err(error("index lacks usable app metadata"));
            }
        }
        let old = workspace.0.join("previous");
        match stage.symlink_metadata() {
            Ok(m) if m.is_dir() => {
                let canonical = stage.canonicalize()?;
                if ![self.j.tmp, self.j.work].iter().any(|root| {
                    root.canonicalize()
                        .is_ok_and(|r| canonical != r && canonical.starts_with(r))
                }) || self.j.root.canonicalize()?.starts_with(&canonical)
                    || [self.j.tmp, self.j.work]
                        .iter()
                        .any(|r| r.canonicalize().is_ok_and(|r| r.starts_with(&canonical)))
                {
                    return Err(error("index destination outside workspace"));
                }
                fs::rename(stage, &old)?;
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            _ => return Err(invalid()),
        }
        if let Err(e) = fs::rename(&fresh, stage) {
            if old.exists() && fs::rename(&old, stage).is_err() {
                std::mem::forget(workspace);
                return Err(error("previous index retained in staging"));
            }
            return Err(e);
        }
        Ok(empty)
    }
    fn resolve(&self, base: &str) -> Result<Option<&'static str>> {
        let j = self.j;
        let cache = j.tmp.join(".remote_files");
        let fresh = j.root.join("inventory");
        let (listing, confirmed) = if cache.is_file()
            && j.tmp.join(".remote_filelist_ok").is_file()
            && j.inventory_context("context", base).is_ok()
        {
            (cache, true)
        } else {
            if j.list(base, &fresh).is_err() {
                return Ok(None);
            }
            let good = matches!(j.protocol.as_str(), "webdav" | "smb")
                && j.tmp
                    .join(format!(".remote_{}_last_list_ok", j.protocol))
                    .is_file();
            (fresh, good)
        };
        let name = upload_ledger::resolve_bundle(&listing, false)?;
        Ok((confirmed || !name.is_empty()).then_some(name))
    }
    // None requires an authoritative listing or explicit 404s from both probes.
    fn fetch(&self, base: &str, stage: &Path, known: &str, source: &str) -> Result<Option<bool>> {
        if base.is_empty() || base.split('/').any(|v| matches!(v, "." | "..")) {
            return Err(invalid());
        }
        let (choices, direct) = match source {
            "resolve" => match self.resolve(base)? {
                Some("") => return Ok(None),
                Some(s) => (vec![s], false),
                None => (options("")?, true),
            },
            "known" => (options(known)?, true),
            _ if matches!(known, CANON | LEGACY) => (vec![known], source == "direct"),
            _ => return Err(invalid()),
        };
        for name in choices {
            let file = self.j.root.join(name);
            let rel = format!("{}/{name}", base.trim_end_matches('/'));
            let (rc, http) = self.j.download_status(&rel, &file)?;
            if rc != 0 {
                if direct && self.j.protocol == "webdav" && http == "404" {
                    continue;
                }
                return Err(error("index transfer failed"));
            }
            let empty = self.replace_stage(stage, Some(&file))?;
            return Ok(Some(empty));
        }
        Ok(None)
    }
    fn seed(&self, base: &str, stage: &Path, known: &str, snapshot: &str) -> Result {
        let j = self.j;
        reset(j)?;
        state(j, "unknown", "0")?;
        let outcome = if !snapshot.is_empty() {
            if !matches!(known, CANON | LEGACY)
                || base != j.dir
                || Path::new(snapshot) != j.root.join("snapshot")
            {
                return Err(invalid());
            }
            Some(self.replace_stage(stage, Some(Path::new(snapshot)))?)
        } else {
            self.fetch(
                base,
                stage,
                known,
                if known.is_empty() { "resolve" } else { "fresh" },
            )?
        };
        match outcome {
            None | Some(true) => {
                if outcome.is_none() {
                    self.replace_stage(stage, None)?;
                }
                write(&j.work.join(SEED), b"")?;
                write(&j.work.join(MISS), b"")?;
                state(j, "missing", "0")?;
                if outcome.is_none() {
                    return fail("遠端缺少應用備份索引，將視為無遠端 JSON 紀錄");
                }
            }
            Some(false) => {
                let prefix = j.root.join("seed");
                let args = vec![
                    String::new(),
                    "appdetails-seed-index".into(),
                    text(stage)?.into(),
                    text(&j.work.join(SEED))?.into(),
                    text(&prefix)?.into(),
                ];
                let mut report = Vec::new();
                let rc = appdetails_seed_index_report(&args, &mut report);
                j.diagnostic(&j.root.join("seed.stats"), "appdetails_seed_index.stats");
                j.diagnostic(&j.root.join("seed.diag"), "appdetails_seed_index_bad.tsv");
                let count = read(&j.work.join(SEED))?.lines().count();
                if rc != 0 || count == 0 {
                    return Err(error("invalid seed"));
                }
                copy(&j.root.join("seed.baseline.tsv"), &j.work.join(BASE))?;
                state(j, "ok", &count.to_string())?;
            }
        }
        Ok(())
    }
}

fn dirty(j: &Session, name: &str, pkg: &str, size: u64) -> Result {
    mark_dirty(j.work, name, pkg, size)
}
fn mark_dirty(work: &Path, name: &str, pkg: &str, size: u64) -> Result {
    let path = work.join(DIRTY);
    let mut file = fs::OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .custom_flags(speedbackup_native_rs::O_NOFOLLOW_NATIVE)
        .open(path)?;
    writeln!(file, "{name}\t{pkg}\t{size}")?;
    file.sync_all()
}
fn cache_dir(key: &str) -> Option<PathBuf> {
    std::env::var_os(key)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}
fn icon_request(list: &Path, cache: &Path, mode: &str) -> Result {
    use crate::unixsock::root_daemon_client as root;
    let socket = std::env::var("SB_ROOT_SOCKET").map_err(io::Error::other)?;
    let origin = std::env::var("SPEEDBACKUP_WEB_ORIGIN_SOCKET")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unavailable".into());
    let reply = root::Client { socket: &socket }
        .args(
            "hiddenapi",
            "backupIcons",
            &[
                root::current_user(),
                text(list)?.into(),
                text(cache)?.into(),
                mode.into(),
                origin,
            ],
        )
        .map_err(|_| error("icon request failed"))?;
    if reply.code == 0 {
        Ok(())
    } else {
        Err(error("icon service unavailable"))
    }
}
// Optional icon and module data must never erase a valid metadata file.
pub(super) fn attach_icon(j: &Session, path: &Path, name: &str, pkg: &str, stream: bool) -> Result {
    if !present(path)
        || !leaf(name)
        || pkg.is_empty()
        || !pkg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_'))
    {
        return Ok(());
    }
    let file = text(path)?;
    let module = profile::attach_module_value(file, name, pkg).unwrap_or(false);
    let icon = cache_dir("_BACKUP_ICON_DIR")
        .map(|dir| dir.join(format!("{pkg}.b64")))
        .is_some_and(|p| {
            profile::attach_icon_value(file, name, pkg, &p.to_string_lossy()).unwrap_or(false)
        });
    if stream && (icon || module) {
        mark_dirty(j.work, name, pkg, path.metadata()?.len())?;
        j.accounting.mark(j.tmp, Some(name))?;
    }
    Ok(())
}

pub(super) fn batch_icons(
    j: &Session,
    root: &Path,
    prepare: bool,
    single: &str,
    rows: Option<&str>,
) -> Result {
    let icon_dir =
        cache_dir("_BACKUP_ICON_DIR").filter(|p| p.symlink_metadata().is_ok_and(|m| m.is_dir()));
    let Some(cache) = icon_dir
        .clone()
        .or_else(|| cache_dir("SPEEDBACKUP_MODULE_FACTS"))
    else {
        return Ok(());
    };
    if prepare && icon_dir.is_some() {
        let selection = if !single.is_empty() {
            single.to_owned()
        } else {
            let input;
            let raw = match rows {
                Some(s) => s,
                None => {
                    input = descriptor_lines(SessionInput::Selection)?;
                    &input
                }
            };
            raw.lines()
                .filter_map(|row| row.split_whitespace().nth(1))
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect::<Vec<_>>()
                .join("\n")
        };
        let list = cache.join("packages");
        if profile::plan_icons(text(root)?, &selection, text(&list)?).is_ok() && present(&list) {
            let _ = icon_request(&list, &cache, "normal");
        }
    }
    let Ok(rows) = profile::icon_updates(text(root)?, text(&cache)?) else {
        return Ok(());
    };
    if prepare && !streaming(j) {
        return Ok(());
    }
    let mut updates = Vec::new();
    for row in rows.into_iter().filter(|r| r.status == 1) {
        if !leaf(&row.name) || !clean(&row.package) {
            return Err(invalid());
        }
        dirty(j, &row.name, &row.package, row.size)?;
        updates.push(row.name);
    }
    if !updates.is_empty() {
        merge_changes(&j.tmp.join(".changed_apps"), updates)?;
        j.accounting.mark(j.tmp, None)?;
    }
    Ok(())
}
pub(super) fn stats_bundle(j: &Session, dest: &Path) -> Result {
    let bin = crate::native_ui::env("filepath");
    let index = Index {
        j,
        bin: Path::new(&bin),
    };
    index
        .fetch(&j.dir, dest, "", "resolve")?
        .ok_or_else(invalid)
        .map(drop)
}
pub(super) fn manage_seed(j: &Session, stage: &Path, name: &str, selected: bool) -> Result {
    let bin = crate::native_ui::env("filepath");
    let index = Index {
        j,
        bin: Path::new(&bin),
    };
    let snapshot = j.root.join("snapshot");
    index.seed(
        &j.dir,
        stage,
        name,
        if selected || snapshot.is_file() {
            text(&snapshot)?
        } else {
            ""
        },
    )
}
pub(super) fn publish_pruned(j: &Session, count: u64, selected: bool) -> Result {
    use crate::native_ui::env;
    mark_dirty(j.work, "remote-orphan-prune", "bundle", count)?;
    upload(
        j,
        Policy {
            base: &j.dir,
            expected: &env("_expected_appdetails"),
            allow_empty: selected,
            shrink: true,
            new_root: env("REMOTE_BACKUP_ROOT_MISSING") == "1",
        },
    )
}
fn streaming(j: &Session) -> bool {
    !j.protocol.is_empty() && Endpoint::current().is_ok_and(|link| link.stream)
}
pub(super) fn merge_changes(path: &Path, updates: Vec<String>) -> Result {
    let mut file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .read(true)
        .mode(0o600)
        .custom_flags(speedbackup_native_rs::O_NOFOLLOW_NATIVE | speedbackup_native_rs::O_NONBLOCK)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(invalid());
    }
    file.lock()?;
    let mut old = String::new();
    io::Read::read_to_string(&mut file, &mut old)?;
    let mut known: BTreeSet<_> = old.lines().collect();
    let mut pending = String::new();
    for name in &updates {
        if known.insert(name.as_str()) {
            if pending.is_empty() && !old.is_empty() && !old.ends_with('\n') {
                pending.push('\n')
            }
            pending.push_str(name);
            pending.push('\n');
        }
    }
    if !pending.is_empty() {
        file.write_all(pending.as_bytes())?;
        file.sync_all()?
    }
    Ok(())
}

pub(super) fn stage_one(j: &Session, name: &str, pkg: &str, src: &Path) -> Result {
    if !leaf(name) || !present(src) {
        return Err(invalid());
    }
    let root = j.work.join(STAGE);
    dir(&root)?;
    let folder = root.join(name);
    dir(&folder)?;
    let out = folder.join(JSON);
    if src == out {
        attach_icon(j, src, name, pkg, streaming(j))?;
        return Ok(());
    }
    let body = fs::read(src)?;
    if body.is_empty() {
        return Err(invalid());
    }
    if present(&out) && fs::read(&out)? == body {
        return Ok(());
    }
    dirty(j, name, pkg, body.len() as u64)?;
    write(&out, &body)
}
fn replace_changed(path: &Path, bytes: &[u8]) -> Result<bool> {
    if path.try_exists()? && fs::read(path)? == bytes {
        return Ok(false);
    }
    write(path, bytes)?;
    Ok(true)
}
fn audit(j: &Session, stage: &Path, base: &str, shrink: bool) -> Result {
    let remote = if j.tmp.join(".remote_filelist_ok").is_file()
        && j.inventory_context("context", base).is_ok()
    {
        let file = j.tmp.join(".remote_files");
        if !file.symlink_metadata()?.is_file() {
            return Err(invalid());
        }
        file
    } else {
        PathBuf::from("-")
    };
    let seed = read(&j.work.join(STATE)).unwrap_or_else(|_| "unknown".into());
    let count = read(&j.work.join(COUNT)).unwrap_or_else(|_| "0".into());
    let prefix = j.root.join("audit");
    let args = vec![
        String::new(),
        "appdetails-bundle-audit".into(),
        text(stage)?.into(),
        text(&remote)?.into(),
        text(&j.work.join(SEED))?.into(),
        seed.trim().into(),
        count.trim().into(),
        text(&prefix)?.into(),
        u8::from(shrink).to_string(),
        text(&j.work.join(BASE))?.into(),
    ];
    let mut receipt = None;
    let mut report = Vec::new();
    let code = appdetails_bundle_audit_report(&args, &mut report, Some(&mut receipt));
    for (src, dest) in [
        ("remote_payload_apps.lst", "remote_payload_apps.lst"),
        (
            "ignored_remote_payload_apps.lst",
            "ignored_remote_payload_apps.lst",
        ),
        ("missing_seed.lst", "missing_seed.lst"),
        ("missing_stage.lst", "missing_stage.lst"),
        ("bad.log", "payload_stale.log"),
        ("stats", "bundle_audit.stats"),
    ] {
        j.diagnostic(
            &j.root.join(format!("audit.{src}")),
            &format!("appdetails_{dest}"),
        );
    }
    let a = receipt.ok_or_else(|| error("index audit incomplete"))?;
    if let Ok(lines) = std::str::from_utf8(&report) {
        for line in lines.lines().filter(|s| clean(s)) {
            log(line)?;
        }
    }
    if code != 0 || !a.accepted {
        ui(
            "0",
            "遠端備份檔案、原有索引與本輪清單不一致，已保留原有索引",
        )?;
        return Err(error(&a.reason));
    }
    let flag = stage.join(".speedbackup_appdetails_bundle_seedless_taint");
    let list = stage.join(".speedbackup_appdetails_bundle_ignored_remote_payload_apps.lst");
    let cache = j.work.join(".appdetails_bundle_seedless_taint");
    if a.tainted {
        let sample = if a.sample.is_empty() {
            "none"
        } else {
            a.sample.as_str()
        };
        let marker=format!("schema=speedbackup.appdetails_bundle_seedless_taint.v1\nseedlessRepair={}\nseedlessTainted=1\nignoredRemotePayloadApps={}\nignoredRemotePayloadSample={sample}\nreason=preserved_legacy_metadata_or_unscoped_remote_payload\norphanCleanup=disabled_until_clean_seed\n",u8::from(a.repair),a.ignored);
        let ignored = fs::read(j.root.join("audit.ignored_remote_payload_apps.lst"))?;
        let flag_changed = replace_changed(&flag, marker.as_bytes())?;
        let list_changed = replace_changed(&list, &ignored)?;
        if flag_changed || list_changed {
            dirty(j, "seedless-taint", "bundle", a.ignored as u64)?
        }
        j.diagnostic(&flag, "appdetails_bundle_seedless_taint.flag");
        write(&cache, b"1\n")?;
    } else {
        if flag.try_exists()? || list.try_exists()? {
            dirty(j, "seedless-taint-clear", "bundle", 0)?;
            remove(&flag)?;
            remove(&list)?;
        }
        remove(&cache)?;
    }
    if a.expansion {
        dirty(j, "seed-expansion", "bundle", a.missing as u64)?
    }
    Ok(())
}
fn receipt_bytes<'a>(line: &'a str, rel: &str) -> Option<&'a str> {
    let mut fields = line.lines().next()?.split('\t');
    for expected in ["SBRESULT", "1", "webdav-stream", "ok"] {
        if fields.next()? != expected {
            return None;
        }
    }
    fields.next()?;
    let n = fields.next()?;
    (!n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()) && fields.next()? == rel).then_some(n)
}
fn fatal(j: &Session, reason: &str, msg: &str) -> Result {
    j.stop_transfer(CANON, 1, reason)?;
    fail(msg)
}
struct Policy<'a> {
    base: &'a str,
    expected: &'a str,
    allow_empty: bool,
    shrink: bool,
    new_root: bool,
}
pub(super) fn checkpoint(j: &Session, missing: bool) -> Result {
    let expected = j.tmp.join(".appdetails_expected");
    let base = backup_directory()?;
    upload(
        j,
        Policy {
            base: &base,
            expected: text(&expected)?,
            allow_empty: false,
            shrink: crate::native_ui::env("REMOTE_APPDETAILS_BUNDLE_ALLOW_SHRINK") == "1",
            new_root: missing,
        },
    )
}

fn upload(j: &Session, p: Policy) -> Result {
    let root = j.work.join(STAGE);
    if !root.try_exists()? {
        if p.expected.is_empty() || read(Path::new(p.expected))?.is_empty() {
            return Ok(());
        }
        return Err(error("missing index stage"));
    }
    if !root.symlink_metadata()?.is_dir() {
        return Err(invalid());
    }
    remove(&j.work.join(PRE))?;
    let manifest = root.join("manifest.tsv");
    remove(&manifest)?;
    ui("3", "正在檢查應用備份索引")?;
    let prefix = j.root.join("manifest");
    let permit = p.allow_empty && p.shrink;
    let args = vec![
        String::new(),
        "appdetails-bundle-manifest".into(),
        text(&root)?.into(),
        text(&prefix)?.into(),
        text(&j.work.join(BASE))?.into(),
        if permit {
            "allow-empty-manual-delete".into()
        } else {
            "deny-empty".into()
        },
        p.expected.into(),
    ];
    let mut lines = Vec::new();
    let code = appdetails_bundle_manifest_report(&args, &mut lines);
    j.diagnostic(
        &j.root.join("manifest.stats"),
        "appdetails_bundle_manifest_rust.stats",
    );
    j.diagnostic(
        &j.root.join("manifest.diag"),
        "appdetails_bundle_preupload_rust_fail.tsv",
    );
    if code != 0 || !(present(&manifest) || permit && manifest.is_file()) {
        if let Some(message) = String::from_utf8_lossy(&lines)
            .lines()
            .find(|s| s.starts_with("本輪備份"))
        {
            ui("0", message)?
        }
        return fatal(
            j,
            "appdetails_bundle_manifest_failed",
            "應用備份索引驗證失敗，已取消上傳",
        );
    }
    let total = read(&manifest)?.lines().count();
    write(&j.work.join(PRE), format!("{total}\n").as_bytes())?;
    progress_step(
        true,
        [
            &total.to_string(),
            &total.to_string(),
            "app_details bundle 批量預檢完成",
            "appdetails_bundle_preupload_json",
        ],
    )?;
    if !p.new_root {
        if let Err(e) = audit(j, &root, p.base, p.shrink) {
            log(&format!("APPDETAILS_BUNDLE_AUDIT_GUARD_BLOCK reason={e}"))?;
            return fatal(
                j,
                "appdetails_bundle_audit_blocked",
                "備份索引覆蓋檢查失敗，停止上傳",
            );
        }
    }
    if !present(&j.work.join(DIRTY)) {
        return ui("2", "應用備份索引 無 JSON 變化，跳過上傳");
    }
    let list = j.root.join("members");
    match upload_ledger::bundle_tarlist(&root, &list) {
        Ok(n) if n == total => (),
        _ => {
            return fatal(
                j,
                "appdetails_bundle_tarlist_failed",
                "應用備份索引 檔案清單建立失敗",
            )
        }
    }
    ui("3", &format!("正在上傳應用備份索引（{total} 筆）"))?;
    if !matches!(
        transfer::generated(j, p.base, CANON, |sink| {
            crate::speedscan::archive_pipeline::index_stream(&root, &list, sink.into())
        }),
        Ok(true)
    ) {
        return fatal(
            j,
            "appdetails_bundle_upload_failed",
            "應用備份索引 上傳失敗",
        );
    }
    let rel = format!("{}/{CANON}", p.base.trim_end_matches('/'));
    let receipt = if j.protocol == "webdav" {
        read(&crate::speedscan::remote_helpers::webdav_receipt(
            &j.tmp, &rel,
        )?)
        .unwrap_or_default()
    } else {
        String::new()
    };
    let expected = receipt_bytes(&receipt, &rel).unwrap_or("");
    ui("3", "正在確認遠端是否已儲存備份索引…")?;
    for attempt in 0..3 {
        if attempt > 0 {
            std::thread::sleep(std::time::Duration::from_secs(1));
        }
        if j.live_file(&rel, Some(expected)).unwrap_or(false) {
            ui("1", "備份索引已上傳，已確認遠端檔案存在且有內容")?;
            if !p.allow_empty {
                if timeline_session::retire_published(j, p.base).is_err() {
                    operation_problem("timeline_remote_cleanup_failed")?;
                }
            }
            return Ok(());
        }
    }
    fatal(
        j,
        "appdetails_bundle_postupload_verify_failed",
        "遠端備份索引未確認存在且非空，已保留本輪暫存",
    )
}

fn valid_item(name: &str) -> bool {
    leaf(name) && !name.contains(['"', ';', '!', '\x60', '|', '<', '>'])
}
fn only_media(tmp: &Path) -> Result<bool> {
    match tmp
        .join(".nonstream_metadata_upload_failed")
        .symlink_metadata()
    {
        Err(e) if e.kind() == io::ErrorKind::NotFound => (),
        _ => return Err(error("metadata upload failed")),
    }
    if present(&tmp.join(".nonstream_metadata_uploaded")) {
        return Ok(false);
    }
    let path = tmp.join(".nonstream_uploaded_files");
    Ok(present(&path) && read(&path)?.lines().all(|l| l.starts_with("Media/")))
}
fn cleanup(tmp: &Path, backup: &Path) -> Result {
    let uploaded = tmp.join(".nonstream_metadata_uploaded");
    if !present(&uploaded)
        || !backup.is_absolute()
        || !backup.symlink_metadata().is_ok_and(|m| m.is_dir())
    {
        return Ok(());
    }
    for path in read(&uploaded)?.lines() {
        let Some(name) = path.strip_suffix("/app_details.json") else {
            continue;
        };
        if !leaf(name) || matches!(name, "Media" | "tools" | "log" | "wifi" | "communications") {
            continue;
        }
        let d = backup.join(name);
        if !d.symlink_metadata().is_ok_and(|m| m.is_dir()) {
            continue;
        }
        let file = d.join(JSON);
        let saved = tmp.join(".nonstream_metadata_saved").join(path);
        if !present(&file)
            || !present(&saved)
            || !fs::read_dir(&d)?.all(|e| e.is_ok_and(|e| e.file_name() == JSON))
        {
            continue;
        }
        if fs::read(&file)? == fs::read(saved)? {
            remove(&file)?
        }
    }
    Ok(())
}
fn saved_snapshot(tmp: &Path, label: &str) -> Result<std::path::PathBuf> {
    if !valid_item(label) {
        return Err(invalid());
    }
    let root = tmp.join(".nonstream_metadata_saved");
    let app = root.join(label);
    let path = app.join(JSON);
    if !root.symlink_metadata()?.is_dir()
        || !app.symlink_metadata()?.is_dir()
        || !path
            .symlink_metadata()
            .is_ok_and(|m| m.is_file() && m.len() > 0)
    {
        return Err(error("missing acknowledged metadata"));
    }
    Ok(path)
}
fn publication_bin<'a>(protocol: &str, active: &str, root: &'a Path) -> Result<&'a Path> {
    if protocol != active
        || !matches!(protocol, "webdav" | "smb")
        || !root.is_absolute()
        || !root.symlink_metadata()?.is_dir()
    {
        return Err(invalid());
    }
    Ok(root)
}
#[test]
fn publication_requires_current_protocol_and_real_tool_directory() -> Result {
    let tmp = Scope::child(&std::env::temp_dir(), "pub-context")?;
    assert!(publication_bin("", "", &tmp.0).is_err());
    assert!(publication_bin("webdav", "smb", &tmp.0).is_err());
    assert!(publication_bin("webdav", "webdav", Path::new("")).is_err());
    let alias = tmp.0.join("link");
    std::os::unix::fs::symlink(&tmp.0, &alias)?;
    assert!(publication_bin("smb", "smb", &alias).is_err());
    assert_eq!(publication_bin("webdav", "webdav", &tmp.0)?, tmp.0);
    Ok(())
}
pub(super) fn publish_nonstream(j: &Session, base: &str, backup: &Path, keep: bool) -> Result {
    let path = crate::native_ui::env("filepath");
    let link = Endpoint::current()?;
    let bin = publication_bin(&j.protocol, &link.protocol, Path::new(&path))?;
    let backup = text(backup)?;
    struct RestoreMode(bool);
    impl Drop for RestoreMode {
        fn drop(&mut self) {
            let _ = connection::update(|link| link.stream = self.0);
        }
    }
    connection::update(|link| link.stream = true)?;
    let _mode = RestoreMode(link.stream);
    nonstream(
        &Index { j, bin },
        base,
        backup,
        if keep { "1" } else { "0" },
    )
}
fn nonstream(index: &Index, base: &str, backup: &str, keep: &str) -> Result {
    let j = index.j;
    if only_media(j.tmp)? {
        return Ok(());
    }
    let files = j.tmp.join(".nonstream_metadata_files");
    j.list(base, &files)?;
    if !present(&files) {
        return Err(error("empty remote inventory"));
    }
    remove(&j.tmp.join(".remote_filelist_ok"))?;
    copy(&files, &j.tmp.join(".remote_files"))?;
    j.inventory_context("bind", base)?;
    write(&j.tmp.join(".remote_filelist_ok"), b"")?;
    let name = upload_ledger::resolve_bundle(&files, true)?;
    let stage = j.work.join(STAGE);
    let bundled = !name.is_empty();
    if bundled {
        index.seed(base, &stage, name, "")?
    } else {
        reset(j)?;
        index.replace_stage(&stage, None)?;
        state(j, "missing", "0")?;
    }
    // Keep pending changes until the remote publication is confirmed.
    // Rebuild both input lists on every attempt. This writes no acknowledgments
    // and never advances the ledger on a partial download.
    upload_ledger::index_plan(j.tmp, &files, bundled)?;
    let selected = j.tmp.join(".nonstream_metadata_selected");
    let expected = j.tmp.join(".nonstream_appdetails_expected");
    let rows = read(&selected)?;
    for (i, row) in rows.lines().enumerate() {
        let (saved, rel) = row.split_once('\t').ok_or_else(invalid)?;
        let label = rel
            .strip_suffix("/app_details.json")
            .filter(|s| valid_item(s))
            .ok_or_else(invalid)?;
        let src = match saved {
            "1" => saved_snapshot(j.tmp, label)?,
            "0" => {
                let tmp = j.root.join(format!("app-{i}"));
                j.download_file(&format!("{base}/{rel}"), &tmp)?;
                tmp
            }
            _ => return Err(invalid()),
        };
        if !present(&src) {
            return Err(error("missing acknowledged metadata"));
        }
        let _: serde_json::Value = serde_json::from_str(&read(&src)?)?;
        stage_one(j, label, "", &src)?;
    }
    remove(&selected)?;
    if !bundled && rows.is_empty() && !present(&expected) {
        return Ok(());
    }
    batch_icons(j, &stage, false, "", None)?;
    upload(
        j,
        Policy {
            base,
            expected: text(&expected)?,
            allow_empty: false,
            shrink: false,
            new_root: false,
        },
    )?;
    remove(&j.work.join(DIRTY))?;
    if keep != "1" && !keep.eq_ignore_ascii_case("true") {
        cleanup(j.tmp, Path::new(backup))?
    }
    let env = crate::native_ui::env;
    if system_session::retention(
        j,
        true,
        "",
        &env("_SELECTION_CONFIRMED_KIND"),
        &env("backup_messages"),
        &env("backup_calllogs"),
    )
    .is_err()
    {
        ui("2", "舊通訊世代清理未完成，下次重試")?;
    }
    ui("1", "非串流備份 備份索引 已就緒")
}
#[path = "../remote/stream_restore.rs"]
mod stream_restore;
pub(super) fn prepare_backup(
    j: &Session,
    bin: &Path,
    base: &str,
    selected: bool,
    missing: bool,
) -> Result {
    prepare(&Index { j, bin }, base, selected, missing)
}
fn prepare(index: &Index<'_>, base: &str, selected: bool, missing: bool) -> Result {
    let j = index.j;
    let stage = j.work.join(STAGE);
    index.replace_stage(&stage, None)?;
    if !selected {
        return Ok(());
    }
    if j.protocol == "webdav" && missing {
        reset(j)?;
        return state(j, "missing", "0");
    }
    let message = "預掃遠端 app_details bundle...";
    ui("3", message)?;
    log(&format!(
        "BUSY_STEP tag=prepare_remote_bundle_map msg={}",
        tr(message)
    ))?;
    crate::native_ui::session_notify("indeterminate", "0", "0", &tr(message));
    if let Err(e) = index.seed(base, &stage, "", "") {
        if read(&j.work.join(STATE))?.trim() != "missing" {
            ui("0", "遠端 metadata 讀取失敗，禁止覆蓋既有索引")?;
            return Err(e);
        }
    }
    let n = read(&j.work.join(COUNT))?;
    ui("2", &format!("遠端索引中有 {} 個應用的備份紀錄", n.trim()))
}

pub(super) fn run(j: &Session, args: &[String]) -> Result {
    let [bin, cmd, params @ ..] = args else {
        return Err(invalid());
    };
    let index = Index {
        j,
        bin: Path::new(bin),
    };
    match (cmd.as_str(), params) {
        ("stream-stage", [base, root, selected, confirmed, media]) => stream_restore::prepare(
            &index,
            base,
            root,
            selected,
            confirmed == "1",
            media == "true",
        ),
        ("stream-stage", [base, list]) => stream_restore::stage(&index, base, list),
        ("icons", [path, single]) => batch_icons(j, Path::new(path), true, single, None),
        ("check", [path]) => check(Path::new(path)),
        ("refresh", [path]) => refresh(&index, Path::new(path), "", false),
        ("remote-refresh", [base, kind]) if !base.is_empty() => {
            j.endpoint(true)?;
            refresh(&index, &j.work.join(STAGE), base, kind == "icons")
        }
        ("ready", []) => {
            if !ready(j.work) {
                return Err(invalid());
            }
            Ok(())
        }
        ("stage", [label, pkg, path]) => stage_one(j, label, pkg, Path::new(path)),
        ("extract", [src, dest]) => index
            .replace_stage(Path::new(dest), Some(Path::new(src)))
            .map(drop),
        ("merge", [stage, dest, mode, items]) => {
            merge(Path::new(stage), Path::new(dest), mode, items)
        }
        ("fetch", [base, dest, name, source]) => {
            match index.fetch(base, Path::new(dest), name, source)? {
                Some(_) => Ok(()),
                None if source == "known" => Err(error("missing index")),
                None => session_code("2"),
            }
        }
        ("appdetails-seed-index", [base, dest, name, snapshot]) => {
            let stage = if dest.is_empty() {
                j.work.join(STAGE)
            } else {
                PathBuf::from(dest)
            };
            if !snapshot.is_empty() {
                return Err(invalid());
            }
            index.seed(base, &stage, name, "")
        }
        ("prepare", [base, selected, missing]) => {
            prepare(&index, base, selected == "1", missing == "1")
        }
        ("upload", [base, expected, empty, shrink, missing]) => upload(
            j,
            Policy {
                base,
                expected,
                allow_empty: empty == "1",
                shrink: shrink == "1",
                new_root: missing == "1",
            },
        ),
        ("nonstream", [base, backup, keep]) => nonstream(&index, base, backup, keep),
        _ => Err(invalid()),
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn icon_merge_preserves_existing_unterminated_name() -> Result {
        let scope = Scope::child(&std::env::temp_dir(), "test-icon")?;
        let path = scope.0.join(".changed_apps");
        fs::write(&path, "第一個")?;
        merge_changes(&path, vec!["第一個".into(), "App B".into(), "App B".into()])?;
        assert_eq!(fs::read_to_string(&path)?, "第一個\nApp B\n");
        let link = scope.0.join("redirect");
        std::os::unix::fs::symlink(&path, &link)?;
        assert!(merge_changes(&link, vec!["other".into()]).is_err());
        Ok(())
    }
    #[test]
    fn preferred_archive() {
        assert_eq!(options(LEGACY).ok(), Some(vec![LEGACY, CANON]));
        assert_eq!(options("").ok(), Some(vec![CANON, LEGACY]));
        assert!(options("a/../b").is_err());
    }
    #[test]
    fn receipt_is_scoped() {
        let line = "SBRESULT\t1\twebdav-stream\tok\t200\t90\tB/app_details_bundle.tar.zst\n";
        assert_eq!(
            receipt_bytes(line, "B/app_details_bundle.tar.zst"),
            Some("90")
        );
        assert_eq!(receipt_bytes(line, "A/app_details_bundle.tar.zst"), None);
    }
    #[test]
    fn failed_upload_precedes_media_shortcut() -> Result {
        let tmp = Scope::child(&std::env::temp_dir(), "index-media")?;
        write(&tmp.0.join(".nonstream_uploaded_files"), b"Media/a.tar\n")?;
        assert!(only_media(&tmp.0)?);
        write(&tmp.0.join(".nonstream_metadata_upload_failed"), b"")?;
        assert!(only_media(&tmp.0).is_err());
        Ok(())
    }
    #[test]
    fn acknowledged_metadata_requires_its_saved_snapshot() -> Result {
        let tmp = Scope::child(&std::env::temp_dir(), "snapshot")?;
        let files = tmp.0.join("files");
        write(&files, b"App A/data.tar\nApp A/app_details.json\n")?;
        write(
            &tmp.0.join(".nonstream_metadata_uploaded"),
            b"App A/app_details.json\n",
        )?;
        upload_ledger::index_plan(&tmp.0, &files, false)?;
        assert_eq!(
            read(&tmp.0.join(".nonstream_metadata_selected"))?,
            "1\tApp A/app_details.json\n"
        );
        let app = tmp.0.join(".nonstream_metadata_saved/App A");
        dir(&app)?;
        assert!(saved_snapshot(&tmp.0, "App A").is_err());
        std::os::unix::fs::symlink(&files, app.join(JSON))?;
        assert!(saved_snapshot(&tmp.0, "App A").is_err());
        Ok(())
    }
    #[test]
    fn cleanup_keeps_replaced_and_shared() -> Result {
        let tmp = Scope::child(&std::env::temp_dir(), "index-cleanup")?;
        let backup = tmp.0.join("backup");
        let saved = tmp.0.join(".nonstream_metadata_saved");
        for name in ["A", "B", "C"] {
            for root in [&backup, &saved] {
                dir(&root.join(name))?;
                write(&root.join(name).join(JSON), b"{}")?
            }
        }
        write(&backup.join("B").join(JSON), b"new")?;
        write(&backup.join("C/user.tar"), b"content")?;
        write(
            &tmp.0.join(".nonstream_metadata_uploaded"),
            b"A/app_details.json\nB/app_details.json\nC/app_details.json\n",
        )?;
        cleanup(&tmp.0, &backup)?;
        assert!(!backup.join("A").join(JSON).exists());
        assert_eq!(read(&backup.join("B").join(JSON))?, "new");
        assert!(present(&backup.join("C").join(JSON)));
        Ok(())
    }
}

use super::super::super::{
    check_json_rows, collect_appdetails_paths, describe_health, json_document_parse_ok, profile,
    shell_helpers,
};
#[derive(Default)]
pub(super) struct Health {
    issues: Vec<String>,
    hints: Vec<String>,
    drops: BTreeSet<String>,
    summary: Vec<String>,
    total: usize,
    invalid: usize,
    missing: usize,
}
fn health_message(level: &str, line: &str) -> Result {
    if let Some((label, rest)) = line.split_once(" (遠端): app_details.json ") {
        if let Some((reason, file)) = rest.rsplit_once(" (") {
            return ui_raw(
                level,
                &format!(
                    "{label} ({}): app_details.json {} ({file}",
                    tr("遠端"),
                    tr(reason)
                ),
            );
        }
    }
    if let Some((label, message)) = line.split_once(':') {
        return ui_raw(level, &format!("{label}:{}", tr(message)));
    }
    ui(level, line)
}
impl Health {
    pub(super) fn inspect(&mut self, label: &str, body: &str) {
        let h = describe_health(body);
        if !h.issue.is_empty() {
            self.issues.push(format!("{label}:{}", h.issue))
        }
        if !h.hint.is_empty() {
            self.hints.push(format!("{label}:{}", h.hint))
        }
        self.summary.push(format!(
            "{label}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            h.pkg,
            h.ver,
            h.state_count,
            h.legacy_count,
            h.ssaid_count,
            h.schema_ok,
            h.items_ok,
            h.nullable_ok
        ));
    }
    pub(super) fn dropped(&mut self, label: &str, key: &str, missing: bool) {
        let reason = if missing {
            "缺失或下載失敗"
        } else {
            "無效/下載不完整"
        };
        self.drops.insert(format!(
            "{label} (遠端): app_details.json {reason} ({key}/app_details.json)"
        ));
    }
    pub(super) fn local(&mut self, label: &str, file: &Path) -> Result {
        self.total += 1;
        if !present(file) {
            self.missing += 1;
            self.issues
                .push(format!("{label}: app_details.json 不存在或為空"));
        } else {
            match read(file) {
                Ok(body) if json_document_parse_ok(&body) => self.inspect(label, &body),
                _ => {
                    self.invalid += 1;
                    self.issues
                        .push(format!("{label}: json 格式損壞 (無法解析)"));
                    self.summary.push(format!(
                        "{label}\t\t\t0\t0\t0\tfalse\tfalse\tfalse\tparse_error"
                    ))
                }
            }
        }
        Ok(())
    }
    pub(super) fn report(&self, j: &Session, remote: Option<(usize, usize, usize)>) -> Result {
        let issues = self.issues.len();
        let hints = self.hints.len();
        if j.debug.is_dir() {
            if hints > 0 {
                let _ = write(
                    &j.debug.join("json_health_hints.log"),
                    format!("{}\n", self.hints.join("\n")).as_bytes(),
                );
            }
            if remote.is_none() {
                let stats=format!("total\t{}\nok\t{}\ninvalid\t{}\nmissing\t{}\nissues\t{issues}\nhints\t{hints}\nrows\t{}\n",self.total,self.total-self.invalid-self.missing,self.invalid,self.missing,self.summary.len());
                let _ = write(
                    &j.debug.join("json_health_batch_stats.tsv"),
                    stats.as_bytes(),
                );
                let _ = write(
                    &j.debug.join("json_health_batch_summary.tsv"),
                    format!("{}\n", self.summary.join("\n")).as_bytes(),
                );
            }
        }
        if issues + hints > 0 || remote.is_some() {
            ui("3", "正在檢查備份資料格式")?
        }
        if issues > 0 {
            ui(
                "0",
                &format!("⚠️ 發現 {issues} 個app的app_details.json缺少必要欄位:"),
            )?;
            for issue in &self.issues {
                health_message("0", issue)?
            }
            ui("0", "上述app建議重新執行一次備份以補全資訊")?;
        }
        if hints > 0 {
            ui(
                "2",
                &format!("{hints} 個app為舊版或精簡格式，或缺少次要欄位（非阻斷）"),
            )?;
            for hint in self.hints.iter().take(20) {
                health_message("2", hint)?
            }
            if hints > 20 {
                ui("2", &format!("其餘 {} 筆已省略，非阻斷", hints - 20))?
            }
        }
        if let Some((checked, total, drops)) = remote {
            if drops > 0 {
                ui(
                    "2",
                    &format!("遠端app_details無效或下載不完整 {drops} 個，已略過，不納入損壞回報"),
                )?;
                for dropped in &self.drops {
                    health_message("2", dropped)?
                }
            } else if issues + hints == 0 && checked == total {
                ui("1", &format!("✅ JSON健全度檢查通過 {checked}/{total}"))?
            }
        }
        Ok(())
    }
}
fn check(root: &Path) -> Result {
    let paths = collect_appdetails_paths(root)?;
    if paths.is_empty() {
        crate::speedscan::applist_web::tool_result(
            "Check_json",
            serde_json::json!({"total":0,"normal":0,"items":[]}),
        );
        return ui("0", "找不到任何 app_details.json");
    }
    let mut issues = Vec::new();
    let mut damaged = Vec::new();
    let phase = tr("JSON 結構檢查");
    let rows = check_json_rows(&paths, Some("4"), |done, total| {
        crate::native_ui::archive_event(&format!(
            "WEBUI_EVENT OVERLAY_ITEM\tjson_check\t{done}/{total}\t-\t{phase}\n"
        ));
    })?;
    if rows.len() != paths.len() {
        return fail("JSON 結構檢查未完整結束");
    }
    for (status, label, path) in rows {
        if status != "OK" {
            issues.push(serde_json::json!({"path":path,"status":status}));
        }
        match status {
            "OK" => (),
            "SCHEMA_WARN" => ui_raw(
                "2",
                &format!(
                    "{text0}{label}{text1}",
                    text0 = tr("JSON schema 提示: "),
                    text1 = tr(" 核心欄位/nullable/app_state 結構不完整（非阻斷）")
                ),
            )?,
            "CORRUPT" => {
                ui_raw(
                    "0",
                    &format!("{text0}{label}", text0 = tr("JSON結構損壞或格式錯誤: ")),
                )?;
                damaged.push(path)
            }
            _ => return Err(invalid()),
        }
    }
    crate::speedscan::applist_web::tool_result(
        "Check_json",
        serde_json::json!({"total":paths.len(),"normal":paths.len()-issues.len(),"corrupt":damaged.len(),"items":issues}),
    );
    let count = paths.len().to_string();
    progress_step(
        false,
        [&count, &count, "JSON結構檢查", "json_structure_check"],
    )?;
    let _ = crate::native_ui::plain(&backup::display::total_time(""));
    if damaged.is_empty() {
        ui("1", "恭喜~~全數 JSON 結構正常")
    } else {
        ui("0", "以下 JSON 檔損壞:")?;
        for path in damaged {
            ui_raw("0", &path)?
        }
        Err(error("corrupt metadata"))
    }
}
fn refresh_one(j: &Session, file: &Path, label: &str, remote: bool) -> Result<bool> {
    let old = read(file)?;
    let (entry, pkg) = profile::refresh_identity(&old).map_err(io::Error::other)?;
    let Some(state) = shell_helpers::tsv_kv_get(&j.tmp.join(".pkg_appstate"), &pkg, None)? else {
        return Ok(false);
    };
    let Some(out) =
        profile::refreshed_document(&old, &entry, &pkg, &state).map_err(io::Error::other)?
    else {
        return Ok(false);
    };
    publish_file::publish_bytes_guarded(out.as_bytes(), file, None, true, &mut || {
        if read(file)? != old {
            return Err(error("metadata changed during refresh"));
        }
        Ok(())
    })?;
    if remote {
        dirty(j, label, &pkg, out.len() as u64)?
    }
    ui_raw(
        "1",
        &format!(
            "{text0}{label} ({pkg}{text1}",
            text0 = tr("重生JSON: "),
            text1 = tr(", Size/apk版本/備份時間/SSAID未更新)")
        ),
    )?;
    Ok(true)
}
fn refresh(ix: &Index, root: &Path, base: &str, icons: bool) -> Result {
    let j = ix.j;
    let remote = !base.is_empty();
    if remote {
        ix.seed(base, root, "", "")?;
        remove(&j.work.join(DIRTY))?;
        remove(&j.work.join(PRE))?;
    }
    let mut files = collect_appdetails_paths(root)?;
    if remote {
        files.retain(|f| f.parent() != Some(root))
    }
    if files.is_empty() {
        return fail("找不到可更新的 app_details.json");
    }
    let pkgs: BTreeSet<_> = files
        .iter()
        .filter_map(|f| {
            profile::refresh_identity(&read(f).ok()?)
                .ok()
                .map(|(_, p)| p)
        })
        .collect();
    let mut done = 0;
    let mut skipped = 0;
    let mut failed = 0;
    if icons {
        let dirpath = j.root.join("icons");
        dir(&dirpath)?;
        let list = j.root.join("packages");
        write(
            &list,
            pkgs.into_iter()
                .map(|p| format!("{p}\n"))
                .collect::<String>()
                .as_bytes(),
        )?;
        let _ = icon_request(&list, &dirpath, "refresh");
        for row in profile::icon_updates(text(root)?, text(&dirpath)?).map_err(io::Error::other)? {
            if row.status == 1 {
                dirty(j, &row.name, &row.package, row.size)?;
                done += 1
            } else {
                skipped += 1
            }
        }
    } else {
        if prescan::metadata_state(j, pkgs).is_err() {
            return fail("Dex AppState預掃不可用，無法重新生成 JSON");
        }
        for (i, file) in files.iter().enumerate() {
            let label = file
                .parent()
                .and_then(Path::file_name)
                .and_then(|n| n.to_str())
                .ok_or_else(invalid)?;
            ui_raw("3", &format!("[{}/{}] {label}", i + 1, files.len()))?;
            match refresh_one(j, file, label, remote) {
                Ok(true) => done += 1,
                Ok(false) => {
                    skipped += 1;
                    ui_raw(
                        "3",
                        &format!(
                            "{text0}{label}{text1}",
                            text0 = tr("跳過: "),
                            text1 = tr(" 目前裝置無法產生 Dex AppState 快照")
                        ),
                    )?
                }
                Err(e) => {
                    failed += 1;
                    ui_raw(
                        "0",
                        &format!("{text0}{label}", text0 = tr("重新生成失敗: ")),
                    )?;
                    log(&format!("JSON_REFRESH_FAIL label={label} reason={e}"))?
                }
            }
        }
    }
    if remote && done > 0 {
        upload(
            j,
            Policy {
                base,
                expected: "",
                allow_empty: false,
                shrink: false,
                new_root: false,
            },
        )?;
    }
    if icons && failed == 0 {
        if let Some(module) = cache_dir("MODDIR") {
            if let Some(list) = ["appList_network.json", "appList_network.txt"]
                .into_iter()
                .map(|n| module.join(n))
                .find(|p| p.is_file())
            {
                let _ = super::super::super::applist_web::build_icon_map(&[
                    "--icon-map".into(),
                    text(&list)?.into(),
                    text(root)?.into(),
                ]);
            }
        }
    }
    let what = if icons {
        "遠端 icon 更新"
    } else if remote {
        "遠端JSON重生"
    } else {
        "本地JSON重生"
    };
    ui(
        if failed == 0 { "1" } else { "0" },
        &format!("{what}完成: 成功={done} 跳過={skipped} 失敗={failed}"),
    )?;
    if failed == 0 {
        Ok(())
    } else {
        Err(error("partial metadata refresh"))
    }
}
