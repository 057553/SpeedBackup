//! Transfer plans own their managed DAV jobs and SMB children.
#[path = "dav_job.rs"]
mod dav_job;
#[path = "../tasks/pack.rs"]
pub(super) mod pack;
#[path = "staged_upload.rs"]
mod staged_upload;
use super::super::super::{
    applist_web, backup_storage, debug_archive, smb_groups,
    smb_runtime::{self, SmbAction},
    upload_ledger, upload_targets, webdav_plan,
};
use super::*;
use crate::io_trace::IoTrace;
pub(super) use dav_job::request as dav;
pub(super) use dav_job::wifi;
use dav_job::Job as DavJob;
pub(super) use staged_upload::{generated, staged};
use std::time::{Duration, Instant};

fn ensure(b: bool) -> Result {
    if b {
        Ok(())
    } else {
        Err(invalid())
    }
}
use super::connection::Endpoint as Link;
impl Link {
    fn resolved(&self, protocol: &str, url: &str) -> Result {
        use crate::speedscan::{remote_control, remote_link};
        let (host, port) = remote_control::endpoint(protocol, url)?;
        if protocol == "smb" {
            smb_runtime::remote_path(url)?;
        }
        if !self.automatic {
            ensure(
                self.url == url.trim_end_matches('/')
                    && remote_link::mac(&self.peer)
                    && remote_link::observe(&host, true)
                        .is_some_and(|(iface, _, peer)| iface == self.iface && peer == self.peer),
            )?;
        } else {
            ensure(!self.pin.is_empty())?;
        }
        // Refresh the launcher's endpoint and SMB scope even after rediscovery
        // of the same URL. Only authenticated addresses reach this point.
        self.resolved_address(protocol, url, &host, port)?;
        Ok(())
    }
}
fn route_changed(flag: &str, limit: Duration) -> Result<bool> {
    if flag.is_empty() {
        return Ok(false);
    }
    let path = Path::new(flag);
    ensure(path.is_absolute())?;
    let pending = format!("{flag}.pending");
    let start = Instant::now();
    loop {
        match path.symlink_metadata() {
            Ok(m) => {
                ensure(m.is_file())?;
                if m.len() > 0 {
                    return Ok(true);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            Err(e) => return Err(e),
        }
        let epoch = match fs::read_to_string(&pending) {
            Ok(value) => value,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(e),
        };
        let id = epoch.trim_end_matches('\n');
        ensure(!id.is_empty() && id.bytes().all(|b| b.is_ascii_digit()))?;
        let remaining = limit.saturating_sub(start.elapsed()).as_millis();
        let wake = format!("{flag}.resume.{id}");
        if remaining == 0
            || speedbackup_native_rs::wait_created_quiet(Path::new(&wake), remaining as i64) != 0
        {
            return Err(io::ErrorKind::TimedOut.into());
        }
        // A wake can also signal a fatal transition. Never infer success
        // from the marker alone or spin on an abandoned epoch.
        if fs::read_to_string(&pending).is_ok_and(|now| now == epoch) {
            if path.metadata().is_ok_and(|m| m.len() > 0) {
                return Ok(true);
            }
            return Err(invalid());
        }
    }
}

fn bound_target(protocol: &str, link: &Link) -> Result {
    use crate::speedscan::remote_health;
    let conf = crate::native_ui::env("conf_path");
    let conf = Path::new(&conf);
    ensure(conf.is_absolute() && link.health.is_absolute())?;
    let url = match remote_health::ready_target(conf, &link.health, &link.pin)? {
        Some(url) => url,
        None => remote_health::await_transfer(conf, &link.health, &link.pin)?,
    };
    link.resolved(protocol, &url)
}

pub(super) fn interrupted(tmp: &Path, site: &str, rel: &str, stream: bool) -> Result<bool> {
    let link = Link::current()?;
    if link.protocol.is_empty() || (stream && !link.stream) {
        return Ok(false);
    }
    let protocol = link.protocol.as_str();
    ensure(matches!(protocol, "webdav" | "smb"))?;
    let flag = text(&link.flag)?;
    let reason = if !link.pin.is_empty() {
        if bound_target(protocol, &link).is_ok() {
            return Ok(false);
        }
        "remote destination could not be verified"
    } else {
        match route_changed(flag, Duration::from_secs(17)) {
            Ok(false) => return Ok(false),
            Ok(true) => {
                "LAN route/address changed during remote operation; fast-fail without retry"
            }
            Err(_) => "LAN recovery was not confirmed",
        }
    };
    Session::stop_at(tmp, rel, 126, reason)?;
    if present(&link.flag) {
        ui("0","遠端連線／LAN 路由／伺服器狀態已變更，為避免備份或恢復資料不完整，已立即中止本輪流程；請確認 Wi-Fi、IP 位址與遠端伺服器後重新執行。")?;
    }
    log(&format!("REMOTE_CONNECTIVITY_FAST_FAIL where={site} rel={rel} reason={reason} type={protocol} policy=fast-fail-no-retry"))?;
    Ok(true)
}

#[test]
fn route_wake_never_overrides_fatal_or_invalid_epoch() -> Result {
    let dir = std::env::temp_dir().join(format!("lan-guard-{}", std::process::id()));
    fs::create_dir_all(&dir)?;
    let flag = dir.join("change");
    let path = text(&flag)?;
    let limit = Duration::from_millis(80);
    assert!(!route_changed(path, limit)?);
    fs::write(dir.join("change.pending"), "../invalid")?;
    assert!(route_changed(path, limit).is_err());
    fs::write(dir.join("change.pending"), "7\n")?;
    fs::write(dir.join("change.resume.7"), "")?;
    assert!(route_changed(path, limit).is_err());
    fs::write(&flag, "changed\n")?;
    assert!(route_changed(path, limit)?);
    fs::remove_dir_all(dir)
}

impl Session<'_> {
    pub(super) fn resolve_endpoint(&self) -> Result {
        use crate::native_ui::env;
        use crate::speedscan::{remote_control, remote_health};
        let link = Link::current()?;
        if !link.pin.is_empty() {
            return bound_target(&self.protocol, &link)
                .or_else(|_| fail("無法驗證本輪選定的遠端位置，已停止本次操作"));
        }
        let conf = env("conf_path");
        let fresh = if !link.health.as_os_str().is_empty() {
            if !remote_health::ready(Path::new(&conf), &link.health) {
                return fail("自動地址未確認，已停止本次操作");
            }
            None
        } else if link.automatic {
            if link.known(&self.protocol) {
                return Ok(());
            }
            let root = env("MODDIR");
            ensure(Path::new(&conf).is_absolute() && Path::new(&root).is_absolute())?;
            let url = remote_control::resolve_address(&[conf, root, env("SB_ROOT_USER")])
                .inspect_err(|_| {
                    let _ = ui("0", "自動地址未確認，已停止本次操作");
                })?;
            ensure(!url.is_empty())?;
            Some(url)
        } else {
            return Ok(());
        };
        let loaded = Link::reload(&self.protocol).inspect_err(|_| {
            let _ = ui("0", "無法重新驗證遠端設定，已停止本次操作");
        })?;
        if loaded.is_empty()
            || fresh.is_some_and(|u| u.trim_end_matches('/') != loaded.trim_end_matches('/'))
        {
            return fail("遠端地址與本輪驗證結果不符，已停止本次操作");
        }
        Ok(())
    }
}

fn reconnect(j: &Session, link: &Link) -> Result<bool> {
    if link.pin.is_empty() {
        return Ok(false);
    }
    let conf = crate::native_ui::env("conf_path");
    ensure(Path::new(&conf).is_absolute() && link.health.is_absolute())?;
    let Ok(url) =
        crate::speedscan::remote_health::await_transfer(Path::new(&conf), &link.health, &link.pin)
    else {
        return Ok(false);
    };
    Ok(link.resolved(&j.protocol, &url).is_ok())
}
pub(super) fn download_retry(j: &Session, rel: &str) -> Result<bool> {
    ui_raw("3", &format!("{}{rel}", tr("下載中斷，等待驗證遠端位置：")))?;
    if !reconnect(j, &Link::current()?)? {
        return Ok(false);
    }
    ui_raw(
        "3",
        &format!("{} {rel}", tr("遠端連線已驗證，從頭重新下載")),
    )?;
    Ok(true)
}
fn number(s: &str) -> Result<u64> {
    s.parse().map_err(io::Error::other)
}
pub(super) fn safe(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with('.')
        && !s.chars().any(char::is_control)
        && !s.contains(['/', '\\', '"', ';', '!', '\x60', '|', '<', '>'])
}
fn relative(s: &str) -> bool {
    s.split('/').all(safe)
}
pub(super) fn metadata_dir(protocol: &str, dir: &str) -> bool {
    let Some((base, key)) = dir.rsplit_once('/') else {
        return false;
    };
    relative(base)
        && !matches!(key, "" | "." | "..")
        && !key.chars().any(char::is_control)
        && !key.contains(['/', '\\', '"', ';', '\x60', '|', '<', '>'])
        && (protocol == "webdav" || protocol == "smb" && !key.contains(['!', '?', '*', ':']))
}
#[test]
fn health_keys_preserve_path_boundaries() {
    assert!(metadata_dir("webdav", "backup/.private!"));
    assert!(metadata_dir("smb", "backup/.private"));
    let rows = ["backup/App!", "backup/App?", "backup/App:", "backup/Next"];
    assert_eq!(
        rows.map(|dir| metadata_dir("smb", dir)),
        [false, false, false, true]
    );
    assert!(!metadata_dir("webdav", "backup/.."));
    assert!(!metadata_dir("webdav", "backup/../file"));
}
fn media(s: &str) -> bool {
    s.ends_with(".tar") || s.ends_with(".tar.zst")
}
fn exists(p: &Path) -> Result<bool> {
    match p.symlink_metadata().optional_at("transfer.stat", p) {
        Ok(m) => {
            ensure(!m.is_symlink())?;
            Ok(true)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}
fn children(p: &Path) -> Result<Vec<String>> {
    let mut v = Vec::new();
    for entry in fs::read_dir(p).at("transfer.list", p)? {
        let e = entry?;
        let name = e.file_name().into_string().map_err(|_| invalid())?;
        if !name.starts_with('.') {
            v.push(name)
        }
    }
    v.sort();
    Ok(v)
}
fn sync(p: &Path) -> Result {
    fs::File::open(p)
        .at("transfer.open", p)?
        .sync_all()
        .at("transfer.sync", p)
}
fn move_entry(a: &Path, b: &Path) -> Result {
    fs::rename(a, b).at("transfer.rename", b)?;
    let dst = b.parent().ok_or_else(invalid)?;
    let src = a.parent().ok_or_else(invalid)?;
    sync(dst)?;
    if dst != src {
        sync(src)?
    }
    Ok(())
}
fn tx_rel(r: &str) -> bool {
    match r.split_once('/') {
        None => safe(r),
        Some((d, f)) => matches!(d, "Media" | "communications") && safe(f),
    }
}
struct Transaction {
    dest: PathBuf,
    tx: PathBuf,
}
impl Transaction {
    fn at(dest: &Path) -> Result<Self> {
        ensure(
            dest.is_absolute()
                && dest.parent().is_some()
                && !dest
                    .components()
                    .any(|c| matches!(c, std::path::Component::ParentDir)),
        )?;
        exists(dest)?;
        Ok(Self {
            dest: dest.into(),
            tx: dest.join(".sb_download_txn"),
        })
    }
    fn path(&self, r: &str) -> Result<(PathBuf, PathBuf, PathBuf)> {
        ensure(tx_rel(r))?;
        let d = self.dest.join(r);
        let o = self.tx.join("old").join(r);
        let n = self.tx.join("new").join(r);
        for p in [&o, &d, &n] {
            exists(p.parent().ok_or_else(invalid)?)?;
            exists(p)?;
        }
        Ok((d, o, n))
    }
    fn recover(&self) -> Result {
        let t = &self.tx;
        if !exists(t)? {
            return Ok(());
        }
        ensure(t.is_dir())?;
        let plan = t.join("plan");
        let marker = t.join("committed");
        if exists(&marker)? {
            ensure(marker.is_file())?;
        } else if exists(&plan)? {
            // Before plan publication an interrupted mkdir is harmless. Once
            // published, missing rollback roots are evidence of corruption.
            for sub in ["old", "new"] {
                ensure(t.join(sub).symlink_metadata()?.is_dir())?;
            }
            let raw = read(&plan)?;
            ensure(!raw.is_empty() && raw.ends_with('\n'))?;
            let mut seen = BTreeSet::new();
            let mut steps = Vec::new();
            for row in raw.lines() {
                let (had, r) = row.split_once('\t').ok_or_else(invalid)?;
                ensure(matches!(had, "0" | "1") && seen.insert(r))?;
                let (d, o, n) = self.path(r)?;
                let saved = exists(&o)?;
                let live = exists(&d)?;
                let staged = exists(&n)?;
                ensure(if had == "1" {
                    if saved {
                        live != staged
                    } else {
                        live && staged
                    }
                } else {
                    !saved && live != staged
                })?;
                steps.push((d, o, n, saved, live && (saved || had == "0")));
            }
            for (d, o, n, saved, retract) in steps {
                if retract {
                    move_entry(&d, &n)?
                }
                if saved {
                    move_entry(&o, &d)?
                }
            }
        }
        // All rollback moves have synced their parents, or the commit marker
        // is present. Durably retire the plan BEFORE removing either tree.
        // A crash during cleanup leaves a discoverable, planless transaction
        // that recovery can retry without replaying a partial rollback.
        if exists(&plan)? {
            fs::remove_file(&plan).at("transfer.retire", &plan)?;
        }
        sync(t)?;
        fs::remove_dir_all(t).at("transfer.cleanup", t)?;
        sync(&self.dest)
    }
    fn commit(&self) -> Result {
        let t = &self.tx;
        let new = t.join("new");
        let mut rels = vec![];
        for top in children(&new)? {
            ensure(safe(&top) && exists(&new.join(&top))?)?;
            if matches!(top.as_str(), "Media" | "communications") {
                exists(&self.dest.join(&top))?;
                fs::create_dir_all(self.dest.join(&top))?;
                fs::create_dir(t.join("old").join(&top))?;
                for leaf in children(&new.join(&top))? {
                    let r = format!("{top}/{leaf}");
                    ensure(new.join(&r).symlink_metadata()?.is_file())?;
                    rels.push(r)
                }
            } else {
                rels.push(top)
            }
        }
        ensure(!rels.is_empty())?;
        let mut plan = String::new();
        let mut steps = vec![];
        for r in rels {
            let (d, o, n) = self.path(&r)?;
            let had = exists(&d)?;
            ensure(!exists(&o)? && exists(&n)?)?;
            plan.push_str(&format!("{}\t{r}\n", u8::from(had)));
            steps.push((d, o, n, had))
        }
        let draft = t.join("plan.build");
        fs::write(&draft, plan).at("transfer.plan.write", &draft)?;
        sync(&draft)?;
        sync(&self.dest)?;
        sync(&t.join("old"))?;
        sync(&new)?;
        move_entry(&draft, &t.join("plan"))?;
        for (d, o, n, had) in steps {
            if had {
                move_entry(&d, &o)?
            }
            move_entry(&n, &d)?
        }
        let mark = t.join("committed");
        fs::File::create_new(mark)?
            .sync_all()
            .trace("transfer.commit.sync", "download-transaction")?;
        sync(t)
    }
}
fn guard(j: &Session, stage: &str, item: &str) -> Result {
    if transfer::interrupted(j.tmp, stage, item, false)? {
        fail("遠端傳輸已因網路變更中止")
    } else {
        Ok(())
    }
}
pub(super) fn generation(kind: &str, s: &str) -> bool {
    matches!(kind, "messages" | "calls")
        && s.starts_with(&format!("{kind}."))
        && s.ends_with(".sbcomm")
        && s.len() <= 160
        && !s.contains("..")
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.')
}
fn phone(j: &Session, dir: &Path, base: &str, kind: &str) -> Result {
    ensure(matches!(kind, "messages" | "calls"))?;
    fs::create_dir_all(dir)?;
    let index = format!("{kind}.current");
    let ptr = dir.join(&index);
    j.download_file(&format!("{base}/communications/{index}"), &ptr)?;
    let content = read(&ptr)?;
    let file = content.trim_end_matches('\n');
    ensure(generation(kind, file))?;
    let payload = dir.join(file);
    j.download_file(&format!("{base}/communications/{file}"), &payload)?;
    system_session::validate_download(kind, &payload)?;
    Ok(())
}
fn smb_context(j: &Session) -> Result<smb_runtime::SmbContext> {
    use crate::native_ui::env;
    ensure(j.protocol == "smb")?;
    let link = Link::authenticated(&j.protocol)?;
    let bin = connection::tool("smbclient")?;
    let pids = env("SMBCLIENT_PIDS_DIR");
    let watch = text(&link.flag)?;
    let files = &env("SPEEDBACKUP_FILES");
    let owner = env("SPEEDBACKUP_MAIN_PID");
    let (url, user, password, binding) = (&link.url, &link.user, &link.password, &link.pin);
    ensure(Path::new(files).is_absolute())?;
    smb_runtime::remote_path(url)?;
    // The scope owns the credential file and removes it with this session.
    let auth = smb_runtime::auth(text(&j.root.join("smb.auth"))?, user, password)?;
    let conf = smb_runtime::config(files)?;
    Ok(smb_runtime::SmbContext {
        bin: bin.to_string(),
        pids: pids.to_string(),
        watch: watch.to_string(),
        files: files.to_string(),
        owner: owner.to_string(),
        url: url.to_string(),
        user: user.to_string(),
        binding: binding.to_string(),
        auth,
        conf,
    })
}
pub(super) fn smb_request(
    j: &Session,
    rel: &str,
    operation: SmbAction<'_>,
) -> Result<(bool, String)> {
    ensure(
        j.protocol == "smb"
            && (relative(rel)
                || matches!(operation, SmbAction::File(_, "app_details.json", _))
                    && metadata_dir("smb", rel)
                || rel == "." && matches!(operation, SmbAction::Children)),
    )?;
    let session = smb_context(j)?;
    let name = match operation {
        SmbAction::Children => "remote_smb_list_raw.log",
        SmbAction::Probe => "remote_source_precheck.log",
        SmbAction::Remove(..) => "remote_orphan_cleanup.log",
        SmbAction::List | SmbAction::Mkdir(..) => "remote_smb_upload_raw.log",
        _ => "remote_download_raw.log",
    };
    let (ok, report) = smb_runtime::manage(j.tmp, &session, rel, operation)?;
    let _ = debug_archive::remote_log(j.debug, name, &report);
    Ok((ok, report))
}

pub(super) fn single(j: &Session, rel: &str, dst: &Path) -> Result {
    let metadata = rel
        .strip_suffix("/app_details.json")
        .is_some_and(|dir| metadata_dir(&j.protocol, dir));
    ensure((relative(rel) || metadata) && dst.is_absolute())?;
    exists(dst)?;
    guard(j, "single_download_enter", rel)?;
    let parent = dst.parent().ok_or_else(invalid)?;
    fs::create_dir_all(parent)?;
    // A single metadata fetch can target TMPDIR itself, where the session
    // already owns .remote-operation-PID. Stage next to the destination.
    let stage = parent.join(format!(".remote-fetch-{}-{}", std::process::id(), {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
            + u128::from(SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed))
    }));
    fs::DirBuilder::new().mode(0o700).create(&stage)?;
    let scope = Scope(stage);
    let tmp = scope.0.join("payload");
    let (rc, http) = match j.protocol.as_str() {
        "webdav" => dav(j, &["getrel", rel, text(&tmp)?], None, None, None)
            .trace("transfer.get", "WebDAV")?,
        "smb" => {
            let (dir, file) = rel.rsplit_once('/').ok_or_else(invalid)?;
            let (ok, _) = smb_request(j, dir, SmbAction::File(&scope.0, file, "payload"))
                .trace("transfer.get", "SMB")?;
            (u8::from(!ok), String::new())
        }
        _ => return Err(invalid()),
    };
    if rc != 0 && http != "404" {
        guard(j, "single_download_get_fail", rel)?
    }
    ensure(rc == 0 && present(&tmp))?;
    fs::rename(tmp, dst).at("transfer.publish", dst)
}
fn check_manifest(base: &str, dest: &Path, item: &str, rows: &str) -> Result {
    let mut seen = BTreeSet::new();
    for line in rows.lines() {
        let (rel, local) = line.split_once('\t').ok_or_else(invalid)?;
        let tail = rel
            .strip_prefix(base)
            .and_then(|s| s.strip_prefix('/'))
            .ok_or_else(invalid)?;
        ensure(relative(tail) && seen.insert(tail) && text(&dest.join(tail))? == local)?;
        if media(item) {
            ensure(tail == format!("Media/{item}"))?
        } else {
            ensure(tail.split_once('/').is_some_and(|(d, _)| d == item))?
        }
    }
    Ok(())
}
fn dav_files(
    j: &Session,
    base: &str,
    dest: &Path,
    item: &str,
    list: &Path,
    parallel: bool,
) -> Result {
    let manifest = j.root.join("filtered");
    let reply = j.root.join("batch.out");
    let count = remote_helpers::webdav_getbatch_prep(
        list,
        &manifest,
        text(&dest.join(item))?,
        media(item),
    )?;
    let rows = read(&manifest)?;
    check_manifest(base, dest, item, &rows)?;
    let mut serial = true;
    if parallel && count >= 2 {
        let (rc, _) = dav(
            j,
            &["getbatchrel", "3"],
            Some(&manifest),
            Some(&reply),
            None,
        )?;
        if rc != 125 && present(&reply) {
            if remote_helpers::webdav_getbatch_eval(&reply, count, rc.into())?.0 != 0 {
                guard(j, "remote_download_webdav_getbatch_fail", item)?;
                return Err(invalid());
            }
            serial = false;
        }
    }
    for row in rows.lines() {
        let (rel, local) = row.split_once('\t').ok_or_else(invalid)?;
        if serial {
            guard(j, "remote_download_webdav_get_enter", rel)?;
            if dav(j, &["getrel", rel, local], None, None, None)?.0 != 0 {
                guard(j, "remote_download_webdav_get_fail", rel)?;
                return Err(invalid());
            }
        }
        ensure(Path::new(local).symlink_metadata()?.is_file())?;
    }
    Ok(())
}
fn payload(p: &Path, item: &str) -> Result {
    if media(item) {
        return ensure(present(&p.join(item)));
    }
    if item == "wifi" {
        return ensure(super::super::super::has_files_walk_rs(p)?);
    }
    if item == "communications" {
        let mut found = false;
        for kind in ["messages", "calls"] {
            let ptr = p.join(format!("{kind}.current"));
            if exists(&ptr)? {
                let data = read(&ptr)?;
                let file = data.trim_end_matches('\n');
                ensure(generation(kind, file) && present(&p.join(file)))?;
                found = true
            }
        }
        return ensure(found);
    }
    ensure(children(p)?.iter().any(|f| media(f) && present(&p.join(f))))
}
fn download_items(j: &Session, base: &str, dest: &Path, items: &[&str], parallel: bool) -> Result {
    let mut failed = false;
    let mut prefetched: Option<(usize, DavJob)> = None;
    for (idx, &item) in items.iter().enumerate() {
        guard(j, "remote_download_item_enter", item)?;
        ui_raw(
            "3",
            &format!(
                "[{}/{}{text0}{item}",
                idx + 1,
                items.len(),
                text0 = tr("] 下載 ")
            ),
        )?;
        let step = (|| -> Result {
            if let Some(kind) = item.strip_prefix("@telephony:") {
                return phone(j, &dest.join("communications"), base, kind);
            }
            let dir = dest.join(if media(item) { "Media" } else { item });
            fs::create_dir_all(&dir)?;
            if j.protocol == "smb" {
                let sub = if media(item) { "Media" } else { item };
                let operation = if media(item) {
                    SmbAction::File(&dir, item, item)
                } else {
                    SmbAction::Directory(&dir)
                };
                let (ok, _) = smb_request(j, &format!("{base}/{sub}"), operation)?;
                ensure(ok)?;
                if !media(item) {
                    for f in ["backup.sh", "recover.sh", "upload.sh"] {
                        let path = dir.join(f);
                        if exists(&path)? {
                            fs::remove_file(path)?
                        }
                    }
                }
            } else {
                let list = j.root.join(format!("manifest-{idx}"));
                let job = match prefetched.take() {
                    Some((index, job)) if index == idx => job,
                    _ => DavJob::manifest(j, item, base, dest, &list)?,
                };
                ensure(job.finish()?.0 == 0)?;
                if let Some(next) = items.get(idx + 1).filter(|n| !n.starts_with("@telephony:")) {
                    prefetched = Some((
                        idx + 1,
                        DavJob::manifest(
                            j,
                            next,
                            base,
                            dest,
                            &j.root.join(format!("manifest-{}", idx + 1)),
                        )?,
                    ));
                }
                dav_files(j, base, dest, item, &list, parallel)?;
            }
            payload(&dir, item)
        })();
        if let Err(e) = step {
            failed = true;
            guard(j, "remote_download_item_fail", item)?;
            ui_raw(
                "0",
                &format!("✗ {item}{text0}{e})", text0 = tr(" 下載失敗 (")),
            )?
        } else {
            ui_raw("1", &format!("✓ {item}"))?
        }
    }
    ensure(!failed)
}
fn transaction(
    j: &Session,
    bin: &Path,
    base: &str,
    dest: &Path,
    list: &Path,
    parallel: bool,
) -> Result {
    let raw = read(list)?;
    let items: Vec<_> = raw.lines().filter(|s| !s.is_empty()).collect();
    ensure(!items.is_empty() && items.iter().all(|s| safe(s)))?;
    let index = items.iter().any(|s| {
        !media(s)
            && !matches!(
                *s,
                "wifi" | "Media" | "@telephony:calls" | "@telephony:messages"
            )
    });
    let has_media = items.iter().any(|s| media(s) || *s == "Media");
    let txn = Transaction::at(dest)?;
    txn.recover()?;
    let t = &txn.tx;
    fs::create_dir(t)?;
    let result = (|| -> Result {
        let new = t.join("new");
        let meta = t.join("meta");
        for d in [&new, &meta, &t.join("old")] {
            fs::create_dir(d)?
        }
        if index {
            let bundle = j.root.join(CANON);
            single(j, &format!("{base}/{CANON}"), &bundle)?;
            metadata_index::download_stage(j, bin, &bundle, &meta, text(list)?)?;
        }
        download_items(j, base, &new, &items, parallel)?;
        if index {
            metadata_index::merge(&meta, &new, "download-commit", text(list)?)?;
        }
        if has_media {
            let path = new.join("Media/app_details.json");
            if !present(&path) {
                single(j, &format!("{base}/Media/app_details.json"), &path)?
            }
            exists(&dest.join("Media"))?;
            let mut old = dest.join("Media/app_details.json");
            if !exists(&old)? {
                old = t.join("empty.json");
                fs::write(&old, "{}\n")?
            }
            let merged = t.join("merged.json");
            let body =
                super::super::super::profile::download_media(&read(&old)?, &read(&path)?, &raw)
                    .map_err(io::Error::other)?;
            let mut output = fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&merged)?;
            output.write_all(body.as_bytes())?;
            output.sync_all()?;
            ensure(present(&merged))?;
            fs::rename(merged, &path).at("transfer.merge", &path)?;
        }
        guard(j, "remote_download_commit", base)?;
        txn.commit()
    })();
    if let Err(e) = txn.recover() {
        if result.is_err() {
            return fail("下載回復未完成，保留交易目錄，請勿還原此備份");
        }
        ui_raw(
            "3",
            &format!(
                "{text0}{e})",
                text0 = tr("下載已提交，交易暫存清理未完成 (")
            ),
        )?;
    }
    result?;
    if let Err(e) = prescan::download_lists(j, dest) {
        log(&format!(
            "SIDECAR_LOCAL_REBUILD_FAIL type=existing_applist_regen dest={}",
            text(dest)?
        ))?;
        return Err(e);
    }
    Ok(())
}
fn download(
    j: &Session,
    bin: &Path,
    base: &str,
    output: &str,
    selection: &str,
    parallel: bool,
) -> Result {
    let start = Instant::now();
    ensure(
        relative(base)
            && matches!(j.protocol.as_str(), "webdav" | "smb")
            && Path::new(output).is_absolute(),
    )?;
    let items = j.root.join("items");
    let (host, _) = j
        .connect(true)
        .trace("transfer.connect", "remote-storage")?;
    watch(j, "download", &host)?;
    guard(j, "remote_download_after_precheck", base)?;
    let Ok(labels) = crate::speedscan::applist_web::download_labels(Path::new(selection)) else {
        return fail("通訊下載清單格式錯誤，請使用 @telephony:messages 或 @telephony:calls");
    };
    if labels.is_empty() {
        return fail("清單為空，沒有需要下載的項目");
    }
    ensure(labels.iter().all(|s| safe(s)))?;
    fs::write(&items, format!("{}\n", labels.join("\n")))?;
    let dest = Path::new(output).join(base);
    fs::create_dir_all(&dest)?;
    ui_raw(
        "2",
        &format!("{text0}{}", text(&dest)?, text0 = tr("下載到: ")),
    )?;
    let result = transaction(j, bin, base, &dest, &items, parallel);
    let elapsed = start.elapsed().as_secs();
    if result.is_ok() {
        let msg = format!("下載完成: {} 用時{elapsed}秒", text(&dest)?);
        ui_raw(
            "1",
            &format!(
                "{}: {} {}{elapsed}{}",
                tr("下載完成"),
                text(&dest)?,
                tr("用時"),
                tr("秒")
            ),
        )?;
        let _ = debug_archive::remote_message(j.debug, &msg);
    } else {
        ui(
            "0",
            &format!("下載過程有失敗，請檢查上方訊息 (用時{elapsed}秒)"),
        )?
    }
    result
}

fn http_ok(s: &str) -> bool {
    s.len() == 3 && s.starts_with('2') && s.bytes().all(|c| c.is_ascii_digit())
}
#[derive(Default)]
struct Receipts {
    confirmed: Vec<String>,
    failed: Vec<String>,
}
impl Receipts {
    fn record(&mut self, file: &str, rel: &str, pass: bool, why: &str) {
        if pass {
            self.confirmed.push(file.into())
        } else {
            self.failed.push(format!("{rel} ({why})"))
        }
    }
    fn put(&mut self, j: &Session, base: &str, rel: &str, file: &str, retry: bool) -> Result {
        guard(j, "upload_webdav_before_put", rel)?;
        let (rc, http) = dav_job::put(j, &format!("{base}/{rel}"), file, retry)?;
        let pass = rc == 0 && http_ok(&http);
        if !pass {
            guard(j, "upload_webdav_put_fail", rel)?;
            dav_reason("0", &http, false)?;
        }
        self.record(file, rel, pass, &format!("HTTP {http}"));
        Ok(())
    }
    fn batch(
        &mut self,
        j: &Session,
        base: &str,
        dir: &str,
        path: &Path,
        out: &Path,
        count: u64,
    ) -> Result {
        let raw = read(path)?;
        ensure(raw.lines().count() as u64 == count)?;
        guard(j, "upload_webdav_before_batch_put", dir)?;
        let (rc, http) = dav(
            j,
            &["managedbatchputrelwithparents", "auto", "skipParentMkdir"],
            Some(path),
            Some(out),
            None,
        )?;
        let response = read(out)?;
        let mut actions = Vec::new();
        if webdav_plan::actions(&raw, &response, rc.into(), base, &mut actions).is_ok() {
            let verified = String::from_utf8(actions).map_err(io::Error::other)?;
            for row in verified.lines() {
                let cols: Vec<_> = row.split('\t').collect();
                let [status, rel, file, code] = cols.as_slice() else {
                    return Err(invalid());
                };
                match *status {
                    "OK" => self.record(file, rel, true, ""),
                    // The batch already made attempt one, before publication.
                    "RETRY" => self.put(j, base, rel, file, true)?,
                    "FAIL" => self.record(file, rel, false, &format!("HTTP {code}")),
                    _ => return Err(invalid()),
                }
            }
        } else {
            for line in raw.lines() {
                let (remote, file) = line.split_once('\t').ok_or_else(invalid)?;
                let rel = remote
                    .strip_prefix(base)
                    .and_then(|p| p.strip_prefix('/'))
                    .ok_or_else(invalid)?;
                if response.is_empty() && rc != 0 && matches!(http.as_str(), "405" | "501") {
                    self.put(j, base, rel, file, false)?
                } else {
                    self.record(file, rel, false, "WebDAV 批次未確認")
                }
            }
        }
        Ok(())
    }
    fn finish(
        &self,
        j: &Session,
        backup: &Path,
        plan: &UploadScope,
        start: Instant,
        owner: Option<(&str, &Path)>,
    ) -> Result {
        let success = j.root.join("ok");
        let failures = j.root.join("fail");
        rows(&success, &self.confirmed)?;
        rows(&failures, &self.failed)?;
        let (good, failed, retained) = match upload_ledger::complete(
            j.root,
            backup,
            &success,
            &failures,
            j.tmp,
            plan.stream,
            plan.exact.as_bytes(),
            plan.keep,
        ) {
            Ok(counts) => counts,
            Err(e) => {
                log(&format!("UPLOAD_RECEIPT_REJECTED error={e}"))?;
                return fail("上傳回執不完整，保留本機檔案");
            }
        };
        if let Some((pkg, dir)) = owner.filter(|_| failed == 0 && good > 0) {
            let receipt = j.root.join("resume");
            if !pkg.is_empty() && dir.is_absolute() && safe(&plan.exact) && present(&receipt) {
                let metadata = j
                    .tmp
                    .join(".nonstream_metadata_saved")
                    .join(&plan.exact)
                    .join("app_details.json");
                let saved = read(&receipt).and_then(|keys| {
                    crate::speedscan::workflow::save_resume_receipt(
                        dir,
                        pkg,
                        &metadata,
                        "backup_remote",
                        "",
                        &keys,
                    )
                });
                if let Err(e) = saved {
                    log(&format!("OPERATION_RESUME_RECORD_FAILED kind=backup package={pkg} stage=remote-uploaded error={e}"))?;
                }
            }
        }
        let msg = format!(
            "{} 上傳完成: 成功 {good} / 失敗 {failed} 用時{}秒",
            j.protocol,
            start.elapsed().as_secs()
        );
        ui("3", &msg)?;
        let _ = debug_archive::remote_message(j.debug, &msg);
        if failed > 0 {
            for line in self.failed.iter().take(5) {
                ui("0", line)?
            }
            if failed > 5 {
                ui("0", &format!("另有 {} 個失敗項目", failed - 5))?
            }
            return fail("部分失敗，本機檔案全部保留");
        }
        if retained > 0 {
            ui("3", &format!("保留 {retained} 個本機檔案"))?
        } else {
            if plan.keep {
                ui("3", "本地檔案保留")?;
            } else {
                ui("1", "全部上傳成功，已清除可移除的本機檔案")?;
            }
        }
        Ok(())
    }
}
fn rows(path: &Path, lines: &[String]) -> Result {
    let mut out = io::BufWriter::new(fs::File::create(path)?);
    for line in lines {
        writeln!(out, "{line}")?
    }
    out.flush()
}
fn progress(done: u64, total: u64, bytes: &str, start: Instant) -> Result {
    if total > 0 {
        let percent = (done.saturating_mul(100) / total).to_string();
        let compact = std::env::var_os("SPEEDBACKUP_CONSOLE_DIR").is_some_and(|s| !s.is_empty());
        let line = speedbackup_native_rs::handoff::upload_progress(
            &percent,
            bytes,
            &start.elapsed().as_secs().to_string(),
            if compact { "1" } else { "0" },
        );
        ui("3", &format!("完成{percent}% {line}"))?;
    }
    Ok(())
}
fn upload_smb(
    j: &Session,
    backup: &Path,
    base: &str,
    list: &Path,
    r: &mut Receipts,
    quiet: bool,
) -> Result {
    let url = base_url()?;
    let prefix = smb_runtime::remote_path(&url)?;
    let rem = format!("{prefix}/{base}");
    if smb_groups::run(&[list.into(), backup.into(), rem.into(), j.root.into()]) != 0 {
        return fail("SMB 上傳計畫建立失敗");
    }
    let total = announce(j, quiet)?;
    let script = j.root.join("mkdir");
    if present(&script) {
        guard(j, "upload_smb_before_mkdir", base)?;
        if !smb_request(j, base, SmbAction::Mkdir(&script, true))?.0 {
            guard(j, "upload_smb_mkdir_fail", base)?;
            return fail("SMB 建立目錄失敗");
        }
    }
    let raw = read(&j.root.join("plan"))?;
    let mut plan = raw.lines();
    let dirs = number(plan.next().ok_or_else(invalid)?)?;
    let mut done = 0;
    let mut sent = 0;
    while let Some(line) = plan.next() {
        let fields: Vec<_> = line.split(' ').collect();
        let [id, count, wifi, bytes] = fields.as_slice() else {
            return Err(invalid());
        };
        ensure(
            id.len() == 16 && id.bytes().all(|c| c.is_ascii_hexdigit()) && plan.next().is_some(),
        )?;
        let group = read(&j.root.join(id))?;
        ensure(group.lines().count() as u64 == number(count)?)?;
        let start = Instant::now();
        for file in group.lines() {
            let rel = text(
                Path::new(file)
                    .strip_prefix(backup)
                    .map_err(io::Error::other)?,
            )?;
            guard(j, "upload_smb_before_put", rel)?;
            let success = staged(j, base, rel, Path::new(file))?;
            r.record(file, rel, success, "SMB");
            sent += 1;
        }
        if *wifi == "0" {
            done += 1;
            progress(done, dirs, bytes, start)?
        }
    }
    ensure(sent == total && done == dirs)
}
fn announce(j: &Session, quiet: bool) -> Result<u64> {
    let raw = read(&j.root.join("summary"))?;
    let mut fields = raw.split_whitespace();
    let total = number(fields.next().ok_or_else(invalid)?)?;
    let bytes = fields.next().ok_or_else(invalid)?;
    let _ = debug_archive::remote_message(j.debug, &format!("{} 開始: 共 {total} 檔", j.protocol));
    if !quiet && std::env::var("REMOTE_QUIET").as_deref() != Ok("1") {
        ui_raw(
            "3",
            &format!(
                "{} {total} {} {}",
                tr("準備上傳"),
                tr("個檔案"),
                backup_storage::format_amount(bytes, true)
            ),
        )?;
    }
    Ok(total)
}
// One private run owns the two cache paths. The endpoint remains part of
// every key, including keys seeded by the bulk WebDAV reducer.
struct Prepared {
    path: PathBuf,
    endpoint: String,
    entries: BTreeSet<String>,
}
impl Prepared {
    fn open(path: PathBuf, endpoint: String) -> Result<Self> {
        ensure(!endpoint.is_empty() && !endpoint.contains(['\n', '\r', '\t']))?;
        let mut entries = BTreeSet::new();
        if path.try_exists()? {
            for row in read(&path)?.lines() {
                if let Some((base, name)) = row.split_once('\t') {
                    if base == endpoint && !name.is_empty() {
                        entries.insert(name.to_owned());
                    }
                }
            }
        }
        Ok(Self {
            path,
            endpoint,
            entries,
        })
    }
    fn record(&mut self, name: &str) -> Result {
        use std::os::unix::fs::OpenOptionsExt;
        ensure(!name.is_empty() && !name.contains(['\n', '\r', '\t']))?;
        if self.entries.contains(name) {
            return Ok(());
        }
        let mut out = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .custom_flags(
                speedbackup_native_rs::O_NOFOLLOW_NATIVE | speedbackup_native_rs::O_NONBLOCK,
            )
            .open(&self.path)?;
        ensure(out.metadata()?.is_file())?;
        out.write_all(format!("{}\t{name}\n", self.endpoint).as_bytes())?;
        self.entries.insert(name.to_owned());
        Ok(())
    }
    fn dav(j: &Session) -> Result<Self> {
        Self::open(j.tmp.join(".webdav_mkcol_cache"), base_url()?)
    }
    fn mkdir(&mut self, j: &Session, dir: &str) -> Result<bool> {
        ensure(webdav_plan::valid(dir))?;
        if self.entries.contains(dir) {
            log(&format!("WEBDAV_ENSUREDIR_CACHE_HIT rel={dir}"))?;
            return Ok(true);
        }
        let (code, http) = dav(
            j,
            &["ensuredirrel", dir],
            None,
            None,
            Some(&j.root.join("mkdir.err")),
        )?;
        let ok = code == 0 && http.parse::<u16>().is_ok_and(|h| (200..300).contains(&h));
        if ok {
            self.record(dir)?;
        }
        log(&format!("ENSURE_DIR_DEX rel={dir} rc={code} http={http}"))?;
        Ok(ok)
    }
}
#[test]
fn cache_rejects_cross_endpoint_hits() -> Result {
    let root = std::env::temp_dir().join(format!("prepared-{}", std::process::id()));
    fs::create_dir(&root)?;
    let path = root.join("cache");
    let mut first = Prepared::open(path.clone(), "host/a".into())?;
    first.record("base/dir")?;
    first.record("base/dir")?;
    assert!(first.record("dir\nforged").is_err());
    assert_eq!(read(&path)?, "host/a\tbase/dir\n");
    assert!(Prepared::open(path.clone(), "host/b".into())?
        .entries
        .is_empty());
    assert!(Prepared::open(path, "host/a".into())?
        .entries
        .contains("base/dir"));
    fs::remove_dir_all(root)
}
fn upload_dav(
    j: &Session,
    backup: &Path,
    base: &str,
    list: &Path,
    parallel: bool,
    r: &mut Receipts,
    quiet: bool,
) -> Result {
    let root = j.root;
    webdav_plan::prepare(list, backup, base, root, parallel)?;
    let total = announce(j, quiet)?;
    guard(j, "upload_webdav_before_base_preflight", base)?;
    let mut dav_profile = DavProfile::parse("");
    if !ensure_base(j)? || !options(j, base, "upload", &mut dav_profile)? {
        return fail("WebDAV 預檢失敗");
    }
    profile(&dav_profile, false)?;
    let mut prepared = Prepared::dav(j)?;
    for dir in std::iter::once(base).chain(read(&root.join("dirs"))?.lines()) {
        guard(j, "upload_webdav_before_dir_mkdir", dir)?;
        if !prepared.mkdir(j, dir)? {
            guard(j, "upload_webdav_dir_mkdir_fail", dir)?;
            log(&format!("WebDAV mkdir failed {dir}"))?;
        }
    }
    let metadata = root.join("media");
    if parallel && total >= 2 {
        for (i, row) in read(&root.join("batches"))?.lines().enumerate() {
            let cols: Vec<_> = row.split('\t').collect();
            let [id, kind, count, bytes, dir] = cols.as_slice() else {
                return Err(invalid());
            };
            ensure(number(id)? == i as u64 + 1 && matches!(*kind, "file" | "dir"))?;
            let start = Instant::now();
            ui_raw(
                "3",
                &format!(
                    "{text0}{dir}{text1}",
                    text0 = tr("上傳 "),
                    text1 = tr("（3 路並發）")
                ),
            )?;
            r.batch(
                j,
                base,
                dir,
                &root.join(format!("put.{id}")),
                &root.join("reply"),
                number(count)?,
            )?;
            progress(r.confirmed.len() as u64, total, bytes, start)?;
        }
    } else {
        let summary = read(&root.join("summary"))?;
        let dirs = number(summary.split_whitespace().nth(2).ok_or_else(invalid)?)?;
        let mut done = 0;
        let mut last = "";
        let mut sum = 0u128;
        let mut start = Instant::now();
        let raw = read(&root.join("payload"))?;
        for row in raw.lines() {
            let mut fields = row.splitn(3, '\t');
            let bytes = number(fields.next().ok_or_else(invalid)?)?;
            let file = fields.nth(1).ok_or_else(invalid)?;
            let rel = text(
                Path::new(file)
                    .strip_prefix(backup)
                    .map_err(io::Error::other)?,
            )?;
            let top = rel.split('/').next().ok_or_else(invalid)?;
            if last != top {
                if !last.is_empty() && last != "wifi" {
                    done += 1;
                    progress(done, dirs, &sum.to_string(), start)?
                }
                start = Instant::now();
                sum = 0;
                last = top;
                ui_raw("3", &format!("{text0}{top}", text0 = tr("上傳 ")))?;
            }
            sum += u128::from(bytes);
            r.put(j, base, rel, file, false)?;
        }
        if !last.is_empty() && last != "wifi" {
            progress(done + 1, dirs, &sum.to_string(), start)?
        }
    }
    let media = read(&metadata)?;
    ensure((r.confirmed.len() + r.failed.len() + media.lines().count()) as u64 == total)?;
    if !media.is_empty() && r.failed.is_empty() {
        let success = root.join("ok");
        rows(&success, &r.confirmed)?;
        upload_ledger::check_media(root, backup, &success, &metadata)?;
        for file in media.lines() {
            let rel = text(
                Path::new(file)
                    .strip_prefix(backup)
                    .map_err(io::Error::other)?,
            )?;
            ensure(rel == "Media/app_details.json")?;
            r.put(j, base, rel, file, false)?
        }
    }
    Ok(())
}
struct UploadScope {
    full: bool,
    exact: String,
    apps: String,
    media: bool,
    wifi: bool,
    communications: bool,
    channels: &'static str,
    stream: bool,
    keep: bool,
    save: bool,
}

fn channels(scoped: bool, calls: bool, messages: bool) -> &'static str {
    match (scoped, calls, messages) {
        (false, _, _) => "all",
        (_, true, true) => "both",
        (_, true, _) => "calls",
        (_, _, true) => "messages",
        _ => "none",
    }
}

impl UploadScope {
    fn from_launcher(apps: String) -> Result<Self> {
        let env = |name| std::env::var(name).unwrap_or_default();
        let enabled = |name| matches!(env(name).as_str(), "true" | "1");
        // Missing policy must never authorize retirement of local backups.
        let keep =
            std::env::var("SB_UPLOAD_KEEP").map_err(|_| error("missing SB_UPLOAD_KEEP policy"))?;
        Ok(Self {
            full: env("REMOTE_FULL_DIR") == "1",
            exact: env("REMOTE_EXACT_APP"),
            apps: if env("REMOTE_SKIP_APPDATA") == "1" {
                String::new()
            } else {
                apps
            },
            media: env("REMOTE_UPLOAD_MEDIA") == "1",
            wifi: env("REMOTE_UPLOAD_WIFI") == "1",
            communications: env("REMOTE_UPLOAD_COMMUNICATIONS") == "1",
            channels: channels(
                env("_SELECTION_CONFIRMED_KIND") == "backup",
                enabled("backup_calllogs"),
                enabled("backup_messages"),
            ),
            stream: env("remote_stream") == "1",
            keep: !matches!(keep.as_str(), "0" | "false" | "False" | "FALSE"),
            save: env("REMOTE_TRIGGER") == "1",
        })
    }
    fn pick(&mut self, item: &str) {
        match item {
            "Media" => self.media = true,
            "wifi" => self.wifi = true,
            "communications" => self.communications = true,
            _ => self.exact = item.to_owned(),
        }
    }
    fn collect(&self, j: &Session, backup: &Path) -> Result<PathBuf> {
        let list = j.root.join("targets");
        let bit = |b| {
            if b {
                String::from("1")
            } else {
                String::from("0")
            }
        };
        let mode = if self.full {
            "remote_full_dir"
        } else {
            "remote_collect"
        };
        let args = [
            text(backup)?.into(),
            bit(self.full),
            self.exact.clone(),
            bit(!self.full && !self.apps.trim().is_empty()),
            bit(self.media),
            bit(self.wifi),
            if self.communications {
                self.channels
            } else {
                "none"
            }
            .into(),
            text(j.tmp)?.into(),
            bit(self.save),
            text(&j.work.join(".stream_appdetails_bundle"))?.into(),
        ];
        upload_targets::manifest(&args, self.apps.as_bytes(), fs::File::create(&list)?)?;
        if let Err(e) = audit_upload(j, backup, &list, mode) {
            log(&format!("SPEEDSCAN_PATH_AUDIT_WARN stage={mode} error={e}"))?;
        }
        Ok(list)
    }
}

// Diagnostic reports must never write to the controller's protocol stream.
fn audit_upload(j: &Session, backup: &Path, list: &Path, mode: &str) -> Result {
    use super::super::super::{cmd_path_audit_into, cmd_scan_summary_into, cmd_stat_report_into};
    let root = text(backup)?;
    let debug = j.debug.is_dir() && crate::native_ui::env("SPEED_DEBUG_ENABLE") != "0";
    let report = |name: &str| -> Result<fs::File> {
        fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .create(true)
            .mode(0o600)
            .custom_flags(
                speedbackup_native_rs::O_NOFOLLOW_NATIVE | speedbackup_native_rs::O_NONBLOCK,
            )
            .open(j.debug.join(name))
    };
    if debug {
        let name = "speedscan_manifest_remote_collect.tsv";
        let path = j.debug.join(name);
        let mut summary = Vec::new();
        if !path.symlink_metadata().is_ok_and(|m| !m.is_file())
            && cmd_scan_summary_into(root, Some(text(&path)?), "SCAN", &mut summary) == 0
        {
            report(&format!("{name}.summary"))?.write_all(&summary)?;
            let rows = io::BufReader::new(fs::File::open(path)?)
                .split(b'\n')
                .count();
            log(&format!("SPEEDSCAN_MANIFEST_OK label=remote_collect root={root} rows={rows} out={name} policy=facts-only"))?;
        }
    }
    if !present(list) {
        return Ok(());
    }
    let mut audit = Vec::new();
    let rc = cmd_path_audit_into(root, text(list)?, &mut audit);
    let last = String::from_utf8_lossy(&audit);
    let summary: String = last
        .lines()
        .last()
        .unwrap_or_default()
        .chars()
        .take(700)
        .collect();
    log(&format!(
        "SPEEDSCAN_PATH_AUDIT stage={mode}_audit root={root} rc={rc} summary={summary} hash=0"
    ))?;
    if debug {
        report(&format!(
            "speedscan_path_audit_{mode}_audit_{}.tsv",
            std::process::id()
        ))?
        .write_all(&audit)?;
        let name = format!("speedscan_upload_candidates_{mode}.tsv");
        let rc = cmd_stat_report_into(text(list)?, &mut report(&name)?);
        let status = if rc == 0 { "OK" } else { "PARTIAL" };
        let rows = io::BufReader::new(fs::File::open(j.debug.join(&name))?)
            .split(b'\n')
            .count();
        log(&format!("SPEEDSCAN_UPLOAD_CANDIDATE_PRECHECK_{status} label={mode} rows={rows} out={name} policy=facts-only"))?;
    }
    ensure(rc == 0)
}

fn upload(
    j: &Session,
    backup: &Path,
    base: &str,
    parallel: bool,
    plan: &UploadScope,
    owner: Option<(&str, &Path)>,
) -> Result {
    ensure(backup.is_absolute() && relative(base))?;
    let start = Instant::now();
    j.connect(true)
        .trace("transfer.connect", "remote-storage")?;
    guard(j, "upload_after_precheck", base)?;
    let list = plan.collect(j, backup).at("transfer.manifest", backup)?;
    if !present(&list) {
        return Ok(());
    }
    let mut receipts = Receipts::default();
    match j.protocol.as_str() {
        "smb" => upload_smb(
            j,
            backup,
            base,
            &list,
            &mut receipts,
            plan.save && !plan.exact.is_empty(),
        )
        .trace("transfer.upload", "SMB")?,
        "webdav" => {
            if let Err(e) = upload_dav(
                j,
                backup,
                base,
                &list,
                parallel,
                &mut receipts,
                plan.save && !plan.exact.is_empty(),
            )
            .trace("transfer.upload", "WebDAV")
            {
                fs::write(j.tmp.join(".nonstream_metadata_upload_failed"), "")?;
                return Err(e);
            }
        }
        _ => return Err(invalid()),
    }
    guard(j, "upload_before_complete", base)?;
    receipts.finish(j, backup, plan, start, owner)
}
pub(super) fn upload_app(
    j: &Session,
    backup: &Path,
    name: &str,
    owner: Option<(&str, &Path)>,
) -> Result {
    ensure(!j.protocol.is_empty() && safe(name) && backup.is_absolute())?;
    let path = backup.join(name);
    if !path.is_dir() || !crate::speedscan::has_files_walk_rs(&path)? {
        return Ok(());
    }
    let result = (|| {
        let link = Endpoint::current()?;
        ensure(
            !link.stream
                && link.protocol == j.protocol
                && !link.url.is_empty()
                && metadata_index::leaf(name),
        )?;
        let plan = UploadScope {
            full: false,
            exact: name.into(),
            apps: String::new(),
            media: false,
            wifi: false,
            communications: false,
            channels: "none",
            stream: false,
            save: true,
            keep: link.keep,
        };
        // The per-app target manifest, receipts and credentials must not
        // leak across two consecutive submissions in the same workflow.
        let stage = Scope::child(j.root, "app-upload")?;
        let task = Session {
            tmp: j.tmp,
            work: j.work,
            debug: j.debug,
            root: &stage.0,
            protocol: j.protocol.clone(),
            accounting: Default::default(),
            sizes: Default::default(),
            resume: Default::default(),
            roots: Default::default(),
            restore_docs: Default::default(),
            dav_delete: Default::default(),
            dir: String::new(),
        };
        let parallel = std::env::var("SPEEDBACKUP_WEBDAV_PARALLEL_PUT")
            .ok()
            .filter(|v| !v.is_empty())
            .is_none_or(|v| v == "1");
        upload(&task, backup, &backup_directory()?, parallel, &plan, owner)
    })();
    if result.is_err() {
        fs::write(j.tmp.join(".nonstream_metadata_upload_failed"), "")?;
    }
    result
}
pub(super) struct Publication<'a> {
    pub(super) root: &'a Path,
    pub(super) apps: Option<&'a str>,
    pub(super) media: bool,
    pub(super) wifi: bool,
    pub(super) keep: bool,
}
impl Publication<'_> {
    fn upload_scope(&self) -> UploadScope {
        let yes = |key| matches!(crate::native_ui::env(key).as_str(), "true" | "1");
        UploadScope {
            full: false,
            exact: String::new(),
            apps: String::new(),
            media: self.media,
            wifi: self.wifi,
            communications: self.apps.is_some(),
            channels: channels(
                crate::native_ui::env("_SELECTION_CONFIRMED_KIND") == "backup",
                yes("backup_calllogs"),
                yes("backup_messages"),
            ),
            stream: false,
            keep: self.keep,
            save: true,
        }
    }
}
#[test]
fn standalone_upload_excludes_app_and_communications_data() {
    for wifi in [true, false] {
        let scope = Publication {
            root: Path::new("/fixture"),
            apps: None,
            media: !wifi,
            wifi,
            keep: true,
        };
        let plan = scope.upload_scope();
        assert!(!plan.communications && plan.apps.is_empty() && !plan.full);
        assert_eq!((plan.media, plan.wifi), (!wifi, wifi));
    }
}
pub(super) fn finish_upload(
    j: &Session,
    backup: &Path,
    base: &str,
    apps: String,
    publication: Option<Publication<'_>>,
) -> Result<bool> {
    let mut plan = match publication {
        None => UploadScope::from_launcher(String::new())?,
        Some(scope) => scope.upload_scope(),
    };
    plan.apps = apps;
    plan.save = true;
    let parallel = std::env::var("SPEEDBACKUP_WEBDAV_PARALLEL_PUT")
        .ok()
        .filter(|v| !v.is_empty())
        .is_none_or(|v| v == "1");
    upload(j, backup, base, parallel, &plan, None)?;
    Ok(plan.keep)
}

pub(super) fn reset_upload(tmp: &Path) -> Result {
    ensure(tmp.is_absolute() && tmp.symlink_metadata().at("transfer.stat", tmp)?.is_dir())?;
    for name in [
        ".nonstream_metadata_upload_failed",
        ".nonstream_uploaded_files",
        ".nonstream_metadata_uploaded",
    ] {
        match fs::remove_file(tmp.join(name)) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
    }
    Ok(())
}
#[test]
fn reset_preserves_saved_archive_and_rejects_symlink() -> Result {
    let work = Scope::child(&std::env::temp_dir(), "test-reset")?;
    let file = work.0.join(".nonstream_uploaded_files");
    let saved = work.0.join(".nonstream_metadata_saved");
    let receipts = [
        work.0.join(".nonstream_metadata_upload_failed"),
        work.0.join(".nonstream_metadata_uploaded"),
    ];
    for path in &receipts {
        fs::write(path, b"old")?;
    }
    fs::write(&file, b"prior")?;
    fs::write(&saved, b"saved")?;
    let alias = work.0.join("alias");
    std::os::unix::fs::symlink(&work.0, &alias)?;
    assert!(reset_upload(&alias).is_err());
    assert!(file.exists());
    reset_upload(&work.0)?;
    assert!(!file.exists() && saved.is_file());
    assert!(receipts.iter().all(|p| !p.exists()));
    Ok(())
}

fn manual_upload(j: &Session, mode: &str, entry: &str, parallel: &str) -> Result {
    use crate::native_ui::env;
    if !matches!(mode, "1" | "2" | "3") {
        return session_code("65");
    }
    reset_upload(j.tmp)?;
    if j.protocol.is_empty() {
        return fail("remote_type 未設定");
    }
    j.resolve_endpoint()?;
    let stream = env("remote_stream") == "1";
    let mut dest = Destination::select(&env("MODDIR"), entry, stream, true)?;
    if stream {
        reset_stream(j)?
    }
    dest.prepare(j, stream, &env("SB_UPLOAD_KEEP"))?;
    show_endpoint()?;
    if Endpoint::current()?.protocol != j.protocol {
        ui("0", "遠端協議已變更，請重新選擇上傳項目")?;
        return session_code("65");
    }
    current(j, Path::new(&dest.root), &dest.base, mode, parallel == "1")
}

fn current(j: &Session, backup: &Path, base: &str, mode: &str, parallel: bool) -> Result {
    if !backup.is_dir() {
        return fail("本地備份目錄不存在");
    }
    ensure(matches!(j.protocol.as_str(), "webdav" | "smb"))?;
    let mut plan = UploadScope::from_launcher(String::new())?;
    match mode {
        "1" => {
            let mut choices = vec![];
            for name in children(backup)? {
                let path = backup.join(&name);
                if safe(&name)
                    && path.symlink_metadata()?.is_dir()
                    && (matches!(name.as_str(), "Media" | "wifi" | "communications")
                        || path.join("app_details.json").is_file())
                {
                    choices.push(name)
                }
            }
            if choices.is_empty() {
                return fail("沒有可上傳的項目");
            }
            let selection =
                crate::speedscan::applist_web::choose(j.root, "選擇一個上傳項目", &choices);
            let Some(item) = selection.ok().flatten().and_then(|i| choices.get(i)) else {
                session_code("130")?;
                return Err(invalid());
            };
            plan.pick(item);
        }
        "2" => {
            let schedule = std::env::var("_schedule_list").unwrap_or_default();
            let list = if schedule.is_empty() {
                let root = std::env::var("MODDIR").map_err(io::Error::other)?;
                applist_web::resolve_list(
                    Path::new(&root),
                    &std::env::var("list_location").unwrap_or_default(),
                )?
            } else {
                PathBuf::from(schedule)
            };
            if list.try_exists()? && std::env::var("REMOTE_SKIP_APPDATA").as_deref() != Ok("1") {
                plan.apps = if list.extension().is_some_and(|ext| ext == "json") {
                    applist_web::backup_app_lines(&list)?
                } else {
                    read(&list)?
                };
            }
            let mut any = !plan.apps.trim().is_empty();
            for item in ["Media", "wifi", "communications"] {
                let path = backup.join(item);
                if (item != "Media" || std::env::var("SB_UPLOAD_CUSTOM").as_deref() == Ok("1"))
                    && exists(&path)?
                    && path.is_dir()
                    && super::super::super::has_files_walk_rs(&path)?
                {
                    plan.pick(item);
                    any = true
                }
            }
            if !any {
                return fail("沒有可上傳項目");
            }
        }
        "3" => {
            plan.full = true;
        }
        _ => return Err(invalid()),
    }
    let list = plan.collect(j, backup).at("transfer.manifest", backup)?;
    let raw = read(&list)?;
    if raw.is_empty() && !present(&j.tmp.join(".nonstream_metadata_uploaded")) {
        return fail("沒有可上傳的檔案");
    }
    let mut bytes = 0u128;
    for file in raw.lines() {
        bytes += u128::from(fs::metadata(file)?.len())
    }
    ui_raw(
        "3",
        &format!(
            "{} {} {} {}",
            tr("本次上傳:"),
            raw.lines().count(),
            tr("個檔案, 總大小"),
            backup_storage::format_amount(&bytes.to_string(), true)
        ),
    )?;
    if !confirm("確認上傳?", "確認上傳", "取消")? {
        return ui("1", "已取消上傳");
    }
    reset_upload(j.tmp)?;
    plan.save = true;
    upload(j, backup, base, parallel, &plan, None)?;
    guard(j, "remote_manual_before_index", base)?;
    if j.failed_transfer()? {
        return fail("遠端操作已中斷，已停止發布備份索引");
    }
    metadata_index::publish_nonstream(j, base, backup, plan.keep)?;
    Ok(())
}

fn field<'a>(raw: &'a str, key: &str, default: &'a str) -> &'a str {
    raw.lines()
        .filter_map(|l| l.split_once('='))
        .find(|(k, _)| *k == key)
        .map(|(_, v)| v)
        .filter(|s| !s.is_empty())
        .unwrap_or(default)
}
fn dav_reason(level: &str, http: &str, base: bool) -> Result {
    let prefix = if base {
        "原因: WebDAV 遠端資料夾不可用："
    } else {
        "原因: "
    };
    ui_raw(
        level,
        &format!("{}{}", tr(prefix), tr(&crate::unixsock::dav_error(http))),
    )
}
fn ensure_base(j: &Session) -> Result<bool> {
    let out = j.root.join("base");
    let (rc, http) = dav(j, &["ensurebaserel"], None, Some(&out), None)?;
    if rc != 0 || !http_ok(&http) {
        dav_reason("0", &http, true)?;
        return Ok(false);
    }
    let raw = read(&out)?;
    if field(&raw, "state", "") == "created" {
        ui_raw(
            "1",
            &format!(
                "{text0}{}",
                field(&raw, "rel", ""),
                text0 = tr("WebDAV 遠端資料夾已建立: /")
            ),
        )?
    }
    Ok(true)
}
// OPTIONS and the measured probe belong to one transfer. Only the identity
// needed by the cross-session delete guard and display deduplication escapes.
struct DavProfile {
    kind: String,
    server: String,
    behavior: String,
    provider_id: String,
    provider: String,
    source: String,
    tier: String,
    summary: String,
    quota: String,
    available: String,
    used: String,
    risk: String,
    version: String,
}
impl DavProfile {
    fn parse(raw: &str) -> Self {
        let get = |key, default| field(raw, key, default).to_owned();
        Self {
            kind: get("backendKind", "generic"),
            server: get("serverDisplay", "一般 WebDAV／未知伺服端"),
            behavior: get("behaviorProfile", "standard_webdav_atomic"),
            provider_id: get("providerId", ""),
            provider: get("providerDisplay", ""),
            source: get("providerHintSource", "none"),
            tier: get("supportTier", "GENERIC"),
            summary: get("featureSummary", ""),
            quota: get("quotaState", "unsupported"),
            available: get("quotaAvailableBytes", ""),
            used: get("quotaUsedBytes", ""),
            risk: get("alistPathTraversalRisk", "not_applicable"),
            version: get("alistVersion", "unknown"),
        }
    }
    fn risky(&self) -> bool {
        self.kind.eq_ignore_ascii_case("cloudreve")
            || self.provider_id.eq_ignore_ascii_case("cloudreve")
    }
    fn refresh(&mut self, raw: &str, mode: &str) {
        let mut fresh = Self::parse(raw);
        if mode == "stream" {
            // The capability probe is authoritative for this endpoint. A
            // secondary OPTIONS may have fewer headers than the control one.
            fresh.tier.clone_from(&self.tier);
            fresh.summary.clone_from(&self.summary);
            if fresh.kind == "generic" && self.kind != "generic" {
                fresh.kind.clone_from(&self.kind);
                fresh.server.clone_from(&self.server);
                fresh.behavior.clone_from(&self.behavior);
            }
            if fresh.provider_id.is_empty() {
                fresh.provider_id.clone_from(&self.provider_id);
            }
        }
        *self = fresh;
    }
    fn bind(&self) -> Result {
        if self.risky() {
            Link::current()?.deny()?;
        }
        Ok(())
    }
    fn display_key(&self, url: &str) -> Result<String> {
        sha256_reader_hex(
            format!(
                "{url}\0{}\0{}\0{}",
                self.kind, self.provider_id, self.server
            )
            .as_bytes(),
        )
    }
    fn measured(&mut self, raw: &str) -> Result {
        let Some(fields) = super::super::super::profile::webdav_contract(raw) else {
            self.tier = "EXPERIMENTAL".into();
            self.summary = "unknown".into();
            return Ok(());
        };
        let evaluated = super::super::super::shell_helpers::webdav_contract_eval(&fields);
        let parts: Vec<_> = evaluated.trim_end_matches('\n').split('\t').collect();
        ensure(parts.len() >= 7)?;
        self.tier = parts[0].into();
        self.summary = parts[6].into();
        if parts.len() >= 11 && !parts[7].is_empty() && self.kind == "generic" {
            self.kind = parts[7].into();
            self.server = parts[9].into();
            self.behavior = parts[10].into();
        }
        Ok(())
    }
    fn reusable(&self) -> bool {
        feature(&self.summary, "streamPut") == "1" && feature(&self.summary, "move") == "1"
    }
}
fn options(j: &Session, rel: &str, mode: &str, profile: &mut DavProfile) -> Result<bool> {
    let out = j.root.join("options");
    let (rc, http) = dav(
        j,
        &[
            "optionspreflightrel",
            if rel.is_empty() { "." } else { rel },
            mode,
        ],
        None,
        Some(&out),
        None,
    )?;
    profile.refresh(&read(&out)?, mode);
    profile.bind()?;
    if matches!(mode, "upload" | "control") && (rc != 0 || !http_ok(&http)) {
        dav_reason("0", &http, false)?;
    }
    Ok(rc == 0 && http_ok(&http))
}
// Keep the approval bound to the endpoint that was checked. A change
// between the selection UI and the delete loop invalidates it.
pub(super) struct DavDeletePermit(String);
impl DavDeletePermit {
    fn matches(&self, base: &str) -> bool {
        !self.0.is_empty() && self.0 == base
    }
    fn blocked(endpoint: &str) -> Result<bool> {
        let key = sha256_reader_hex(endpoint.as_bytes())?;
        let denied = Link::current()?.denied;
        Ok(denied.split_ascii_whitespace().any(|entry| entry == key))
    }
    pub(super) fn current(&self) -> Result<bool> {
        Ok(self.matches(&base_url()?) && !Self::blocked(&self.0)?)
    }
    pub(super) fn admit(j: &Session) -> Result<Option<Self>> {
        let endpoint = base_url()?;
        ensure(!endpoint.is_empty())?;
        let mut p = DavProfile::parse("");
        let blocked =
            Self::blocked(&endpoint)? || endpoint.to_ascii_lowercase().contains("cloudreve");
        if !blocked {
            let verified = options(j, ".", "remote-delete-guard", &mut p)?;
            if !verified && !p.risky() {
                ui("0", "無法確認 WebDAV 伺服端類型，已取消遠端刪除")?;
                return Ok(None);
            }
        }
        if blocked || p.risky() {
            log("REMOTE_ORPHAN_CLOUDREVE_DELETE_BLOCK action=blocked reason=cloudreve-dav-scoped-root-escape")?;
            ui("0", "已阻止 Cloudreve WebDAV 遠端孤兒刪除")?;
            ui("2","原因: Cloudreve 舊版 DAV 存在 scoped root 越界風險；SpeedBackup 不會透過 WebDAV DELETE 自動清理，請到 Cloudreve 原生介面手動確認後刪除")?;
            return Ok(None);
        }
        Ok(Some(Self(endpoint)))
    }
}

fn feature<'a>(raw: &'a str, key: &str) -> &'a str {
    raw.split(';')
        .filter_map(|s| s.split_once('='))
        .find(|(k, _)| *k == key)
        .map(|(_, v)| v)
        .unwrap_or("")
}
fn compact(raw: &str) -> String {
    let on = |k| feature(raw, k) == "1";
    let put = match (on("streamPut"), on("fixedPut")) {
        (true, true) => "串流+固定",
        (true, _) => "串流",
        (_, true) => "固定長度",
        _ => "未知",
    };
    let list = match feature(raw, "list") {
        "infinity" => "Depth∞",
        "depth1-walk" | "depth1_walk" | "depth1" => "Depth1遞迴",
        _ => "未知",
    };
    let publish = if on("atomic") {
        "atomic"
    } else if on("move") {
        "MOVE"
    } else {
        "direct"
    };
    let verify = match (on("stat") || on("size"), on("body")) {
        (true, true) => "size/body",
        (true, _) => "size",
        (_, true) => "body",
        _ => "基本",
    };
    let cleanup = if on("cleanup") { "可清理" } else { "保守" };
    format!("上傳:{put}；列表:{list}；發布:{publish}；校驗:{verify}；清理:{cleanup}")
}
fn profile(p: &DavProfile, force: bool) -> Result {
    let key = p.display_key(&base_url()?)?;
    if !force && Link::current()?.display == key {
        return Ok(());
    }
    let kind = &p.kind;
    let provider = &p.provider;
    let summary = &p.summary;
    ui_raw(
        "2",
        &format!("{text0}{}", p.server, text0 = tr("WebDAV 伺服端: ")),
    )?;
    if !provider.is_empty() {
        if p.source == "mount_path" {
            ui_raw(
                "3",
                &format!(
                    "{text0}{provider}{text1}",
                    text0 = tr("WebDAV 底層儲存提示: "),
                    text1 = tr(" (依掛載路徑辨識，未驗證)")
                ),
            )?
        } else {
            ui_raw(
                "2",
                &format!("{text0}{provider}", text0 = tr("WebDAV 儲存服務: ")),
            )?
        }
    }
    if p.behavior == "sync_put_proxy_http_2xx_required" {
        ui(
            "3",
            "WebDAV 完成判定: 收到 HTTP 2xx 才算成功 (BODY_DONE 僅代表已送入伺服端)",
        )?
    }
    ui("3", &format!("WebDAV 相容等級: {}", p.tier))?;
    if !summary.is_empty() && !summary.contains("=?") {
        ui("3", &format!("WebDAV 核心能力: {}", compact(summary)))?;
        if std::env::var("SPEEDBACKUP_VERBOSE_WEBDAV_FEATURES").as_deref() == Ok("1") {
            ui("3", &format!("WebDAV 實測能力明細: {summary}"))?
        }
    }
    if p.quota == "supported" {
        for (bytes, label) in [
            (&p.available, "WebDAV 遠端可用空間"),
            (&p.used, "WebDAV 遠端已用空間"),
        ] {
            if let Ok(n) = number(bytes) {
                ui_raw(
                    "3",
                    &format!(
                        "{}{}",
                        tr(label),
                        backup_storage::format_amount(&n.to_string(), true)
                    ),
                )?;
            }
        }
    }
    if kind == "jianguoyun" {
        ui(
            "3",
            "堅果雲 WebDAV 提示: 公有服務單檔預設上限約 500M；大檔請留意服務端限制",
        )?
    }
    if kind == "cloudreve" || p.provider_id == "cloudreve" {
        ui(
            "0",
            "Cloudreve WebDAV 安全提示: 已停用遠端孤兒刪除；舊版 DAV 存在 scoped root 越界風險",
        )?
    }
    match p.risk.as_str() {
        "affected_lt_3.57.0" => ui(
            "0",
            &format!(
                "AList/OpenList 安全提示: 偵測版本 {} 低於 3.57.0，建議更新",
                p.version
            ),
        )?,
        "version_unknown" => ui(
            "3",
            "AList/OpenList 安全提示: 無法確認版本，請確認 AList >= 3.57.0",
        )?,
        _ => {}
    }
    if kind == "rclone" && (feature(summary, "move") == "1" || feature(summary, "atomic") == "1") {
        ui(
            "3",
            "rclone WebDAV 提示: MOVE 成功後可能記錄 Failed to stat node（來源已被移走）",
        )?
    }

    connection::update(|link| link.display = key)?;
    Ok(())
}
fn probe(j: &Session, base: &str, p: &mut DavProfile) -> Result<bool> {
    // Destination::prepare owns this once per workflow. A new session
    // must obtain its own measurements, including the atomic MOVE result.
    let initial = Endpoint::snapshot()?;
    let out = j.root.join("compat");
    let (rc, _) = dav(
        j,
        &[
            "compatProbeRel",
            &format!(
                "{}/.speedbackup_feature_probe_{}",
                base.trim_end_matches('/'),
                std::process::id()
            ),
        ],
        None,
        Some(&out),
        None,
    )?;
    ensure(initial == Endpoint::snapshot()?)?;
    p.measured(&read(&out).unwrap_or_default())?;
    p.bind()?;
    Ok(rc == 0)
}
// The launcher owns only workers that outlive this session. Route selection,
// reset and transfer identity checks run in the same controller as setup.
#[path = "../runtime/route_watch.rs"]
mod route_watch;
pub(super) use route_watch::{finish as finish_watch, start as watch};
pub(super) fn early(j: &Session) -> Result {
    if !matches!(j.protocol.as_str(), "smb" | "webdav") {
        return fail("真串流上傳不支援這個遠端協議，已終止");
    }
    if base_url()?.is_empty() {
        return fail("真串流上傳已開啟，但遠端位址未設定；已終止");
    }
    let (_, host, port) = j.endpoint(false)?;
    if !j.reachable()? {
        ui_raw(
            "0",
            &format!("{} ({host}:{port})", tr("真串流上傳不可用：遠端不可連線")),
        )?;
        ui("3", "詳情已寫入 speed_debug 包內: remote_precheck.log")?;
        return fail("串流模式不允許回退成本地備份；請開啟遠端伺服器、修正網路，或在設定頁關閉「遠程數據交換方式」，改用非串流");
    }
    watch(j, "stream", &host)?;

    ui_raw(
        "1",
        &format!("{} ({host}:{port})", tr("真串流早期連線檢查通過")),
    )
}
pub(super) struct Destination {
    pub(super) before: String,
    pub(super) missing: bool,
    pub(super) root: String,
    base: String,
    pub(super) usb: bool,
    note: String,
    ready: bool,
}

impl Destination {
    /// One selection for the entire foreground operation, including its
    /// initial size snapshot. Only non-streaming setup can go local.
    pub(super) fn standalone(
        j: &mut Session,
        parent: &str,
        entry: &str,
        stream: bool,
        keep: &str,
    ) -> Result<Self> {
        if !j.protocol.is_empty() {
            j.resolve_endpoint()?;
        }
        let mut dest = Self::select(parent, entry, stream, false)?;
        if stream {
            reset_stream(j)?;
        }
        dest.prepare(j, stream, keep)?;
        let current = Endpoint::current()?;
        if !stream && current.protocol.is_empty() {
            j.protocol.clear();
        }
        if current.protocol != j.protocol {
            return Err(invalid());
        }
        Ok(dest)
    }

    pub(super) fn select(parent: &str, entry: &str, stream: bool, manage: bool) -> Result<Self> {
        use crate::{native_ui::env, speedscan::backup_storage};
        let base = backup_directory()?;
        let output = env("Output_path");
        let exclude = env("mount_point");
        let mut choice = String::from("ask");
        for _ in 0..2 {
            let row = backup_storage::plan(parent, &output, entry, &base, &exclude, &choice)
                .ok_or_else(invalid)?;
            let mut fields = row.splitn(3, '\t');
            let (Some(kind), Some(path), Some(note)) =
                (fields.next(), fields.next(), fields.next())
            else {
                return Err(invalid());
            };
            match kind {
                "ask" if choice == "ask" => {
                    choice = if confirm(
                        "檢測到隨身碟 是否在隨身碟備份?",
                        "選擇了隨身碟備份",
                        "選擇了本地備份",
                    )? {
                        path.into()
                    } else {
                        "local".into()
                    };
                    continue;
                }
                "vfat" => {
                    ui("0", "隨身碟檔案系統vfat不支持超過單檔4GB，請格式化為exfat")?;
                    return Err(invalid());
                }
                "usb" | "local" => (),
                _ => return Err(invalid()),
            }
            let check = !stream || manage || Path::new(path).is_dir();
            if check {
                local_session::guard(&[path.to_string()])?;
                backup_storage::run(&[
                    "prepare".into(),
                    path.into(),
                    if stream { "1" } else { "0" }.into(),
                ])
                .ok_or_else(invalid)?;
            }
            return Ok(Self {
                before: "0".into(),
                missing: false,
                root: path.into(),
                base,
                usb: kind == "usb",
                note: note.into(),
                ready: false,
            });
        }
        Err(invalid())
    }

    pub(super) fn prepare(&mut self, j: &Session, stream: bool, keep: &str) -> Result {
        use crate::speedscan::backup_storage;
        if self.ready {
            return Ok(());
        }
        if stream && j.protocol.is_empty() {
            return fail("真串流上傳不可用：遠端初始化失敗，已終止");
        }
        let bound = stream && !Link::current()?.pin.is_empty();
        setup(j, stream, keep, bound)?;
        if !stream {
            let summary = backup_storage::summary(&self.root, &self.root);
            let target = if self.usb { "USB" } else { &tr("本地") };
            ui_raw(
                "1",
                &format!("{target}{}", tr("備份資料夾所使用分區統計如下↓")),
            )?;
            for storage_line in summary.lines() {
                ui_raw("1", storage_line)?;
            }
            ui_raw("2", &self.note)?;
        }
        let mut bytes = "0".to_owned();
        if !j.protocol.is_empty() && !base_url()?.is_empty() {
            ui_raw(
                "3",
                &format!("{} {}", tr("正在預掃遠端備份大小："), self.base),
            )?;
            progress_step(
                true,
                [
                    "0",
                    "1",
                    "正在計算遠端備份大小",
                    "prepare_remote_size_before",
                ],
            )?;
            bytes = j
                .size(&self.base, false, true)
                .unwrap_or_else(|_| "0".into());
            let label = format!(
                "遠端備份大小預掃完成 {}",
                backup_storage::format_amount(&bytes, true)
            );
            progress_step(true, ["1", "1", &label, "prepare_remote_size_before"])?;
            log(&format!(
                "REMOTE_TOTAL_BEFORE subdir={} bytes={bytes}",
                self.base
            ))?;
        }
        self.before = bytes;
        self.ready = true;
        Ok(())
    }
}

pub(super) fn reset_stream(j: &Session) -> Result {
    ensure(crate::eventwait::stream_state::run(&["reset".into(), text(j.tmp)?.into()]) == 0)
}

fn disable_remote() -> Result {
    connection::update(|link| link.protocol.clear())
}

fn setup(j: &Session, stream: bool, keep: &str, bound: bool) -> Result {
    if j.protocol.is_empty() {
        connection::update(|link| link.stream = false)?;
        return Ok(());
    }
    // A missing or malformed policy may never authorize deleting local archives.
    let keep = !matches!(keep, "0" | "false" | "False" | "FALSE");
    connection::update(|link| link.keep = keep)?;
    let url = base_url()?;
    let dav = j.protocol == "webdav";
    if !(dav && (url.starts_with("https://") || url.starts_with("http://"))
        || j.protocol == "smb" && url.starts_with("smb://"))
    {
        disable_remote()?;
        return fail("遠端地址未設定或協議不符，請在設定頁確認 SMB／WebDAV 地址");
    }
    if Link::current()?.user.is_empty() {
        ui("0", "remote_user 未設定 (將以匿名嘗試連線)")?
    }
    let (url, host, port) = j.endpoint(true)?;
    if (url.starts_with("https://") && port == 80) || (url.starts_with("http://") && port == 443) {
        ui("0", "WebDAV 通訊協定與常用連接埠不符，請確認設定")?
    }
    if !j.reachable()? {
        ui("0", "遠端不可連線，請檢查 remote_precheck.log")?;
        if stream {
            return Err(invalid());
        }
        disable_remote()?;
        return ui("2", "已停用遠端上傳並保留本地備份");
    }
    ui("1", "遠端連線驗證有效")?;
    let base = backup_directory()?;
    let mut reusable = false;
    let mut dav_profile = DavProfile::parse("");
    if dav {
        let path = url
            .split_once("://")
            .and_then(|(_, s)| s.split_once('/'))
            .map(|(_, s)| s.split(['?', '#']).next().unwrap_or("").trim_matches('/'))
            .unwrap_or("");
        if path.is_empty() {
            log("WEBDAV_BASE_PATH_PREFLIGHT_SKIP reason=root-url")?;
        }
        if (!path.is_empty() && !ensure_base(j)?) || !options(j, ".", "control", &mut dav_profile)?
        {
            if !stream {
                disable_remote()?;
            }
            return fail("WebDAV 基礎目錄或 OPTIONS 預檢失敗");
        }
        log(&format!("WEBDAV_REMOTE_SETUP_COLLAPSED rel={base} baseEnsure=ok separateEnsureDir=0 backendProfileRelay=0"))?;
        if !probe(j, &base, &mut dav_profile)? {
            ui("3", "WebDAV 完整能力探測未全部通過，將依已確認能力安全降級")?
        } else {
            reusable = dav_profile.reusable();
        }
        profile(&dav_profile, false)?;
    } else {
        let path = smb_runtime::remote_path(&url)?;
        if !path.trim_matches('/').is_empty() {
            staged_upload::precheck(j, None)?;
        }
    }
    if !stream || !bound {
        watch(j, if stream { "stream" } else { "normal" }, &host)?;
    }
    if stream {
        if dav {
            if !reusable
                && (!options(j, ".", "stream", &mut dav_profile)?
                    || !Prepared::dav(j)?.mkdir(j, &base)?
                    || dav_job::request(
                        j,
                        &["managedproberel", &base],
                        None,
                        Some(&j.root.join("atomic")),
                        None,
                    )?
                    .0 != 0)
            {
                return fail("WebDAV 真串流探測失敗，需支援目錄建立、chunked PUT 與 MOVE，禁止回退到本機暫存");
            }
            ui("1", "WebDAV Dex managed 真串流可用")?;
        }
        if !dav {
            if let Err(error) = staged_upload::precheck(j, Some(&base)) {
                ui_raw(
                    "0",
                    &format!(
                        "{} {base} {}",
                        tr("SMB 寫入預檢失敗：無法在"),
                        tr("建立/寫入/刪除測試檔")
                    ),
                )?;
                ui(
                    "3",
                    "請檢查 SMB share 寫入權限、Guest/匿名權限、Windows 共用權限與 NTFS 權限",
                )?;
                ui(
                    "0",
                    "真串流 SMB 寫入預檢未通過，已終止，避免產生半套遠端備份",
                )?;
                return Err(error);
            }
        }

        ui("3", "串流上傳模式 (邊壓邊傳，不佔本機空間)")
    } else {
        ui(
            "3",
            if keep {
                "備份完成後將自動上傳到遠端 (保留本地檔案)"
            } else {
                "備份完成後將自動上傳到遠端 (上傳成功後刪除本地檔案)"
            },
        )
    }
}

pub(super) fn dav_dirs(j: &Session, timeout: &str, slice: &str, selection: &str) -> Result {
    let base = backup_directory()?;
    let (plan, count) =
        super::super::super::remote_maps::stream_directories("webdav", &base, selection)?;
    fs::write(j.root.join("manifest"), plan)?;
    let total = count as u64;
    if total == 0 {
        return Ok(());
    }
    let limit = Duration::from_secs(
        if timeout.is_empty() {
            total.saturating_mul(30).saturating_add(120)
        } else {
            timeout.parse().map_err(|_| invalid())?
        }
        .clamp(120, 3600),
    );
    let step = slice.parse::<u128>().unwrap_or(500).clamp(100, 1000);
    let start = Instant::now();
    let path = j.root.join("progress");
    let mut job = DavJob::dirs(j, &base, &path)?;
    let mut last = None;
    loop {
        if let Ok(raw) = read(&path) {
            let mut values = raw.split_whitespace();
            if let (Some(n), Some(t)) = (values.next(), values.next()) {
                if let (Ok(n), Ok(t)) = (number(n), number(t)) {
                    if n <= t && t > 0 && last != Some((n, t)) {
                        if last.is_none() {
                            progress_step(
                                true,
                                [
                                    "0",
                                    &t.to_string(),
                                    "WebDAV 建立遠端目錄",
                                    "webdav_prepare_app_dirs",
                                ],
                            )?;
                        }
                        progress_step(
                            true,
                            [
                                &n.to_string(),
                                &t.to_string(),
                                "WebDAV 建立遠端目錄",
                                "webdav_prepare_app_dirs",
                            ],
                        )?;
                        last = Some((n, t));
                    }
                }
            }
        }
        if job.ready()? {
            break;
        }
        let remaining = limit.saturating_sub(start.elapsed());
        if remaining.is_zero() {
            session_code("124")?;
            return Err(io::ErrorKind::TimedOut.into());
        }
        std::thread::sleep(remaining.min(Duration::from_millis(step as u64)));
    }
    ensure(job.finish()?.0 == 0)?;
    let cache = j.tmp.join(".webdav_mkcol_cache");
    let meta = j.root.join("meta");
    super::super::super::shell_helpers::webdav_prepare_dirs_reduce(
        &base_url()?,
        &j.root.join("out"),
        &cache,
        &meta,
        &j.root.join("summary"),
    )?;
    let report = read(&meta)?;
    let cols: Vec<_> = report.split_whitespace().collect();
    ensure(cols.len() >= 4)?;
    let created = number(cols[1])?;
    let failed = number(cols[3])?;
    log(&format!("WEBDAV_STREAM_APP_DIR_PRECREATE total={total} existing={} created={created} failed={failed} elapsed_ms={}",cols[0],start.elapsed().as_millis()))?;
    let (n, t) = last.unwrap_or((0, created));
    if t > n {
        progress_step(
            true,
            [
                &t.to_string(),
                &t.to_string(),
                "WebDAV 建立遠端目錄",
                "webdav_prepare_app_dirs",
            ],
        )?;
    }
    ensure(failed == 0)
}
pub(super) fn smb_dirs(j: &Session, selection: &str) -> Result {
    let suffix = backup_directory()?;
    let (share, root) = smb_runtime::destination(&base_url()?, &suffix)?;
    let base = root.as_str();
    let existing = || -> Result<Vec<String>> {
        let (ok, report) = smb_request(j, &suffix, SmbAction::List)?;
        ensure(ok)?;
        let mut rows = String::new();
        for (attr, size, name) in remote_maps::entries(&report, base)? {
            rows.push_str(&format!("{attr}\t{size}\t{name}\n"));
        }
        Ok(super::super::super::shell_helpers::smb_existing_child_dirs(
            base, &rows,
        ))
    };
    let (plan, _) = super::super::super::remote_maps::stream_directories("smb", base, selection)?;
    let mut cache = Prepared::open(j.tmp.join(".smb_mkdir_cache"), share.to_owned())?;
    let mut todo = BTreeSet::new();
    for dir in plan.lines() {
        ensure(!dir.contains('\\') && webdav_plan::valid(dir))?;
        if !cache.entries.contains(dir) {
            todo.insert(dir.to_owned());
        }
    }
    if todo.is_empty() {
        return Ok(());
    }
    if let Ok(found) = existing() {
        for dir in found.iter().map(String::as_str) {
            if todo.remove(dir) {
                cache.record(dir)?;
            }
        }
    }
    if todo.is_empty() {
        return Ok(());
    }
    let script = j.root.join("mkdir");
    fs::write(&script, smb_groups::batch_script(&todo)?)?;
    ensure(!interrupted(
        j.tmp,
        "smb_stream_dir_batch_before_mkdir",
        "app-stream-preput",
        true,
    )?)?;
    ensure(smb_request(j, &suffix, SmbAction::Mkdir(&script, false))?.0)?;
    // A successful smbclient exit does not prove every mkdir succeeded.
    // Unconfirmed entries stay uncached so the upload checks them individually.
    for dir in existing()?.iter().map(String::as_str) {
        if todo.remove(dir) {
            cache.record(dir)?;
        }
    }
    ensure(todo.is_empty())
}
pub(super) fn open_restore(j: &Session, base: &str, list: &str) -> Result {
    ensure(relative(base) && matches!(j.protocol.as_str(), "smb" | "webdav"))?;
    let (_, host, port) = j.endpoint(true)?;
    if !j.reachable()? {
        return fail("遠端連線失敗，請檢查 remote_precheck.log");
    }
    watch(j, "restore", &host)?;
    guard(j, "remote_stream_restore_after_precheck", "restore")?;
    if let Err(e) = source(j, base) {
        log(&format!("REMOTE_STREAM_RESTORE_ABORT source_precheck_failed type={} host={host} port={port} subdir={base}",j.protocol))?;
        return Err(e);
    }
    ui_raw(
        "3",
        &format!("{}{}://{host}/ ({base})", tr("串流恢復來源: "), j.protocol),
    )?;
    if j.protocol == "webdav" {
        // stat is authoritative. OPTIONS supplies only display and quota information.
        if restore_profile(j, base).is_err() {
            log("WEBDAV_RESTORE_PROFILE_ADVISORY optionsUnavailable=1 action=keep-source-precheck-result")?;
        }
    }
    ui_raw("2", &format!("{}{list}", tr("清單: ")))
}
fn restore_profile(j: &Session, base: &str) -> Result {
    let mut p = DavProfile::parse("");
    let passed = options(j, base, "restore", &mut p)?;
    profile(&p, true)?;
    ensure(passed)
}
fn source(j: &Session, dir: &str) -> Result {
    ensure(relative(dir))?;
    let out = j.root.join("source");
    let (rc, http) = if j.protocol == "smb" {
        let (ok, report) = smb_request(j, dir, SmbAction::Probe)?;
        fs::write(&out, report)?;
        (u8::from(!ok), String::new())
    } else {
        dav(j, &["statrel", dir], None, None, Some(&out))?
    };
    log(&format!(
        "REMOTE_SOURCE_PRECHECK protocol={} dir={dir} rc={rc} http={http}",
        j.protocol
    ))?;
    if j.protocol == "webdav" {
        if rc != 0 || !http_ok(&http) {
            dav_reason("3", &http, false)?;
            return Err(invalid());
        }
    } else {
        let body = read(&out)?.to_ascii_lowercase();
        ensure(
            rc == 0
                && ![
                    "nt_status",
                    "tree connect failed",
                    "session setup failed",
                    "logon_failure",
                    "access_denied",
                    "bad_network_name",
                    "object_name_not_found",
                    "object_path_not_found",
                    "errbadpath",
                    "does not exist",
                    "connection refused",
                    "protocol negotiation failed",
                    "unable to connect",
                ]
                .iter()
                .any(|s| body.contains(s))
                && !body
                    .lines()
                    .any(|s| s.contains("cd ") && s.contains("failed")),
        )?;
    }
    Ok(())
}
pub(super) fn verify_sizes(j: &Session, dir: &str) -> Result<bool> {
    let out = j.root.join("verified");
    let rc = if let Ok(map) = j.uploaded(dir) {
        let path = j.root.join("uploaded.tsv");
        fs::write(&path, map.tsv)?;
        dav(
            j,
            &["verifyuploadmaprel", dir],
            Some(&path),
            Some(&out),
            None,
        )?
        .0
    } else {
        2
    };
    let report = super::super::super::shell_helpers::webdav_verify_parse(
        &out,
        &j.tmp.join(".verify_remote_size_bad"),
    )
    .unwrap_or_default();
    log(&format!("WEBDAV_UPLOAD_SIZE_VERIFY rc={rc} {report}"))?;
    if report.ends_with("\tfailed") {
        for line in fs::read_to_string(&out)?.lines().filter(|l| {
            l.starts_with("MISSING\t") || l.starts_with("MISMATCH\t")
        }).take(32) {
            let row: Vec<_> = line.split('\t').collect();
            if let [kind, rel, expected, actual] = row.as_slice() {
                if !rel.chars().any(char::is_control) && expected.parse::<u64>().is_ok() && actual.parse::<i64>().is_ok() {
                    log(&format!("WEBDAV_SIZE_BAD kind={kind} rel={rel:?} expected={expected} actual={actual}"))?;
                }
            }
        }
    }
    let fields: Vec<_> = report.trim_end().split('\t').collect();
    match fields.as_slice(){
        [total,verified,_,_,_,"ok"] => ui("1",&format!("遠端大小核驗: {verified}/{total} 筆一致")),
        [total,verified,_,_,unknown,"partial"]=>ui("3",&format!("遠端大小核驗部分完成: {verified}/{total} 筆一致，{unknown} 筆未提供大小，保留存在性核驗")),
        [_,_,missing,mismatch,_,"failed"]=>fail(&format!("遠端大小核驗發現缺失或大小不一致: missing={missing}, mismatch={mismatch}")),
        _=>{ui("0","遠端大小核驗不可用，保留檔案存在性核驗")?;return Ok(false)}
    }?;
    Ok(true)
}
fn restore_download(j: &Session, params: &[String]) -> Result {
    use super::super::super::workflow::download_checkpoint;
    use crate::native_ui::env;
    let [selection, parallel] = params else {
        return Err(invalid());
    };
    let base = &connection::leaf(false)?;
    let output = &env("Output_path");
    let bin = &env("filepath");
    let root = Path::new(&env("SPEEDBACKUP_FILES")).join(".speedbackup/resume");
    let selection = Path::new(selection);
    if !selection.is_absolute() || !selection.symlink_metadata().is_ok_and(|m| m.is_file()) {
        ui("0", "找不到已確認的下載清單，請重新選擇")?;
        return session_code("65");
    }
    if !Path::new(output).is_absolute() {
        return fail("請先選擇本地下載目錄");
    }
    ensure(relative(base))?;
    let dest = Path::new(output).join(base);
    let original = read(selection)?;
    let unchanged = || read(selection).is_ok_and(|s| s == original);
    let changed = || {
        ui("0", "下載清單已變更或無法讀取，已停止還原，請重新選擇")?;
        session_code("65")
    };
    let source = format!(
        "download:{}/{}",
        output.strip_suffix('/').unwrap_or(output),
        base
    );
    let scope = j.open_resume("restore", &source, &original, true)?;
    let checkpoint =
        |commit| download_checkpoint(&root, Path::new(&scope), &dest, original.as_bytes(), commit);
    let reusable = if scope.is_empty() {
        false
    } else {
        match checkpoint(false) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => false,
            other => other?,
        }
    };
    if reusable {
        log("OPERATION_RESUME_DOWNLOAD action=reuse-committed-snapshot")?;
        ui("2", "沿用上次已核對的完整下載，繼續還原")?;
    } else {
        local_session::guard(&[text(&dest)?.into()])?;
        show_endpoint()?;
        ensure(!j.protocol.is_empty() && Endpoint::current()?.protocol == j.protocol)?;
        let result = download(
            j,
            Path::new(bin),
            base,
            output,
            text(selection)?,
            parallel == "1",
        );
        finish_watch(j)?;
        result?;
        if !unchanged() {
            return changed();
        }
        if !scope.is_empty() && checkpoint(true).is_err() {
            log("OPERATION_RESUME_DOWNLOAD_SNAPSHOT_FAILED")?;
            ui("3", "無法儲存下載續傳紀錄，若中斷需重新下載")?;
        }
    }
    if !unchanged() {
        return changed();
    }
    let plan = match applist_web::project_download(selection, &dest) {
        Ok(plan) => plan,
        Err(e) => {
            log(&format!("DOWNLOAD_PROJECTION_FAILED error={e}"))?;
            ui(
                "0",
                "無法核對下載清單，已停止還原。請重新同步遠端清單並選擇具體媒體項目",
            )?;
            return session_code("65");
        }
    };
    let args = [
        text(&dest)?,
        if plan.wifi { "1" } else { "0" },
        if plan.media { "true" } else { "false" },
        if plan.messages { "1" } else { "0" },
        if plan.calls { "1" } else { "0" },
    ];
    let mut rc = 0;
    if plan.apps {
        rc = restore::projected(
            j, args[0], None, true, plan.media, args[1], args[3], args[4],
        )?;
    } else {
        if plan.media {
            rc = restore::projected(j, args[0], None, false, true, args[1], args[3], args[4])?;
        }
        if rc == 0 {
            rc = system_session::remote_tail(j, None, args[0], args[1], args[3], args[4])?;
        }
    }
    if rc != 0 {
        session_code(&rc.to_string())?;
    }
    Ok(())
}
fn inventory(
    j: &Session,
    rel: &str,
    mode: &str,
    post: bool,
    capture: bool,
    out: &mut dyn Write,
    http_out: &mut String,
) -> Result {
    ensure(!rel.is_empty() && clean(rel) && matches!(mode, "list" | "size" | "delete-list"))?;
    let event = if matches!(mode, "list" | "delete-list") {
        "remote_list_files"
    } else {
        "remote_dir_size"
    };
    let remove = |name: &str| match fs::remove_file(j.tmp.join(name)) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        result => result,
    };
    if matches!(mode, "list" | "delete-list") {
        remove(".remote_smb_last_list_ok")?;
        remove(".remote_webdav_last_list_ok")?;
    }
    if capture {
        remove(".remote_smb_prescan.ok")?
    }
    guard(j, &format!("{event}_enter"), rel)?;
    let url = base_url()?;
    let before = if mode == "size" && backup_directory()? == rel {
        text(&j.tmp.join(".remote_size_map_before"))?.to_string()
    } else {
        String::new()
    };
    let after = if post && mode == "size" && j.protocol == "smb" {
        text(&j.tmp.join(".backup_payload_smb_post_size_map.tsv"))?.to_string()
    } else {
        String::new()
    };
    if j.protocol == "smb" {
        let smb_runtime::SmbContext {
            bin,
            auth,
            conf,
            pids,
            watch,
            files,
            owner,
            binding,
            url: current,
            ..
        } = smb_context(j)?;
        ensure(url == current)?;
        let env = crate::native_ui::env;
        let key = if capture { Some(j.smb_key(rel)?) } else { None };
        let args = [
            text(j.tmp)?.into(),
            files.to_string(),
            bin.to_string(),
            url,
            String::new(),
            auth,
            conf,
            owner,
            watch,
            binding,
            mode.into(),
            rel.into(),
            before,
            after.clone(),
            u8::from(capture).to_string(),
            text(&j.debug.join("remote_smb_list_raw.log"))?.into(),
            pids.to_string(),
            env("SPEEDBACKUP_ICON_READ_TIMEOUT"),
            env("SPEEDBACKUP_SELECTION_FLOW"),
            env("SPEEDBACKUP_SELECTION_REPORT"),
        ];
        if let Err(e) = smb_runtime::inventory_into(&args, out, key.as_deref()) {
            guard(j, &format!("{event}_smb_fail"), rel)?;
            return Err(e);
        }
        if !after.is_empty() && Path::new(&after).is_file() {
            log(&format!(
                "BACKUP_PAYLOAD_STATS_SMB_POST_MAP_CAPTURE path={rel} reuse=remote-dir-size"
            ))?;
        }
        return Ok(());
    }
    ensure(j.protocol == "webdav")?;
    let started = Instant::now();
    let data = j.root.join("inventory.tsv");
    let errors = j.root.join("inventory.err");
    let (rc, http) = dav(
        j,
        &["classifylistrel", rel, "-1"],
        None,
        Some(&data),
        Some(&errors),
    )?;
    http_out.clone_from(&http);
    let elapsed = started.elapsed().as_millis();
    log(&format!(
        "REMOTE_WEBDAV_CLASSIFY_CALL path={rel} depth=-1 elapsedMs={elapsed} rc={rc} http={http}"
    ))?;
    let raw = read(&data)?;
    let _ = debug_archive::remote_log(j.debug, "remote_webdav_propfind_raw.log", &raw);
    if rc == 0 && http == "207" && base_url()? == url {
        let name = crate::native_ui::env("_remote_classified_basename");
        let base = if name.is_empty() {
            ".remote_webdav_classified"
        } else {
            &name
        };
        let _ = super::super::super::remote_inventory::dispatch(&[
            "store".into(),
            text(j.tmp)?.into(),
            j.protocol.clone(),
            url,
            rel.into(),
            base.into(),
            text(&data)?.into(),
        ]);
    }
    if rc != 0 {
        guard(j, &format!("{event}_webdav_fail"), rel)?;
    }
    InventoryScan {
        protocol: "webdav",
        mode,
        success: rc == 0,
        http: &http,
        prefix: "",
        base: j.tmp,
        before: &before,
        after: &after,
        capture: false,
    }
    .write(&raw, "", out)
}
impl Session<'_> {
    fn smb_key(&self, base: &str) -> Result<Vec<u8>> {
        let connection::Identity(raw, user, password) = Endpoint::snapshot()?;
        remote_maps::snapshot_key(format!("smb\n{raw}\n{user}\n{password}\n{base}\n").as_bytes())
    }
    pub(super) fn sizes_for(&self, base: &str) -> Result<PathBuf> {
        if self.protocol == "smb" {
            let path = self.tmp.join(".remote_smb_prescan.tsv");
            ensure(
                path.is_file()
                    && fs::read(self.tmp.join(".remote_smb_prescan.context"))?
                        == self.smb_key(base)?,
            )?;
            return Ok(path);
        }
        guard(self, "remote_webdav_snapshot_reuse", base)?;
        let path = self.root.join("sizes");
        super::super::super::remote_inventory::dispatch(&[
            "sizes".into(),
            text(self.tmp)?.into(),
            self.protocol.clone(),
            base_url()?,
            base.into(),
            ".remote_webdav_classified".into(),
            text(&path)?.into(),
        ])?;
        Ok(path)
    }
    pub(super) fn inventory_context(&self, op: &str, base: &str) -> Result {
        super::super::super::remote_inventory::dispatch(&[
            op.into(),
            text(self.tmp)?.into(),
            self.protocol.clone(),
            base_url()?,
            base.into(),
            ".remote_webdav_classified".into(),
        ])
    }
    fn manifest_summary(&self) -> Result {
        let bundle = self.work.join(".stream_appdetails_bundle");
        let installed = self.tmp.join(".installed_pkgs");
        let prefix = self.tmp.join(".remote_manifest_plan");
        let mut out = Vec::new();
        let rc = super::super::super::remote_manifest_report(
            &[
                String::new(),
                String::new(),
                text(&self.tmp.join(".remote_files"))?.into(),
                if bundle.is_dir() { text(&bundle)? } else { "-" }.into(),
                if present(&installed) {
                    text(&installed)?
                } else {
                    "-"
                }
                .into(),
                text(&prefix)?.into(),
            ],
            &mut out,
        );
        if self.debug.is_dir() {
            for (suffix, name) in [
                ("remote_apps.lst", "apps.lst"),
                ("remote_payload_rels.lst", "payload_rels.lst"),
                (
                    "folder_without_appdetails.lst",
                    "folder_without_appdetails.lst",
                ),
                ("orphan_candidates.tsv", "orphan_candidates.tsv"),
            ] {
                let src = prefix.with_added_extension(suffix);
                if present(&src) {
                    let _ = publish_file::publish_bytes_guarded(
                        &fs::read(src)?,
                        &self.debug.join(format!("remote_manifest_{name}")),
                        Some(0o600),
                        false,
                        &mut || Ok(()),
                    );
                }
            }
        }
        log(&format!(
            "REMOTE_MANIFEST_PLAN_REFRESH context=prepare_remote_filelist rc={rc} {}",
            String::from_utf8_lossy(&out).trim()
        ))
    }
    pub(super) fn snapshot(&self, base: &str) -> Result<bool> {
        let url = base_url()?;
        let name = crate::native_ui::env("_remote_classified_basename");
        let listing = super::super::super::remote_inventory::Listing::new(
            text(self.tmp)?,
            &self.protocol,
            &url,
            base,
            if name.is_empty() {
                ".remote_webdav_classified"
            } else {
                &name
            },
        )?;
        listing.begin()?;
        ui("3", "預掃遠端檔案列表 (單次連線)...")?;
        let mut http = String::from("0");
        let mut complete = false;
        if !transfer::interrupted(self.tmp, "remote_snapshot_reuse", base, false)? {
            let key = if self.protocol == "smb" {
                Some(self.smb_key(base)?)
            } else {
                None
            };
            complete = listing.reuse_bound(key.as_deref()).is_ok();
            if !complete {
                let mut out = fs::OpenOptions::new()
                    .write(true)
                    .truncate(true)
                    .custom_flags(speedbackup_native_rs::O_NOFOLLOW_NATIVE)
                    .open(self.tmp.join(".remote_files"))?;
                complete = inventory(self, base, "list", false, false, &mut out, &mut http).is_ok();
            }
        }
        let current = base_url();
        let commit = complete && current.as_ref().is_ok_and(|value| *value == url);
        let (_, missing, rows) = listing.finish(commit, &http)?;
        current?;
        ui("2", &format!("遠端列表取得 {rows} 筆"))?;
        if self.tmp.join(".remote_filelist_ok").is_file() {
            let _ = self.manifest_summary();
        }
        Ok(missing)
    }
    pub(super) fn list(&self, rel: &str, path: &Path) -> Result {
        self.list_kind(rel, path, "list")
    }
    pub(super) fn list_kind(&self, rel: &str, path: &Path, mode: &str) -> Result {
        let mut out = fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .custom_flags(
                speedbackup_native_rs::O_NOFOLLOW_NATIVE | speedbackup_native_rs::O_NONBLOCK,
            )
            .open(path)?;
        ensure(out.metadata()?.is_file())?;
        inventory(self, rel, mode, false, false, &mut out, &mut String::new())
    }
    pub(super) fn size(&self, rel: &str, post: bool, capture: bool) -> Result<String> {
        let mut out = Vec::new();
        inventory(
            self,
            rel,
            "size",
            post,
            capture,
            &mut out,
            &mut String::new(),
        )?;
        let total = std::str::from_utf8(&out).map_err(io::Error::other)?.trim();
        ensure(!total.is_empty() && total.bytes().all(|b| b.is_ascii_digit()))?;
        Ok(total.into())
    }
}

fn recovery_destinations(roots: &[String]) -> Result<Vec<PathBuf>> {
    let mut destinations = Vec::new();
    for input in roots {
        if input.is_empty() {
            continue;
        }
        let path = Path::new(input);
        match path.metadata() {
            Ok(m) if !m.is_dir() => continue,
            Ok(_) => (),
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        }
        let root = path.canonicalize()?;
        if destinations.contains(&root) {
            continue;
        }
        ensure(root.symlink_metadata()?.is_dir())?;
        destinations.push(root.clone());
        for entry in fs::read_dir(root)? {
            let entry = entry?;
            if entry.file_name().as_encoded_bytes().starts_with(b"Backup_")
                && entry.file_type()?.is_dir()
            {
                destinations.push(entry.path());
            }
        }
    }
    Ok(destinations)
}
// The operation lock excludes our own writers. Only prune private,
// generated stages. A name on shared storage alone never proves ownership.
fn control_owner(name: &str) -> Option<&str> {
    if let Some(rest) = name.strip_prefix(".stream-stage-") {
        let (pid, rest) = rest.split_once('-')?;
        let (seq, stamp) = rest.split_once('-')?;
        seq.parse::<u64>().ok()?;
        stamp.parse::<u128>().ok()?;
        return Some(pid);
    }
    let (base, rest) = name.split_once(".tmp.")?;
    if !matches!(
        base,
        ".webdav_daemon.state"
            | ".webdav_daemon.pid"
            | ".webdav_daemon.pid.identity"
            | ".webdav_daemon.ready_fast"
    ) {
        return None;
    }
    let (pid, stamp) = rest.split_once('.')?;
    stamp.parse::<u128>().ok()?;
    Some(pid)
}
#[test]
fn control_names_are_exact() {
    assert_eq!(control_owner(".stream-stage-92-15-100"), Some("92"));
    assert_eq!(control_owner(".webdav_daemon.state.tmp.92.100"), Some("92"));
    assert_eq!(control_owner(".webdav_daemon.state.tmp.92.100.extra"), None);
    assert_eq!(control_owner("foo.tmp.92.100"), None);
}
// Leave incomplete work under its original reserved name for the next pass.
// Pin each directory and never descend through a symlink or into another device.
fn prune_retired(path: &Path, device: u64, budget: &mut usize, depth: usize) -> io::Result<bool> {
    use std::os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt},
    };
    if depth >= 64 {
        return Err(io::Error::other("source=depth_limit limit=64"));
    }
    if *budget == 0 {
        return Ok(false);
    }
    let dir = fs::OpenOptions::new()
        .read(true)
        .custom_flags(
            speedbackup_native_rs::O_DIRECTORY_NATIVE | speedbackup_native_rs::O_NOFOLLOW_NATIVE,
        )
        .open(path)?;
    let meta = dir.metadata()?;
    if meta.dev() != device || meta.uid() != 0 || meta.mode() & 0o022 != 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    for entry in fs::read_dir(format!("/proc/self/fd/{}", dir.as_raw_fd()))? {
        if *budget == 0 {
            return Ok(false);
        }
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            if !prune_retired(&entry.path(), device, budget, depth + 1)? {
                return Ok(false);
            }
        } else {
            fs::remove_file(entry.path())?;
            *budget -= 1;
        }
    }
    if *budget == 0 {
        return Ok(false);
    }
    let current = path.symlink_metadata()?;
    if current.dev() != device || current.ino() != meta.ino() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    fs::remove_dir(path)?;
    *budget -= 1;
    Ok(true)
}

pub(super) fn prune_stages(root: &Path, session: bool) {
    prune_stages_with_warning(root, session, &mut false);
}
fn prune_stages_with_warning(root: &Path, session: bool, warned: &mut bool) {
    use std::os::unix::fs::MetadataExt;
    if !root
        .symlink_metadata()
        .is_ok_and(|m| m.is_dir() && m.uid() == 0 && m.mode() & 0o022 == 0)
    {
        return;
    }
    let Ok(items) = fs::read_dir(root) else {
        return;
    };
    let mut retired_budget = 128usize;
    let mut retained = |path: &Path| {
        if !session && !*warned {
            *warned = true;
            let safe: String = path
                .to_string_lossy()
                .chars()
                .filter(|c| !c.is_control())
                .take(512)
                .collect();
            let _ = ui(
                "3",
                &format!("舊下載暫存的權限或目錄深度不符，已保留，請手動檢查 {safe}"),
            );
        }
    };
    for item in items.flatten() {
        let name = item.file_name();
        let Some(name) = name.to_str() else { continue };
        let control = if session { control_owner(name) } else { None };
        let publish = control.is_some() || name.starts_with(".speedbackup-publish-");
        if session && !publish && !name.starts_with(".remote-fetch-") {
            continue;
        }
        let Some(owner) = control
            .or_else(|| name.strip_prefix(".sb_download_retired-"))
            .or_else(|| {
                let (pid, seq) = name
                    .strip_prefix(".speedbackup-publish-")
                    .or_else(|| name.strip_prefix(".remote-fetch-"))?
                    .split_once('-')?;
                seq.parse::<u128>().ok().map(|_| pid)
            })
        else {
            continue;
        };
        let Ok(pid) = owner.parse::<u32>() else {
            continue;
        };
        if pid <= 1
            || pid.to_string() != owner
            || !fs::metadata(format!("/proc/{pid}"))
                .is_err_and(|e| e.kind() == io::ErrorKind::NotFound)
        {
            continue;
        }
        let path = item.path();
        let Ok(m) = path.symlink_metadata() else {
            continue;
        };
        if name.starts_with(".sb_download_retired-")
            && m.is_dir()
            && (m.uid() != 0 || m.mode() & 0o7777 != 0o700)
        {
            retained(&path);
        }
        if m.uid() != 0 {
            continue;
        }
        let result = if publish && m.is_file() && m.nlink() == 1 && m.mode() & 0o7777 == 0o600 {
            fs::remove_file(&path)
        } else if !publish && m.is_dir() && m.mode() & 0o7777 == 0o700 {
            // Temporary GETs have exactly one regular payload. Never follow a link or
            // recurse into unexpected content in a user-selected destination.
            if name.starts_with(".remote-fetch-") {
                let payload = path.join("payload");
                if payload
                    .symlink_metadata()
                    .is_ok_and(|p| p.uid() == 0 && p.is_file() && p.nlink() == 1)
                {
                    if let Err(e) = fs::remove_file(&payload) {
                        eprintln!("FETCH_RETAINED path={} error={e}", payload.display());
                        continue;
                    }
                }
                fs::remove_dir(&path)
            } else if retired_budget > 0
                && !root.join(".sb_download_txn").try_exists().unwrap_or(true)
            {
                root.symlink_metadata()
                    .and_then(|parent| prune_retired(&path, parent.dev(), &mut retired_budget, 0))
                    .map(|done| {
                        if !done {
                            eprintln!("STAGE_DEFERRED reason=budget path={}", path.display());
                        }
                    })
            } else {
                continue;
            }
        } else {
            continue;
        };
        if let Err(e) = result {
            if name.starts_with(".sb_download_retired-")
                && (e.kind() == io::ErrorKind::PermissionDenied
                    || e.to_string().starts_with("source=depth_limit"))
            {
                retained(&path);
            }
            eprintln!("STAGE_RETAINED path={} error={e}", path.display());
        }
    }
}
fn recover_roots(mode: &str, roots: &[String], scope: &[String]) -> Result {
    let _lease = match mode {
        "startup" => {
            use std::os::unix::fs::OpenOptionsExt;
            let file = fs::OpenOptions::new()
                .create(true)
                .append(true)
                .mode(0o600)
                .custom_flags(speedbackup_native_rs::O_NOFOLLOW_NATIVE)
                .open("/data/misc/speedbackup-operation.lock")?;
            match file.try_lock() {
                Ok(()) => Some(file),
                Err(fs::TryLockError::WouldBlock) => {
                    return log("DOWNLOAD_TXN_RECOVERY_DEFERRED reason=operation_active")
                }
                Err(fs::TryLockError::Error(e)) => return Err(e),
            }
        }
        "locked" => None,
        _ => return Err(invalid()),
    };
    let (_, mut recovered) = local_session::guard(scope)?;
    let mut first_failure = None;
    let mut destinations = BTreeSet::new();
    for input in roots {
        match recovery_destinations(std::slice::from_ref(input)) {
            Ok(paths) => destinations.extend(paths),
            Err(error) => {
                eprintln!("DOWNLOAD_RECOVERY_SCAN_FAILED root={input:?} error={error}");
                first_failure.get_or_insert(error);
            }
        }
    }
    let mut warned = false;
    for root in destinations {
        prune_stages_with_warning(&root, false, &mut warned);
        match root.join(".sb_download_txn").symlink_metadata() {
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => {
                first_failure.get_or_insert(e);
                continue;
            }
            Ok(_) => (),
        }
        recovered = true;
        if let Err(e) = Transaction::at(&root).and_then(|tx| tx.recover()) {
            ui_raw(
                "0",
                &format!(
                    "{}{}{}",
                    tr("下載交易回復失敗："),
                    root.display(),
                    tr("（已保留 .sb_download_txn，請檢查清理權限、交易清單與新舊檔衝突）")
                ),
            )?;
            log(&format!(
                "DOWNLOAD_TXN_RECOVERY_FAILED dest={}",
                root.display()
            ))?;
            first_failure.get_or_insert(e);
        }
    }
    if let Some(e) = first_failure {
        return Err(e);
    }
    if recovered {
        // Only the menu owns the previous cancellation receipt.
        writeln!(io::stdout().lock(), "recovered")?;
    }
    Ok(())
}
#[test]
fn recovery_only_scans_direct_non_link_backup_dirs() -> Result {
    let scope = Scope::child(&std::env::temp_dir(), "recoveryroots")?;
    let root = &scope.0;
    let backup = root.join("Backup_one");
    fs::create_dir(&backup)?;
    fs::create_dir(backup.join("Backup_nested"))?;
    fs::create_dir(root.join("other"))?;
    std::os::unix::fs::symlink(&backup, root.join("Backup_alias"))?;
    let arg = text(root)?.to_string();
    assert_eq!(
        recovery_destinations(&[arg.clone(), arg])?,
        [root.canonicalize()?, backup.canonicalize()?]
    );
    Ok(())
}

fn speed_test(j: &Session) -> Result {
    if !matches!(j.protocol.as_str(), "smb" | "webdav") {
        return fail("請先在設定頁的「備份方式」選擇 SMB 或 WebDAV");
    }
    let (url, _, _) = j.endpoint(true).inspect_err(|_| {
        let _ = ui(
            "0",
            "遠端地址未設定或協議不符；請在設定頁確認所選備份方式及對應的 SMB／WebDAV 地址",
        );
    })?;
    let link = Link::authenticated(&j.protocol)?;
    let access = [
        link.url.as_str(),
        link.user.as_str(),
        link.password.as_str(),
    ];
    let dav;
    let (args, cp) = if j.protocol == "webdav" {
        dav = connection::Dav::load(j.tmp)?;
        (
            vec![text(j.tmp)?.into(), dav.socket, dav.owner, dav.pid_file],
            Some(dav.classpath.as_str()),
        )
    } else {
        (Vec::new(), None)
    };
    ensure(access[0] == url)?;
    ui(
        "3",
        &format!(
            "============== 5 GiB 串流測速 ({}) ==============",
            j.protocol
        ),
    )?;
    ui(
        "2",
        "即時產生隨機資料，上傳後串流下載並丟棄；不建立本地測速大檔。",
    )?;
    ui(
        "3",
        "遠端暫用 5 GiB，上下傳約 10 GiB 流量；Ctrl+C 中止後會嘗試清理。",
    )?;
    let result = applist_web::benchmark(&j.protocol, &args, access, cp, &|line| {
        let _ = crate::native_ui::required(&line);
    });
    let sig = crate::speedscan::command_lifecycle::SignalWake::received();
    if let Ok(report) = result.as_ref() {
        if sig == 0 {
            for line in report.lines() {
                crate::native_ui::required(line)?;
            }
            return log(&format!(
                "REMOTE_SPEEDTEST_RESULT bytes=5368709120 {}",
                report.replace(['\n', '\r'], " ")
            ));
        }
    }
    ui(
        "0",
        "測速失敗或中止，未完成完整傳輸，不給速度評級。請檢查連線、權限與遠端剩餘空間。",
    )?;
    session_code(&if sig == 0 { 1 } else { 128 + sig }.to_string())?;
    Ok(())
}

pub(super) fn run(j: &Session, args: &[String]) -> Result {
    let [mode, params @ ..] = args else {
        return Err(invalid());
    };
    match (mode.as_str(), params) {
        ("reconcile", [files, share]) => route_watch::recover(j, Path::new(files), share),
        ("pack", fields) => pack::run(j, fields),
        ("archive-finalize", fields) => staged_upload::finalize(j, fields),
        ("archive", fields) => {
            let result = staged_upload::archive(j, fields);
            if result.is_err() {
                session_code("125")?;
            }
            result
        }
        ("snapshot", [base]) => j.snapshot(base).map(drop),
        ("inventory", [rel, dest]) => j.list(rel, Path::new(dest)),
        ("restore-download", fields) => restore_download(j, fields),
        ("recover", [mode, home, output, parent, scopes @ ..]) => recover_roots(
            mode,
            &[home.clone(), output.clone(), parent.clone()],
            scopes,
        ),
        ("download", [base, out, list, parallel, bin]) => {
            download(j, Path::new(bin), base, out, list, parallel == "1")
        }
        ("single", [base, rel, dest]) => single(j, &format!("{base}/{rel}"), Path::new(dest)),
        ("upload", [backup, base, parallel]) => {
            let plan = UploadScope::from_launcher(descriptor_lines(SessionInput::Selection)?)?;
            upload(j, Path::new(backup), base, parallel == "1", &plan, None)
        }
        ("current", [scope, entry, parallel]) => manual_upload(j, scope, entry, parallel),
        ("benchmark", []) => speed_test(j),
        ("options", [rel, mode]) => {
            if mode == "restore" {
                return restore_profile(j, rel);
            }
            let mut p = DavProfile::parse("");
            ensure(options(j, rel, mode, &mut p)?)
        }
        ("dav-dirs", [timeout, slice]) => dav_dirs(
            j,
            timeout,
            slice,
            &descriptor_lines(SessionInput::Selection)?,
        ),
        ("smb-dirs", []) => smb_dirs(j, &descriptor_lines(SessionInput::Selection)?),
        ("source", [dir]) => source(j, dir),
        ("verify", [dir]) => {
            if verify_sizes(j, dir)? {
                Ok(())
            } else {
                session_code("2")?;
                Err(invalid())
            }
        }
        _ => Err(invalid()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn manifest_is_scoped_to_selection() {
        let p = Path::new("/stage");
        assert!(check_manifest("b", p, "App", "b/App/user.tar\t/stage/App/user.tar\n").is_ok());
        for line in [
            "b/App/a\t/stage/Other/a",
            "b/App/../a\t/stage/App/../a",
            "b/App/a\t/stage/App/a\nb/App/a\t/stage/App/a",
        ] {
            assert!(check_manifest("b", p, "App", line).is_err())
        }
        assert!(check_manifest("b", p, "A.tar", "b/Media/A.tar\t/stage/Media/A.tar").is_ok());
    }
    #[test]
    fn rejects_bad_pointers_and_journal_paths() {
        assert!(generation("calls", "calls.123.sbcomm"));
        assert!(!generation("calls", "messages.123.sbcomm"));
        assert!(!generation("calls", "calls...sbcomm"));
        for r in [
            "../x",
            "App/a",
            "Media/../A",
            "communications/.old",
            ".sb_download_txn",
            "Media/a\nb",
        ] {
            assert!(!tx_rel(r))
        }
    }
    #[test]
    fn profile_identity_and_measured_contract() -> Result {
        let mut p=DavProfile::parse("backendKind=cloudreve\nproviderId=drop\nquotaAvailableBytes=0\nserverDisplay=Test Server\n");
        assert_eq!(p.available, "0");
        assert_eq!(p.provider_id, "drop");
        p.measured(r#"{"serverProfile":"rclone","supportsChunkedPut":true,"supportsMove":true}"#)?;
        assert_eq!(p.kind, "cloudreve");
        assert_eq!(p.server, "Test Server");
        assert_ne!(p.summary, "unknown");
        let measured = p.summary.clone();
        p.refresh("backendKind=generic", "stream");
        assert_eq!(p.summary, measured);
        assert!(p.risky());
        assert!(DavProfile::parse("providerId=CloudReve").risky());
        let profile = DavProfile::parse("serverDisplay=Server");
        assert_ne!(
            profile.display_key("https://a").ok(),
            profile.display_key("https://b").ok()
        );
        let permit = DavDeletePermit("https://mock/backup".into());
        assert!(permit.matches("https://mock/backup"));
        assert!(!permit.matches("https://mock/other"));
        p.measured("not JSON")?;
        assert_eq!(p.tier, "EXPERIMENTAL");
        assert!(!p.reusable());
        assert!(crate::speedscan::profile::webdav_contract("{} {}").is_none());
        Ok(())
    }
    #[test]
    fn options_and_feature_summary() {
        assert_eq!(field("state=ok\nstate=bad", "state", ""), "ok");
        assert!(compact("list=depth1;atomic=1;size=1;body=1")
            .contains("Depth1遞迴；發布:atomic；校驗:size/body"));
        assert!(!http_ok("20x"));
        assert!(http_ok("207"));
    }
    #[test]
    fn cleanup_reclaims_dead_private_stages_only() -> Result {
        use std::os::unix::fs::{DirBuilderExt, MetadataExt};
        let scope = Scope::child(&std::env::temp_dir(), "deadstages")?;
        let root = &scope.0;
        if root.metadata()?.uid() != 0 {
            return Ok(());
        }
        let dead = root.join(".remote-fetch-4194305-123");
        let old = root.join(".sb_download_retired-4194305");
        let live = root.join(format!(".remote-fetch-{}-1", std::process::id()));
        for dir in [&dead, &old, &live] {
            fs::DirBuilder::new().mode(0o700).create(dir)?;
            fs::write(dir.join("payload"), "test")?;
        }
        prune_stages(root, false);
        assert!(!dead.exists() && !old.exists() && live.join("payload").exists());
        Ok(())
    }
    #[test]
    fn retired_cleanup_is_bounded_and_does_not_follow_links() -> Result {
        use std::os::unix::fs::{symlink, MetadataExt};
        let scope = Scope::child(&std::env::temp_dir(), "retired")?;
        let root = &scope.0;
        if root.metadata()?.uid() != 0 {
            return Ok(());
        }
        let tree = root.join("old");
        fs::create_dir(&tree)?;
        let keep = root.join("keep");
        fs::write(&keep, "data")?;
        symlink(&keep, tree.join("link"))?;
        fs::write(tree.join("test"), "data")?;
        let device = root.metadata()?.dev();
        let mut budget = 1;
        assert!(prune_retired(&tree, device, &mut budget, 64).is_err());
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tree, fs::Permissions::from_mode(0o770))?;
        assert_eq!(
            prune_retired(&tree, device, &mut budget, 0)
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        fs::set_permissions(&tree, fs::Permissions::from_mode(0o700))?;
        assert!(!prune_retired(&tree, device, &mut budget, 0)?);
        assert_eq!(fs::read_dir(&tree)?.count(), 1);
        let mut budget = 2;
        assert!(prune_retired(&tree, device, &mut budget, 0)?);
        assert!(keep.exists() && !tree.exists());
        Ok(())
    }
    #[test]
    fn interrupted_cleanup_retries_without_touching_legacy_names() -> Result {
        let root = std::env::temp_dir().join(format!("retire-test-{}", std::process::id()));
        fs::create_dir(&root)?;
        let scope = Scope(root);
        let dest = &scope.0;
        let legacy = dest.join(format!(".sb_download_retired-{}", std::process::id()));
        fs::create_dir(&legacy)?;
        let tx = Transaction::at(dest)?;
        fs::write(dest.join("App"), "live")?;
        fs::create_dir_all(tx.tx.join("old"))?;
        fs::write(tx.tx.join("old/App"), "retired")?;
        tx.recover()?;
        tx.recover()?;
        assert!(!tx.tx.exists());
        assert!(legacy.is_dir());
        assert_eq!(read(&dest.join("App"))?, "live");
        Ok(())
    }
    #[test]
    fn damaged_journal_keeps_both_generations() -> Result {
        let root = std::env::temp_dir().join(format!("journal-test-{}", std::process::id()));
        fs::create_dir(&root)?;
        let scope = Scope(root);
        let dest = &scope.0;
        let tx = Transaction::at(dest)?;
        fs::create_dir_all(tx.tx.join("old"))?;
        fs::write(tx.tx.join("old/App"), "saved")?;
        fs::write(dest.join("App"), "new")?;
        let plan = tx.tx.join("plan");
        fs::write(
            &plan, "1	App
",
        )?;
        assert!(tx.recover().is_err());
        fs::create_dir(tx.tx.join("new"))?;
        for raw in [
            "1	App",
            "1	App
1	App
",
            "1	App
0	../private
",
        ] {
            fs::write(&plan, raw)?;
            assert!(tx.recover().is_err());
            assert_eq!(read(&dest.join("App"))?, "new");
            assert_eq!(read(&tx.tx.join("old/App"))?, "saved");
        }
        fs::write(
            &plan, "1	App
",
        )?;
        tx.recover()?;
        assert_eq!(read(&dest.join("App"))?, "saved");
        Ok(())
    }
    #[test]
    fn interrupted_download_and_commit() -> Result {
        let root = std::env::temp_dir().join(format!("transfer-test-{}", std::process::id()));
        fs::create_dir(&root)?;
        let scope = Scope(root);
        let dest = &scope.0;
        let tx = Transaction::at(dest)?;
        for stage in ["old", "new"] {
            fs::create_dir_all(tx.tx.join(stage).join("Media"))?;
        }
        fs::write(tx.tx.join("old/App"), "old")?;
        fs::write(dest.join("App"), "new")?;
        fs::create_dir(dest.join("Media"))?;
        fs::write(dest.join("Media/a"), "new")?;
        fs::write(tx.tx.join("plan"), "1\tApp\n0\tMedia/a\n")?;
        tx.recover()?;
        assert_eq!(read(&dest.join("App"))?, "old");
        assert!(!dest.join("Media/a").exists());
        for stage in ["old", "new"] {
            fs::create_dir_all(tx.tx.join(stage))?;
        }
        fs::write(tx.tx.join("new/App"), "fresh")?;
        tx.commit()?;
        tx.recover()?;
        assert_eq!(read(&dest.join("App"))?, "fresh");
        Ok(())
    }
}

#[test]
fn upload_channels_obey_scope() {
    assert_eq!(channels(false, false, false), "all");
    assert_eq!(channels(true, false, false), "none");
    assert_eq!(channels(true, true, false), "calls");
    assert_eq!(channels(true, false, true), "messages");
    assert_eq!(channels(true, true, true), "both");
}
