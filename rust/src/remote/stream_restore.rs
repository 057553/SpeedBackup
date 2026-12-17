//! Restore snapshot ownership and metadata admission before any app is touched.
use super::*;
use crate::speedscan::{applist_web, shell_helpers};

fn target(item: &str) -> Result<Option<(&str, Option<&str>)>> {
    if matches!(item, "wifi" | "@telephony:messages" | "@telephony:calls") {
        return Ok(None);
    }
    if matches!(item, "" | "." | ".." | "tools" | "communications")
        || item.contains(['/', '\\'])
        || item.chars().any(char::is_control)
    {
        return Err(invalid());
    }
    let key = item
        .strip_suffix(".tar.zst")
        .or_else(|| item.strip_suffix(".tar"));
    if key == Some("") {
        return Err(invalid());
    }
    Ok(Some((if key.is_some() { "Media" } else { item }, key)))
}
fn media_key(v: &serde_json::Value, key: &str) -> bool {
    !matches!(key, "Backup time" | "PackageName" | "app_state")
        && v.get(key).is_some_and(serde_json::Value::is_object)
}
fn loose(j: &Session, base: &str, selected: &[String], dest: &Path, listing: &str) -> Result {
    let pending = Scope::child(&j.tmp, "restore-metadata")?;
    let files: BTreeSet<_> = listing.lines().collect();
    let mut downloaded = BTreeSet::new();
    let mut media = serde_json::Value::Null;
    for item in selected {
        let Some((label, key)) = target(item)? else {
            continue;
        };
        let rel = format!("{label}/{JSON}");
        if !files.contains(rel.as_str()) {
            if label == "Media" {
                return Err(error("missing media metadata"));
            }
            continue;
        }
        if downloaded.insert(label) {
            let folder = pending.0.join(label);
            fs::create_dir(&folder)?;
            let file = folder.join(JSON);
            j.download_file(&format!("{}/{rel}", base.trim_end_matches('/')), &file)?;
            let body = fs::read_to_string(&file)?;
            if label == "Media" {
                media = serde_json::from_str(&body)?;
                if !media.is_object() {
                    return Err(invalid());
                }
            } else if !crate::speedscan::appdetails_required_meta_ok(&body) {
                return Err(error("invalid app metadata"));
            }
        }
        if key.is_some_and(|k| !media_key(&media, k)) {
            return Err(error("missing media key"));
        }
    }
    if !j.inventory_context("context", base).is_ok()
        || !j.tmp.join(".remote_filelist_ok").is_file()
        || fs::read_to_string(j.tmp.join(".remote_files"))? != listing
    {
        return Err(error("inventory changed"));
    }
    fs::remove_dir(dest)?;
    fs::rename(&pending.0, dest)?;
    ui(
        "2",
        &format!(
            "已驗證 {} 份所選項目的 app_details.json，使用逐目錄 metadata 串流恢復",
            downloaded.len()
        ),
    )
}

fn selection_source(root: &Path, tmp: &Path, selected: &str) -> Result<PathBuf> {
    if !selected.is_empty() {
        let path = Path::new(selected);
        if !path.is_absolute() || !path.symlink_metadata().is_ok_and(|m| m.is_file()) {
            return Err(invalid());
        }
        return Ok(path.to_owned());
    }
    for name in ["appList_network.json", "appList_network.txt"] {
        let path = root.join(name);
        match path.symlink_metadata() {
            Ok(m) if m.is_file() => return Ok(path),
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            _ => return Err(invalid()),
        }
    }
    let list = root.join("appList_network.txt");
    let cache = tmp.join(".speedbackup_last_appList_network");
    list_session::commit(&list, None, &read(&cache)?)?;
    log(&format!(
        "APP_LIST_NETWORK_RESTORE_FROM_CACHE path={} cache={}",
        list.display(),
        cache.display()
    ))?;
    Ok(list)
}

fn apply(
    apps: bool,
    media: bool,
    missing: bool,
    mut run: impl FnMut(&str) -> Result<u8>,
) -> Result<u8> {
    // Restore owns both media and the system tail when apps are present.
    // A system-only plan still checks the fatal flag after its transfers.
    let mut rc = if apps { run("ix-apps")? } else { 0 };
    if !apps {
        if media {
            rc = run("ix-media")?;
        }
        if rc == 0 {
            rc = run("system")?;
        }
    }
    if rc == 0 && run("fatal")? == 0 {
        rc = 126;
    }
    Ok(if rc == 0 && missing { 1 } else { rc })
}

fn partition(body: &str, confirmed: bool, media: bool) -> Result<(String, bool, bool)> {
    let (_, rest) = shell_helpers::communication_rows(body).map_err(|_| invalid())?;
    let mut plan = String::new();
    let mut active = false;
    let mut has_media = false;
    for line in rest
        .lines()
        .filter(|s| !shell_helpers::is_wifi_directive_line(s))
    {
        let item = line.trim();
        if !item.is_empty() && !item.starts_with(['#', '＃']) {
            active = true;
            has_media |= item == "Media" || item.ends_with(".tar") || item.ends_with(".tar.zst");
        }
        plan.push_str(line);
        plan.push('\n');
    }
    Ok((
        plan,
        active,
        active && if confirmed { has_media } else { media },
    ))
}

pub(super) fn prepare(
    ix: &Index,
    base: &str,
    root: &str,
    selected: &str,
    confirmed: bool,
    media: bool,
) -> Result {
    if !matches!(ix.j.protocol.as_str(), "smb" | "webdav") {
        ui(
            "0",
            &format!(
                "串流恢復僅支援 smb / webdav (目前 remote_type={})",
                ix.j.protocol
            ),
        )?;
        return Err(invalid());
    }
    let source = selection_source(Path::new(root), ix.j.tmp, selected).inspect_err(|_| {
        let _ = ui("0", "找不到有效的恢復清單，請重新列出遠端備份並選擇項目");
    })?;
    let source = text(&source)?;
    if !confirmed {
        if !applist_web::has_icon_map(Path::new(source)) {
            ix.j.isolated("remote-icons", |job| {
                let icons = Index {
                    j: job,
                    bin: ix.bin,
                };
                let stage = job.root.join("extracted");
                if icons.fetch(base, &stage, "", "resolve")?.is_some() {
                    applist_web::build_icon_map(&[
                        "--icon-map".into(),
                        source.into(),
                        text(&stage)?.into(),
                    ])
                } else {
                    let files = job.root.join("files");
                    job.list(base, &files)?;
                    applist_web::index_loose_restore_metadata(Path::new(source), &files)
                }
            })?;
        }
        let rc = ix.j.edit_restore_list(Path::new(source), "remote")?;
        if rc != 0 {
            return session_code(&rc.to_string());
        }
    }
    let output = ix.j.root.join("stream-list");
    let out = text(&output)?;
    let mut stage = None;
    let ready = (|| -> Result<_> {
        let original = applist_web::selection_plan::stream_snapshot(source)?;
        let (plan, active, media) = partition(&original, confirmed, media)?;
        let system = PathBuf::from(format!("{out}.system"));
        write(&system, original.as_bytes())?;
        write(&output, plan.as_bytes())?;
        transfer::open_restore(ix.j, base, source)?;
        let (apps, missing) = if active {
            ix.j.snapshot(base)?;
            for name in [
                ".restore_appdetails_summary.context",
                ".restore_appdetails_summary.tsv",
            ] {
                match fs::remove_file(ix.j.tmp.join(name)) {
                    Ok(()) => (),
                    Err(e) if e.kind() == io::ErrorKind::NotFound => (),
                    Err(e) => return Err(e),
                }
            }
            let dest = ix.j.tmp.join(".restore_stage");
            match dest.symlink_metadata() {
                Ok(meta) if meta.is_dir() => fs::remove_dir_all(&dest)?,
                Err(e) if e.kind() == io::ErrorKind::NotFound => (),
                _ => return Err(invalid()),
            }
            fs::DirBuilder::new().mode(0o700).create(&dest)?;
            stage = Some(Scope(dest));
            match coverage(ix, base, out) {
                Ok(plan) => plan,
                Err(e) => {
                    ix.j.stop_transfer(
                        &format!("{base}/{CANON}"),
                        1,
                        "appdetails_metadata_missing_for_restore",
                    )?;
                    return Err(e);
                }
            }
        } else {
            (false, false)
        };
        Ok((apps, media, missing))
    })();
    let (apps, media, missing) = ready.inspect_err(|_| {
        let _ = ui("0", "無法取得有效恢復清單或 metadata，已停止串流恢復");
    })?;
    let rc = apply(apps, media, missing, |event| match event {
        "fatal" => Ok(u8::from(!ix.j.failed_transfer()?)),
        "system" => system_session::remote_tail(ix.j, Some((out, base)), root, "1", "0", "0"),
        "ix-apps" | "ix-media" => restore::projected(
            ix.j,
            root,
            Some((out, base)),
            event == "ix-apps",
            media,
            "1",
            &crate::native_ui::env("restore_messages"),
            &crate::native_ui::env("restore_calllogs"),
        ),
        _ => Err(invalid()),
    })?;
    drop(stage);
    if rc != 0 {
        session_code(&rc.to_string())?;
    }
    Ok(())
}

pub(super) fn stage(ix: &Index, base: &str, list: &str) -> Result {
    let (apps, missing) = coverage(ix, base, list)?;
    // Only the legacy two-argument stage-only caller consumes coverage codes 10..13.

    let outcome = 10 + u8::from(!apps) * 2 + u8::from(missing);
    session_code(&outcome.to_string())
}

fn coverage(ix: &Index, base: &str, list: &str) -> Result<(bool, bool)> {
    let j = ix.j;
    if base.is_empty() || base.split('/').any(|v| matches!(v, "." | "..")) {
        return Err(invalid());
    }
    let list = Path::new(list);
    let original = fs::read_to_string(list)?;
    let selected = applist_web::stream_labels(&original)?;
    for label in &selected {
        target(label)?;
    }
    let dest = j.tmp.join(".restore_stage");
    let cache = j.tmp.join(".remote_files");
    let listing = if cache.is_file()
        && j.tmp.join(".remote_filelist_ok").is_file()
        && j.inventory_context("context", base).is_ok()
    {
        Some(fs::read_to_string(cache)?)
    } else {
        None
    };
    match listing {
        Some(body) if !body.lines().any(|line| matches!(line, CANON | LEGACY)) => {
            loose(j, base, &selected, &dest, &body)?
        }
        _ => {
            ix.fetch(base, &dest, "", "resolve")?
                .ok_or_else(|| error("missing metadata bundle"))?;
        }
    }
    let (kept, missing) = applist_web::stream_coverage(&original, &dest)?;
    if fs::read_to_string(list)? != original {
        return Err(error("restore selection changed"));
    }
    write(list, kept.as_bytes())?;
    let empty = shell_helpers::stream_app_lines(&kept).is_empty();
    for label in missing.lines() {
        ui("0", &format!("缺少清冊，已略過：{label}"))?;
    }
    if !missing.is_empty() {
        operation_problem("missing_restore_metadata")?;
    }
    // The owner must still run the system tail if the last app was pruned.
    Ok((!empty, !missing.is_empty()))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn stream_routes() -> Result {
        let (plan, active, media) =
            partition("wifi\n@telephony:calls\n#off.tar\nApp\n", true, true)?;
        assert!(active && !media && !plan.contains("wifi") && !plan.contains("telephony"));
        assert_eq!(
            partition("wifi\n@telephony:messages\n", false, true)?,
            (String::new(), false, false)
        );
        assert!(partition("@telephony:unknown\n", true, false).is_err());
        assert!(partition("Media\n", true, false)?.2);
        let mut events = Vec::new();
        assert_eq!(
            apply(true, true, true, |op| {
                events.push(op.to_owned());
                Ok(u8::from(op == "fatal"))
            })?,
            1
        );
        assert_eq!(events, ["ix-apps", "fatal"]);
        let mut steps = Vec::new();
        assert_eq!(
            apply(false, true, false, |op| {
                steps.push(op.to_owned());
                Ok(u8::from(op == "fatal"))
            })?,
            0
        );
        assert_eq!(steps, ["ix-media", "system", "fatal"]);
        assert_eq!(
            apply(false, false, false, |op| {
                assert_eq!(op, "system");
                Ok(1)
            })?,
            1
        );
        assert_eq!(apply(false, true, true, |_| Ok(130))?, 130);
        assert_eq!(apply(false, false, true, |_| Ok(0))?, 126);
        Ok(())
    }
    #[test]
    fn metadata_targets() -> Result {
        assert_eq!(target("a.b.tar.zst")?, Some(("Media", Some("a.b"))));
        assert_eq!(target("a.tar")?, Some(("Media", Some("a"))));
        assert_eq!(target("@telephony:calls")?, None);
        for name in [
            "..",
            "a/b",
            "x\\y",
            "communications",
            ".tar",
            "tools",
            "x\n",
        ] {
            assert!(target(name).is_err())
        }
        let keys = serde_json::json!({"app_state":{},"a":{},"b":1});
        assert!(media_key(&keys, "a"));
        assert!(!media_key(&keys, "b"));
        assert!(!media_key(&keys, "app_state"));
        Ok(())
    }
}
