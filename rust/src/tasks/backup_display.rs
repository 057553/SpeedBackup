//! Display-only accounting. Byte progress remains owned by archive_pipeline.
use super::*;
use crate::native_ui::{archive_event, env, plain, session_notify};

pub(in super::super) fn overlay(kind: &str, index: usize, total: usize, pkg: &str, label: &str) {
    let user = env("SB_ROOT_USER");
    if user.is_empty()
        || !user.bytes().all(|b| b.is_ascii_digit())
        || pkg.contains(['\t', '\n', '\r'])
    {
        return;
    }
    let label = label.replace(['\n', '\r', '\t'], " ");
    archive_event(&format!(
        "WEBUI_EVENT OVERLAY_ITEM\t{kind}\t{index}/{total}\t{pkg}\t{label}\t{user}\n"
    ));
}
pub(in super::super) fn elapsed(name: &str, seconds: u64) -> String {
    let duration = crate::speedscan::process_helpers::duration_text(seconds as i64);
    format!(
        " {name}{}{}",
        tr("用時:"),
        tr(if duration.is_empty() {
            "不到 1 秒"
        } else {
            &duration
        })
    )
}
pub(in super::super) fn total_time(name: &str) -> String {
    elapsed(&tr(name), crate::native_ui::operation_seconds(None))
}
pub(super) fn finished(name: &str, total: usize, info: bool) {
    let label = total_time(name);
    let _ = plain(&label);
    let count = total.to_string();
    let title = match name {
        "應用備份" => "app備份完成",
        "自定義備份" => "Media備份完成",
        _ => "備份完成",
    };
    let msg = format!("{} {label}", tr(title));
    if info {
        session_notify("info", "0", "0", &msg)
    } else {
        session_notify("progress", &count, &count, &msg)
    }
}
pub(super) fn report(j: &Session, updated: &str, same: &str, added: &str, total: usize) -> Result {
    let rows = |name: &str| {
        read(&j.tmp.join(name))
            .ok()
            .map(|s| s.trim_end_matches('\n').to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| tr(" 暫無更新"))
    };
    let changed = rows(".update_apks");
    let new = rows(".add_apks");
    let heading=tr(&format!("已更新的apk=\"{updated}\"\n 已新增的備份=\"{added}\"\n apk版本號無變化=\"{same}\"\n 下列為版本號已變更的應用"));
    let _ = plain(&total_time("應用備份"));
    let _ = crate::native_ui::console_line(
        false,
        "3",
        &format!("{heading}\n{changed}\n{}\n{new}", tr(" 新增的備份....")),
        log,
    )?;
    session_notify(
        "progress",
        &total.to_string(),
        &total.to_string(),
        &format!("{} {}", tr("app備份完成"), total_time("應用備份")),
    );
    Ok(())
}
pub(super) fn before(path: &Path) -> u64 {
    walk_bytes(path).unwrap_or_default()
}
pub(super) fn size(path: &Path, previous: u64) -> Result {
    let root = text(path)?;
    let Some(row) =
        crate::speedscan::backup_storage::run(&["total".into(), root.into(), previous.to_string()])
    else {
        return Ok(());
    };
    let Some((total, delta)) = row.split_once('\t') else {
        return Err(invalid());
    };
    let _ = crate::native_ui::console_line(
        false,
        "",
        &format!("{}\n {root}", tr("備份資料夾路徑↓↓↓")),
        log,
    )?;
    ui_raw("", &format!("{}{total}", tr("備份資料夾總體大小")))?;
    ui_raw("", &tr(delta))
}
pub(super) fn item_begin(index: usize, total: usize, pkg: &str, label: &str) -> Result {
    if env("LOCAL_POOL_JOB_DIR").is_empty() {
        let message = format!(
            "備份第{index}/{total}個應用 剩下{}個",
            total.saturating_sub(index)
        );
        ui("3", &message)?;
        overlay("app", index, total, pkg, label);
        session_notify(
            "progress",
            &total.to_string(),
            &index.saturating_sub(1).to_string(),
            &format!("{}\n{} {label}", tr(&message), tr("備份")),
        );
    }
    ui_raw("2", &format!("{} {label}", tr("備份")))
}
pub(super) fn item_end(
    index: usize,
    total: usize,
    label: &str,
    start: Instant,
    media: bool,
    notify: bool,
    root: &Path,
    stream: bool,
    usb: bool,
) -> Result {
    let _ = plain(&elapsed(
        &format!("{label}{}{}", if media { "" } else { " " }, tr("備份")),
        start.elapsed().as_secs(),
    ));
    if env("LOCAL_POOL_JOB_DIR").is_empty() {
        let mode = if env("SPEEDBACKUP_CONSOLE_DIR").is_empty() {
            "full"
        } else {
            "compact"
        };
        let cur = index.to_string();
        let count = total.to_string();
        let row = speedbackup_native_rs::handoff::progress(&cur, &count, mode);
        let (pct, bar) = row.split_once('|').ok_or_else(invalid)?;
        let suffix = if stream {
            String::new()
        } else {
            let parent = root.parent().unwrap_or(root);
            let label = if usb { "USB".into() } else { tr("本地") };
            crate::speedscan::storage_suffix(text(parent)?, "", &label)
        };
        ui_raw(
            if media { "2" } else { "3" },
            &format!("{}{pct}% {bar}{suffix}", tr("完成")),
        )?;
        if notify {
            let title = tr(if media {
                "Media備份進度"
            } else {
                "備份進度"
            });
            session_notify(
                "progress",
                &count,
                &cur,
                &format!("{title} {cur}/{count} {pct}%"),
            );
        }
    }
    if media {
        ui("", "____________________________________")
    } else {
        ui(
            "elapsed",
            &format!("_________________{}___________________", total_time("已經")),
        )
    }
}
#[test]
fn duration_rolls_over_without_skipping_units() {
    assert_eq!(
        crate::speedscan::process_helpers::duration_text(3600),
        "1時0分0秒"
    );
    assert_eq!(
        crate::speedscan::process_helpers::duration_text(90061),
        "1天1時1分1秒"
    );
}

pub(super) fn failures(j: &Session) -> Result {
    let file = j.tmp.join(".stream_failed_detail");
    if !present(&file) {
        return Ok(());
    }
    let data = read(&file)?;
    let rows = data
        .lines()
        .filter(|s| !s.is_empty())
        .collect::<BTreeSet<_>>();
    if rows.is_empty() {
        return Ok(());
    }
    ui(
        "0",
        &format!(
            "⚠️ 本輪有 {} 筆串流備份資料失敗，以下應用下次會重新備份:",
            rows.len()
        ),
    )?;
    for row in rows {
        emit_display("0", row, false)?;
    }
    ui(
        "2",
        "上述項目未更新遠端 app_details.json，避免不完整資料被視為有效備份",
    )
}
