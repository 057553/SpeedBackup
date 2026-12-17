//! Explicit cancellation may return to the same management view. The parent
//! still verifies the receipt against the current source after the worker exits.
use super::*;
use crate::native_ui::env;
use std::os::unix::fs::MetadataExt;

#[derive(Default, Clone, Copy, PartialEq, Eq)]
enum Decision {
    #[default]
    Pending,
    Declined,
    Interrupted,
}
impl Decision {
    fn answer(self, code: i32) -> Self {
        match (self, code) {
            (Self::Interrupted, _) | (_, 130) => Self::Interrupted,
            (_, 21) => Self::Declined,
            _ => self,
        }
    }
}
thread_local! {static DECISION:std::cell::Cell<Decision>=const{std::cell::Cell::new(Decision::Pending)};}
pub(super) fn answer(code: i32) {
    DECISION.set(DECISION.get().answer(code));
}
pub(super) fn begin() {
    DECISION.set(Decision::Pending);
}

fn receipt_path(base: &Path, file: &Path) -> bool {
    base.is_absolute()
        && file.parent() == Some(base)
        && file
            .file_name()
            .and_then(|v| v.to_str())
            .and_then(|v| v.strip_prefix(".background_finish_"))
            .is_some_and(|v| v.len() == 6 && v.bytes().all(|c| c.is_ascii_alphanumeric()))
}
fn absent(path: &Path) -> bool {
    matches!(path.symlink_metadata(),Err(e) if e.kind()==io::ErrorKind::NotFound)
}
fn publish(path: &Path, record: &str) -> Result {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .custom_flags(speedbackup_native_rs::O_NOFOLLOW_NATIVE | speedbackup_native_rs::O_NONBLOCK)
        .open(path)?;
    let before = file.metadata()?;
    if !before.is_file()
        || before.uid() != 0
        || before.mode() & 0o077 != 0
        || before.nlink() != 1
        || before.len() != 0
    {
        return Err(invalid());
    }
    file.try_lock().map_err(io::Error::other)?;
    let now = path.symlink_metadata()?;
    if now.dev() != before.dev() || now.ino() != before.ino() || now.len() != 0 {
        return Err(invalid());
    }
    writeln!(file, "{record}")?;
    file.sync_all()
}
pub(super) fn finish(j: &Session) -> Result {
    if DECISION.take() != Decision::Declined || env("SPEEDBACKUP_REMOTE_MANAGE_CANCEL_ACK") != "1" {
        return Ok(());
    }
    let key = env("_main_manage_key");
    let files = PathBuf::from(env("SPEEDBACKUP_FILES"));
    let base = files.join(".speedbackup/debug");
    let file = PathBuf::from(env("_SPEEDBACKUP_BG_FINISH_RECEIPT"));
    if !matches!(j.protocol.as_str(), "webdav" | "smb")
        || j.protocol != env("_main_manage_protocol")
        || !digest(&key)
        || !receipt_path(&base, &file)
        || !speedbackup_native_rs::host_identity(&base)?
        || !absent(&files.join(".speedbackup/backup-management/active"))
        || !j.current_source(true)?
        || j.failed_transfer()?
    {
        return Ok(());
    }
    let flag = Endpoint::current()?.flag;
    if !flag.as_os_str().is_empty()
        && (!absent(&flag.with_added_extension("pending")) || present(&flag))
    {
        return Ok(());
    }
    publish(&file, &format!("remote-manage-cancel {} {key}", j.protocol))
}

pub(super) fn local_enabled() -> bool {
    env("_manage_nav_eligible") == "1"
        && env("_main_manage_protocol") == "local"
        && env("_selected_command") == "Edit_remote_backups --run-choice 1"
}
pub(super) fn local_receipt(source: &Path, store: &Path, work: &Path, failed: bool) -> Result {
    let decision = DECISION.take();
    if !local_enabled()
        || !startup::running()?
        || !source.is_absolute()
        || decision == Decision::Interrupted
        || !absent(work)
        || !absent(&store.join("active"))
        || !absent(&source.join(".sb_download_txn"))
    {
        return Ok(());
    }
    let base = PathBuf::from(env("SPEEDBACKUP_FILES")).join(".speedbackup/debug");
    let file = PathBuf::from(env("_SPEEDBACKUP_BG_FINISH_RECEIPT"));
    if !receipt_path(&base, &file) || !speedbackup_native_rs::host_identity(&base)? {
        return Ok(());
    }
    if failed && present(Path::new(&env("_UI_FAILURE_FILE"))) {
        publish(&file, "local-manage-plan-failed")
    } else if !failed && decision == Decision::Declined {
        publish(&file, "local-manage-cancel")
    } else {
        Ok(())
    }
}

#[test]
fn only_explicit_cancel_can_publish() {
    let mut decision = Decision::Pending;
    for rc in [0, 1, 5, 65, 137] {
        decision = decision.answer(rc);
    }
    assert!(decision == Decision::Pending);
    assert!(decision.answer(21) == Decision::Declined);
    assert!(decision.answer(21).answer(130).answer(21) == Decision::Interrupted);
    let base = Path::new("/debug");
    assert!(receipt_path(base, &base.join(".background_finish_Aa192b")));
    for file in [
        "../.background_finish_Aa192b",
        ".background_finish_Aa192b.old",
        "other",
        ".background_finish_",
    ] {
        assert!(!receipt_path(base, &base.join(file)));
    }
}
