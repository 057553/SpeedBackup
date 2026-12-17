//! The restore controller owns retry decisions and commit receipts. Never retry an unknown commit.
use super::*;
use crate::io_trace::IoTrace;
use crate::speedscan::pm_install;
#[derive(Default)]
pub(super) struct Timing {
    pub bytes: u64,
    pub extract: u128,
    pub install: u128,
    pub commit: u128,
    pub verify: u128,
    pub total: u128,
}
impl Timing {
    pub(super) fn record(
        &self,
        job: &Session,
        pkg: &str,
        label: &str,
        current: &str,
        backup: &str,
        action: &str,
        reason: &str,
    ) {
        if job.debug.is_absolute() && job.debug.is_dir() {
            let row = crate::speedscan::restore_report::report(
                job.debug,
                &[
                    "apk",
                    pkg,
                    label,
                    &self.bytes.to_string(),
                    current,
                    backup,
                    action,
                    &self.extract.to_string(),
                    &self.install.to_string(),
                    &self.commit.to_string(),
                    &self.verify.to_string(),
                    &self.total.to_string(),
                    reason,
                ],
            );
            let _ = log(&row);
        }
    }
}
#[derive(Default)]
pub(super) struct Policy {
    blocked: std::collections::BTreeMap<String, u8>,
    failures: u8,
}
impl Policy {
    pub(super) fn blocked(&self, pkg: &str) -> Option<u8> {
        self.blocked.get(pkg).copied()
    }
    pub(super) fn remember(&mut self, pkg: &str, code: u8) {
        if matches!(code, 75 | 78) {
            self.blocked.insert(pkg.into(), code);
        }
    }
    fn retry_root(&mut self, status: u8, space: bool, cleanup: bool) -> bool {
        if status == 0 {
            self.failures = 0
        }
        if status != 1 || space || cleanup {
            return false;
        }
        self.failures = self.failures.saturating_add(1);
        true
    }
}
pub(super) fn next_seq() -> u64 {
    static SEQUENCE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    SEQUENCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}
pub(super) fn target(user: &str) -> bool {
    use crate::native_ui::env;
    let configured = env("_SPEEDBACKUP_CONF_USER");
    env("USER_ID") == user
        && (configured.is_empty() || configured == user)
        && env("user") == user
        && env("path2") == format!("/data/user/{user}")
        && env("path3") == format!("/data/user_de/{user}")
        && env("path") == format!("/data/media/{user}/Android")
        && Path::new(&env("path2")).is_dir()
}
pub(super) fn workspace(job: &Session) -> Result<PathBuf> {
    let root = crate::speedscan::run_scope::apk_root(
        job.tmp,
        &crate::native_ui::env("SPEED_DEBUG_CMD_LOG"),
    )?;
    *job.restore_docs.apk.borrow_mut() = root.clone();
    Ok(root)
}
pub(super) fn clear(job: &Session) -> Result {
    let root = job.restore_docs.apk.borrow();
    if root.as_os_str().is_empty() {
        return Ok(());
    }
    crate::speedscan::restore_helpers::clear_apk(&root, &root.join("work"))
}
pub(super) fn progress() -> &'static str {
    use crate::native_ui::env;
    if env("SPEEDBACKUP_TAR_PROGRESS") != "0" && env("_SPEEDBACKUP_TAR_PROGRESS_READY") == "1" {
        "1"
    } else {
        "0"
    }
}
pub(super) fn evidence<'a>(job: &'a Session) -> &'a Path {
    if job.debug.is_absolute() && job.debug.is_dir() && !job.debug.is_symlink() {
        job.debug
    } else {
        job.tmp
    }
}
pub(super) fn extracted(name: &str, code: u8) -> Result {
    ui_raw(
        if code == 0 { "1" } else { "0" },
        &format!(
            "{name}{}",
            if code == 0 {
                tr("解壓縮成功")
            } else {
                tr("解壓縮失敗")
            }
        ),
    )
}
fn journal(job: &Session) -> Result<PathBuf> {
    crate::speedscan::run_scope::run_dir(job.tmp)?;
    if job.tmp != Path::new(&crate::native_ui::env("SPEEDBACKUP_RUN_TMPDIR")) {
        return Err(invalid());
    }
    Ok(Path::new("/data/misc/speedbackup-verification")
        .join(job.tmp.file_name().ok_or_else(invalid)?)
        .join(".verify_settings.tsv"))
}
fn verification(socket: &str, args: &[&str]) -> Result<String> {
    let (rc, body, diagnostic) = crate::unixsock::verification_reply_in_process(socket, args)
        .trace("install.verification", "RootDaemon")?;
    if !diagnostic.is_empty() {
        eprint!("{diagnostic}");
    }
    if rc == 10 {
        let msg = if body.is_empty() { &diagnostic } else { &body };
        if !msg.is_empty() {
            ui("0", msg.trim())?;
        }
    }
    if rc != 0 {
        return Err(error("verification ledger transaction failed"));
    }
    Ok(body)
}
pub(super) fn recover(job: &Session, user: &str) -> Result {
    if !target(user) || startup::user()? != user {
        return fail("恢復目標使用者不一致，已停止；請重新選擇使用者");
    }
    let path = journal(job)?;
    startup::start(job.tmp).trace("install.start", "RootDaemon")?;
    verification(
        &crate::native_ui::env("SB_ROOT_SOCKET"),
        &["recover", text(&path)?],
    )
    .map(drop)
}
pub(super) fn prepare(job: &Session) -> Result {
    use crate::native_ui::env;
    let path = journal(job)?;
    let file = text(&path)?;
    let socket = env("SB_ROOT_SOCKET");
    let owner = env("SPEEDBACKUP_MAIN_PID");
    let user = startup::user()?;
    if !target(&user) || !owner.parse::<i32>().is_ok_and(|id| id > 1) {
        return Err(invalid());
    }
    startup::start(job.tmp).trace("install.start", "RootDaemon")?;
    verification(&socket, &["prepare", file, &owner])?;
    verification(&socket, &["recover", file])?;
    verification(&socket, &["prepare", file, &owner])?;
    let reply = verification(&socket, &["disable", &user, file])?;
    let mut fields = reply.lines().next().unwrap_or_default().split('\t');
    let mode = fields.next().unwrap_or("unknown");
    let policy = fields.next().unwrap_or("unknown");
    *job.restore_docs.verify.borrow_mut() = mode.into();
    log(&format!(
        "INSTALL_VERIFICATION_PLAN user={user} developer={mode} policy={policy}"
    ))?;
    match (mode, policy) {
        ("skip", "0") => ui("3", "Android 開發者驗證：目前未要求；不額外呼叫逐 App 繞過")?,
        ("required", _) => ui(
            "3",
            "Android 開發者驗證：目前需要；Play Store 身分安裝時逐 App 處理",
        )?,
        ("skip", _) => ui(
            "2",
            "Android 開發者驗證：未提供可用介面或驗證服務；按原流程安裝",
        )?,
        _ => ui("2", "Android 開發者驗證：無法確認目前狀態；按原流程安裝")?,
    }
    ui("2", "是否放行，以各 App 的系統安裝結果為準")
}
fn min_sdk(probe: &str, dex: &str) -> Option<u32> {
    use crate::native_ui::env;
    if let Some(result) = crate::speedscan::applist_web::snapshot("apk-min-sdk", probe, 24, 20) {
        return result.ok()?.trim().parse().ok().filter(|v: &u32| *v > 0);
    }
    let mut command = std::process::Command::new(env("DEX_APP_PROCESS_BIN"));
    command.env("CLASSPATH", dex).args([
        &env("DEX_APP_PROCESS_BASE"),
        "com.xayah.dex.ApkMinimumSdk",
        probe,
    ]);
    let (rc, out, ok) =
        crate::pm_process::capture_command(command, std::time::Duration::from_secs(20))
            .trace("install.min-sdk", "app_process")
            .ok()?;
    if rc != 0 || !ok {
        return None;
    }
    std::str::from_utf8(&out).ok()?.trim().parse().ok()
}
struct Store {
    uid: String,
    data: String,
}
fn store(job: &Session, socket: &str, user: &str, pkg: &str, kind: &str) -> Result<Option<Store>> {
    for attempt in 0..2 {
        match crate::install_facts::lookup(socket,user,pkg,kind,text(job.debug)?){
            Ok(Ok((uid,data)))=>{
                log(&format!("RESTORE_INSTALL_CONTEXT package={pkg} uid={uid} source=restoreInstallFacts"))?;
                return Ok(Some(Store{uid:uid.to_string(),data}))
            }
            Err(125) if attempt==0 && startup::ensure_root(job.tmp,true).is_ok()=>continue,
            Ok(Err(reason))=>{
                let msg=match reason{
                    "package_missing"=>"未安裝 Play 商店，略過指定安裝來源",
                    "package_disabled"=>"Play 商店目前停用，略過指定安裝來源",
                    "uid_user_mismatch"=>"Play 商店 UID 與還原使用者不符，略過指定安裝來源",
                    "uid_missing"=>"無法取得 Play 商店 UID，略過指定安裝來源",
                    _=>"",
                };
                if !msg.is_empty(){ui("2",msg)?}
                log(&format!("RESTORE_INSTALL_CONTEXT_SKIP package={pkg} reason={reason}"))?;
            }
            Err(code)=>log(&format!("RESTORE_INSTALL_CONTEXT_SKIP package={pkg} reason=dex_facts_unavailable code={code}"))?,
        }
        break;
    }
    Ok(None)
}
pub(super) fn execute(
    job: &Session,
    policy: &mut Policy,
    pkg: &str,
    stage: &Path,
    count: usize,
    timing: &mut Timing,
) -> Result<u8> {
    if count == 0 {
        ui("0", "解壓目錄中沒有 APK")?;
        return Ok(1);
    }
    let kind = if count == 1 { "single" } else { "split" };
    use crate::native_ui::env;
    let file = journal(job)?;
    let user = startup::user()?;
    if !target(&user) {
        return Err(invalid());
    }
    let dex = connection::tool("classes.dex")?;
    let allow = env("restore_allow_low_target_sdk");
    let attribute = env("restore_pm_install_with_installer");
    let sdk = env("sdk");
    let mode = job.restore_docs.verify.borrow().clone();
    if mode.is_empty() {
        return Err(invalid());
    }
    startup::start(job.tmp).trace("install.start", "RootDaemon")?;
    let socket = env("SB_ROOT_SOCKET");
    let owner = env("USER_ID");
    let journal = text(&file)?;
    let auto = if job.restore_docs.auto.get() {
        "1"
    } else {
        "0"
    };
    let plan = user.as_str();
    let allow = if allow.is_empty() {
        "0"
    } else {
        allow.as_str()
    };
    let attribute = if attribute.is_empty() {
        "1"
    } else {
        attribute.as_str()
    };
    if user != owner
        || !Path::new(journal).symlink_metadata()?.is_file()
        || Path::new(&format!("{journal}.blocked")).try_exists()?
    {
        return Err(invalid());
    }
    let facts = store(job, &socket, &user, pkg, kind)?;
    let (installer, uid, data) = match &facts {
        Some(store) => (
            "com.android.vending",
            store.uid.as_str(),
            store.data.as_str(),
        ),
        None => ("-", "-", "-"),
    };
    let path = text(stage)?;
    let mut hybrid = facts.is_some() && !data.is_empty();
    if hybrid && policy.failures >= 2 {
        hybrid = false;
        ui("3", "本輪已停用混合安裝來源，直接使用原生 pm")?;
    }
    crate::pm_process::seal_inherited_fds().trace("install.seal", "pm-session")?;
    loop {
        let route = if hybrid { "hybrid" } else { kind };
        if !hybrid {
            ui(
                "2",
                if count == 1 {
                    "恢復普通apk（session）"
                } else {
                    "恢復split apk"
                },
            )?;
        }
        let receipt = pm_install::install_receipt(&[
            route, &user, pkg, path, installer, uid, data, &dex, &sdk, allow, attribute, &socket,
            journal, plan, &mode, auto, &owner,
        ]);
        timing.commit = receipt.ms;
        let mut code = match receipt.rc {
            0 => 0,
            1 | 2 | 79 => 1,
            78 => 78,
            _ => 75,
        };
        // With no trustworthy launcher acknowledgement, stop this package before any data writes.
        let probe = if receipt.rc == 79
            && Path::new(&receipt.probe).parent() == Some(stage)
            && present(Path::new(&receipt.probe))
        {
            receipt.probe.as_str()
        } else {
            ""
        };
        let _ = crate::speedscan::debug_archive::install(
            job.tmp,
            evidence(job),
            pkg,
            route,
            &format!(
                "rc={code} commitMs={} cleanupPending={} spaceAbort={}",
                receipt.ms, receipt.cleanup, receipt.space
            ),
        );
        if receipt.cleanup {
            job.restore_docs.cleanup.set(true);
        }
        if receipt.space {
            job.restore_docs.space.set(true);
            ui("0", "安裝器回報本機空間不足，已停止後續恢復")?;
        }
        let required = if !probe.is_empty() && probe.ends_with(".apk") {
            min_sdk(probe, &dex)
        } else {
            None
        };
        if let Some(min) = required.filter(|value| sdk.parse::<u32>().is_ok_and(|v| *value > v)) {
            code = 78;
            ui_raw(
                "0",
                &format!(
                    "{pkg}{} {min}{} {sdk}{}",
                    tr(" 安裝失敗：需要 Android SDK"),
                    tr("，目前是"),
                    tr("；已保留現有安裝與資料。")
                ),
            )?;
        } else if code == 78 {
            ui_raw(
                "0",
                &format!(
                    "{pkg}{}",
                    tr(" 安裝失敗：備份 APK 需要較新的 Android，已保留現有安裝與資料。")
                ),
            )?;
        }
        let title = if route == "split" {
            tr("split Apk安裝")
        } else {
            tr("Apk安裝")
        };
        ui_raw(
            if code == 0 { "1" } else { "0" },
            &format!(
                "{title}{}",
                if code == 0 {
                    tr("成功")
                } else {
                    tr("失敗")
                }
            ),
        )?;
        if code == 75 {
            ui(
                "0",
                "安裝提交結果不明，停止此 App 的自動重試，請查看安裝日誌",
            )?;
        }
        if !hybrid || !policy.retry_root(code, receipt.space, receipt.cleanup) {
            return Ok(code);
        }
        hybrid = false;
        ui(
            "3",
            if policy.failures >= 2 {
                "混合安裝來源連續兩個應用失敗，本輪後續全部回退原生 pm"
            } else {
                "混合安裝來源失敗，本 App 回退原生 pm；下一個符合條件的 App 再試一次"
            },
        )?;
    }
}
#[test]
fn uncertain_commit_or_incompatible_sdk_blocks_reentry_and_data() {
    let mut p = Policy::default();
    for code in [75, 78] {
        assert!(!p.retry_root(code, false, false));
        p.remember("com.fixture", code);
        assert_eq!(p.blocked("com.fixture"), Some(code));
        assert_eq!(p.blocked("com.other"), None);
    }
    assert!(!p.retry_root(1, true, false));
    assert!(!p.retry_root(1, false, true));
    assert!(p.retry_root(1, false, false));
    assert!(!p.retry_root(0, false, false));
    assert_eq!(p.failures, 0);
    assert!(p.retry_root(1, false, false));
    assert!(p.retry_root(1, false, false));
    assert_eq!(p.failures, 2);
}
