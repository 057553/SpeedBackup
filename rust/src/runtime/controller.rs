//! Console owner. Each operation gets its own immutable configuration, descriptors
//! and Rust worker process. Secrets are sent on the worker's private input pipe.
use super::{
    command_lifecycle::{parent_guard, wait_activity, ExitWait, OwnedChild, SignalWake},
    debug_archive, runtime_conf,
};
use crate::io_trace::IoTrace;
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::{
            fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
            process::CommandExt,
        },
    },
    path::Path,
    process::{Command, Stdio},
    time::{Duration, Instant},
};
type Result<T = ()> = io::Result<T>;
fn backup_receipt<'a>(row: &'a str, root: &Path) -> Result<&'a str> {
    scoped_receipt(row, root, "SB_BACKUP_V1\x1c", "backup-")
}
fn restore_receipt<'a>(row: &'a str, root: &Path) -> Result<&'a str> {
    scoped_receipt(row, root, "SB_RESTORE_V1\x1c", "restore-")
}
fn scoped_receipt<'a>(row: &'a str, root: &Path, tag: &str, prefix: &str) -> Result<&'a str> {
    let path = row.strip_prefix(tag).ok_or_else(bad)?;
    if !path.is_empty() {
        let leaf = Path::new(path)
            .file_name()
            .and_then(|p| p.to_str())
            .ok_or_else(bad)?;
        let hash = leaf.strip_prefix(prefix).ok_or_else(bad)?;
        ensure(
            hash.len() == 64
                && hash.bytes().all(|b| b.is_ascii_hexdigit())
                && root.join(leaf).to_str() == Some(path),
        )?;
    }
    Ok(path)
}
#[test]
fn only_one_scoped_backup_receipt_is_accepted() {
    let root = Path::new("/files/.speedbackup/resume");
    let prefix = "SB_BACKUP_V1\x1c";
    let path = format!("{}/backup-{}", root.display(), "a".repeat(64));
    let valid = format!("{prefix}{path}");
    assert_eq!(backup_receipt(prefix, root).ok(), Some(""));
    assert_eq!(backup_receipt(&valid, root).ok(), Some(path.as_str()));
    for bad in [
        "".to_string(),
        format!("{valid}\n{valid}"),
        format!("noise\n{valid}"),
        format!("{valid}/"),
        valid.replace("/backup-", "/../backup-"),
        valid.replace("backup-", "restore-"),
        valid.replace("/files", "/elsewhere"),
        format!("{prefix}bad"),
    ] {
        assert!(backup_receipt(&bad, root).is_err());
    }
}
#[test]
fn restore_reply_rejects_noise_and_wrong_scope() {
    let root = Path::new("/files/.speedbackup/resume");
    let dir = format!("{}/restore-{}", root.display(), "a".repeat(64));
    let row = format!("SB_RESTORE_V1\x1c{dir}");
    assert_eq!(restore_receipt(&row, root).ok(), Some(dir.as_str()));
    assert_eq!(restore_receipt("SB_RESTORE_V1\x1c", root).ok(), Some(""));
    for bad in [
        format!("noise\n{row}"),
        format!("{row}\n{row}"),
        row.replace("restore-", "backup-"),
        row.replace("resume/", "resume/../"),
        String::new(),
    ] {
        assert!(restore_receipt(&bad, root).is_err());
    }
}
fn workflow_reads_media(args: &[&str]) -> bool {
    matches!(args.get(5).copied(), Some("1" | "true" | "True" | "TRUE"))
}
#[test]
fn disabled_media_never_sends_unused_custom_paths() {
    for mode in [
        "0", "false", "False", "FALSE", "", "1", "true", "True", "TRUE",
    ] {
        let args = ["workflow", "entry", "root", "", "1", mode, "1"];
        assert_eq!(
            workflow_reads_media(&args),
            matches!(mode, "1" | "true" | "True" | "TRUE")
        );
    }
}
fn bad() -> io::Error {
    io::ErrorKind::InvalidData.into()
}
fn ensure(ok: bool) -> Result {
    if ok {
        Ok(())
    } else {
        Err(bad())
    }
}
fn env(k: &str) -> String {
    crate::native_ui::env(k)
}
fn text(p: &Path) -> Result<&str> {
    p.to_str().ok_or_else(bad)
}
use super::profile::device_property as property;
fn unlink(path: &Path) -> Result {
    match fs::remove_file(path).optional_at("controller.unlink", path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        r => r,
    }
}
fn descriptor(fd: i32) -> Result<OwnedFd> {
    unsafe extern "C" {
        fn fcntl(fd: i32, cmd: i32, ...) -> i32;
    }
    let high = unsafe { fcntl(fd, 1030, 16) };
    if high < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(high) })
}
fn redirect(cmd: &mut Command, src: i32, dst: i32) -> Result {
    let keep = descriptor(src)?;
    unsafe {
        cmd.pre_exec(move || {
            unsafe extern "C" {
                fn dup2(a: i32, b: i32) -> i32;
            }
            if dup2(keep.as_raw_fd(), dst) < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    Ok(())
}
#[derive(Default, Clone)]
struct MenuState {
    picker: bool,
    visited: bool,
    language_return: bool,
    last: String,
    local_source: String,
}
impl MenuState {
    fn fields(&self) -> [&str; 4] {
        [
            if self.picker { "1" } else { "0" },
            if self.visited { "1" } else { "0" },
            if self.language_return { "1" } else { "" },
            &self.last,
        ]
    }
}
#[test]
fn menu_state_is_local_but_keeps_argument_encoding() {
    let mut ctx = Context::default();
    assert_eq!(ctx.menu.fields(), ["0", "0", "", ""]);
    ctx.menu = MenuState {
        picker: true,
        visited: true,
        language_return: true,
        last: "2".into(),
        local_source: "folder".into(),
    };
    let mut next = ctx.clone();
    next.menu.last.clear();
    assert_eq!(ctx.menu.fields(), ["1", "1", "1", "2"]);
    assert_eq!(next.menu.fields(), ["1", "1", "1", ""]);
    assert_eq!(next.menu.local_source, "folder");
    assert!(next.vars.is_empty());
}
#[derive(Default, Clone)]
struct Context {
    result_detail: String,
    result_reason: &'static str,
    failure_fallback: String,
    operation_action: String,
    menu: MenuState,
    vars: BTreeMap<String, String>,
    secrets: BTreeMap<String, String>,
}
#[derive(Clone, Copy)]
enum Interrupt {
    Ignore,
    Cancel,
    Job,
}
impl Interrupt {
    fn result(self, code: Option<i32>, signalled: bool) -> i32 {
        // A session can commit its final receipt just before the controller
        // signals it. Keep that success so report() closes the resume scope.
        if signalled && !(matches!(self, Self::Job) && code == Some(0)) {
            130
        } else {
            code.unwrap_or(1)
        }
    }
}
#[test]
fn completed_session_wins_late_signal_but_cancelled_picker_stays_cancelled() {
    assert_eq!(Interrupt::Job.result(Some(0), true), 0);
    assert_eq!(Interrupt::Job.result(None, true), 130);
    assert_eq!(Interrupt::Job.result(Some(1), true), 130);
    assert_eq!(Interrupt::Job.result(Some(2), false), 2);
    assert_eq!(Interrupt::Cancel.result(Some(0), true), 130);
}
// A committed receipt remains successful on late cancellation, but never
// initiate a new power action after the user has requested cancellation.
fn power_eligible(rc: i32, power: &str, cancelled: bool) -> bool {
    rc == 0 && !power.is_empty() && !cancelled
}
#[test]
fn late_signal_preserves_receipt_but_prevents_new_power_actions() {
    let committed = Interrupt::Job.result(Some(0), true);
    assert_eq!(committed, 0);
    assert!(!power_eligible(committed, "ticket", true));
    assert!(power_eligible(0, "ticket", false));
    assert!(!power_eligible(130, "ticket", false));
    assert!(!power_eligible(1, "ticket", false));
    assert!(!power_eligible(0, "", false));
}
#[test]
fn startup_facts_preserve_multiline_manager_and_flash() {
    let mut c = Context::default();
    c.apply_startup_facts("UFS4.1\tSKhynix\t2026-05\nkernelsu\nKernelSU\nsu: 3.3.2\nkernel: v1");
    assert_eq!(c.get("storage"), "UFS4.1 SKhynix 2026-05");
    assert_eq!(c.get("_SPEEDBACKUP_ROOT_MANAGER"), "kernelsu");
    assert_eq!(c.get("manager"), "KernelSU\nsu: 3.3.2\nkernel: v1");
}
struct Reply {
    rc: i32,
    out: String,
}
impl Reply {
    #[track_caller]
    fn value(self) -> Result<String> {
        if self.rc != 0 {
            return Err(io::Error::other(format!(
                "worker exit {} at controller:{}",
                self.rc,
                std::panic::Location::caller().line()
            )));
        }
        Ok(self.out)
    }
}
impl Context {
    fn get(&self, key: &str) -> &str {
        self.vars.get(key).map(String::as_str).unwrap_or_default()
    }
    fn set(&mut self, key: &str, v: impl ToString) {
        self.vars.insert(key.into(), v.to_string());
    }
    fn put(&mut self, values: &[(&str, &str)]) {
        for (key, value) in values {
            self.set(key, value)
        }
    }
    fn secret(&self, k: &str) -> &str {
        self.secrets.get(k).map(String::as_str).unwrap_or_default()
    }
    fn endpoint(&self) -> Result<String> {
        let p = self.get("remote_type");
        let fields = [
            p,
            self.secret(&format!("{p}_remote_user")),
            self.secret(&format!("{p}_url")),
            self.secret(&format!("{p}_remote_pass")),
            "",
            self.get("SPEEDBACKUP_REMOTE_HEALTH_DIR"),
            "",
            "",
            self.get("remote_address_mode"),
            self.get("remote_stream"),
            "",
            self.get("_RESTORE_STREAM"),
            "",
            self.secret(&format!("remote_{p}_identity")),
            "",
            self.get("_DAV_DENIED"),
            "",
        ];
        ensure(
            fields
                .iter()
                .all(|s| !s.contains(['\r', '\n', '\x1c', '\x1d', '\0'])),
        )?;
        Ok(fields.join("\x1d") + "\n")
    }
    fn print(&self, s: &str) {
        let msg = if matches!(self.get("SCRIPT_LANG"), "CN" | "zh-CN" | "zh-Hans") {
            super::opencc::t2s(s)
        } else {
            s.into()
        };
        let _ = writeln!(
            io::stdout().lock(),
            "{}",
            crate::native_ui::rgb(
                &msg,
                "0",
                "",
                [self.get("rgb_a"), self.get("rgb_b"), self.get("rgb_c")]
            )
        );
    }
    fn command(&self, applet: &str, args: &[&str]) -> Command {
        let mut c = Command::new("/proc/self/exe");
        c.arg0(applet)
            .args(args)
            .envs(&self.vars)
            .env_remove("LD_LIBRARY_PATH")
            .stdin(Stdio::null());
        for k in self.secrets.keys() {
            c.env_remove(k);
        }
        if self.get("SPEEDBACKUP_SCHEDULE_ID").is_empty() {
            c.env_remove("SPEEDBACKUP_SCHEDULE_ID");
        }
        if !self.get("MODDIR").is_empty() {
            c.current_dir(self.get("MODDIR"));
        }
        if let Ok(log) = speedbackup_native_rs::open_diagnostic_log(self.get("SPEED_DEBUG_ERR_LOG"))
        {
            c.stderr(log);
        }
        parent_guard(&mut c);
        c
    }
    fn invoke(
        &self,
        mut c: Command,
        inputs: &[(i32, &str)],
        visible: bool,
        interrupt: Interrupt,
    ) -> Result<Reply> {
        let mut writers = Vec::new();
        for &(fd, value) in inputs {
            let (r, w) = io::pipe()?;
            redirect(&mut c, r.as_raw_fd(), fd)?;
            writers.push((w, value));
        }
        if !visible {
            c.stdout(Stdio::piped());
        }
        let mut child = OwnedChild::spawn(&mut c).trace("controller.spawn", "speednative")?;
        drop(c);
        let out = child.stdout.take();
        let run = std::thread::scope(|s| -> Result<Reply> {
            let reader = s.spawn(move || -> Result<String> {
                let mut bytes = Vec::new();
                if let Some(file) = out {
                    file.take(16 * 1024 * 1024 + 1)
                        .read_to_end(&mut bytes)
                        .trace("controller.read", "child-stdout")?;
                }
                ensure(bytes.len() <= 16 * 1024 * 1024)?;
                Ok(String::from_utf8(bytes)
                    .map_err(|_| bad())?
                    .trim_end_matches('\n')
                    .to_owned())
            });
            let mut send = Vec::new();
            for (mut w, v) in writers {
                send.push(s.spawn(move || {
                    w.write_all(v.as_bytes())
                        .trace("controller.write", "child-input")
                }));
            }
            let exit = ExitWait::new(child.id());
            let mut cancel = None;
            let waited = (|| -> Result<std::process::ExitStatus> {
                let status = loop {
                    if let Some(exit) = child.try_wait()? {
                        break exit;
                    }
                    if !matches!(interrupt, Interrupt::Ignore) && SignalWake::received() != 0 {
                        if cancel.is_none() {
                            let _ = File::create_new(
                                Path::new(self.get("TMPDIR")).join(".restore-stream-cancel"),
                            );
                            unsafe {
                                speedbackup_native_rs::kill(child.id() as i32, 15);
                            }
                            cancel = Some(Instant::now());
                        }
                        if cancel.is_some_and(|t| t.elapsed() > Duration::from_secs(60)) {
                            child.kill()?;
                            break child.wait().trace("controller.wait", "speednative")?;
                        }
                    }
                    let signals = [SignalWake::controller_fd()];
                    let listen = cancel.is_none() && !matches!(interrupt, Interrupt::Ignore);
                    let left = cancel.map_or(Duration::MAX, |start| {
                        Duration::from_secs(60).saturating_sub(start.elapsed())
                    });
                    wait_activity(&[&exit], if listen { &signals } else { &[] }, left, 20)?;
                };
                Ok(status)
            })();
            let status = waited.inspect_err(|_| {
                // Close child pipes before scoped reader and writer threads are joined.
                let _ = child.kill();
                let _ = child.wait();
            })?;
            let rc = interrupt.result(status.code(), cancel.is_some());
            for t in send {
                let result = t.join().map_err(|_| bad())?;
                if rc == 0 {
                    result?;
                }
            }
            Ok(Reply {
                rc,
                out: reader.join().map_err(|_| bad())??,
            })
        });
        run
    }
    fn call(&self, applet: &str, args: &[&str]) -> Result<Reply> {
        self.invoke(self.command(applet, args), &[], false, Interrupt::Ignore)
    }
    fn scan(&self, args: &[&str]) -> Result<String> {
        self.call("speedscan", args)?.value()
    }
    fn show(&self, args: &[&str]) -> Result<i32> {
        Ok(self
            .invoke(
                self.command("speedscan", args),
                &[],
                true,
                Interrupt::Cancel,
            )?
            .rc)
    }
    fn job(&self, mode: &str, args: &[&str]) -> Result<Reply> {
        let tmp = self.get("TMPDIR");
        let mut all = vec![
            "remote-ops",
            "session",
            mode,
            tmp,
            tmp,
            self.get("SPEED_DEBUG_RUN_DIR"),
            self.get("remote_type"),
        ];
        all.extend_from_slice(args);
        let mut c = self.command("speedscan", &all);
        redirect(&mut c, 1, 3)?;
        let endpoint = self.endpoint()?;
        let custom = format!("{}\n", self.secret("Custom_path"));
        let blacklist = format!("{}\n", self.secret("blacklist"));
        c.env_remove("SB_BACKUP_REPLY_V1");
        c.env_remove("SB_RESTORE_REPLY_V1");
        if (mode == "metadata-index" && args.get(1) == Some(&"stream-stage") && args.len() == 7)
            || (mode == "restore-task" && args.first() == Some(&"workflow"))
        {
            c.env("SB_RESTORE_REPLY_V1", "1");
        }
        let mut inputs = vec![(0, endpoint.as_str())];
        match (mode, args.first().copied()) {
            ("backup-task", Some("workflow")) => {
                c.env("SB_BACKUP_REPLY_V1", "1");
                // A disabled media workflow never reads fd 7. Writing a saved
                // list larger than the pipe would otherwise fail after success.
                if workflow_reads_media(args) {
                    inputs.push((7, &custom));
                }
                inputs.push((8, &blacklist));
            }
            ("backup-task", Some("media")) => inputs.push((4, &custom)),
            _ => {}
        }
        self.invoke(
            c,
            &inputs,
            false,
            if mode == "guard" {
                Interrupt::Ignore
            } else {
                Interrupt::Job
            },
        )
    }
}

const REQUIRED_SCAN:&str="speedscan.backup_scope_single.v1 speedscan.owned_bounded_run.v1 speedscan.facts_result.v1 speedscan.smb_publisher.v1 speedscan.json_ops.v1 speedscan.profile_transform.v1 speedscan.profile_backup_map.v1 speedscan.bundle_audit_fields.v1 speedscan.app_permissions.android_policy.v2 speedscan.process_lease.v1 speedscan.process_lease_stop.v1 speedscan.backup_run_model.v1 speedscan.backup_plan_coverage.v1 speedscan.tar_source_manifest.v1 speedscan.restore_source_verify.v1 speedscan.debug_consolidate.v1 speedscan.payload_stats.v1 speedscan.restore_tree_audit_bytes.v1 speedscan.result_contract.v1 speedscan.remote_orphan_plan.v1 speedscan.restore_tree_manifest_bytes.v1 speedscan.appdetails_seed_index_strict_meta.v1 speedscan.appdetails_seed_index.v1 speedscan.backup_prescan_exact_input_batch.v1 speedscan.backup_prescan_plan.v1 speedscan.remote_maps.v1 speedscan.remaining_batch.v1 speedscan.changed_apps_plan.v1 speedscan.tar_input_hardlink_type_safe.v1 speedscan.dir_size_tar_input_map.v1 speedscan.tree_pack_plan.v1 speedscan.restore_tree_verify.v1 speedscan.app_media_index.v1 speedscan.dir_size_map_nested_singlepass.v1 speedscan.dir_size_map_v2.v1 speedscan.dir_size_map_profiler.v1 speedscan.dir_size_map_workers8_cap.v1 speedscan.dir_size_map_workers24_cap.v1 speedscan.tsv_decimal_sum.v1 speedscan.entry_size_facts.v1 speedscan.changed_entry_facts.v1 speedscan.local_fastskip_join.v1 speedscan.local_fastskip_join_stats_v2.v1 speedscan.local_fastskip_presize_plan_v3.v1 speedscan.local_fastskip_presize_plan_v4.v1 speedscan.local_fastskip_presize_bundle_v1.v1 speedscan.remote_fastskip_presize_bundle_v1.v1 speedscan.backup_entry_presence_map.v1 speedscan.payload_archive_set.v1 speedscan.dir_size_manifest.v1 speedscan.dir_size_worker_scanroots.v1 speedscan.dir_size_map_route_trie.v1 speedscan.dir_size_map_hint_schedule.v1 speedscan.remote_stream_local_read_plan.v1 speedscan.remote_stream_local_read_plan.v2 speedscan.remote_stream_local_read_final_plan.v1 speedscan.stream_entry_perf_resolver.v1 speedscan.stream_entry_perf_child_elapsed.v1 speedscan.stream_entry_post_body_semantics.v1 speedscan.argv_non_utf8_clean_fail.v1 speedscan.appdetails_bundle_audit.v1 speedscan.appdetails_bundle_audit_seedless_stage_cover.v1 speedscan.appdetails_bundle_audit_scoped_cover.v1 speedscan.appdetails_bundle_audit_seedless_taint.v1 speedscan.appdetails_bundle_audit_seed_expansion.v1 speedscan.appdetails_bundle_manifest.v1 speedscan.appdetails_health_batch.v1 speedscan.remote_manifest_plan.v1 speedscan.restore_payload_plan.v1 speedscan.manifest_diff_cache_index.v1 speedscan.manifest_diff_cache_index.v2 speedscan.selected_apps_map.v1 speedscan.appdetails_summary_map.v1 speedscan.appstate_match_map.v1 speedscan.appstate_match_canonical_v2.v1 speedscan.appstate_match_canonical_v3.v1 speedscan.appstate_match_canonical_v4.v1 speedscan.remote_orphan_candidates.v1 speedscan.restore_payload_plan_full.v1 speedscan.full_convergence_stage4.v1 speedscan.full_convergence_stage5.v1 speedscan.full_convergence_stage3.v1";
const REQUIRED_FREEZE:&str="cgroup-v2-uid-root-fallback freeze-package-single-request-v1 freeze-package-refresh-v1 freeze-identity-report-v1 daemon-worker-error-detail-v1 subscribe-peer-close-v1 daemon-worker-admission-v1 daemon-stop-reaped-v1 kill-package-live-rescan-v1 pidfd-signal-optional-v1 cgroup-kill-fastpath-v1 thaw-uid-emergency-v1 daemon-parent-control-v1 daemon-diagnostics-batch-v1 daemon-stats-v1 batch-pid-list-v1 cgroup-wchan-confirm-v1 backend-select-cache-v1 app-uid-attempt-v1";
fn tools_ready(dir: &Path) -> Result {
    for name in ["speednative", "tar", "zstd", "smbclient"] {
        speedbackup_native_rs::check_deployed_tool(&dir.join(name))?;
    }
    let directory = dir.symlink_metadata()?;
    ensure(directory.is_dir() && directory.uid() == 0 && directory.mode() & 0o022 == 0)?;
    if let Some(base) = dir.parent() {
        super::publish_file::prune_stale(base);
    }
    let target = dir.join("speednative").symlink_metadata()?;
    let exe = fs::metadata("/proc/self/exe")?;
    ensure(
        target.is_file()
            && target.nlink() == 1
            && target.ino() == exe.ino()
            && target.dev() == exe.dev()
            && target.uid() == 0
            && target.mode() & 0o022 == 0,
    )?;
    for name in ["tar", "zstd", "classes.dex"] {
        let file = dir.join(name).symlink_metadata()?;
        ensure(file.is_file() && file.uid() == 0 && file.nlink() == 1 && file.mode() & 0o022 == 0)?;
    }
    Ok(())
}
fn operation_lock() -> Result<File> {
    let file = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags(speedbackup_native_rs::O_NOFOLLOW_NATIVE | speedbackup_native_rs::O_NONBLOCK)
        .open("/data/misc/speedbackup-operation.lock")
        .trace("controller.open", "/data/misc/speedbackup-operation.lock")?;
    ensure(file.metadata()?.is_file())?;
    file.try_lock().map_err(io::Error::from)?;
    Ok(file)
}
impl Context {
    fn scope(&mut self, tmp: &str) {
        self.put(&[
            ("TMPDIR", tmp),
            ("SPEEDBACKUP_RUN_TMPDIR", tmp),
            ("SPEEDBACKUP_RUN_TMPDIR_OWN", "1"),
        ]);
        for (key, name) in [
            ("SPEEDSCAN_FINGERPRINT_MAP", ".dir_fingerprints"),
            ("SPEEDBACKUP_CGROUP_FREEZER_SOCKET", "cg.sock"),
            (
                "SPEEDBACKUP_PROCESS_OBSERVER_BATCH_STATE_DIR",
                ".speedbackup_process_observer_batch_state",
            ),
            (
                "SPEEDBACKUP_WAKEBLOCK_STATE_DIR",
                ".speedbackup_wakeblock_state",
            ),
            (
                "SPEEDBACKUP_UID_NETBLOCK_STATE_DIR",
                ".speedbackup_uid_netblock_state",
            ),
            (
                "SPEEDBACKUP_CGROUP_FREEZER_STATE_FILE",
                ".speedbackup_cgroup_freezer_state",
            ),
            ("SPEEDBACKUP_NOTIFY_STATE_DIR", ".speedbackup_notify_state"),
            ("_DEX_WATCHDOG_DIR", ".speedbackup_dex_watchdog"),
            ("_ROOT_DAEMON_SOCKET", ".rd.sock"),
            ("SB_ROOT_SOCKET", ".rd.sock"),
            ("SPEEDBACKUP_DEX_HEALTH_SOCKET", ".rd.sock"),
            (
                "_ROOT_DAEMON_START_LOCK",
                ".speedbackup_root_daemon.start.lock",
            ),
            ("_ROOT_DAEMON_PID_FILE", ".speedbackup_root_daemon.pid"),
            ("_WEBDAV_DAEMON_SOCKET", ".wd.sock"),
            ("_WEBDAV_DAEMON_PID_FILE", ".webdav_daemon.pid"),
            ("_UI_FAILURE_FILE", "ui-operation-error"),
            ("SPEEDBACKUP_TAR_PROGRESS_PLAN", ".backup_run.plan"),
        ] {
            self.set(key, format!("{tmp}/{name}"));
        }
        self.set(
            "SMBCLIENT_PIDS_DIR",
            format!("{tmp}/.smbclient_pids_{}", std::process::id()),
        );
    }
    fn initial(files: &str, entry: &str, work: &str, n: usize) -> Result<Self> {
        let mut c = Self::default();
        let tools = format!("{files}/.speedbackup/tools");
        let conf = env("SPEEDBACKUP_SHARED_CONFIG");
        ensure(
            conf == format!("{files}/backup_settings.json")
                || conf == format!("{files}/backup_settings.conf"),
        )?;
        let pid = std::process::id().to_string();
        c.put(&[
            ("SPEEDBACKUP_FILES", files),
            ("SPEEDBACKUP_ENTRY_DIR", entry),
            ("SPEEDBACKUP_ENTRY_MODE", "0"),
            ("_SPEEDBACKUP_WEBMENU_ENABLED", "1"),
            ("conf_path", &conf),
            ("MODDIR", work),
            ("filepath", &tools),
            ("tools_path", &tools),
            ("SPEEDBACKUP_SPEEDSCAN_REQUIRED_CAPS", REQUIRED_SCAN),
            ("SPEEDBACKUP_CGROUP_FREEZER_REQUIRED_CAPS", REQUIRED_FREEZE),
            ("DEX_APP_PROCESS_BIN", "/system/bin/app_process"),
            ("DEX_APP_PROCESS_BASE", "/system/bin"),
            ("SPEEDBACKUP_MAIN_PID", &pid),
            ("SPEEDBACKUP_SESSION_OUTPUT", "console"),
            ("SPEED_DEBUG_ENABLE", "1"),
            ("SPEEDBACKUP_TERMUX_NONHOST", "0"),
            ("SPEEDBACKUP_TAR_PROGRESS", "1"),
            ("_SPEEDBACKUP_TAR_PROGRESS_READY", "1"),
            ("_DISPLAY_TIMEOUT_REQUESTED_MS", "2147483647"),
            ("_DISPLAY_TIMEOUT_FALLBACK_MS", "15000"),
            ("_DISPLAY_TIMEOUT_SAME_AS_REQUESTED_POLICY", "fallback"),
            ("webdav_stream_heartbeat_sec", "30"),
            ("webdav_stream_progress_step_mb", "256"),
            ("webdav_stream_idle_warn_sec", "60"),
            ("webdav_stream_stall_abort_sec", "180"),
            ("webdav_stream_verbose", "0"),
            ("WIFI_BACKUP_TIMEOUT", "20"),
            ("_menu_mode", "backup"),
            ("restore_pm_install_with_installer", "1"),
            ("backup_wifi_enable", "1"),
            ("SPEEDBACKUP_NATIVE_PREWARM_ENABLED", "1"),
        ]);
        c.set("SPEEDBACKUP_CALLER_PATH", env("PATH"));
        c.set(
            "PATH",
            format!("{tools}:/system/bin:/system/xbin:/system_ext/bin:/vendor/bin"),
        );
        c.set(
            "SPEEDBACKUP_ENTRY_SCRIPT",
            format!("{entry}/tools/speednative"),
        );
        for (k, name) in [
            ("SPEEDBACKUP_NATIVE_EXE", "speednative"),
            ("SPEEDBACKUP_FILEOPS_NATIVE", "speednative"),
            ("EVENT_UNIXSOCK_BIN", "speednative"),
            ("CLASSPATH", "classes.dex"),
            ("tar_path", "tar"),
        ] {
            c.set(k, format!("{tools}/{name}"));
        }
        for k in [
            "SPEEDBACKUP_SCHEDULE_ID",
            "SPEEDBACKUP_DEBUG_SESSION",
            "SPEEDBACKUP_CONSOLE_DIR",
            "SPEEDBACKUP_HOST_USER",
        ] {
            c.set(k, env(k));
        }
        c.set("SPEEDBACKUP_LOCK_DIR", format!("{files}/.backup_lock"));
        let stamp = debug_archive::local_stamp()?;
        let ts = stamp.replace(['-', ':'], "").replace(' ', "-");
        let debug = format!("{files}/.speedbackup/debug");
        let dir = format!("{debug}/run_{ts}-{pid}-{n}");
        c.set("SPEEDBACKUP_NAME_TIMESTAMP", ts.replace('-', ""));
        c.set("SPEED_DEBUG_BASE", debug);
        c.set("SPEED_DEBUG_TS", ts);
        c.set("SPEED_DEBUG_RUN_DIR", &dir);
        let tmp = format!("{files}/.r/t");
        c.set("SPEEDBACKUP_TMP_BASE", &tmp);
        let run = c.scan(&["run-scope", "init", &tmp, &pid, ""])?;
        ensure(Path::new(&run).parent() == Some(Path::new(&tmp)))?;
        c.scope(&run);
        c.archive("init", &[])?;
        for (k, file) in [
            ("SPEED_DEBUG_ERR_LOG", "stderr.log"),
            ("SPEED_DEBUG_MAIN_LOG", "main.log"),
            ("SPEED_DEBUG_CMD_LOG", "command.log"),
            ("SPEEDBACKUP_INFO_LOG", "command.log"),
            ("SPEEDBACKUP_BOUNDED_LOG", "speedscan_bounded.log"),
        ] {
            c.set(k, format!("{dir}/{file}"));
        }
        c.set("sdk", property("ro.build.version.sdk"));
        c.set("release", property("ro.build.version.release"));
        Ok(c)
    }
    fn archive(&self, verb: &str, tail: &[&str]) -> Result<String> {
        let mut args = vec![
            "debug-archive",
            "run",
            verb,
            self.get("SPEED_DEBUG_BASE"),
            self.get("SPEED_DEBUG_RUN_DIR"),
            self.get("SPEED_DEBUG_TS"),
        ];
        args.extend_from_slice(tail);
        self.scan(&args)
    }
    fn root(&self) -> Result {
        let out = self
            .call(
                "unixsock",
                &[
                    "root-ensure",
                    self.get("SB_ROOT_SOCKET"),
                    self.get("_ROOT_DAEMON_START_LOCK"),
                    self.get("_ROOT_DAEMON_PID_FILE"),
                    &format!("{}/.speedbackup_root_daemon_out", self.get("TMPDIR")),
                    &format!("{}/root_daemon_stderr.log", self.get("SPEED_DEBUG_RUN_DIR")),
                    self.get("DEX_APP_PROCESS_BIN"),
                    self.get("DEX_APP_PROCESS_BASE"),
                    self.get("SPEEDBACKUP_MAIN_PID"),
                    "",
                    "0",
                ],
            )?
            .value()?;
        if out.starts_with("start-new") {
            let _ = self.call(
                "unixsock",
                &[
                    "dex-watch",
                    "start",
                    self.get("_DEX_WATCHDOG_DIR"),
                    "rootdex",
                    self.get("_ROOT_DAEMON_PID_FILE"),
                    self.get("SB_ROOT_SOCKET"),
                    self.get("SPEEDBACKUP_MAIN_PID"),
                ],
            );
        }
        Ok(())
    }
    fn verify_restore(&self) -> Result {
        let dir = Path::new(self.get("TMPDIR")).file_name().ok_or_else(bad)?;
        let journal = Path::new("/data/misc/speedbackup-verification")
            .join(dir)
            .join(".verify_settings.tsv");
        if !journal.try_exists()? {
            return unlink(&journal.with_added_extension("blocked"));
        }
        self.root()?;
        self.call(
            "unixsock",
            &[
                "install-verification-session",
                self.get("SB_ROOT_SOCKET"),
                "restore",
                text(&journal)?,
            ],
        )?
        .value()
        .map(drop)
    }
    fn release(&self, mode: &str, why: &str) -> Result {
        self.scan(&[
            "run-scope",
            "release",
            self.get("TMPDIR"),
            mode,
            why,
            self.get("SB_ROOT_SOCKET"),
            self.get("DEX_APP_PROCESS_BIN"),
            self.get("DEX_APP_PROCESS_BASE"),
            self.get("SPEED_DEBUG_RUN_DIR"),
        ])
        .map(drop)
    }
    fn screen(&self) -> Result {
        let tmp = self.get("TMPDIR");
        let watcher = Path::new(tmp).join(".speedbackup_display_volume_watcher");
        if watcher.try_exists()? {
            fs::remove_file(watcher)?;
        }
        let pending = Path::new(tmp).join(".display_power_restore_pending");
        if pending.try_exists()? {
            let (status, _) = super::applist_web::bounded_output(
                Command::new(self.get("DEX_APP_PROCESS_BIN"))
                    .envs(&self.vars)
                    .args([
                        "/system/bin",
                        "com.xayah.dex.HiddenApiUtil",
                        "setDisplayPowerMode",
                        "2",
                    ]),
                8,
            )?;
            ensure(status.success())?;
            fs::remove_file(pending)?;
        }
        for (marker, op) in [
            (".screen_timeout_dex_uncertain", "recover"),
            (".screen_timeout_orig", "finish"),
        ] {
            let path = Path::new(tmp).join(marker);
            if path.try_exists()? {
                self.scan(&[
                    "android-settings",
                    "",
                    op,
                    tmp,
                    "2000",
                    "5000",
                    self.get("_DISPLAY_TIMEOUT_REQUESTED_MS"),
                ])?;
                ensure(!path.try_exists()?)?;
            }
        }
        Ok(())
    }
    fn barrier(&self) -> Result {
        let root = self.get("TMPDIR");
        if ["local-backup/fence", "local-restore/fence"]
            .iter()
            .any(|file| Path::new(root).join(file).exists())
        {
            self.call("eventwait", &["local-worker-cancel", root])?
                .value()?;
        }
        if Path::new(root)
            .join(".restore_frozen_uid_dirty")
            .try_exists()?
        {
            self.scan(&["restore-frozen-writers", root, self.get("USER_ID"), ""])?;
        }
        Ok(())
    }
    fn retire(&self) -> Result {
        let tmp = self.get("TMPDIR");
        let pid = self.get("SPEEDBACKUP_MAIN_PID");
        let socket = self.get("SB_ROOT_SOCKET");
        let record = self.get("_ROOT_DAEMON_PID_FILE");
        let dav = self
            .call(
                "unixsock",
                &[
                    "webdav-managed",
                    "stop",
                    tmp,
                    self.get("_WEBDAV_DAEMON_SOCKET"),
                    pid,
                    self.get("_WEBDAV_DAEMON_PID_FILE"),
                ],
            )?
            .value();
        let watchdog = self
            .call(
                "unixsock",
                &[
                    "dex-watch",
                    "stop",
                    self.get("_DEX_WATCHDOG_DIR"),
                    "rootdex",
                    record,
                    socket,
                    pid,
                ],
            )?
            .value();
        let rc = self
            .call(
                "unixsock",
                &[
                    "root-retire",
                    socket,
                    record,
                    &format!("{tmp}/.speedbackup_root_daemon_out"),
                    pid,
                ],
            )?
            .rc;
        if dav.is_err() || watchdog.is_err() || rc != 0 {
            let _ = self.archive(
                "log",
                &[&format!(
                    "CONTROLLER_RETIRE_FAILED webdav={} watchdog={} root_rc={rc}",
                    dav.is_err(),
                    watchdog.is_err()
                )],
            );
        }
        dav?;
        watchdog?;
        ensure(rc == 0)
    }
    fn stale(&self) -> Result {
        let lines = self.scan(&["run-scope", "list", self.get("TMPDIR")])?;
        if lines.is_empty() {
            return Ok(());
        }
        let lock = operation_lock()?;
        for row in lines.lines() {
            let (ticket, tmp) = row.split_once('\t').ok_or_else(bad)?;
            let mut c = self.clone();
            c.scope(tmp);
            let claim = |op: &str| -> Result {
                let mut cmd = c.command("speedscan", &["run-scope", op, tmp, ticket]);
                redirect(&mut cmd, lock.as_raw_fd(), 7)?;
                c.invoke(cmd, &[], false, Interrupt::Ignore)?
                    .value()
                    .map(drop)
            };
            let recover = || -> Result {
                claim("claim")?;
                c.barrier()?;
                if Path::new(tmp).join(".pause.lock").try_exists()? {
                    c.scan(&["guard-pause", "recover", tmp])?;
                }
                let verify = c.verify_restore();
                let guards = c.release("stale", "startup-recover");
                let screen = c.screen();
                if Path::new(c.get("_ROOT_DAEMON_PID_FILE")).exists() {
                    c.retire()?;
                }
                verify?;
                guards?;
                screen?;
                c.scan(&["run-scope", "apk", tmp, "cleanup", ""])?;
                if Path::new(tmp)
                    .join(".cgfreezer_stop_pending")
                    .try_exists()?
                {
                    c.scan(&[
                        "guard-quiesce",
                        "sweep",
                        c.get("SPEEDBACKUP_CGROUP_FREEZER_SOCKET"),
                        "5000",
                    ])?;
                }
                claim("recovered")
            };
            if recover().is_err() {
                self.print("上次守護狀態未完全復原，已保留復原紀錄");
            }
        }
        Ok(())
    }
}

fn unique() -> Result<String> {
    let id = fs::read_to_string("/proc/sys/kernel/random/uuid")?
        .trim()
        .replace('-', "");
    ensure(id.len() == 32 && id.bytes().all(|v| v.is_ascii_hexdigit()))?;
    Ok(id)
}
fn extras(bits: &str, kind: &str) -> Result<Vec<(&'static str, String)>> {
    if bits.is_empty() {
        return Ok(Vec::new());
    }
    ensure(
        bits.len() == 4
            && bits
                .bytes()
                .all(|v| matches!(v, b'0' | b'1') || kind == "restore" && v == b'-'),
    )?;
    let keys: &[&str] = match kind {
        "backup" => &[
            "backup_calllogs",
            "backup_messages",
            "backup_media",
            "backup_wifi_enable",
        ],
        "restore" => &["restore_calllogs", "restore_messages"],
        _ => return Err(bad()),
    };

    Ok(keys
        .iter()
        .copied()
        .zip(bits.chars().map(|v| v.to_string()))
        .collect())
}
fn approved(tmp: &str, suffix: &str, reply: &str) -> Result<BTreeMap<String, String>> {
    let fields: Vec<_> = reply.split('\x1c').collect();
    let [kind, bits, list, timeline, modules, "ready"] = fields.as_slice() else {
        return Err(bad());
    };
    ensure(
        matches!(*kind, "backup" | "restore" | "media" | "remote")
            && !suffix.is_empty()
            && suffix.bytes().all(|v| v.is_ascii_alphanumeric()),
    )?;
    let mut result = BTreeMap::new();
    for (key, val, prefix) in [
        ("_SELECTION_EXEC_LIST", list, "selection-approved"),
        ("_MAPS_TIMELINE_CHOICE_FILE", timeline, "timeline-choice"),
        ("SPEEDBACKUP_MODULE_FACTS", modules, "module-facts"),
    ] {
        ensure(val.is_empty() || *val == format!("{tmp}/{prefix}.{suffix}"))?;
        result.insert(key.into(), val.to_string());
    }
    for (key, value) in extras(bits, kind)? {
        result.insert(key.into(), value);
    }
    result.insert("_PICKER_CONFIRMED_EXTRAS".into(), bits.to_string());
    result.insert("_SELECTION_CONFIRMED_KIND".into(), kind.to_string());
    result.insert("_SELECTION_CONFIRMED".into(), "1".into());
    Ok(result)
}
impl Context {
    fn menu(&self, title: &str, labels: &str, info: &str, zero: &str, nav: &str) -> Result<Reply> {
        ensure(self.get("SPEEDBACKUP_SCHEDULE_ID").is_empty())?;
        let main = info == "1";
        let prefix = format!("{}/web-menu", self.get("TMPDIR"));
        let role = if main && self.get("_menu_mode") == "backup" {
            "action"
        } else {
            "back"
        };
        let mut args = vec![
            "menu-web",
            "--select",
            &prefix,
            self.get("_menu_mode"),
            title,
            labels,
            zero,
            info,
            nav,
            "",
            role,
            "",
            self.get("conf_path"),
        ];
        let (version, android, kernel, uptime, stamp);
        if main {
            version = format!("202611270810-{}", speedbackup_native_rs::BUILD_VERSION);
            android = format!("{} SDK:{}", self.get("release"), self.get("sdk"));
            kernel = fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
            uptime = self.scan(&["show-boottime"]).unwrap_or_default();
            stamp = debug_archive::local_stamp()?;
            let [picker, visited, language, last] = self.menu.fields();
            args.extend_from_slice(&[
                self.get("SPEEDBACKUP_ENTRY_MODE"),
                picker,
                self.get("needed"),
                self.get("_BACKUP_DIRNAME_CACHED"),
                visited,
                language,
                last,
                self.get("MODDIR"),
                &version,
                self.get("manager"),
                self.get("brand"),
                self.get("model"),
                self.get("storage"),
                self.get("soc"),
                self.get("ram"),
                self.get("rom"),
                &android,
                kernel.trim(),
                self.get("selinux"),
                "應用資料視圖已驗證",
                self.get("user"),
                &stamp,
                &uptime,
                "",
            ]);
        }
        // Menu service events are stdout. Its validated receipt has a separate fd.
        let (reader, writer) = io::pipe()?;
        let mut cmd = self.command("speedscan", &args);
        redirect(&mut cmd, writer.as_raw_fd(), 4)?;
        drop(writer);
        std::thread::scope(|s| {
            let receipt = s.spawn(move || io::read_to_string(reader.take(131073)));
            let rc = self.invoke(cmd, &[], true, Interrupt::Cancel)?.rc;
            let out = receipt.join().map_err(|_| bad())??;
            ensure(out.len() <= 131072)?;
            Ok(Reply { rc, out })
        })
    }
    fn choose(&self, title: &str, labels: &str) -> Result<String> {
        let reply = self.menu(title, labels, "page", "返回", "")?;
        if reply.rc == 130 {
            return Ok("0".into());
        }
        Ok(reply.value()?.lines().next().ok_or_else(bad)?.to_owned())
    }
    fn settings(&mut self, initial: bool) -> Result {
        let mut next = self.clone();
        for key in runtime_conf::known_keys() {
            next.vars.remove(key);
        }
        let path = Path::new(self.get("conf_path"));
        let conf = if initial {
            // Only bootstrap mutates config. Keep daemon ownership on this
            // thread and join before locale or user discovery can use Dex.
            let (loaded, started) = speedbackup_native_rs::read_pair(
                || -> Result<_> {
                    self.scan(&["storage-namespace-check"])?;
                    runtime_conf::values(path, false)
                },
                || self.root(),
            )?;
            started?;
            loaded?
        } else {
            runtime_conf::values(path, false)?
        };
        next.secrets.clear();
        for (k, v) in conf {
            if k.starts_with("webdav_")
                || k.starts_with("smb_")
                || k.ends_with("_identity")
                || matches!(k.as_str(), "Custom_path" | "blacklist")
            {
                next.secrets.insert(k, v);
            } else {
                next.vars.insert(k, v);
            }
        }
        ensure(
            matches!(next.get("remote_type"), "" | "smb" | "webdav")
                && matches!(next.get("backup_location"), "" | "remote" | "local"),
        )?;
        if next.get("backup_location") == "local" || next.get("_menu_mode") == "restore" {
            next.put(&[("remote_type", ""), ("remote_stream", "0")]);
        }
        let locale = next.scan(&[
            "opencc",
            "locale",
            next.get("Shell_LANG"),
            next.get("SB_ROOT_SOCKET"),
        ])?;
        let mut fields = locale.split('\t');
        next.set("SCRIPT_LANG", fields.next().ok_or_else(bad)?);
        next.set("Script_target_language", fields.next().ok_or_else(bad)?);
        next.set("APP_LABEL_LOCALE", fields.next().ok_or_else(bad)?);
        let configured = next.get("user").to_string();
        next.set("_SPEEDBACKUP_CONF_USER", &configured);
        let mut user = configured.clone();
        if user.is_empty() && !next.get("SPEEDBACKUP_SCHEDULE_ID").is_empty() {
            user = next.scan(&["schedule", "owner", next.get("SPEEDBACKUP_SCHEDULE_ID")])?;
        }
        if !initial && configured == self.get("_SPEEDBACKUP_CONF_USER") {
            user = self.get("USER_ID").into();
        }
        if initial || user != self.get("USER_ID") {
            let frame = next.scan(&[
                "device-startup",
                "users",
                next.get("SPEEDBACKUP_ENTRY_DIR"),
                next.get("SPEEDBACKUP_ENTRY_SCRIPT"),
                "",
                &user,
            ])?;
            let (tag, labels) = frame.split_once('\t').ok_or_else(bad)?;
            user = match tag {
                "single" => labels.to_owned(),
                "choose" => {
                    let i = next.choose("選擇操作使用者", labels)?;
                    next.scan(&["device-startup", "choose", labels, &i])?
                }
                _ => tag.to_owned(),
            };
            ensure(user.parse::<u32>().is_ok_and(|v| v.to_string() == user))?;
            if user != "0" {
                ensure(
                    Command::new("/system/bin/am")
                        .args(["start-user", &user])
                        .stdin(Stdio::null())
                        .status()?
                        .success(),
                )?;
            }
        }
        ensure(Path::new(&format!("/data/user/{user}")).is_dir())?;
        next.put(&[("USER_ID", &user), ("user", &user), ("SB_ROOT_USER", &user)]);
        next.set("path", format!("/data/media/{user}/Android"));
        next.set("path2", format!("/data/user/{user}"));
        next.set("path3", format!("/data/user_de/{user}"));
        next.set(
            "_AUDIO_PLAYBACK_FILE",
            format!("{}/.audio_playback_{user}", next.get("TMPDIR")),
        );
        let leaf = next.scan(&[
            "backup-storage",
            "leaf",
            next.get("Compression_method"),
            &user,
            next.get("Backup_suffix"),
            next.get("SPEEDBACKUP_NAME_TIMESTAMP"),
        ])?;
        next.set("_BACKUP_DIRNAME_CACHED", leaf);
        if !initial
            && (self.get("USER_ID") != user
                || self.get("APP_LABEL_LOCALE") != next.get("APP_LABEL_LOCALE"))
        {
            self.retire()?;
        }
        *self = next;
        Ok(())
    }
    fn pick(&mut self, action: &str) -> Result<i32> {
        let mut picker = self.clone();
        let suffix = unique()?;
        let report = format!("{}/selection-flow.{suffix}", self.get("TMPDIR"));
        fs::DirBuilder::new().mode(0o700).create(&report)?;
        picker.put(&[
            ("SPEEDBACKUP_SELECTION_REPORT", &report),
            ("SPEEDBACKUP_SELECTION_FLOW", ""),
            ("SPEEDBACKUP_LOCAL_CANCEL_ACK", "1"),
            ("SPEEDBACKUP_SSAID_SELECTION", "0"),
            ("SPEEDBACKUP_WEB_UI_ONLY", "1"),
            ("SB_PICKER_LIST", self.get("list_location")),
            ("SB_PICKER_SCHEDULE", self.get("_schedule_list")),
            ("SB_PICKER_WHITE", self.get("whitelist")),
            ("SB_PICKER_BLACK", self.secret("blacklist")),
            ("SB_PICKER_SYSTEM", self.get("system")),
            ("SB_PICKER_BLACK_MODE", self.get("blacklist_mode")),
            ("SB_PICKER_SUFFIX", self.get("Backup_suffix")),
        ]);
        picker.set(
            "SB_PICKER_BACKUP",
            format!(
                "Backup_{}_{}",
                self.get("Compression_method"),
                self.get("user")
            ),
        );
        picker.set(
            "SB_SCHEDULE_ORIGIN",
            format!("{}/.speedbackup/schedule", self.get("SPEEDBACKUP_FILES")),
        );
        let reply = picker.job(
            "prescan",
            &[
                "selection",
                action,
                self.get("MODDIR"),
                self.get("backup_calllogs"),
                self.get("backup_messages"),
                self.get("backup_media"),
                self.get("backup_wifi_enable"),
                self.get("restore_calllogs"),
                self.get("restore_messages"),
            ],
        )?;
        if reply.rc != 0 {
            return Ok(if reply.rc == 21 { 130 } else { reply.rc });
        }
        if reply.out == "none" {
            return Ok(0);
        }
        let receipt = approved(self.get("TMPDIR"), &suffix, &reply.out)?;
        let mut current = self.clone();
        current.settings(false)?;
        if ["USER_ID", "list_location", "remote_type"]
            .iter()
            .any(|k| self.get(k) != current.get(k))
            || self.endpoint()? != current.endpoint()?
        {
            self.print("設定已更新，請重新選擇清單");
            return Ok(130);
        }
        current.vars.extend(receipt);
        *self = current;
        Ok(0)
    }
    fn schedule(&mut self, edit: bool) -> Result<i32> {
        let root = format!("{}/.speedbackup/schedule", self.get("SPEEDBACKUP_FILES"));
        if edit {
            let dir = Path::new(&root)
                .join("edit")
                .join(format!("picker.{}", &unique()?[..8]));
            fs::DirBuilder::new().mode(0o700).create(&dir)?;
            let result = (|| -> Result<i32> {
                self.scan(&["schedule", "export-pick", text(&dir)?])?;
                let rule = dir.join("rule");
                let row = if rule.try_exists()? {
                    fs::read_to_string(&rule)?
                } else {
                    "03:00 1 30 0000 0 0".into()
                };
                let values: Vec<_> = row.split_whitespace().collect();
                let [time, charging, min, bits, _, rest @ ..] = values.as_slice() else {
                    return Err(bad());
                };
                for (key, v) in extras(bits, "backup")? {
                    self.set(key, v);
                }
                self.set("_schedule_list", text(&dir.join("appList.json"))?);
                let rc = self.pick("backup")?;
                if rc != 0 {
                    return Ok(rc);
                }
                let updated = format!(
                    "{time} {charging} {min} {} {} {}\n",
                    self.get("_PICKER_CONFIRMED_EXTRAS"),
                    self.get("USER_ID"),
                    rest.first().unwrap_or(&"0")
                );
                super::publish_file::publish_bytes_guarded(
                    updated.as_bytes(),
                    &rule,
                    Some(0o600),
                    false,
                    &mut || Ok(()),
                )?;
                Ok(self
                    .call("speedscan", &["schedule", "commit-pick", text(&dir)?])?
                    .rc)
            })();
            let _ = fs::remove_dir_all(&dir);
            result
        } else {
            let id = self.get("SPEEDBACKUP_SCHEDULE_ID").to_owned();
            if self.root().is_err() {
                super::schedule::record_skip("root");
                return Ok(75);
            }
            let url = self.secret(&format!("{}_url", self.get("remote_type")));
            let answer = self.call(
                "speedscan",
                &[
                    "schedule",
                    "prepare-run",
                    &id,
                    self.get("USER_ID"),
                    self.get("SB_ROOT_SOCKET"),
                    self.get("backup_location"),
                    self.get("remote_type"),
                    url,
                    self.get("conf_path"),
                ],
            )?;
            if answer.rc == 75 {
                super::schedule::record_skip(&answer.out);
            }
            if answer.rc != 0 {
                return Ok(answer.rc);
            }
            ensure(answer.out.len() == 4)?;
            for (k, v) in extras(&answer.out, "backup")? {
                self.set(k, v);
            }
            self.set("_schedule_list", format!("{root}/{id}/appList.json"));
            self.put(&[
                ("_SELECTION_CONFIRMED", "1"),
                ("_SELECTION_CONFIRMED_KIND", "backup"),
                ("_PICKER_CONFIRMED_EXTRAS", &answer.out),
                ("setDisplayPowerMode", "1"),
            ]);
            Ok(0)
        }
    }
}

fn issue_text(code: &str) -> Option<&'static str> {
    Some(match code {
        "backup_reply_invalid" => "備份結果無法確認。請先核對備份清單，避免重複備份。",
        "restore_dispatch_failed" => {
            "還原工作未能正常啟動或回報結果。請先檢查已還原的資料，再查看診斷日誌。"
        }
        "restore_reply_invalid" => "還原結果無法確認。請先核對已還原的資料，避免重複覆寫。",
        "backup_entry_failed" => "有備份項目未完成。請核對失敗清單，只重試缺少的項目。",
        "backup_summary_incomplete" => "備份統計不完整。請核對檔案清單與大小後再使用這份備份。",
        "local_backup_worker_failed" => "本機備份程序異常結束。請檢查可用空間和未完成的項目。",
        "missing_restore_metadata" => "缺少還原所需的應用資訊。請檢查備份目錄與索引是否完整。",
        "appstate_failed" | "restore_appstate_incomplete" | "restore_appstate_result_missing" => {
            "應用權限或系統設定未完全確認。請檢查權限和電池設定。"
        }
        "restore_install_failed" => "應用安裝失敗。請檢查安裝包、版本與簽章是否相容。",
        "restore_entry_failed" => "部分應用資料未還原。請核對失敗項目，避免覆寫已還原的資料。",
        "restore_media_incomplete" => "部分媒體或自訂資料夾未還原。請檢查來源和儲存空間。",
        "restore_media_space_insufficient" => "還原媒體的空間不足。請釋放空間後只重試缺少的項目。",
        "restore_old_process_exit_unconfirmed" => {
            "無法確認舊的應用程序已停止。請關閉該應用後再試。"
        }
        "restore_block_release_failed"
        | "restore_guard_release_failed"
        | "timeline_guards_not_released" => {
            "無法確認應用已解除暫停。請先確認應用能開啟，並保留診斷包。"
        }
        "restore_cleanup_failed" | "run_state_cleanup_incomplete" => {
            "工作結束後的清理未完成。請重新開啟 SpeedBackup 確認狀態，先不要重跑整批。"
        }
        "system_backup_failed" => "系統資料未完整備份。請核對 Wi-Fi 與通訊資料的結果。",
        "timeline_backup_failed" => "時間軸資料未完整備份。請檢查帳號及備份來源。",
        "timeline_deferred_unfinished"
        | "timeline_deferred_restore_failed"
        | "timeline_restore_incomplete"
        | "timeline_restore_failed" => "時間軸未完整還原。請核對帳號和待處理資料。",
        "timeline_deferred_path_invalid" | "timeline_plan_validation_failed" => {
            "時間軸資料路徑或清單無法驗證。請確認備份來源。"
        }
        "timeline_account_validation_failed" | "timeline_account_source_unmatched" => {
            "時間軸帳號無法核對。請確認目前帳號與備份相符。"
        }
        "timeline_retire_failed" | "timeline_remote_cleanup_failed" => {
            "舊的時間軸資料未清理完成。請先確認新資料完整。"
        }
        "report_channel_unavailable" => "無法取得完整執行結果。請先核對資料，並分享診斷包。",
        _ => return None,
    })
}
fn explain_io(e: &io::Error) -> &'static str {
    use io::ErrorKind::*;
    match e.raw_os_error() {
        Some(28 | 122) => "儲存空間或配額不足，請釋放空間。",
        Some(30) => "儲存位置只能讀取，請改用可寫入的位置。",
        Some(24 | 23) => "系統可開啟的檔案數已達上限，請稍後再試。",
        _ => match e.kind() {
            PermissionDenied => "存取被拒，請檢查 Root 授權及資料夾權限。",
            NotFound => "找不到所需檔案或目錄，請確認儲存裝置與來源路徑。",
            InvalidData | InvalidInput => "收到的資料格式不符，請核對設定和來源，並保留診斷包。",
            AlreadyExists => "目的位置已有同名項目，請先確認內容。",
            WouldBlock => "資源正由其他工作使用，請等工作結束。",
            TimedOut => "等待回應逾時，請確認連線和工作狀態。",
            Interrupted => "操作中斷，請先核對已處理的項目。",
            ConnectionRefused | ConnectionReset | ConnectionAborted | BrokenPipe
            | UnexpectedEof | NotConnected => "連線中斷或服務未回應，請先確認工作狀態與連線。",
            _ => "無法完成這個步驟，請核對最近一項執行記錄並分享診斷包。",
        },
    }
}
fn action_help(action: &str, rc: i32) -> &'static str {
    if rc == 126
        && matches!(
            action,
            "remote_stream_restore" | "remote_download_restore" | "backup" | "backup_update_apk"
        )
    {
        return "遠端傳輸未完成。請檢查連線及檔案大小，再核對未完成項目。";
    }
    match action {
        "backup" | "backup_update_apk" | "backup_media" | "wifi" => {
            "未能完成所有備份項目。請核對備份清單與儲存空間，只重試缺少的項目。"
        }
        "Restore"
        | "Restore3"
        | "ssaid_mode"
        | "ssaid_mode_1"
        | "recover_wifi"
        | "remote_download_restore"
        | "remote_stream_restore" => "無法確認全部還原項目。請先核對已還原的資料，避免重複覆寫。",
        "remote_network_diagnostics" => "搜尋未完成，請確認網段、連接埠與 WebDAV 路徑。",
        "Stats_Dispatch" => "統計未完成。請確認備份位置可讀後重新整理。",
        "check_file" | "Check_json" => "無法完成完整性檢查。請確認備份來源和索引可讀。",
        "convert" => "格式轉換未完成。請保留原檔並檢查剩餘空間。",
        "Json_refresh_menu" => "索引更新未完成。請檢查來源和寫入權限。",
        "Edit_remote_backups" | "delete_remote_uninstalled_apps" => {
            "備份管理未完成。請重新整理清單，核對變更後再操作。"
        }
        "upload_current_backup" => "上傳未完成。請核對遠端連線、權限和剩餘空間。",
        _ => "未收到完整的工作結果。請核對最後處理的項目，並分享診斷包。",
    }
}
fn localized(c: &Context, s: &str) -> String {
    if matches!(c.get("SCRIPT_LANG"), "CN" | "cn" | "zh-CN" | "zh-Hans") {
        super::opencc::t2s(s)
    } else {
        s.into()
    }
}
fn ui_failure_detail(c: &Context) -> Option<String> {
    let mut detail = String::new();
    if let Ok(file) = OpenOptions::new()
        .read(true)
        .custom_flags(speedbackup_native_rs::O_NOFOLLOW_NATIVE | speedbackup_native_rs::O_NONBLOCK)
        .open(c.get("_UI_FAILURE_FILE"))
    {
        if file
            .metadata()
            .is_ok_and(|m| m.is_file() && m.uid() == 0 && m.nlink() == 1)
        {
            let _ = file.take(8192).read_to_string(&mut detail);
        }
    }
    detail_line(&detail)
}
fn detail_line(s: &str) -> Option<String> {
    s.lines()
        .map(str::trim)
        .find(|v| !v.is_empty() && v.len() <= 2048 && !v.chars().any(char::is_control))
        .map(str::to_owned)
}
fn outcome_kind(action: &str) -> &'static str {
    match action {
        "backup" | "backup_update_apk" | "wifi" | "backup_media" => "backup",
        "Restore"
        | "Restore3"
        | "ssaid_mode"
        | "ssaid_mode_1"
        | "recover_wifi"
        | "remote_download_restore"
        | "remote_stream_restore" => "restore",
        _ => "",
    }
}
impl Context {
    fn manage_target(&self) -> Result {
        let protocol = self.get("_main_manage_protocol");
        let key = self.get("_main_manage_key");
        let leaf = self.get("_main_manage_leaf");
        ensure(
            key.len() == 64
                && !leaf.is_empty()
                && self.scan(&["local-backup-target-key", self.get("conf_path")])? == key,
        )?;
        ensure(if protocol == "local" {
            self.get("remote_type").is_empty() && !self.menu.local_source.is_empty()
        } else {
            matches!(protocol, "webdav" | "smb")
                && protocol == self.get("remote_type")
                && self.menu.local_source.is_empty()
                && self.get("_BACKUP_DIRNAME_CACHED") == leaf
        })
    }
    fn dispatch(&self, action: &str, option: &str) -> Result<Reply> {
        let g = |k: &str| self.get(k);
        let work = g("MODDIR");
        let entry = g("SPEEDBACKUP_ENTRY_DIR");
        let tools = g("filepath");
        let user = g("user");
        let leaf = g("_BACKUP_DIRNAME_CACHED");
        let selected = g("_SELECTION_EXEC_LIST");
        let kind = g("_SELECTION_CONFIRMED_KIND");
        let stream = g("remote_stream");
        let local = self.menu.local_source.as_str();
        let keep = g("remote_keep_local");
        let reply = match action {
            "backup" | "backup_update_apk" => {
                let home = self
                    .job("appstate-run", &["facts", "home", user, "", "1"])?
                    .value()?;
                self.job(
                    "backup-task",
                    &[
                        "workflow",
                        entry,
                        work,
                        "",
                        stream,
                        g("backup_media"),
                        g("local_parallel_apps"),
                        g("remote_upload_per_app"),
                        keep,
                        g("backup_wifi_enable"),
                        &home,
                        if action == "backup_update_apk" {
                            "true"
                        } else {
                            ""
                        },
                        kind,
                        g("_PICKER_CONFIRMED_EXTRAS"),
                    ],
                )
            }
            "backup_media" => self.job(
                "backup-task",
                &[
                    "media",
                    "only",
                    work,
                    entry,
                    stream,
                    g("_SPEEDBACKUP_ROOT_MANAGER"),
                    keep,
                ],
            ),
            "wifi" => self.job(
                "system",
                &[
                    "wifi-save",
                    work,
                    entry,
                    g("DEX_APP_PROCESS_BIN"),
                    g("DEX_APP_PROCESS_BASE"),
                    "20",
                    stream,
                    keep,
                ],
            ),
            "recover_wifi" => self.job("system", &["wifi-local", &format!("{work}/wifi")]),
            "Restore" | "ssaid_mode" => self.job(
                "restore-task",
                &[
                    "workflow",
                    work,
                    entry,
                    "0",
                    "",
                    "",
                    user,
                    g("ssaid_mode"),
                    selected,
                    "0",
                    g("_PICKER_CONFIRMED_EXTRAS"),
                    work,
                    g("SPEEDBACKUP_RESTORE_INSTALL_EXISTING_FOR_OWNER"),
                    g("local_parallel_apps"),
                    g("recover_wifi"),
                    g("backup_messages"),
                    g("backup_calllogs"),
                ],
            ),
            "ssaid_mode_1" => {
                self.job("restore-task", &["states", work, user, kind, "0", selected])
            }
            "Restore3" => self.job("restore-task", &["custom", work, "0", "", ""]),
            "remote_download_restore" | "remote_stream_restore" => {
                ensure(
                    !g("remote_type").is_empty()
                        && g("_SELECTION_CONFIRMED") == "1"
                        && kind == "remote"
                        && !selected.is_empty(),
                )?;
                if action == "remote_download_restore" {
                    self.job("transfer", &["restore-download", selected, "1"])
                } else {
                    self.job(
                        "metadata-index",
                        &[
                            tools,
                            "stream-stage",
                            leaf,
                            work,
                            selected,
                            "1",
                            g("media_recovery"),
                        ],
                    )
                }
            }
            "Stats_Dispatch" if g("remote_type").is_empty() || !local.is_empty() => {
                self.job("local", &[work, g("Output_path"), leaf, local])
            }
            "Stats_Dispatch" => self.job("stats", &[]),
            "check_file" => self.job(
                "payload-report",
                &[
                    "check",
                    work,
                    &format!("{tools}/zstd"),
                    &format!("{tools}/tar"),
                ],
            ),
            "Check_json" => self.job("metadata-index", &[tools, "check", work]),
            "convert" => self.job(
                "prescan",
                &[
                    "catalog",
                    "convert",
                    work,
                    &format!("{work}/appList.txt"),
                    &format!("{work}/mediaList.txt"),
                    g("SPEEDBACKUP_REGEN_USER"),
                    g("SPEEDBACKUP_ENTRY_SCRIPT"),
                    "0",
                ],
            ),
            "Json_refresh_menu" if option == "1" => {
                self.job("metadata-index", &[tools, "refresh", g("refresh_root")])
            }
            "Json_refresh_menu" => self.job("metadata-index", &[tools, "remote-refresh", leaf, ""]),
            "Edit_remote_backups" => {
                self.manage_target()?;
                if !local.is_empty() {
                    self.job(
                        "local-delete",
                        &[
                            local,
                            g("conf_path"),
                            g("_main_manage_key"),
                            &format!("{tools}/zstd"),
                        ],
                    )
                } else if option == "2" {
                    self.job("metadata-index", &[tools, "remote-refresh", leaf, "icons"])
                } else {
                    self.job("selected", &[""])
                }
            }
            "delete_remote_uninstalled_apps" => {
                self.manage_target()?;
                self.job("manual", &[""])
            }
            "upload_current_backup" => self.job("transfer", &["current", option, entry, "1"]),
            _ => Err(bad()),
        }?;
        Ok(reply)
    }
    fn power(&self, args: &[&str]) -> Result<String> {
        let mut cmd = Command::new(self.get("DEX_APP_PROCESS_BIN"));
        cmd.envs(&self.vars)
            .args(["/system/bin", "com.xayah.dex.PowerNotifyUtil"])
            .args(args)
            .stdin(Stdio::null());
        parent_guard(&mut cmd);
        self.invoke(cmd, &[], false, Interrupt::Cancel)?.value()
    }
    // A SOURCE receipt is emitted by both menus, including for the already
    // open restore set. Validate it before any recovery or picker work.
    fn validate_local_source(&self, action: &str, local: &Path) -> Result {
        let allowed = match action {
            "Restore" | "Restore3" | "ssaid_mode" | "ssaid_mode_1" | "recover_wifi" => {
                self.get("_menu_mode") == "restore" && self.get("remote_type").is_empty()
            }
            "convert" => self.get("remote_type").is_empty(),
            "Edit_remote_backups"
            | "Stats_Dispatch"
            | "Json_refresh_menu"
            | "check_file"
            | "Check_json" => true,
            _ => false,
        };
        ensure(
            allowed
                && local.is_absolute()
                && local.parent().is_some()
                && !local
                    .components()
                    .any(|c| matches!(c, std::path::Component::ParentDir))
                && local.symlink_metadata()?.is_dir(),
        )
    }
    fn operation(&mut self, action: &str, option: &str, scheduled: bool) -> Result<i32> {
        let work = self.get("MODDIR").to_owned();
        let local = self.menu.local_source.clone();
        if !local.is_empty() {
            if let Err(e) = self.validate_local_source(action, Path::new(&local)) {
                self.result_detail = "本地備份目錄已變更或無法使用，請重新選擇備份資料夾。".into();
                let _ = self.archive(
                    "log",
                    &[&format!(
                        "LOCAL_SOURCE_REJECTED action={action} restore={} kind={:?} errno={:?}",
                        self.get("_menu_mode") == "restore",
                        e.kind(),
                        e.raw_os_error()
                    )],
                );
                return Err(e);
            }
        }
        let leaf = self.get("_BACKUP_DIRNAME_CACHED").to_owned();
        let scan = Path::new(&work).join(self.get("Output_path")).join(&leaf);
        let folder = if !local.is_empty() {
            local.as_str()
        } else if scan.is_dir() {
            text(&scan)?
        } else {
            &work
        };
        self.set("refresh_root", folder);
        let mut recover = vec!["recover", "locked", &work, self.get("Output_path"), &work];
        if !local.is_empty() {
            recover.push(&local)
        } else if self.get("_menu_mode") == "restore" {
            recover.push(&work)
        } else if action == "Json_refresh_menu" && option == "1" {
            recover.push(folder)
        }
        self.job("transfer", &recover)?.value()?;
        if !local.is_empty() {
            self.set("MODDIR", &local);
        }
        if action == "delete_remote_uninstalled_apps" {
            self.set(
                "_main_manage_key",
                self.scan(&["local-backup-target-key", self.get("conf_path")])?,
            );
            self.set("_main_manage_protocol", self.get("remote_type").to_owned());
            self.set("_main_manage_leaf", &leaf);
        }
        let code = if scheduled {
            self.schedule(false)?
        } else {
            self.pick(action)?
        };
        if code != 0 {
            return Ok(code);
        }
        if SignalWake::received() != 0 {
            return Ok(130);
        }
        self.operation_action = action.into();
        self.set(crate::native_ui::OP_START, crate::native_ui::boot_ms());
        let kind = outcome_kind(action);
        if !kind.is_empty() {
            self.set("_SPEEDBACKUP_OPERATION_KIND", kind);
            self.set("_SPEEDBACKUP_OPERATION_OWNER", std::process::id());
            let _ = self.scan(&["console-result", "begin", kind]);
            if self.get("pc_auto_shutdown") == "1"
                && self.get("remote_type") == "webdav"
                && (kind == "backup" || action.starts_with("remote_"))
            {
                if let Ok(id) = self.power(&["begin", kind, self.secret("webdav_url")]) {
                    if id.len() == 36 && id.bytes().all(|c| c.is_ascii_hexdigit() || c == b'-') {
                        self.set("_POWER_JOB", id);
                    }
                }
            }
        }
        if kind == "restore" {
            self.set("_SPEEDBACKUP_RESTORE_ACTIVE", "1");
            let independent = super::terminal_host::restore_nonhost();
            self.set(
                "SPEEDBACKUP_TERMUX_NONHOST",
                if independent { "1" } else { "0" },
            );
        }
        if action == "ssaid_mode" {
            self.set("ssaid_mode", "true");
        }
        if action == "Restore" && self.get("_SELECTION_CONFIRMED_KIND") == "restore" {
            self.set("media_recovery", "false");
        }
        if action == "remote_stream_restore" {
            self.set("_RESTORE_STREAM", "1");
            self.set("_RESTORE_SUBDIR", &leaf);
        }
        if option == "2" && matches!(action, "Json_refresh_menu" | "Edit_remote_backups") {
            self.set("remote_stream", "1");
        }
        if action == "upload_current_backup" {
            self.set(
                "SB_UPLOAD_CUSTOM",
                u8::from(!self.secret("Custom_path").is_empty()),
            );
            self.set("SB_UPLOAD_KEEP", self.get("remote_keep_local").to_string());
        }
        self.set(
            "_BACKUP_ICON_DIR",
            format!("{}/backup-icons.{}", self.get("TMPDIR"), std::process::id()),
        );
        let backup = matches!(action, "backup" | "backup_update_apk");
        let restore = matches!(action, "remote_stream_restore" | "Restore" | "ssaid_mode");
        let result = match self.dispatch(action, option) {
            Err(e) if restore => {
                self.result_reason = "restore_dispatch_failed";
                let _ = self.archive(
                    "log",
                    &[&format!(
                        "RESTORE_REPLY_FAILED stage=dispatch action={action} kind={:?} errno={:?}",
                        e.kind(),
                        e.raw_os_error()
                    )],
                );
                return Err(e);
            }
            Err(e) if backup && e.kind() == io::ErrorKind::InvalidData => {
                self.result_reason = "backup_reply_invalid";
                self.result_detail = "無法確認備份結果。請先核對備份清單，若有缺漏再重試。".into();
                let _ = self.archive("log", &["BACKUP_REPLY_INVALID stage=dispatch"]);
                return Err(e);
            }
            other => other?,
        };
        if backup {
            if result.rc != 0 {
                return Ok(result.rc);
            }
            let root = Path::new(self.get("SPEEDBACKUP_FILES")).join(".speedbackup/resume");
            let path = backup_receipt(&result.out, &root).inspect_err(|_| {
                self.result_reason = "backup_reply_invalid";
                self.result_detail =
                    "備份項目已處理，但最後的結果確認失敗。請先核對備份清單，若有缺漏再重試。"
                        .into();
                let _ = self.archive(
                    "log",
                    &[&format!(
                        "BACKUP_REPLY_INVALID stage=receipt bytes={} rows={}",
                        result.out.len(),
                        result.out.lines().count()
                    )],
                );
            })?;
            self.set("resume", path);
            return Ok(0);
        }
        if restore {
            if result.rc != 0 {
                let _ = self.archive(
                    "log",
                    &[&format!(
                        "RESTORE_JOB_EXIT action={action} rc={}",
                        result.rc
                    )],
                );
                return Ok(result.rc);
            }
            let root = Path::new(self.get("SPEEDBACKUP_FILES")).join(".speedbackup/resume");
            let path = restore_receipt(&result.out, &root).inspect_err(|_| {
                self.result_reason = "restore_reply_invalid";
                self.result_detail = "無法確認還原結果，請先核對已還原的資料，避免重複覆寫。".into();
                let valid = result.out.starts_with("SB_RESTORE_V1\x1c");
                let _ = self.archive("log", &[&format!(
                    "RESTORE_REPLY_FAILED stage=receipt action={action} bytes={} rows={} tag_valid={valid}",
                    result.out.len(), result.out.lines().count()
                )]);
            })?;
            self.set("resume", path);
            let _ = self.archive(
                "log",
                &[&format!(
                    "RESTORE_REPLY_OK action={action} resume={}",
                    !path.is_empty()
                )],
            );
            return Ok(0);
        }
        for row in result.out.lines() {
            if let Some((tag, path)) = row.split_once('\x1c') {
                let root = Path::new(self.get("SPEEDBACKUP_FILES")).join(".speedbackup/resume");
                ensure(
                    matches!(tag, "download" | "resume") && Path::new(path).parent() == Some(&root),
                )?;
                self.set(tag, path);
            } else {
                ensure(row.len() == 64 && row.bytes().all(|v| v.is_ascii_hexdigit()))?;
            }
        }
        Ok(result.rc)
    }
    fn apply_startup_facts(&mut self, frame: &str) {
        let mut rows = frame.splitn(3, '\n');
        if let (Some(storage), Some(kind), Some(display)) = (rows.next(), rows.next(), rows.next())
        {
            self.set(
                "storage",
                storage
                    .split('\t')
                    .filter(|s| !s.is_empty())
                    .collect::<Vec<_>>()
                    .join(" "),
            );
            self.set("_SPEEDBACKUP_ROOT_MANAGER", kind);
            self.set("manager", display.replace('\t', " "));
        }
    }
    fn refresh_labels(&mut self, startup: Result<String>) {
        self.set("brand", property("ro.product.brand"));
        self.set("soc", property("ro.soc.model"));
        self.set("model", property("ro.product.model"));
        self.set(
            "ram",
            fs::read_to_string("/proc/meminfo")
                .ok()
                .as_deref()
                .and_then(super::profile::usable_ram)
                .map(|kb| format!("{:.2} GiB", kb as f64 / 1048576.0))
                .unwrap_or_default(),
        );
        self.set(
            "selinux",
            if fs::read_to_string("/sys/fs/selinux/enforce").is_ok_and(|v| v.trim() == "1") {
                "嚴格"
            } else {
                "寬容"
            },
        );
        if let Ok(frame) = startup {
            self.apply_startup_facts(&frame);
        }
        if let Ok(device) = self.scan(&[
            "device-startup",
            "facts",
            self.get("SB_ROOT_SOCKET"),
            self.get("SPEED_DEBUG_RUN_DIR"),
        ]) {
            if let Some(name) = device.split('\x1f').nth(1).filter(|name| !name.is_empty()) {
                self.set("model", name);
            }
        }
    }
    fn local_folder(&mut self, work: &str, reopen: bool) -> Result {
        let mut dirs = vec![Path::new(work).join(self.get("Output_path"))];
        if self.get("Output_path").is_empty() {
            if let Ok(items) =
                fs::read_dir(Path::new(work).parent().ok_or_else(bad)?.join("recovered"))
            {
                for item in items {
                    let f = item?;
                    if f.file_name().as_encoded_bytes().starts_with(b"release-") {
                        dirs.push(f.path());
                    }
                }
            }
        }
        let mut sets = Vec::new();
        for root in dirs {
            if !root.symlink_metadata().is_ok_and(|m| m.is_dir()) {
                continue;
            }
            for name in self
                .scan(&["menu-web", "--local-sets", text(&root)?])?
                .lines()
            {
                ensure(
                    name == "."
                        || (Path::new(name).file_name().and_then(|v| v.to_str()) == Some(name)),
                )?;
                let full = if name == "." {
                    root.clone()
                } else {
                    root.join(name)
                };
                sets.push(text(&full)?.to_owned());
            }
        }
        if sets.is_empty() {
            self.set("needed", "1");
            return Ok(());
        }
        let index = if sets.len() == 1 && !reopen {
            self.menu.picker = false;
            0
        } else {
            self.menu.picker = true;
            let choice = self.menu(
                "選擇要恢復的備份",
                &sets.join("\n"),
                "local-sets",
                "返回",
                "",
            )?;
            if choice.rc == 130 || choice.out.lines().next() == Some("0") {
                return Ok(());
            }
            choice
                .value()?
                .lines()
                .next()
                .ok_or_else(bad)?
                .parse::<usize>()
                .ok()
                .and_then(|n| n.checked_sub(1))
                .ok_or_else(bad)?
        };
        let path = sets.get(index).ok_or_else(bad)?;
        ensure(Path::new(path).symlink_metadata()?.is_dir())?;
        self.put(&[
            ("MODDIR", path),
            ("SPEEDBACKUP_ENTRY_MODE", "2"),
            ("_menu_mode", "restore"),
        ]);
        self.menu.last.clear();
        self.settings(false)
    }
    fn editor(&mut self) -> Result<i32> {
        let root = self.get("MODDIR").to_owned();
        let list = self.scan(&[
            "selection-web",
            "--resolve-list",
            &root,
            self.get("list_location"),
            "",
        ])?;
        ensure(!Path::new(&list).is_symlink())?;
        self.set("SPEEDBACKUP_WEB_UI_ONLY", "1");
        self.set("SPEEDBACKUP_WEB_OWNER_PID", std::process::id());
        loop {
            let rc = self.show(&[
                "applist-web",
                &list,
                "--open",
                self.get("user"),
                &root,
                self.get("_menu_mode"),
                "settings",
            ])?;
            if rc != 66 {
                return Ok(rc);
            }
            if self.get("_menu_mode") == "restore" {
                self.print("恢復列表不存在或沒有可選應用");
                return Ok(130);
            }
            if self.choose("尚無可選應用", "生成應用列表")? != "1" {
                return Ok(130);
            }
            self.job(
                "list",
                &[
                    "generate",
                    &list,
                    self.get("whitelist"),
                    self.secret("blacklist"),
                    self.get("blacklist_mode"),
                    self.get("user"),
                    self.get("system"),
                    "0",
                    "",
                ],
            )?
            .value()?;
        }
    }
}

struct Run {
    c: Context,
    health: Option<OwnedChild>,
    operation: Option<File>,
    closed: bool,
    update: bool,
    idle: bool,
}
impl Drop for Run {
    fn drop(&mut self) {
        if !self.closed {
            let _ = self.finish(1);
        }
    }
}
impl Run {
    fn acquire(mut c: Context) -> Result<Self> {
        let lock = c.get("SPEEDBACKUP_LOCK_DIR");
        let lease = c.call(
            "speedscan",
            &["lock-acquire", lock, c.get("SPEEDBACKUP_MAIN_PID")],
        )?;
        if lease.rc != 0 {
            if c.get("SPEEDBACKUP_SCHEDULE_ID").is_empty() {
                let owner = OpenOptions::new()
                    .read(true)
                    .custom_flags(
                        speedbackup_native_rs::O_NOFOLLOW_NATIVE
                            | speedbackup_native_rs::O_NONBLOCK,
                    )
                    .open(Path::new(lock).join("owner"))
                    .and_then(|f| {
                        let m = f.metadata()?;
                        if !m.is_file() || m.len() > 4096 {
                            return Err(std::io::Error::other("unsafe lock owner"));
                        }
                        std::io::read_to_string(std::io::Read::take(f, 4097))
                    })
                    .or_else(|_| c.scan(&["lock-legacy-snapshot", lock]))?;
                if !owner.trim().is_empty()
                    && c.choose("已有工作執行中", "停止執行中的工作")? == "1"
                    && c.choose("本次未完成的備份或恢復會中斷", "確定停止工作")? == "1"
                {
                    c.scan(&["lock-stop", lock, owner.trim()])?;
                    c.print("工作已停止，請重新開啟 SpeedBackup");
                }
            }
            return Err(io::ErrorKind::WouldBlock.into());
        }
        ensure(!lease.out.is_empty())?;
        c.set("SPEEDBACKUP_TIMELINE_LEASE", &lease.out);
        c.set("SPEEDBACKUP_LOCK_TOKEN", lease.out);
        Ok(Self {
            c,
            health: None,
            operation: None,
            closed: false,
            update: false,
            idle: true,
        })
    }
    fn watch(&mut self) -> Result {
        let path = format!("{}/h.{}", self.c.get("TMPDIR"), &unique()?[..8]);
        fs::DirBuilder::new().mode(0o700).create(&path)?;
        self.c.set("SPEEDBACKUP_REMOTE_HEALTH_DIR", &path);
        let mut cmd = self.c.command(
            "speedscan",
            &[
                "remote-health",
                "watch",
                self.c.get("conf_path"),
                &path,
                self.c.get("SPEEDBACKUP_MAIN_PID"),
            ],
        );
        cmd.stdout(speedbackup_native_rs::open_diagnostic_log(
            Path::new(self.c.get("SPEED_DEBUG_RUN_DIR")).join("wifi_diagnostic.log"),
        )?);
        self.health =
            Some(OwnedChild::spawn(&mut cmd).trace("controller.spawn", "health-monitor")?);
        Ok(())
    }
    fn unwatch(&mut self) -> Result {
        if let Some(mut proc) = self.health.take() {
            let _ = self.c.scan(&[
                "remote-health",
                "event",
                self.c.get("SPEEDBACKUP_REMOTE_HEALTH_DIR"),
                "stop",
            ]);
            let start = Instant::now();
            let exit = ExitWait::new(proc.id());
            while proc.try_wait()?.is_none() {
                if start.elapsed() > Duration::from_secs(4) {
                    proc.kill()?;
                    proc.wait()?;
                    break;
                }
                wait_activity(
                    &[&exit],
                    &[],
                    Duration::from_secs(4).saturating_sub(start.elapsed()),
                    30,
                )?;
            }
        }
        Ok(())
    }
    fn report(&self, rc: i32, clean: bool, screen_failed: bool) -> Result {
        let mut c = self.c.clone();
        if screen_failed && rc == 0 && c.result_detail.is_empty() {
            c.result_detail = localized(&c, "螢幕設定未能還原。請到系統設定確認自動鎖定時間。");
        }
        let kind = c.get("_SPEEDBACKUP_OPERATION_KIND").to_string();
        if kind.is_empty() {
            return Ok(());
        }
        let power = c.get("_POWER_JOB");
        let dir = if power.is_empty() {
            c.get("SPEED_DEBUG_RUN_DIR").into()
        } else {
            format!("/data/adb/speedbackup-power/{power}")
        };
        let status = rc.to_string();
        if !clean {
            c.scan(&[
                "operation-result",
                "report",
                &dir,
                "run_state_cleanup_incomplete",
            ])?;
        }
        if !c.result_reason.is_empty() {
            let _ = c.scan(&["operation-result", "report", &dir, c.result_reason]);
        }
        let outcome = c
            .scan(&["operation-result", "finish", &dir, &status])
            .inspect_err(|_| {
                if !c.result_detail.is_empty() {
                    let _ = c.scan(&["console-result", "failed", &status, &c.result_detail]);
                }
            })?;
        if outcome == "success" && clean && rc == 0 {
            for key in ["resume", "download"] {
                let path = c.get(key);
                if !path.is_empty() {
                    let _ = c.scan(&[
                        "resume-scope",
                        "finish",
                        &format!("{}/.speedbackup/resume", c.get("SPEEDBACKUP_FILES")),
                        path,
                    ]);
                }
            }
            if power_eligible(rc, power, SignalWake::received() != 0) {
                let files = format!(
                    "{},{}",
                    c.get("_ROOT_DAEMON_PID_FILE"),
                    c.get("_WEBDAV_DAEMON_PID_FILE")
                );
                if c.power(&[
                    "prepare-workers",
                    power,
                    c.get("SPEEDBACKUP_MAIN_PID"),
                    "-",
                    c.get("TMPDIR"),
                    &files,
                    c.secret("webdav_url"),
                ])
                .is_ok()
                {
                    let _ = c.scan(&["operation-result", "publish", &dir, &status]);
                }
            }
        }
        if matches!(outcome.as_str(), "failed" | "partial") {
            let reasons =
                super::operation_result::finished_reasons(Path::new(&dir)).unwrap_or_default();
            let reason = reasons.iter().find_map(|v| issue_text(v));
            let message = detail_line(&c.result_detail)
                .or_else(|| ui_failure_detail(&c))
                .or_else(|| reason.map(|s| localized(&c, s)))
                .or_else(|| detail_line(&c.failure_fallback))
                .unwrap_or_else(|| localized(&c, action_help(&c.operation_action, rc)));
            if rc == 0 {
                c.print(&message);
            }
            let _ = c.scan(&["console-result", &outcome, &status, &message]);
        } else {
            let _ = c.scan(&["console-result", &outcome]);
        }
        if c.get("SPEEDBACKUP_SCHEDULE_ID").is_empty() {
            let (event, message) = if kind == "backup" {
                let warned = [
                    ".cgroup_freezer_warning",
                    ".cgroup_attempt_failed",
                    ".cgroup_freezer_tainted",
                ]
                .iter()
                .any(|n| Path::new(c.get("TMPDIR")).join(n).exists());
                (
                    "OPERATION_BACKUP_FINISH",
                    if warned {
                        "備份結束（凍結守護曾異常）"
                    } else {
                        "備份結束"
                    },
                )
            } else {
                ("OPERATION_RESTORE_FINISH", "恢復結束")
            };
            c.set(
                "SPEEDBACKUP_BATCH_TEXT",
                if c.get("SCRIPT_LANG") == "CN" {
                    super::opencc::t2s(message)
                } else {
                    message.into()
                },
            );
            let _ = c.scan(&[
                "ui-notify",
                c.get("SB_ROOT_SOCKET"),
                event,
                "0",
                "0",
                &format!(
                    "{}:{}",
                    c.get("TMPDIR"),
                    c.get("_SPEEDBACKUP_OPERATION_OWNER")
                ),
                c.get("SCRIPT_LANG"),
                c.get("SPEEDBACKUP_NOTIFY_PACKAGE"),
                c.get("SPEED_DEBUG_MAIN_LOG"),
                c.get("SPEED_DEBUG_RUN_DIR"),
                "500",
            ]);
        }
        Ok(())
    }
    fn pack(&self, mode: &str, rc: i32, clean: bool) -> Result<String> {
        let c = &self.c;
        c.archive(
            "finish",
            &[
                mode,
                &rc.to_string(),
                c.get("SPEEDBACKUP_DEBUG_SESSION"),
                c.get("SPEEDBACKUP_CONSOLE_DIR"),
                "10",
                if self.idle && !self.update { "1" } else { "0" },
                if self.update { "1" } else { "0" },
                c.get("_SPEEDBACKUP_OPERATION_KIND"),
                if clean { "0" } else { "1" },
                "0",
            ],
        )
    }
    fn cleanup(&mut self, rc: i32) -> Result {
        let stopped = self.unwatch();
        let c = &self.c;
        let tmp = c.get("TMPDIR");
        let run = Path::new(tmp);
        let debug = c.get("SPEED_DEBUG_RUN_DIR");
        let changed = run.join(".ssaid_changed_for_reboot").is_file();
        let owned = c
            .scan(&["run-scope", "check", tmp, c.get("SPEEDBACKUP_MAIN_PID")])
            .is_ok();
        let mut clean = owned && stopped.is_ok();
        if owned && c.barrier().is_ok() {
            let _ = c.root();
            if run.join(".pause.lock").exists() {
                clean &= c.scan(&["guard-pause", "recover", tmp]).is_ok();
            }
            let mut verified = c.verify_restore();
            let mut released = c.release("normal", "normal_finish");
            if verified.is_err() {
                verified = c.verify_restore();
            }
            if released.is_err() {
                released = c.release("rescue", "exit_cleanup");
            }
            clean &= verified.is_ok() && released.is_ok();
            let pending = run.join(".cgfreezer_stop_pending");
            if c.job(
                "guard",
                &[
                    "shutdown",
                    "normal_finish",
                    c.get("SPEEDBACKUP_CGROUP_FREEZER_SOCKET"),
                ],
            )
            .and_then(Reply::value)
            .is_ok()
            {
                clean &= unlink(&pending).is_ok();
            } else {
                clean = false;
                if let Ok(f) = File::create_new(pending) {
                    let _ = f.sync_all();
                }
            }
        } else {
            clean = false;
        }
        // Notification and power worker snapshots still need the live daemon.
        // The legacy pass only touches sibling namespaces. It never sees
        // this run's journals, logs, power ticket, or live daemon directory.
        let finish = || {
            let screen = c.screen();
            if let Err(e) = &screen {
                let _ = c.archive(
                    "log",
                    &[&format!(
                        "CONTROLLER_CLEANUP stage=screen rc={rc} error={e}"
                    )],
                );
            }
            let restored = screen.is_ok() && clean;
            self.report(rc, restored, screen.is_err()).is_ok() && restored
        };
        clean = if clean {
            let (_, completed) = speedbackup_native_rs::read_pair(
                || c.scan(&["cleanup-legacy-namespaces", c.get("SPEEDBACKUP_TMP_BASE")]),
                finish,
            )?;
            completed
        } else {
            finish()
        };
        if let Err(e) = c.retire() {
            let _ = c.archive(
                "log",
                &[&format!(
                    "CONTROLLER_CLEANUP stage=retire rc={rc} error={e}"
                )],
            );
            clean = false;
            let notice = localized(
                c,
                "背景服務未完全結束。請重新開啟 SpeedBackup 確認工作狀態。",
            );
            c.print(&notice);
            let _ = c.scan(&["console-result", "partial", "1", &notice]);
        }
        let _ = c.scan(&["merge-debug-logs", debug, "0"]);
        let _ = c.scan(&["debug-consolidate-v1", debug]);
        let packed = self.pack("final", rc, clean);
        if clean {
            c.scan(&["run-scope", "apk", tmp, "cleanup", ""])?;
            c.scan(&[
                "run-scope",
                "finish",
                tmp,
                c.get("SPEEDBACKUP_MAIN_PID"),
                debug,
            ])?;
        }
        let archive = packed?;
        ensure(clean && !run.try_exists()? && (!self.update || fs::metadata(archive)?.len() > 0))?;
        if changed && c.get("_SPEEDBACKUP_OPERATION_KIND") == "restore" {
            let _ = c.scan(&["console-result", "ssaid-changed"]);
        }
        let power = c.get("_POWER_JOB");
        if power_eligible(rc, power, SignalWake::received() != 0)
            && Path::new(&format!("/data/adb/speedbackup-power/{power}/ready")).is_file()
        {
            let _ = c.power(&["coordinate", power, c.get("SPEEDBACKUP_NATIVE_EXE")]);
        }
        Ok(())
    }
    fn finish(&mut self, rc: i32) -> Result {
        ensure(!self.closed)?;
        self.closed = true;
        let cleanup = self.cleanup(rc);
        let unlock = self.c.scan(&[
            "lock-release",
            self.c.get("SPEEDBACKUP_LOCK_DIR"),
            self.c.get("SPEEDBACKUP_LOCK_TOKEN"),
        ]);
        self.operation.take();
        if self.update {
            let prefix = if rc == 0 && cleanup.is_ok() && unlock.is_ok() {
                ""
            } else {
                "failed:"
            };
            let path = Path::new(self.c.get("SPEEDBACKUP_CONSOLE_DIR")).join("apk-update-finish");
            let row = format!("{prefix}{}\n", self.c.get("SPEEDBACKUP_DEBUG_SESSION"));
            super::publish_file::publish_bytes_guarded(
                row.as_bytes(),
                &path,
                Some(0o600),
                false,
                &mut || Ok(()),
            )?;
        }
        cleanup?;
        unlock.map(drop)
    }
}

// Use the existing remote_navigation receipt protocol. A missing receipt,
// failed transfer or changed destination always falls back to the main menu.
struct ManageCancel(std::path::PathBuf, File);
impl ManageCancel {
    fn prepare(c: &mut Context) -> Result<Self> {
        let mut bytes = [0u8; 6];
        File::open("/dev/urandom")?.read_exact(&mut bytes)?;
        let alphabet = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
        let suffix: String = bytes
            .iter()
            .map(|b| alphabet[*b as usize % alphabet.len()] as char)
            .collect();
        let path = Path::new(c.get("SPEEDBACKUP_FILES"))
            .join(".speedbackup/debug")
            .join(format!(".background_finish_{suffix}"));
        let f = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)?;
        let slot = Self(path, f);
        c.set("_SPEEDBACKUP_BG_FINISH_RECEIPT", text(&slot.0)?);
        c.set("SPEEDBACKUP_REMOTE_MANAGE_CANCEL_ACK", "1");
        Ok(slot)
    }
    fn confirmed(&self, c: &Context) -> bool {
        let expected = format!(
            "remote-manage-cancel {} {}\n",
            c.get("_main_manage_protocol"),
            c.get("_main_manage_key")
        );
        io::read_to_string((&self.1).take(128)).is_ok_and(|s| s == expected)
            && c.manage_target().is_ok()
    }
}
impl Drop for ManageCancel {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

#[derive(Default)]
struct Navigation {
    // Only a verified picker cancellation may reopen the choice screen.
    manage: Option<(String, String, String)>,
    folder: String,
    last: String,
    picker: bool,
    visited: bool,
}
impl Run {
    fn diagnostic_inputs(&self) -> Result<Option<Vec<String>>> {
        let mut fields = Vec::new();
        for (title, default) in [
            ("網段或 IP（留空自動判斷）", "auto"),
            (
                "連接埠（以逗號分隔）",
                "80,443,8080,8081,8000,8443,8765,6065,5005,5006,5244",
            ),
            ("WebDAV 路徑（以逗號分隔）", "/,/dav/,/webdav/"),
        ] {
            let mut prompt = self.c.clone();
            prompt.set("SB_DIAGNOSTIC_PROMPT", "1");
            let answer = prompt.menu(title, "確認", "input", "取消", "")?;
            if answer.rc != 0 {
                return Ok(None);
            }
            let val = answer.out.trim();
            fields.push(if val.is_empty() {
                default.to_owned()
            } else {
                val.to_owned()
            });
        }
        Ok(Some(fields))
    }
    fn diagnostics(&self, fields: &[String]) -> Result<i32> {
        Ok(self
            .c
            .call(
                "speedscan",
                &["remote-discovery", &fields[0], &fields[1], &fields[2]],
            )?
            .rc)
    }
    fn interactive(&mut self, action: &str, work: &str) -> Result<Option<String>> {
        let c = &self.c;
        let option = match action {
            "_select_local_backup" => {
                self.c.local_folder(work, false)?;
                return Ok(None);
            }
            "Debug_logs" => {
                let mut ui = c.clone();
                ui.set("SPEED_DEBUG_ARCHIVE", self.pack("snapshot", 0, true)?);
                ui.choose("日誌", "匯出整包日誌")?;
                return Ok(None);
            }
            "Edit_backup_settings" | "Edit_restore_settings" => {
                let rc = c.clone().editor()?;
                ensure(matches!(rc, 0 | 10 | 130))?;
                return Ok(None);
            }
            "_schedule_configure" => {
                ensure(matches!(c.clone().schedule(true)?, 0 | 130))?;
                return Ok(None);
            }
            "Edit_remote_backups" => {
                c.manage_target()?;
                if c.get("_main_manage_protocol") == "local" {
                    "1".into()
                } else {
                    let mut menu = c.clone();
                    menu.set("SB_NAV_BRANCH", "manage");
                    menu.choose("編輯遠端備份", "多選刪除備份\n更新 icon")?
                }
            }
            "Json_refresh_menu"
                if !c.get("remote_type").is_empty() && c.menu.local_source.is_empty() =>
            {
                c.choose("選擇更新 JSON 目標", "本地 JSON\n遠端 JSON")?
            }
            "upload_current_backup" => {
                c.choose("上傳範圍", "單一項目\n按清單上傳\n整個備份目錄")?
            }
            "remote_network_diagnostics" | "speedtest_open" => {
                loop {
                    if action != "speedtest_open" {
                        let mut prompt = c.clone();
                        prompt.set("SB_DIAGNOSTIC_PROMPT", "1");
                        prompt.set("SB_NAV_BRANCH", "diagnostics");
                        match prompt
                            .choose("進階網路診斷", "搜尋 WebDAV\n速度測試")?
                            .as_str()
                        {
                            "1" => return Ok(Some("1".into())),
                            "2" => (),
                            _ => break,
                        }
                    }
                    let mut ui = c.clone();
                    ui.set("SPEEDBACKUP_WEB_UI_ONLY", "1");
                    let rc = ui.show(&["speedtest-web", c.get("conf_path"), "--open"])?;
                    ensure(matches!(rc, 0 | 130))?;
                    if action == "speedtest_open" || rc != 0 || SignalWake::received() != 0 {
                        break;
                    }
                }
                return Ok(None);
            }
            _ => "1".into(),
        };
        Ok((option != "0").then_some(option))
    }
    fn navigate(&mut self, nav: &mut Navigation, work: &str) -> Result<(bool, i32)> {
        if !nav.folder.is_empty() {
            ensure(Path::new(&nav.folder).symlink_metadata()?.is_dir())?;
            self.c.put(&[
                ("MODDIR", &nav.folder),
                ("_menu_mode", "restore"),
                ("SPEEDBACKUP_ENTRY_MODE", "2"),
            ]);
        }
        self.c.menu.last.clone_from(&nav.last);
        self.c.menu.visited = nav.visited;
        self.c.menu.picker = nav.picker;
        runtime_conf::bootstrap(Path::new(self.c.get("conf_path")))?;
        self.watch()?;
        // Flash identification and su version are read-only and need neither
        // the user's settings nor a Dex connection. Publish only after join.
        let facts = self.c.clone();
        let (startup, settings) = speedbackup_native_rs::read_pair(
            || {
                (
                    facts.scan(&["startup-facts"]),
                    super::profile::home_hardware(),
                )
            },
            || self.c.settings(true),
        )?;
        settings?;
        let _ = self.c.stale();
        self.c.refresh_labels(startup.0);
        self.c.set("rom", "Android");
        if let Some(hw) = startup.1 {
            for (key, value) in ["soc", "ram", "rom"].into_iter().zip(hw) {
                if !value.trim().is_empty() {
                    self.c.set(key, value);
                }
            }
        }
        self.c
            .job(
                "transfer",
                &[
                    "recover",
                    "startup",
                    self.c.get("MODDIR"),
                    self.c.get("Output_path"),
                    work,
                ],
            )?
            .value()?;
        self.c.scan(&[
            "selection-web",
            "--migrate-lists",
            self.c.get("MODDIR"),
            self.c.get("list_location"),
            "",
        ])?;
        let scheduled = !self.c.get("SPEEDBACKUP_SCHEDULE_ID").is_empty();
        if !scheduled
            && Path::new(self.c.get("SPEEDBACKUP_FILES"))
                .join(".speedbackup/schedule/current")
                .exists()
        {
            let _ = self.c.scan(&["schedule", "ensure"]);
        }
        loop {
            if SignalWake::received() != 0 {
                return Ok((false, 130));
            }
            let local = self.c.get("_menu_mode") == "restore";
            let reopen = if !scheduled && !local {
                nav.manage.take().is_some_and(|(protocol, key, leaf)| {
                    self.c.put(&[
                        ("_main_manage_protocol", &protocol),
                        ("_main_manage_key", &key),
                        ("_main_manage_leaf", &leaf),
                    ]);
                    self.c.manage_target().is_ok()
                })
            } else {
                false
            };
            let reply = if reopen {
                // Re-enter only the menu. The next operation requires a new explicit choice.
                Reply {
                    rc: 0,
                    out: format!(
                        "{}\n\n{}\n{}\n{}",
                        nav.last,
                        self.c.get("_main_manage_protocol"),
                        self.c.get("_main_manage_key"),
                        self.c.get("_main_manage_leaf")
                    ),
                }
            } else if scheduled {
                Reply {
                    rc: 0,
                    out: "1".into(),
                }
            } else {
                self.c.menu(
                    if local {
                        "恢復主選單"
                    } else {
                        "備份主選單"
                    },
                    "",
                    "1",
                    if local {
                        "上一頁"
                    } else {
                        "離開 SpeedBackup"
                    },
                    "",
                )?
            };
            self.c.set("needed", "");
            self.c.menu.language_return = false;
            self.c.menu.visited = true;
            nav.visited = true;
            match reply.rc {
                11 => {
                    self.c.settings(false)?;
                    self.c.menu.language_return = true;
                    continue;
                }
                12 => {
                    self.c.put(&[
                        ("MODDIR", work),
                        ("_menu_mode", "backup"),
                        ("SPEEDBACKUP_ENTRY_MODE", "0"),
                    ]);
                    self.c.menu.last.clear();
                    self.c.settings(false)?;
                    continue;
                }
                13 => {
                    self.update = true;
                    return Ok((false, 0));
                }
                130 | 0 => (),
                rc => return Ok((false, rc)),
            }
            let mut fields = reply.out.lines();
            let choice = fields.next().unwrap_or("0");
            if choice == "0" || reply.rc == 130 {
                if local && reply.rc == 0 {
                    self.c.put(&[
                        ("MODDIR", work),
                        ("_menu_mode", "backup"),
                        ("SPEEDBACKUP_ENTRY_MODE", "0"),
                    ]);
                    self.c.menu.last.clear();
                    self.c.settings(false)?;
                    if self.c.menu.picker {
                        self.c.local_folder(work, true)?;
                    }
                    continue;
                }
                let _ = self.c.scan(&["console-result", "clean-exit"]);
                self.c.print("已離開 SpeedBackup");
                return Ok((false, 0));
            }
            self.c.scan(&["storage-namespace-check"])?;
            let action_row =
                self.c
                    .scan(&["menu-web", "--action", self.c.get("_menu_mode"), choice])?;
            let (action, title) = action_row.split_once('\t').ok_or_else(bad)?;
            if reopen && action != "Edit_remote_backups" {
                continue;
            }
            self.c.menu.local_source = fields.next().unwrap_or_default().to_owned();
            for key in [
                "_main_manage_protocol",
                "_main_manage_key",
                "_main_manage_leaf",
            ] {
                self.c.set(key, fields.next().unwrap_or_default());
            }
            self.c.menu.last = choice.to_owned();
            if !scheduled && self.c.settings(false).is_err() {
                self.c.print("設定套用失敗，請修正設定後重試");
                continue;
            }
            let option = match self.interactive(action, work) {
                Ok(Some(v)) => v,
                Ok(None) => {
                    self.c.settings(false)?;
                    continue;
                }
                Err(e) => {
                    if scheduled {
                        return Err(e);
                    }
                    self.c
                        .print(&format!("{title}無法啟動。{}", explain_io(&e)));
                    continue;
                }
            };
            let diagnostic = if action == "remote_network_diagnostics" {
                let Some(inputs) = self.diagnostic_inputs()? else {
                    continue;
                };
                Some(inputs)
            } else {
                None
            };
            self.operation = match operation_lock() {
                Ok(v) => Some(v),
                Err(e) => {
                    if scheduled {
                        return Err(e);
                    }
                    self.c.print(&format!("無法取得工作鎖。{}", explain_io(&e)));
                    continue;
                }
            };
            self.idle = false;
            nav.last = choice.to_owned();
            nav.picker = self.c.menu.picker;
            nav.folder = if local {
                self.c.get("MODDIR").into()
            } else {
                String::new()
            };
            let card = !scheduled && super::applist_web::short_action(action);
            if card {
                super::applist_web::tool_event(action, "begin");
                self.c.set("SB_NATIVE_TOOL", action);
            }
            self.c.print(&format!("執行：{title}"));
            let cancel = if action == "Edit_remote_backups"
                && option == "1"
                && !local
                && matches!(self.c.get("_main_manage_protocol"), "webdav" | "smb")
            {
                ManageCancel::prepare(&mut self.c).ok()
            } else {
                None
            };
            let rc = if let Some(inputs) = diagnostic {
                self.diagnostics(&inputs)
            } else {
                self.c.operation(action, &option, scheduled)
            }
            .unwrap_or_else(|e| {
                if self.c.result_detail.is_empty() {
                    self.c.result_detail = format!("{title}未完成。{}", explain_io(&e));
                }
                let _ = self.c.archive(
                    "log",
                    &[&format!("OPERATION_FAILED action={action} error={e}")],
                );
                1
            });
            if !matches!(rc, 0 | 130 | 137 | 143) {
                let capacity = if rc == 1
                    && self.c.result_detail.is_empty()
                    && matches!(
                        action,
                        "Restore"
                            | "Restore3"
                            | "remote_stream_restore"
                            | "remote_download_restore"
                    ) {
                    ui_failure_detail(&self.c).filter(|line| {
                        line.starts_with(&localized(
                            &self.c,
                            "恢復空間不足，已停止。所選資料預估需要 ",
                        ))
                    })
                } else {
                    None
                };
                let hint = if let Some(summary) = capacity.as_ref() {
                    summary.clone()
                } else if self.c.result_detail.is_empty() {
                    action_help(action, rc).to_owned()
                } else {
                    self.c.result_detail.clone()
                };
                if capacity.is_none() {
                    self.c.print(&hint);
                }
                self.c.failure_fallback = localized(&self.c, &hint);
                self.c.result_detail = localized(&self.c, &self.c.result_detail);
                let _ = self.c.archive(
                    "log",
                    &[&format!(
                        "CONTROLLER_EXIT action={action} rc={rc} reason={}",
                        self.c.result_reason
                    )],
                );
                if self.c.get("_SPEEDBACKUP_OPERATION_KIND").is_empty() {
                    let _ = self.c.scan(&[
                        "console-result",
                        "failed",
                        &rc.to_string(),
                        &self.c.failure_fallback,
                    ]);
                }
            }
            if rc == 0 && cancel.is_some_and(|file| file.confirmed(&self.c)) {
                nav.manage = Some((
                    self.c.get("_main_manage_protocol").into(),
                    self.c.get("_main_manage_key").into(),
                    self.c.get("_main_manage_leaf").into(),
                ));
            }
            if card {
                super::applist_web::tool_event(action, &rc.to_string());
            }
            return Ok((!scheduled && SignalWake::received() == 0, rc));
        }
    }
}
fn console() -> Result<i32> {
    let files = speedbackup_native_rs::host_path!("");
    let runtime = Path::new(files).join(".speedbackup");
    let work = Path::new(files).join("work");
    ensure(!env("SPEEDBACKUP_CONSOLE_DIR").is_empty() && work.symlink_metadata()?.is_dir())?;
    tools_ready(&runtime.join("tools"))?;
    let _wake = SignalWake::install().trace("controller.install", "signal-wake")?;
    let mut nav = Navigation::default();
    for n in 1usize.. {
        let context = Context::initial(files, text(&runtime)?, text(&work)?, n)?;
        let mut run = Run::acquire(context)?;
        let (repeat, rc) = run.navigate(&mut nav, text(&work)?)?;
        run.finish(rc)?;
        if !repeat {
            return Ok(rc);
        }
    }
    Err(bad())
}
pub(crate) fn entry() -> i32 {
    match console() {
        Ok(rc) => rc,
        Err(e) => {
            let msg = super::applist_web::terminal_text(&format!(
                "工作控制器無法繼續。{}",
                explain_io(&e)
            ));
            println!("{msg}");
            eprintln!(
                "CONTROLLER_ERROR kind={:?} errno={:?}",
                e.kind(),
                e.raw_os_error()
            );
            1
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn local_source_accepts_restore_menu_only_in_restore_context() {
        let mut c = Context::default();
        let dir = std::env::temp_dir();
        for action in [
            "Restore",
            "Restore3",
            "ssaid_mode",
            "ssaid_mode_1",
            "recover_wifi",
        ] {
            c.set("_menu_mode", "backup");
            assert!(c.validate_local_source(action, &dir).is_err());
            c.set("_menu_mode", "restore");
            assert!(c.validate_local_source(action, &dir).is_ok());
            assert!(c.validate_local_source(action, Path::new("/")).is_err());
            assert!(c.validate_local_source(action, Path::new("../")).is_err());
        }
        assert!(c.validate_local_source("convert", &dir).is_ok());
        assert!(c.validate_local_source("backup", &dir).is_err());
        assert!(c
            .validate_local_source("remote_stream_restore", &dir)
            .is_err());
        c.set("remote_type", "webdav");
        assert!(c.validate_local_source("Restore", &dir).is_err());
    }
    #[test]
    fn failure_messages_preserve_privacy_and_scope() {
        assert!(explain_io(&io::Error::from_raw_os_error(28)).contains("空間"));
        assert!(!explain_io(&io::Error::other("secret")).contains("secret"));
        assert_ne!(
            issue_text("restore_reply_invalid"),
            issue_text("backup_reply_invalid")
        );
        assert!(issue_text("restore_dispatch_failed").is_some());
        assert!(action_help("remote_stream_restore", 126).contains("傳輸"));
        assert!(detail_line("x\ty").is_none());
        assert_eq!(detail_line("  具體原因\n其他").as_deref(), Some("具體原因"));
        let mut c = Context::default();
        c.set("SCRIPT_LANG", "CN");
        assert!(localized(&c, action_help("Restore", 1)).contains("还原"));
    }
    #[test]
    fn private_endpoint_and_control_characters() -> Result {
        let mut c = Context::default();
        c.set("remote_type", "webdav");
        c.secrets
            .insert("webdav_remote_pass".into(), "a'$ b".into());
        let row = c.endpoint()?;
        assert_eq!(row.split('\x1d').count(), 17);
        assert_eq!(row.split('\x1d').nth(3), Some("a'$ b"));
        c.secrets
            .insert("webdav_remote_pass".into(), "password\nnew".into());
        assert!(c.endpoint().is_err());
        Ok(())
    }
    #[test]
    fn scoped_picker_and_extras() -> Result {
        let row = "restore\x1c10--\x1c/t/selection-approved.abc\x1c\x1c\x1cready";
        let v = approved("/t", "abc", row)?;
        assert_eq!(v.get("restore_calllogs").map(String::as_str), Some("1"));
        assert!(approved("/t", "abd", row).is_err());
        assert!(approved("/t", "abc", &row.replace("10--", "x---")).is_err());
        assert!(approved("/t", "abc", &row.replace("/t/", "/t/../t/")).is_err());
        Ok(())
    }
}
