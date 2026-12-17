//! One root listener per enabled schedule. No Android activity is needed to fire.
use speedbackup_native_rs::event_condition::PathWake;
use std::os::{
    fd::{AsRawFd, FromRawFd, OwnedFd},
    unix::process::CommandExt,
};
use std::{
    fs, io,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::Duration,
};
unsafe extern "C" {
    fn timerfd_create(clock: i32, flags: i32) -> i32;
    fn timerfd_settime(
        fd: i32,
        flags: i32,
        spec: *const [std::os::raw::c_long; 4],
        previous: *mut u8,
    ) -> i32;
    fn setsid() -> i32;
    fn fcntl(fd: i32, cmd: i32, ...) -> i32;
    fn flock(fd: i32, op: i32) -> i32;
}
fn alarm() -> io::Result<OwnedFd> {
    let fd = unsafe { timerfd_create(8, 0x80000) }; // CLOCK_REALTIME_ALARM, CLOEXEC
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}
fn probe_alarm() -> io::Result<()> {
    let fd = alarm()?;
    let seconds = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(io::Error::other)?
        .as_secs()
        + 60;
    let spec = [0, 0, seconds as _, 0];
    if unsafe { timerfd_settime(fd.as_raw_fd(), 3, &spec, std::ptr::null_mut()) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
use super::local_clock;
fn audio_dump_in_call(dump: &str) -> bool {
    for raw_line in dump.lines() {
        let line = raw_line.trim();
        if line.starts_with("- Actual mode")
            || line.starts_with("- Requested mode")
            || line.starts_with("mode=")
            || line.starts_with("Mode:")
        {
            if line.contains("IN_CALL")
                || line.contains("IN_COMMUNICATION")
                || line.contains("RINGTONE")
            {
                return true;
            }
        }
        if line.contains("mAudioModeOwner:")
            && (line.contains("IN_CALL")
                || line.contains("IN_COMMUNICATION")
                || line.contains("RINGTONE")
                || line.contains("mMode=1")
                || line.contains("mMode=2")
                || line.contains("mMode=3"))
        {
            return true;
        }
    }
    false
}

fn activity_reply(raw: &str) -> Option<Option<&'static str>> {
    match raw {
        "awake\n" => Some(Some("亮屏使用中")),
        "call\n" => Some(Some("通話中")),
        "idle\n" => Some(None),
        _ => None,
    }
}
fn daemon_activity() -> Option<Option<&'static str>> {
    let socket = super::run_scope::schedule_socket()?;
    let stream = crate::unixsock::connect_unix_socket_timeout(
        socket.to_str()?,
        Some(Duration::from_millis(250)),
    )
    .ok()?;
    let reply =
        super::applist_web::dex_frame(stream, b"hiddenapi\nscheduleActivity\n1\n0\n", 32, 2)
            .ok()?;
    activity_reply(&reply)
}
#[test]
fn activity_fallback_is_distinct_from_idle() {
    assert_eq!(activity_reply("idle\n"), Some(None));
    assert_eq!(activity_reply("call\n"), Some(Some("通話中")));
    assert_eq!(activity_reply("awake\n"), Some(Some("亮屏使用中")));
    for bad in ["", "idle", "idle\ncall\n", "unknown\n"] {
        assert!(activity_reply(bad).is_none())
    }
}
#[test]
#[ignore = "requires isolated Android root daemon with scheduleActivity"]
fn live_schedule_activity() {
    let start = std::time::Instant::now();
    let activity = daemon_activity();
    assert!(activity.is_some());
    eprintln!("schedule IPC {:?} {:?}", start.elapsed(), activity);
    let expected = legacy_activity();
    assert_eq!(activity, Some(expected));
}
fn is_device_actively_used() -> Option<&'static str> {
    if let Some(activity) = daemon_activity() {
        return activity;
    }
    legacy_activity()
}
fn legacy_activity() -> Option<&'static str> {
    let dump = |service: &str| {
        super::applist_web::bounded_output_limit(
            Command::new("/system/bin/dumpsys").arg(service),
            8,
            4 * 1024 * 1024,
        )
    };
    if let Ok((_, s)) = dump("power") {
        if s.contains("mWakefulness=Awake") {
            return Some("亮屏使用中");
        }
    }
    if let Ok((_, s)) = dump("telephony.registry") {
        if s.contains("mCallState=1") || s.contains("mCallState=2") {
            return Some("通話中");
        }
    }
    if let Ok((_, s)) = dump("audio") {
        if audio_dump_in_call(&s) {
            return Some("通話中");
        }
    }
    None
}

fn read_defer(scope: &Path) -> Option<(String, i64, i64)> {
    let raw = fs::read_to_string(scope.join("defer")).ok()?;
    let mut parts = raw.split_whitespace();
    let origin_day = parts.next()?.to_owned();
    if origin_day.len() != 10 {
        return None;
    }
    let origin_at = parts.next()?.parse::<i64>().ok()?;
    let defer_until = parts.next()?.parse::<i64>().ok()?;
    if origin_at <= 0 || defer_until <= 0 {
        return None;
    }
    Some((origin_day, origin_at, defer_until))
}

fn write_defer(scope: &Path, origin_day: &str, origin_at: i64, defer_until: i64) -> io::Result<()> {
    let tmp = scope.join("defer.tmp");
    fs::write(&tmp, format!("{origin_day} {origin_at} {defer_until}\n"))?;
    fs::rename(tmp, scope.join("defer"))
}

fn clear_defer(scope: &Path) {
    let _ = fs::remove_file(scope.join("defer"));
}

// flock release does not itself generate an inotify event. Recheck only
// during a contended handoff so the ordinary daemon wait stays event-driven.
// A confirmed launch failure skips this occurrence. A crash before a
// verdict still leaves the occurrence available for console admission.
fn last_record(scope: &Path) -> io::Result<Option<String>> {
    match super::workflow::read_regular(&scope.join("last")) {
        Ok(file) => std::io::read_to_string(file).map(Some),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

// Retry the receipt only. Never replay a console launch on an uncertain write.
fn retry_receipt<T>(
    scope: &Path,
    plan: &Path,
    id: &str,
    wake: &mut PathWake,
    mut op: impl FnMut() -> io::Result<T>,
) -> io::Result<Option<T>> {
    let mut delay = 1;
    loop {
        match op() {
            Ok(v) => return Ok(Some(v)),
            Err(e) => {
                if delay == 1 {
                    let line = format!(
                        "SCHEDULE_RECEIPT_RETRY path={} error={e}",
                        scope.join("last").display()
                    );
                    eprintln!("{line}");
                    let _ = fs::write(scope.join("launch-error"), line);
                }
            }
        }
        let until = std::time::Instant::now() + Duration::from_secs(delay);
        while let Some(left) = until.checked_duration_since(std::time::Instant::now()) {
            wake.wait(None, left, false)?;
            if fs::read_to_string(plan).ok().as_deref().map(str::trim) != Some(id) {
                return Ok(None);
            }
        }
        delay = (delay * 2).min(30);
    }
}

fn record_day(scope: &Path, day: &str) -> io::Result<bool> {
    let last = scope.join("last");
    if last_record(scope)?.as_deref().map(str::trim) == Some(day) {
        return Ok(false);
    }
    super::publish_file::publish_bytes_guarded(
        day.as_bytes(),
        &last,
        Some(0o600),
        false,
        &mut || Ok(()),
    )?;
    clear_defer(scope);
    Ok(true)
}

fn wait_console_handoff(base: &Path, plan: &Path, id: &str, timeout: Duration) -> io::Result<bool> {
    use std::os::unix::fs::OpenOptionsExt;
    let console = base.join("console/active");
    let lock_path = console.join("lock");
    let control = console.join("control");
    let mut wake = PathWake::new(&[plan, &lock_path, &control]);
    let deadline = std::time::Instant::now() + timeout;
    loop {
        if fs::read_to_string(plan).ok().as_deref().map(str::trim) != Some(id) {
            return Ok(false);
        }
        let lock = match fs::OpenOptions::new()
            .read(true)
            .custom_flags(speedbackup_native_rs::O_NOFOLLOW_NATIVE)
            .open(&lock_path)
        {
            Ok(lock) => lock,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(true),
            Err(e) => return Err(e),
        };
        if unsafe { flock(lock.as_raw_fd(), 2 | 4) } == 0 {
            return Ok(true);
        }
        let error = io::Error::last_os_error();
        if !matches!(
            error.kind(),
            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
        ) {
            return Err(error);
        }
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        if left.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "console lock still held",
            ));
        }
        wake.wait(None, left, true)?;
    }
}

#[cfg(test)]
mod handoff_tests {
    use super::*;

    #[test]
    fn prune_keeps_pointers_and_listener_generation() {
        let root = std::env::temp_dir().join(format!("sb-schedule-prune-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let old = std::time::SystemTime::now() - Duration::from_secs(172800);
        let dir = |n: u32| root.join(format!("11111111-1111-1111-1111-{n:012}"));
        for n in 1..=5 {
            fs::create_dir(dir(n)).unwrap();
            fs::write(dir(n).join("rule"), "fixture").unwrap();
            if n < 5 {
                fs::File::open(dir(n)).unwrap().set_modified(old).unwrap();
            }
        }
        fs::write(
            root.join("current"),
            "11111111-1111-1111-1111-000000000001\n",
        )
        .unwrap();
        fs::write(root.join("saved"), "11111111-1111-1111-1111-000000000002").unwrap();
        let reader = fs::File::open(dir(3)).unwrap();
        reader.lock_shared().unwrap();
        prune_generations(&root).unwrap();
        for n in [1, 2, 3, 5] {
            assert!(dir(n).join("rule").is_file());
        }
        assert!(!dir(4).exists());
        drop(reader);
        prune_generations(&root).unwrap();
        assert!(!dir(3).exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    #[ignore = "posts one test notification on a dedicated Android test device"]
    fn occupied_console_reports_once_android() -> io::Result<()> {
        let root = std::env::temp_dir().join(format!("sb-due-test-{}", std::process::id()));
        fs::create_dir(&root)?;
        let console = root.join("console/active");
        fs::create_dir_all(&console)?;
        let plan = root.join("current");
        fs::write(&plan, "test-generation")?;
        let lock = fs::File::create(console.join("lock"))?;
        assert_eq!(unsafe { flock(lock.as_raw_fd(), 2 | 4) }, 0);
        assert_eq!(
            wait_console_handoff(&root, &plan, "test-generation", Duration::from_secs(20))
                .unwrap_err()
                .kind(),
            io::ErrorKind::TimedOut
        );
        let mut posts = 0;
        for _ in 0..360 {
            if record_day(&root, "2026-12-15")? {
                posts += 1;
                report(&root, "SpeedBackup v1580 排程測試，未執行備份");
            }
        }
        assert_eq!(posts, 1);
        assert!(root.join("result").is_file());
        drop(lock);
        fs::remove_dir_all(root)
    }
    #[test]
    fn detects_unlock_with_holder_still_open() {
        let root = std::env::temp_dir().join(format!("speedbackup-handoff-{}", std::process::id()));
        let console = root.join("console/active");
        fs::create_dir_all(&console).unwrap();
        let plan = root.join("current");
        fs::write(&plan, "current-generation").unwrap();
        let lock = fs::File::create(console.join("lock")).unwrap();
        assert_eq!(unsafe { flock(lock.as_raw_fd(), 2 | 4) }, 0);
        assert_eq!(
            wait_console_handoff(&root, &plan, "stale-generation", Duration::from_millis(40))
                .unwrap(),
            false,
        );
        assert_eq!(
            wait_console_handoff(
                &root,
                &plan,
                "current-generation",
                Duration::from_millis(40)
            )
            .unwrap_err()
            .kind(),
            io::ErrorKind::TimedOut,
        );
        let mut wake = PathWake::new(&[&plan]);
        fs::create_dir(root.join("last")).unwrap();
        assert!(last_record(&root).is_err());
        let mut tries = 0;
        assert_eq!(
            retry_receipt(&root, &plan, "current-generation", &mut wake, || {
                tries += 1;
                let r = record_day(&root, "2026-12-14");
                if tries == 1 {
                    fs::remove_dir(root.join("last")).unwrap();
                }
                r
            })
            .unwrap(),
            Some(true)
        );
        assert_eq!(tries, 2);
        write_defer(&root, "2026-12-15", 3600, 4500).unwrap();
        assert!(record_day(&root, "2026-12-15").unwrap());
        assert!(read_defer(&root).is_none());
        assert!(!record_day(&root, "2026-12-15").unwrap());
        std::thread::scope(|pool| {
            pool.spawn(|| {
                std::thread::sleep(Duration::from_millis(50));
                assert_eq!(unsafe { flock(lock.as_raw_fd(), 8) }, 0);
            });
            let started = std::time::Instant::now();
            assert!(wait_console_handoff(
                &root,
                &plan,
                "current-generation",
                Duration::from_secs(2)
            )
            .unwrap());
            assert!(
                started.elapsed() < Duration::from_secs(1),
                "unlock waited for the deadline"
            );
        });
        drop(lock);
        fs::remove_dir_all(&root).unwrap();
    }
}

struct Due(PathBuf);
impl Drop for Due {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}
fn launch(base: &Path, plan: &Path) -> io::Result<()> {
    let id = fs::read_to_string(plan)?;
    let id = id.trim();
    if id.len() != 36 || !id.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-') {
        return Err(io::Error::other("invalid schedule"));
    }
    let scope = base.join("schedule").join(id);
    let generation = fs::File::open(&scope)?;
    generation.lock_shared()?;
    if fs::read_to_string(plan).ok().as_deref().map(str::trim) != Some(id) {
        return Ok(());
    }
    let rule = fs::read_to_string(scope.join("rule"))?;
    let (time, _, _, _, _, defer_active) =
        parse_rule(&rule).ok_or_else(|| io::Error::other("invalid schedule rule"))?;
    let fd = alarm()?;
    let mut wake = PathWake::new(&[plan]);
    let mut armed = None;
    loop {
        if fs::read_to_string(plan).ok().as_deref().map(str::trim) != Some(id) {
            return Ok(());
        }
        let Some(last_day) = retry_receipt(&scope, plan, id, &mut wake, || last_record(&scope))?
        else {
            return Ok(());
        };
        let now = local_clock::now()?;
        let (today, at, midnight) = local_clock::day_and_alarm(now, &time)?;
        let last_day_ref = last_day.as_deref().map(str::trim);

        // Load persisted pending defer state (survives cross-midnight and daemon restarts).
        let mut pending_defer = read_defer(&scope);
        if let Some((origin_day, origin_at, _)) = &pending_defer {
            if last_day_ref == Some(origin_day.as_str()) {
                clear_defer(&scope);
                pending_defer = None;
            } else if now >= *origin_at + 7200 {
                let Some(saved) = retry_receipt(&scope, plan, id, &mut wake, || {
                    record_day(&scope, origin_day)
                })?
                else {
                    return Ok(());
                };
                if saved {
                    let cur_hm = local_clock::hm().unwrap_or_else(|_| time.clone());
                    report(
                        &scope,
                        &format!("{today} {cur_hm} 已略過，延後已超過 2 小時上限"),
                    );
                }
                continue;
            }
        }
        let trigger_origin: Option<(String, i64)> =
            if let Some((origin_day, origin_at, defer_until)) = pending_defer.as_ref() {
                if now >= *defer_until {
                    Some((origin_day.clone(), *origin_at))
                } else {
                    None
                }
            } else if ((0..60).contains(&(now - at))
                || (armed == Some(at) && (0..7200).contains(&(now - at))))
                && last_day_ref != Some(today.as_str())
            {
                Some((today.clone(), at))
            } else {
                None
            };

        if let Some((origin_day, origin_at)) = trigger_origin {
            if now >= origin_at + 7200 {
                let cur_hm = local_clock::hm().unwrap_or_else(|_| time.clone());
                if retry_receipt(&scope, plan, id, &mut wake, || {
                    record_day(&scope, &origin_day)
                })?
                .is_none()
                {
                    return Ok(());
                }
                clear_defer(&scope);
                report(
                    &scope,
                    &format!("{today} {cur_hm} 已略過，延後已超過 2 小時上限"),
                );
                continue;
            }
            if defer_active {
                if let Some(reason) = is_device_actively_used() {
                    let cur_hm = local_clock::hm().unwrap_or_else(|_| time.clone());
                    if now + 900 < origin_at + 7200 {
                        write_defer(&scope, &origin_day, origin_at, now + 900)?;
                        let _ = fs::write(
                            scope.join("result"),
                            format!("{today} {cur_hm} {reason}，已延後 15 分鐘重試"),
                        );
                        continue;
                    } else {
                        if retry_receipt(&scope, plan, id, &mut wake, || {
                            record_day(&scope, &origin_day)
                        })?
                        .is_none()
                        {
                            return Ok(());
                        }
                        clear_defer(&scope);
                        report(
                            &scope,
                            &format!("{today} {cur_hm} 已略過，裝置持續{reason}"),
                        );
                        continue;
                    }
                }
            }
            // Publish under the same settings lock as replace_idle's last
            // check. Leave the marker in place until the service holds its lock.
            let _due = {
                let _settings = schedule_lock(&base.join("schedule"))?;
                if fs::read_to_string(plan).ok().as_deref().map(str::trim) != Some(id) {
                    return Ok(());
                }
                let due = Due(base.join("schedule-due"));
                super::publish_file::publish_bytes_guarded(
                    id.as_bytes(),
                    &due.0,
                    Some(0o600),
                    false,
                    &mut || Ok(()),
                )?;
                // Only console admission consumes the day. Preserve defer state across a crash.
                due
            };
            let handoff = wait_console_handoff(base, plan, id, Duration::from_secs(20));
            match handoff {
                Ok(true) => {}
                Ok(false) => return Ok(()),
                Err(e) => {
                    if let Err(write_error) = fs::write(
                        scope.join("launch-error"),
                        format!("stage=console-handoff error={e}\n"),
                    ) {
                        eprintln!("SCHEDULE_DIAGNOSTIC_FAILED error={write_error}");
                    }
                    let reason = if e.kind() == io::ErrorKind::TimedOut {
                        "舊後端尚未釋放，已略過本次排程"
                    } else {
                        "排程交接失敗，請查看診斷"
                    };
                    drop(_due);
                    if retry_receipt(&scope, plan, id, &mut wake, || {
                        record_day(&scope, &origin_day)
                    })? == Some(true)
                    {
                        report(&scope, &format!("{today} {time} {reason}"));
                    }
                    continue;
                }
            }
            if fs::read_to_string(plan)?.trim() != id {
                return Ok(());
            }
            let _ = fs::remove_file(scope.join("launch-error"));
            let launch_log = scope.join("launch.log");
            use std::os::unix::fs::OpenOptionsExt;
            let stderr = fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .custom_flags(speedbackup_native_rs::O_NOFOLLOW_NATIVE)
                .open(&launch_log)?;
            let status = Command::new(base.join("tools/speednative"))
                .args(["speedscan", "console-service"])
                .arg(base.join("console/active"))
                .arg(base.join("tools/speednative"))
                .env("SPEEDBACKUP_SCHEDULE_ID", id)
                .env("SPEEDBACKUP_SCHEDULE_DAY", &origin_day)
                .env(
                    "SPEEDBACKUP_SHARED_CONFIG",
                    base.parent()
                        .ok_or(std::io::ErrorKind::InvalidData)?
                        .join("backup_settings.json"),
                )
                .stderr(stderr)
                .status();
            drop(_due);
            let Some(skipped) = retry_receipt(&scope, plan, id, &mut wake, || {
                record_day(&scope, &origin_day)
            })?
            else {
                return Ok(());
            };
            match status {
                Ok(status) if status.success() && !skipped => {
                    let _ = fs::remove_file(launch_log);
                }
                failure => {
                    let detail = match failure {
                        Ok(status) => status.to_string(),
                        Err(error) => error.to_string(),
                    };
                    if let Err(write_error) = fs::write(
                        scope.join("launch-error"),
                        format!("stage=console-start result={detail}\n"),
                    ) {
                        eprintln!("SCHEDULE_DIAGNOSTIC_FAILED error={write_error}");
                    }
                    if skipped {
                        report(
                            &scope,
                            &format!("{today} {time} 排程後端無法啟動，已略過本次排程"),
                        );
                    }
                }
            }
            continue;
        }
        if armed.is_some_and(|prior| prior != at)
            && now >= at
            && last_day_ref != Some(today.as_str())
            && pending_defer.is_none()
        {
            report(
                &scope,
                &format!("{today} {time} 系統時間或時區已變更，本次排程已略過"),
            );
        }
        // Recompute at local midnight for DST. A clock change cancels the timer.
        let next_regular = if at > now { at } else { midnight.max(now + 1) };
        let target = match pending_defer {
            Some((_, _, defer_until)) if defer_until > now => defer_until.min(next_regular),
            _ => next_regular,
        };
        armed = (at > now).then_some(at);
        let spec = [0, 0, target as _, 0];
        if unsafe { timerfd_settime(fd.as_raw_fd(), 3, &spec, std::ptr::null_mut()) } < 0 {
            let e = io::Error::last_os_error();
            if e.raw_os_error() == Some(125) {
                continue;
            } // ECANCELED: recompute local time
            return Err(e);
        }
        // Time-zone changes do not cancel a realtime timer. Recalculate
        // while awake, leaving the alarm as the only wakeup during suspend.
        wake.wait(Some(fd.as_raw_fd()), Duration::from_secs(45), false)?;
    }
}
#[path = "schedule_upgrade.rs"]
mod upgrade;
fn run(mode: &str) -> io::Result<()> {
    let base = PathBuf::from(speedbackup_native_rs::host_path!("/.speedbackup"));
    let plan = base.join("schedule/current");
    if !plan.is_file() {
        return Ok(());
    }
    if mode == "upgrade" {
        return upgrade::replace_idle(&base);
    }
    if mode == "ensure" {
        probe_alarm()?;
        let mut child = Command::new(base.join("tools/speednative"));
        child
            .args(["speedscan", "schedule", "listen"])
            .current_dir("/")
            .env_clear()
            .env("PATH", "/system/bin:/system/xbin")
            .env("ANDROID_ROOT", "/system")
            .env("ANDROID_DATA", "/data")
            .env(
                "SPEEDBACKUP_HOST_USER",
                speedbackup_native_rs::host_user().to_string(),
            )
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        for name in [
            "BOOTCLASSPATH",
            "DEX2OATBOOTCLASSPATH",
            "SYSTEMSERVERCLASSPATH",
            "ANDROID_ART_ROOT",
            "ANDROID_I18N_ROOT",
            "ANDROID_TZDATA_ROOT",
            "EXTERNAL_STORAGE",
        ] {
            if let Some(v) = std::env::var_os(name) {
                child.env(name, v);
            }
        }
        let fds: Vec<i32> = fs::read_dir("/proc/self/fd")?
            .flatten()
            .filter_map(|e| e.file_name().to_str()?.parse().ok())
            .filter(|fd| *fd > 2)
            .collect();
        unsafe {
            child.pre_exec(move || {
                if setsid() < 0 {
                    return Err(io::Error::last_os_error());
                }
                for fd in &fds {
                    fcntl(*fd, 2, 1);
                }
                Ok(())
            });
        }
        child.spawn()?;
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while !daemon_running() {
            if std::time::Instant::now() >= deadline {
                return Err(io::Error::other("排程監聽未能啟動"));
            }
            std::thread::sleep(Duration::from_millis(25));
        }
    } else if mode == "listen" {
        use std::os::unix::fs::OpenOptionsExt;
        let lock = fs::OpenOptions::new()
            .create(true)
            .write(true)
            .mode(0o600)
            .custom_flags(
                speedbackup_native_rs::O_NOFOLLOW_NATIVE | speedbackup_native_rs::O_NONBLOCK,
            )
            .open(base.join("schedule/daemon.lock"))?;
        let until = std::time::Instant::now() + Duration::from_millis(500);
        while unsafe { flock(lock.as_raw_fd(), 6) } != 0 {
            let e = io::Error::last_os_error();
            if e.kind() != io::ErrorKind::WouldBlock {
                return Err(e);
            }
            if std::time::Instant::now() >= until {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        // Exclusive daemon.lock proves no other listener owns this marker.
        match fs::remove_file(base.join("schedule-due")) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => (),
        }
        while plan.is_file() {
            launch(&base, &plan)?;
        }
    } else {
        return Err(io::Error::other("invalid mode"));
    }
    Ok(())
}
pub(super) fn record_skip(code: &str) {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let Some(path) = std::env::var_os("SPEEDBACKUP_SCHEDULE_RECEIPT") else {
        return;
    };
    if code.len() > 64
        || !code
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b':'))
    {
        return;
    }
    if let Err(e) = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .and_then(|mut f| f.write_all(code.as_bytes()))
    {
        eprintln!("SCHEDULE_SKIP_RECEIPT_FAILED error={e}");
    }
}
fn skip_reason(code: &str) -> String {
    let fallback = "未記錄具體原因，請查看排程診斷日誌";
    if let [kind @ ("low" | "both"), level, min] = code.split(':').collect::<Vec<_>>().as_slice() {
        if let (Ok(level), Ok(min)) = (level.parse::<u32>(), min.parse::<u32>()) {
            if level <= min && min <= 100 {
                let extra = if *kind == "both" {
                    "未充電，且"
                } else {
                    ""
                };
                return format!("{extra}當時電量 {level}%，須高於 {min}%");
            }
        }
    }
    match code {
        "root" => "無法啟動或連線至 Root 服務，請確認授權",
        "battery" => "無法讀取裝置電量與充電狀態",
        "battery_invalid" => "裝置回報的電量或充電狀態無效",
        "charging" => "排程僅限充電時執行，當時未充電",
        "remote_missing" => "尚未設定遠端備份位置",
        "invalid_address" | "probe:invalid_address" => "遠端伺服器位址無效",
        "lan" => "當時找不到通往遠端伺服器的區域網路，請檢查 Wi-Fi 或有線網路",
        "probe:timeout" => "連線至遠端伺服器逾時",
        "probe:connection_failed" => "無法連線至遠端伺服器",
        "probe:auth_failed" => "遠端登入失敗，請檢查帳號與密碼",
        "probe:account_missing" | "probe:password_missing" => "遠端帳號或密碼未填寫",
        "probe:access_denied" => "遠端伺服器拒絕存取，請檢查資料夾權限",
        "probe:path_missing" | "probe:share_missing" | "probe:share_required" => {
            "找不到遠端備份路徑或分享資料夾"
        }
        "probe:discovery_failed" => "自動搜尋找不到遠端伺服器",
        "probe:discovery_unconfigured" | "probe:address_changed" => {
            "請重新確認遠端伺服器位址與身分"
        }
        "probe:invalid_config" => "遠端備份設定無效",
        "probe:rate_limited" => "遠端伺服器限制連線頻率",
        "probe:server_error" => "遠端伺服器回報錯誤",
        "probe:protocol_error" => "遠端協定驗證失敗",
        s if s == "probe" || s.starts_with("probe:") => "遠端連線檢查未通過，請執行進階網路診斷",
        _ => fallback,
    }
    .to_owned()
}
#[test]
fn scheduled_skip_details() {
    assert_eq!(skip_reason("low:17:30"), "當時電量 17%，須高於 30%");
    assert!(skip_reason("both:30:30").contains("未充電"));
    for code in [
        "root",
        "battery",
        "battery_invalid",
        "charging",
        "remote_missing",
        "invalid_address",
        "lan",
        "probe:auth_failed",
        "probe:timeout",
    ] {
        assert_ne!(skip_reason(code), skip_reason(""));
    }
    assert_eq!(skip_reason("low:99:30"), skip_reason(""));
    assert!(!skip_reason("probe:secret").contains("secret"));
}
pub fn finish(id: &str, rc: i32, receipt: Option<&Path>) {
    if id.len() != 36 || !id.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-') {
        return;
    }
    let marker = Path::new(speedbackup_native_rs::host_path!("/.speedbackup/schedule"))
        .join(id)
        .join("restore-sleep");
    if fs::remove_file(&marker).is_ok() {
        if let Err(error) =
            schedule_run::android("/system/bin/input", &["keyevent", "KEYCODE_SLEEP"])
        {
            eprintln!("SCHEDULE_SLEEP_FAILED error={error}");
        }
    }
    let detail;
    let result = match rc {
        0 => "完成",
        75 => {
            let code = receipt
                .and_then(|p| schedule_run::read(p).ok())
                .unwrap_or_default();
            detail = format!("已略過，{}", skip_reason(&code));
            &detail
        }
        130 => "已取消",
        _ => "未完整完成",
    };
    let time = local_clock::stamp()
        .map(|mut t| {
            t.truncate(16);
            t
        })
        .unwrap_or_default();
    let scope = match marker.parent() {
        Some(p) => p,
        None => return,
    };
    if let Some(p) = receipt {
        let _ = fs::remove_file(p);
    }
    report(scope, &format!("{time} {result}（{rc}）"));
}
fn report(scope: &Path, message: &str) {
    let _ = fs::write(scope.join("result"), message);
    let posted = super::applist_web::bounded_output(
        Command::new("/system/bin/content").args([
            "call",
            "--user",
            &speedbackup_native_rs::host_user().to_string(),
            "--uri",
            "content://io.github.yawasau.speedbackup.webview.notifications",
            "--method",
            "schedule-result",
            "--arg",
            message,
        ]),
        10,
    )
    .is_ok_and(|(status, text)| status.success() && text.contains("posted=true"));
    if !posted {
        // If the host app is stopped or background-launch-restricted by the ROM
        // ("process is bad"), fall back to root-owned classes.dex NotificationUtil.
        let dex = PathBuf::from(speedbackup_native_rs::host_path!(
            "/.speedbackup/tools/classes.dex"
        ));
        let _ = super::applist_web::bounded_output(
            Command::new("/system/bin/app_process")
                .env("CLASSPATH", dex)
                .args([
                    "/system/bin",
                    "com.xayah.dex.NotificationUtil",
                    "scheduleNotify",
                    &speedbackup_native_rs::host_user().to_string(),
                    message,
                ]),
            10,
        );
    }
}
pub fn daemon_running() -> bool {
    let lock_path = PathBuf::from(speedbackup_native_rs::host_path!(
        "/.speedbackup/schedule/daemon.lock"
    ));
    let Ok(file) = fs::OpenOptions::new().read(true).open(&lock_path) else {
        return false;
    };
    // LOCK_EX | LOCK_NB = 6. If acquiring fails, the listener daemon holds it.
    // Shared probes never mistake one another for an exclusive listener.
    (unsafe { flock(file.as_raw_fd(), 5) } != 0)
        && io::Error::last_os_error().kind() == io::ErrorKind::WouldBlock
}
fn valid_id(id: &str) -> bool {
    id.len() == 36 && id.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
}
fn valid_hhmm(time: &str) -> bool {
    let b = time.as_bytes();
    if b.len() != 5 || b[2] != b':' || !b[..2].iter().chain(&b[3..]).all(u8::is_ascii_digit) {
        return false;
    }
    let Some(hh) = time[0..2].parse::<u32>().ok() else {
        return false;
    };
    let Some(mm) = time[3..5].parse::<u32>().ok() else {
        return false;
    };
    hh <= 23 && mm <= 59
}
fn count_applist(path: &Path) -> usize {
    let Ok(bytes) = fs::read(path) else {
        return 0;
    };
    let Ok(doc) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
        return 0;
    };
    doc.get("items")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter(|item| {
                    item.get("enabled")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false)
                })
                .count()
        })
        .unwrap_or(0)
}
fn parse_rule(rule: &str) -> Option<(String, bool, u32, String, String, bool)> {
    let mut parts = rule.split_whitespace();
    let time = parts.next()?.to_owned();
    if !valid_hhmm(&time) {
        return None;
    }
    let charge = parts.next()? == "1";
    let minimum = parts.next()?.parse::<u32>().ok().filter(|&m| m <= 99)?;
    let extras = parts
        .next()
        .filter(|e| e.len() == 4 && e.bytes().all(|b| b == b'0' || b == b'1'))
        .unwrap_or("0000")
        .to_owned();
    let owner = parts.next().unwrap_or("0").to_owned();
    let defer_active = parts.next().is_some_and(|v| v == "1");
    Some((time, charge, minimum, extras, owner, defer_active))
}
pub fn status_json() -> serde_json::Value {
    let root = PathBuf::from(speedbackup_native_rs::host_path!("/.speedbackup/schedule"));
    let plan = root.join("current");
    let active_dir = pointed_dir(&root, &plan);
    let draft_dir = saved_dir(&root);
    let enabled = active_dir
        .as_ref()
        .is_some_and(|d| d.join("rule").is_file() && d.join("appList.json").is_file());
    let rule_src = active_dir
        .as_ref()
        .filter(|d| d.join("rule").is_file())
        .or_else(|| draft_dir.join("rule").is_file().then_some(&draft_dir));
    let (time, charge, minimum, extras, _, defer_active) = rule_src
        .and_then(|d| fs::read_to_string(d.join("rule")).ok())
        .and_then(|r| parse_rule(&r))
        .unwrap_or_else(|| {
            (
                "03:00".to_owned(),
                true,
                30,
                "0000".to_owned(),
                "0".to_owned(),
                false,
            )
        });
    let list_path = active_dir
        .as_ref()
        .map(|d| d.join("appList.json"))
        .filter(|p| p.is_file())
        .or_else(|| {
            let p = draft_dir.join("appList.json");
            p.is_file().then_some(p)
        });
    let has_list = list_path.is_some();
    let app_count = list_path.as_deref().map(count_applist).unwrap_or(0);
    let result = active_dir
        .as_ref()
        .and_then(|d| fs::read_to_string(d.join("result")).ok())
        .or_else(|| fs::read_to_string(draft_dir.join("result")).ok())
        .map(|s| s.trim().to_owned())
        .unwrap_or_default();
    let main_list = resolve_main_applist();
    let has_main_list = main_list.is_some();
    let main_list_count = main_list.as_deref().map(count_applist).unwrap_or(0);
    serde_json::json!({
        "enabled": enabled,
        "id": active_dir.as_ref().and_then(|d| d.file_name()).and_then(|s| s.to_str()).unwrap_or(""),
        "time": time,
        "charge": charge,
        "minimum": minimum,
        "deferActive": defer_active,
        "extras": extras,
        "appCount": app_count,
        "hasList": has_list,
        "hasMainList": has_main_list,
        "mainListCount": main_list_count,
        "result": result,
        "daemonRunning": daemon_running(),
    })
}
fn pointed_dir(root: &Path, pointer: &Path) -> Option<PathBuf> {
    let value = fs::read_to_string(pointer).ok()?;
    valid_id(value.trim()).then(|| root.join(value.trim()))
}

fn saved_dir(root: &Path) -> PathBuf {
    pointed_dir(root, &root.join("saved")).unwrap_or_else(|| root.join("draft"))
}

fn publish_pointer(root: &Path, name: &str, id: &str) -> io::Result<()> {
    let tmp = root.join(id).join(format!("{name}.tmp"));
    fs::write(&tmp, format!("{id}\n"))?;
    fs::rename(tmp, root.join(name))
}

// All draft writers and the final save serialize on this lock. Readers use one generation.
fn schedule_lock(root: &Path) -> io::Result<fs::File> {
    fs::create_dir_all(root)?;
    let file = fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(root.join("settings.lock"))?;
    if unsafe { flock(file.as_raw_fd(), 2) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(file)
}
fn draft_dir(edit: &Path) -> PathBuf {
    pointed_dir(edit, &edit.join("current")).unwrap_or_else(|| edit.to_owned())
}
fn next_id() -> io::Result<String> {
    let id = fs::read_to_string("/proc/sys/kernel/random/uuid")?
        .trim()
        .to_owned();
    if !valid_id(&id) {
        return Err(io::Error::other("invalid generation id"));
    }
    Ok(id)
}
fn replace_draft(
    edit: &Path,
    id: &str,
    rule: Option<&[u8]>,
    list: Option<&[u8]>,
) -> io::Result<PathBuf> {
    fs::create_dir_all(edit)?;
    let previous = pointed_dir(edit, &edit.join("current"));
    let generation = next_id()?;
    let dir = edit.join(&generation);
    fs::create_dir(&dir)?;
    let result = (|| {
        fs::write(dir.join("id"), id)?;
        if let Some(bytes) = rule {
            fs::write(dir.join("rule"), bytes)?;
        }
        if let Some(bytes) = list {
            fs::write(dir.join("appList.json"), bytes)?;
        }
        publish_pointer(edit, "current", &generation)
    })();
    if let Err(e) = result {
        fs::remove_dir_all(dir)?;
        return Err(e);
    }
    if let Some(old) = previous {
        let _ = fs::remove_dir_all(old);
    }
    Ok(dir)
}
fn optional_file(path: PathBuf) -> io::Result<Option<Vec<u8>>> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}
pub fn prepare_pick(id: &str) -> io::Result<serde_json::Value> {
    if !valid_id(id) {
        return Err(io::Error::other("無效的排程草稿"));
    }
    let root = PathBuf::from(speedbackup_native_rs::host_path!("/.speedbackup/schedule"));
    let _lock = schedule_lock(&root)?;
    let edit_root = root.join("edit");
    let mut edit = draft_dir(&edit_root);
    if fs::read_to_string(edit.join("id")).ok().as_deref() != Some(id) {
        let src = pointed_dir(&root, &root.join("current")).unwrap_or_else(|| saved_dir(&root));
        edit = replace_draft(
            &edit_root,
            id,
            optional_file(src.join("rule"))?.as_deref(),
            optional_file(src.join("appList.json"))?.as_deref(),
        )?;
    }
    let mut status = status_json();
    let list = edit.join("appList.json");
    status["hasList"] = list.is_file().into();
    status["appCount"] = count_applist(&list).into();
    if let Some((_, _, _, extras, _, _)) = fs::read_to_string(edit.join("rule"))
        .ok()
        .and_then(|r| parse_rule(&r))
    {
        status["extras"] = extras.into();
    }
    Ok(status)
}

fn read_main_settings_map() -> Option<serde_json::Map<String, serde_json::Value>> {
    let settings_path = PathBuf::from(speedbackup_native_rs::host_path!("/backup_settings.json"));
    let doc = fs::read(&settings_path)
        .ok()
        .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())?;
    doc.get("settings")
        .and_then(|s| s.as_object())
        .or_else(|| doc.as_object())
        .cloned()
}

fn resolve_main_applist() -> Option<PathBuf> {
    let default_list = PathBuf::from(speedbackup_native_rs::host_path!("/work/appList.json"));
    let work_root = default_list.parent().unwrap_or_else(|| Path::new("/"));
    if let Some(map) = read_main_settings_map() {
        if let Some(loc) = map
            .get("list_location")
            .and_then(|v| v.as_str())
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
        {
            let mut p = if loc.starts_with('/') {
                PathBuf::from(loc)
            } else {
                work_root.join(loc)
            };
            if p.is_dir() {
                p = p.join("appList.json");
            }
            if p.extension().and_then(|e| e.to_str()) == Some("txt") {
                let json_p = p.with_extension("json");
                if json_p.is_file() {
                    return Some(json_p);
                }
            }
            if p.is_file() {
                return Some(p);
            }
        }
    }
    if default_list.is_file() {
        return Some(default_list);
    }
    let fallback = PathBuf::from(speedbackup_native_rs::host_path!("/appList.json"));
    fallback.is_file().then_some(fallback)
}

fn read_main_extras() -> String {
    let map = read_main_settings_map();
    let flag = |key: &str, default: bool| -> char {
        let val = map.as_ref().and_then(|m| m.get(key));
        let on = match val {
            Some(serde_json::Value::Bool(b)) => *b,
            Some(serde_json::Value::Number(n)) => n.as_i64().unwrap_or(0) != 0,
            Some(serde_json::Value::String(s)) => {
                !matches!(s.trim(), "0" | "false" | "False" | "FALSE" | "")
            }
            _ => default,
        };
        if on {
            '1'
        } else {
            '0'
        }
    };
    let mut out = String::with_capacity(4);
    out.push(flag("backup_calllogs", true));
    out.push(flag("backup_messages", true));
    out.push(flag("backup_media", false));
    out.push(flag("backup_wifi_enable", true));
    out
}

pub fn import_main_list(id: &str) -> io::Result<serde_json::Value> {
    if !valid_id(id) {
        return Err(io::Error::other("無效的排程草稿"));
    }
    let Some(main_list) = resolve_main_applist() else {
        return Err(io::Error::other("找不到現有備份清單，請先建立一般備份清單"));
    };
    let bytes = fs::read(&main_list)?;
    if serde_json::from_slice::<serde_json::Value>(&bytes).is_err() {
        return Err(io::Error::other("現有備份清單格式無效"));
    }
    let root = PathBuf::from(speedbackup_native_rs::host_path!("/.speedbackup/schedule"));
    let _lock = schedule_lock(&root)?;
    let edit_root = root.join("edit");
    let edit = draft_dir(&edit_root);
    let rule_src = if fs::read_to_string(edit.join("id")).ok().as_deref() == Some(id)
        && edit.join("rule").is_file()
    {
        edit.clone()
    } else {
        pointed_dir(&root, &root.join("current")).unwrap_or_else(|| saved_dir(&root))
    };
    let (time, charge, minimum, _, owner, defer_active) = fs::read_to_string(rule_src.join("rule"))
        .ok()
        .and_then(|r| parse_rule(&r))
        .unwrap_or_else(|| {
            (
                "03:00".into(),
                true,
                30,
                "0000".into(),
                speedbackup_native_rs::host_user().to_string(),
                false,
            )
        });
    let extras = read_main_extras();
    let rule = format!(
        "{time} {} {minimum} {extras} {owner} {}\n",
        if charge { 1 } else { 0 },
        if defer_active { 1 } else { 0 }
    );
    let edit = replace_draft(&edit_root, id, Some(rule.as_bytes()), Some(&bytes))?;
    let mut status = status_json();
    let list = edit.join("appList.json");
    status["hasList"] = list.is_file().into();
    status["appCount"] = count_applist(&list).into();
    status["extras"] = extras.into();
    Ok(status)
}

pub fn stop() -> io::Result<()> {
    let root = PathBuf::from(speedbackup_native_rs::host_path!("/.speedbackup/schedule"));
    let _lock = schedule_lock(&root)?;
    let plan = root.join("current");
    if let Ok(id) = fs::read_to_string(&plan) {
        if valid_id(id.trim())
            && root
                .join(id.trim())
                .symlink_metadata()
                .is_ok_and(|m| m.is_dir())
        {
            if let Err(e) = publish_pointer(&root, "saved", id.trim()) {
                disarm(&plan)?;
                return Err(e);
            }
        }
    }
    disarm(&plan)
}
fn disarm(plan: &Path) -> io::Result<()> {
    match fs::remove_file(&plan) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    // PathWake wakes the listener on current removal; wait briefly for clean exit.
    let deadline = std::time::Instant::now() + Duration::from_millis(600);
    while daemon_running() && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(25));
    }
    Ok(())
}
pub fn save_from_json(body: &str) -> io::Result<serde_json::Value> {
    let doc: serde_json::Value =
        serde_json::from_str(body).map_err(|_| io::Error::other("排程設定格式無效"))?;
    let enabled = doc
        .get("enabled")
        .and_then(|v| v.as_bool())
        .ok_or_else(|| io::Error::other("缺少 enabled 欄位"))?;
    let time = doc
        .get("time")
        .and_then(|v| v.as_str())
        .unwrap_or("03:00")
        .trim()
        .to_owned();
    if !valid_hhmm(&time) {
        return Err(io::Error::other("請使用 24 小時制 HH:MM"));
    }
    let charge = doc.get("charge").and_then(|v| v.as_bool()).unwrap_or(true);
    let defer_active = doc
        .get("deferActive")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let minimum = doc
        .get("minimum")
        .and_then(|v| v.as_u64())
        .filter(|&m| m <= 99)
        .ok_or_else(|| io::Error::other("電量門檻必須為 0 到 99 的整數"))? as u32;

    let root = PathBuf::from(speedbackup_native_rs::host_path!("/.speedbackup/schedule"));
    let _lock = schedule_lock(&root)?;
    let plan = root.join("current");
    let edit_id = doc.get("editId").and_then(|v| v.as_str()).unwrap_or("");
    let source = if edit_id.is_empty() {
        pointed_dir(&root, &plan).unwrap_or_else(|| saved_dir(&root))
    } else {
        let edit = draft_dir(&root.join("edit"));
        if !valid_id(edit_id) || fs::read_to_string(edit.join("id"))?.trim() != edit_id {
            return Err(io::Error::other("排程草稿已過期，請重新選擇"));
        }
        edit
    };
    let (_, _, _, extras, owner, _) = fs::read_to_string(source.join("rule"))
        .ok()
        .and_then(|r| parse_rule(&r))
        .unwrap_or_else(|| {
            (
                "03:00".into(),
                true,
                30,
                "0000".into(),
                speedbackup_native_rs::host_user().to_string(),
                false,
            )
        });
    let rule_line = format!(
        "{time} {} {minimum} {extras} {owner} {}\n",
        if charge { 1 } else { 0 },
        if defer_active { 1 } else { 0 }
    );
    let list_src = source.join("appList.json");
    if enabled && !list_src.is_file() {
        return Err(io::Error::other("請先選擇排程備份清單"));
    }

    if enabled {
        probe_alarm()?;
    }
    let prior = optional_file(plan.clone())?;
    let id = next_id()?;
    let dir = root.join(&id);
    fs::create_dir(&dir)?;
    let result = (|| {
        if list_src.is_file() {
            fs::copy(&list_src, dir.join("appList.json"))?;
        }
        let previous = pointed_dir(&root, &plan).unwrap_or_else(|| saved_dir(&root));
        if previous.join("result").is_file() {
            fs::copy(previous.join("result"), dir.join("result"))?;
        }
        fs::write(dir.join("rule"), rule_line)?;
        if !enabled {
            publish_pointer(&root, "saved", &id)?;
            return disarm(&plan);
        }
        publish_pointer(&root, "current", &id)?;
        if let Err(e) = run("ensure") {
            if let Some(bytes) = prior {
                let prior = std::str::from_utf8(&bytes)
                    .map_err(io::Error::other)?
                    .trim();
                if !valid_id(prior) {
                    return Err(io::Error::other("invalid previous generation"));
                }
                publish_pointer(&root, "current", prior)?;
            } else {
                fs::remove_file(&plan)?;
            }
            return Err(e);
        }
        Ok(())
    })();
    if let Err(e) = result {
        // Keep the directory if a failed rollback leaves either pointer referencing it.
        if [plan, root.join("saved")]
            .iter()
            .map(|p| optional_file(p.clone()))
            .collect::<io::Result<Vec<_>>>()?
            .iter()
            .flatten()
            .all(|b| b.trim_ascii() != id.as_bytes())
        {
            fs::remove_dir_all(dir)?;
        }
        return Err(e);
    }
    if let Err(e) = prune_generations(&root) {
        eprintln!("SCHEDULE_PRUNE_SKIPPED {e}");
    }
    Ok(status_json())
}

// Caller holds settings.lock. Retain recent unpinned generations for readers
// and previous listeners which predate the generation lock.
fn prune_generations(root: &Path) -> io::Result<()> {
    let mut pinned = Vec::new();
    for name in ["current", "saved"] {
        if let Some(id) = optional_file(root.join(name))? {
            let id = std::str::from_utf8(&id).map_err(io::Error::other)?.trim();
            if !valid_id(id) {
                return Err(io::ErrorKind::InvalidData.into());
            }
            pinned.push(root.join(id));
        }
    }
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        let dir = entry.path();
        if !entry.file_type()?.is_dir()
            || pinned.contains(&dir)
            || !entry.file_name().to_str().is_some_and(valid_id)
            || !entry
                .metadata()?
                .modified()?
                .elapsed()
                .is_ok_and(|t| t >= Duration::from_secs(86400))
        {
            continue;
        }
        let guard = fs::File::open(&dir)?;
        if guard.try_lock().is_err() {
            continue;
        }
        let files = fs::read_dir(&dir)?.collect::<io::Result<Vec<_>>>()?;
        if !files.iter().all(|e| {
            e.file_type().is_ok_and(|t| t.is_file())
                && matches!(
                    e.file_name().to_str(),
                    Some(
                        "appList.json"
                            | "rule"
                            | "result"
                            | "last"
                            | "defer"
                            | "defer.tmp"
                            | "launch-error"
                            | "launch.log"
                            | "restore-sleep"
                    )
                )
        }) {
            continue;
        }
        for file in files {
            fs::remove_file(file.path())?;
        }
        fs::remove_dir(&dir)?;
    }
    Ok(())
}
fn picker_files(action: &str, path: &Path) -> io::Result<()> {
    let root = PathBuf::from(speedbackup_native_rs::host_path!("/.speedbackup/schedule"));
    let _lock = schedule_lock(&root)?;
    let edit = root.join("edit");
    if path.parent() != Some(edit.as_path())
        || !path
            .file_name()
            .and_then(|v| v.to_str())
            .is_some_and(|v| v.starts_with("picker."))
        || !fs::symlink_metadata(path)?.is_dir()
    {
        return Err(io::Error::other("invalid picker directory"));
    }
    let source = draft_dir(&edit);
    let id = fs::read_to_string(source.join("id"))?;
    if !valid_id(&id) {
        return Err(io::Error::other("invalid edit id"));
    }
    let revision = source
        .file_name()
        .ok_or(std::io::ErrorKind::InvalidData)?
        .to_string_lossy();
    if action == "export-pick" {
        for name in ["rule", "appList.json"] {
            if let Some(bytes) = optional_file(source.join(name))? {
                fs::write(path.join(name), bytes)?;
            }
        }
        fs::write(path.join("revision"), revision.as_bytes())
    } else {
        if fs::read(path.join("revision"))? != revision.as_bytes() {
            return Err(io::Error::other("排程草稿已更新，請重新選擇"));
        }
        let rule = fs::read_to_string(path.join("rule"))?;
        if parse_rule(&rule).is_none() {
            return Err(io::Error::other("invalid picker rule"));
        }
        let list = fs::read(path.join("appList.json"))?;
        let doc: serde_json::Value = serde_json::from_slice(&list)?;
        if !doc.get("items").is_some_and(|v| v.is_array()) {
            return Err(io::Error::other("invalid picker list"));
        }
        replace_draft(&edit, &id, Some(rule.as_bytes()), Some(&list))?;
        Ok(())
    }
}
#[path = "schedule_run.rs"]
mod schedule_run;
pub fn command(args: &[String]) -> i32 {
    if args
        .first()
        .is_some_and(|v| matches!(v.as_str(), "owner" | "prepare-run"))
    {
        return schedule_run::command(args);
    }
    match args {
        [action, path] if action == "export-pick" || action == "commit-pick" => {
            match picker_files(action, Path::new(path)) {
                Ok(()) => 0,
                Err(e) => {
                    eprintln!("schedule: {e}");
                    1
                }
            }
        }
        [mode] if mode == "stop" => match stop() {
            Ok(()) => 0,
            Err(e) => {
                eprintln!("schedule: {e}");
                1
            }
        },
        [mode] if mode == "status" => {
            println!("{}", status_json());
            0
        }
        [mode] => match run(mode) {
            Ok(()) => 0,
            Err(e) => {
                eprintln!("schedule: {e}");
                1
            }
        },
        _ => 2,
    }
}

pub(crate) fn admit_day(id: &str, day: &str) -> io::Result<bool> {
    if !valid_id(id)
        || day.is_empty()
        || day.len() > 16
        || !day.bytes().all(|b| b.is_ascii_digit() || b == b'-')
    {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let root = Path::new(speedbackup_native_rs::host_path!("/.speedbackup/schedule"));
    if fs::read_to_string(root.join("current"))?.trim() != id {
        return Err(io::ErrorKind::Interrupted.into());
    }
    record_day(&root.join(id), day)
}
