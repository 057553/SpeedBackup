//! Owned install transaction. No caller may infer a commit from process exit alone.
use crate::{
    pm_process, pm_session,
    unixsock::{self, root_daemon_client::Client},
};
use std::{
    fs::{self, OpenOptions},
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::Path,
    process::Command,
    time::{Duration, Instant},
};

struct Request<'a> {
    route: &'a str,
    user: &'a str,
    package: &'a str,
    stage: &'a str,
    installer: &'a str,
    uid: &'a str,
    data: &'a str,
    dex: &'a str,
    bypass: bool,
    attribute: bool,
    socket: &'a str,
    journal: &'a str,
    developer: bool,
    auto: bool,
    auto_user: &'a str,
}
#[derive(Default)]
pub(super) struct Receipt {
    pub rc: i32,
    pub ms: u128,
    pub cleanup: bool,
    pub space: bool,
    pub probe: String,
}
fn number(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit())
}
fn package(value: &str) -> bool {
    !value.is_empty()
        && !value.starts_with(['.', '-'])
        && !value.contains("..")
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.".contains(&b))
}
fn parse<'a>(args: &[&'a str]) -> Option<Request<'a>> {
    let [route, user, pkg, stage, installer, uid, data, dex, sdk, allow, attribute, socket, journal, plan, mode, auto, auto_user] =
        args
    else {
        return None;
    };
    if !matches!(*route, "single" | "split" | "hybrid")
        || !number(user)
        || !number(auto_user)
        || !package(pkg)
        || !Path::new(stage).is_absolute()
        || !Path::new(journal).is_absolute()
        || !matches!(*auto, "0" | "1")
    {
        return None;
    }
    if *route == "hybrid"
        && (*installer != "com.android.vending"
            || !crate::install_facts::vending_dir(user, data)
            || !Path::new(data).is_dir())
    {
        return None;
    }
    Some(Request {
        route,
        user,
        package: pkg,
        stage,
        installer,
        uid,
        data,
        dex,
        bypass: sdk.parse::<u32>().is_ok_and(|s| s > 33) && *allow == "1",
        attribute: matches!(
            *attribute,
            "1" | "true" | "True" | "TRUE" | "yes" | "YES" | "on" | "ON"
        ) && !matches!(
            *installer,
            "" | "null" | "NULL" | "clear" | "CLEAR" | "none" | "NONE" | "-"
        ) && package(installer),
        socket,
        journal,
        developer: plan == user && *mode == "required",
        auto: *auto == "1",
        auto_user,
    })
}

struct Guard<'a> {
    req: &'a Request<'a>,
    developer: bool,
    auto: bool,
    start: Option<Instant>,
    pending: bool,
}
impl<'a> Guard<'a> {
    fn new(req: &'a Request<'a>) -> Self {
        Self {
            req,
            developer: false,
            auto: false,
            start: None,
            pending: false,
        }
    }
    fn ready(&self) -> bool {
        Path::new(self.req.journal)
            .symlink_metadata()
            .is_ok_and(|m| m.is_file())
            && Path::new(&format!("{}.blocked", self.req.journal))
                .try_exists()
                .is_ok_and(|exists| !exists)
    }
    fn restore_switch(&self, cmd: &str) -> bool {
        let owner = std::process::id().to_string();
        let client = Client {
            socket: self.req.socket,
        };
        let Ok(reply) = client.args(
            "hiddenapi",
            cmd,
            &[self.req.auto_user.into(), owner.clone()],
        ) else {
            return false;
        };
        let text = String::from_utf8_lossy(&reply.body);
        eprintln!("INSTALL_AUTO_RESTORE {text}");
        reply.code == 0
            && super::remote_ops::read_result(&text, "install-auto-restore", "ok")
                .is_ok_and(|f| f.first() == Some(&owner))
    }
    fn begin(&mut self, hybrid: bool) -> bool {
        if !self.ready() {
            return false;
        }
        self.start = Some(Instant::now());
        let r = self.req;
        if hybrid && r.developer {
            if unixsock::verification_session(
                r.socket,
                &[
                    "begin".into(),
                    r.user.into(),
                    r.journal.into(),
                    r.package.into(),
                ],
            ) != 0
            {
                return false;
            }
            self.developer = true;
        }
        if r.auto {
            // Begin may have taken effect even if its reply was lost. The
            // daemon keys End by owner, so arm compensation before the RPC.
            self.auto = true;
            if !self.restore_switch("installAutoRestoreBegin") {
                return false;
            }
        }
        self.ready()
    }
    fn finish(&mut self) {
        if std::mem::take(&mut self.auto) && !self.restore_switch("installAutoRestoreEnd") {
            self.pending = true
        }
        if std::mem::take(&mut self.developer) {
            let r = self.req;
            if unixsock::verification_session(
                r.socket,
                &["clear".into(), r.journal.into(), r.package.into()],
            ) != 0
            {
                self.pending = true;
                if let Ok(mut f) = OpenOptions::new()
                    .mode(0o600)
                    .write(true)
                    .create_new(true)
                    .open(format!("{}.blocked", r.journal))
                {
                    let _ = f
                        .write_all(b"op=clear rc=unknown\n")
                        .and_then(|_| f.sync_all());
                    if let Some(parent) = Path::new(r.journal).parent() {
                        let _ = fs::File::open(parent).and_then(|f| f.sync_all());
                    }
                }
            }
        }
    }
}
impl Drop for Guard<'_> {
    fn drop(&mut self) {
        self.finish()
    }
}
fn write_name(apk: &str, split: bool) -> Option<String> {
    let file = Path::new(apk).file_name()?.to_str()?;
    if file.starts_with('-') {
        return None;
    }
    let stem = file.strip_suffix(".apk")?;
    Some(
        if split {
            file
        } else if stem == "base" || stem.starts_with("split_") {
            stem
        } else {
            "base"
        }
        .into(),
    )
}
fn create(r: &Request, split: bool) -> Vec<String> {
    let mut args = vec!["install-create".into()];
    if !split {
        args.push("-r".into())
    }
    if r.bypass {
        args.push("--bypass-low-target-sdk-block".into())
    }
    args.extend(["--user".into(), r.user.into(), "-t".into()]);
    if r.attribute {
        args.extend(["-i".into(), r.installer.into()]);
    }
    args
}
fn root_session(
    r: &Request,
    apks: &[String],
    split: bool,
    extra: Option<&String>,
    result: &mut Receipt,
) -> i32 {
    let mut guard = Guard::new(r);
    if !guard.ready() {
        return 1;
    }
    let mut extra = extra;
    let mut prior = None;
    let mut execute = |stage: &str, cmd: &[String]| {
        let mut command = Command::new("/system/bin/pm");
        if stage == "write" {
            if let Some(apk) = extra.take() {
                let rc = root_session(r, std::slice::from_ref(apk), false, None, result);
                if rc != 0 || result.cleanup {
                    prior = Some(if rc == 0 { 1 } else { rc });
                    return (1, vec![], false);
                }
            }
            let Some(name) = write_name(&cmd[3], split) else {
                return (1, vec![], false);
            };
            command.args([&cmd[0], &cmd[1], &name, &cmd[3]]);
        } else {
            command.args(cmd);
        }
        let timeout = Duration::from_secs(if stage == "abandon" { 30 } else { 300 });
        match pm_process::capture_both(&mut command, timeout) {
            Ok((rc, out, ok, err)) => {
                for output in [&out, &err] {
                    let msg = String::from_utf8_lossy(output);
                    if msg.contains("INSTALL_FAILED_INSUFFICIENT_STORAGE")
                        || msg.contains("No space left on device")
                    {
                        result.space = true
                    }
                    if !msg.is_empty() {
                        eprintln!("PM_ROOT stage={stage} rc={rc} complete={ok} output={msg}")
                    }
                }
                (rc, out, ok)
            }
            Err(e) => {
                eprintln!("PM_ROOT stage={stage} error={e}");
                (pm_process::NOT_STARTED, vec![], false)
            }
        }
    };
    let (outcome, session) = pm_session::execute(apks, create(r, split), &mut execute, &mut |_| {
        guard.begin(false)
    });
    guard.finish();
    result.cleanup |= guard.pending;
    if let Some(t) = guard.start {
        result.ms = t.elapsed().as_millis()
    }
    eprintln!("PM_ROOT session={session} outcome={outcome}");
    prior.unwrap_or(match outcome {
        "unknown" => 75,
        "success" => 0,
        "older_sdk" => 78,
        "parse_failure" => 79,
        _ => 1,
    })
}
fn transact(r: Request, result: &mut Receipt) -> Option<i32> {
    let stage = Path::new(r.stage);
    if !stage.symlink_metadata().ok()?.is_dir() {
        return None;
    }
    let mut apks = Vec::new();
    let mut extra = None;
    for entry in fs::read_dir(stage).ok()? {
        let e = entry.ok()?;
        let path = e.path();
        if !path.extension().is_some_and(|s| s == "apk") {
            continue;
        }
        if !e.file_type().ok()?.is_file() {
            return None;
        }
        let file = path.to_str()?;
        if file.contains(['\r', '\n', '\t']) {
            return None;
        }
        if e.file_name() == "nmsl.apk" && r.route != "single" {
            extra = Some(file.to_string())
        } else {
            apks.push(file.to_string())
        }
    }
    apks.sort();
    if apks.is_empty()
        || r.route == "single" && apks.len() != 1
        || r.route == "split" && apks.len() + usize::from(extra.is_some()) < 2
    {
        return None;
    }
    let rc = if r.route == "hybrid" {
        let mut guard = Guard::new(&r);
        if !guard.ready() {
            return None;
        }
        if let Some(extra) = extra {
            let rc = root_session(&r, &[extra], false, None, result);
            if rc != 0 || result.cleanup {
                return Some(if rc == 0 { 1 } else { rc });
            }
        }
        let mut args = vec![
            r.user,
            r.uid,
            r.data,
            r.dex,
            if r.bypass { "1" } else { "0" },
            "0",
        ];
        args.extend(apks.iter().map(String::as_str));
        let (outcome, session, rc) = pm_session::run_request(&args, |_| guard.begin(true));
        guard.finish();
        result.cleanup |= guard.pending;
        result.ms = guard.start.map_or(0, |t| t.elapsed().as_millis());
        eprintln!("PM_HYBRID session={session} outcome={outcome}");
        rc
    } else {
        root_session(&r, &apks, r.route == "split", extra.as_ref(), result)
    };
    if rc == 79 && apks.len() == 1 && !apks[0].ends_with("/nmsl.apk") && r.route != "split" {
        result.probe = apks[0].clone()
    }
    Some(rc)
}
pub(super) fn install_receipt(args: &[&str]) -> Receipt {
    let mut result = Receipt::default();
    result.rc = parse(args)
        .and_then(|r| transact(r, &mut result))
        .unwrap_or(1);
    result
}
pub(super) fn install(args: &[&str]) {
    let result = install_receipt(args);
    println!(
        "SBINSTALL1\t{}\t{}\t{}\t{}\t{}",
        result.rc,
        result.ms,
        u8::from(result.cleanup),
        u8::from(result.space),
        if result.probe.is_empty() {
            "-"
        } else {
            &result.probe
        }
    );
}
pub(super) fn existing(user: &str, pkg: &str) -> i32 {
    existing_logged(user, pkg, std::path::Path::new(""))
}
pub(super) fn existing_logged(user: &str, pkg: &str, evidence: &std::path::Path) -> i32 {
    if !number(user) || !package(pkg) {
        return 2;
    }
    for program in ["/system/bin/pm", "/system/bin/cmd"] {
        let mut cmd = Command::new(program);
        if program.ends_with("/cmd") {
            cmd.arg("package");
        }
        cmd.args(["install-existing", "--user", user, pkg]);
        let started = Instant::now();
        if let Ok((rc, out, complete, err)) =
            pm_process::capture_both(&mut cmd, Duration::from_secs(300))
        {
            let msg = String::from_utf8_lossy(&[out, err].concat())
                .split_whitespace()
                .collect::<Vec<_>>()
                .join("_");
            let line = format!(
                "PM_EXISTING cmd={program} rc={rc} elapsedMs={} raw={}",
                started.elapsed().as_millis(),
                msg.chars().take(360).collect::<String>()
            );
            use std::{io::Write, os::unix::fs::OpenOptionsExt};
            if evidence.is_absolute() && evidence.is_dir() {
                if let Ok(mut out) = std::fs::OpenOptions::new()
                    .append(true)
                    .create(true)
                    .mode(0o600)
                    .custom_flags(speedbackup_native_rs::O_NOFOLLOW_NATIVE)
                    .open(evidence.join("install_session.log"))
                {
                    let _ = writeln!(out, "{line}");
                }
            } else {
                eprintln!("{line}");
            }
            if !complete {
                return 75;
            }
            if rc == 0 {
                return 0;
            }
        }
    }
    1
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn root_session_options() {
        let args = [
            "single",
            "0",
            "com.a",
            "/test",
            "com.android.vending",
            "",
            "",
            "",
            "34",
            "1",
            "true",
            "socket",
            "/journal",
            "0",
            "required",
            "1",
            "0",
        ];
        let r = parse(&args).unwrap();
        assert_eq!(
            create(&r, false),
            [
                "install-create",
                "-r",
                "--bypass-low-target-sdk-block",
                "--user",
                "0",
                "-t",
                "-i",
                "com.android.vending"
            ]
        );
        assert!(!create(&r, true).contains(&"-r".to_owned()));
        assert_eq!(write_name("/test/a.apk", false).as_deref(), Some("base"));
        assert_eq!(
            write_name("/test/split_a.apk", false).as_deref(),
            Some("split_a")
        );
        assert_eq!(write_name("/test/a.apk", true).as_deref(), Some("a.apk"));
        assert!(write_name("/test/-bad.apk", true).is_none());
    }
}
