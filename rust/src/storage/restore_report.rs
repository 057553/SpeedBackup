//! Structured restore diagnostics. Return one line per worker request, even on error.
use std::{
    fs::{self, OpenOptions},
    io::{self, Write},
    os::{fd::AsRawFd, unix::fs::OpenOptionsExt},
    path::Path,
};
fn clean(s: &str) -> String {
    s.replace(['\r', '\t', '\n', '\0'], " ")
}
fn number(s: &str) -> u64 {
    s.parse().unwrap_or(0)
}
fn delta(a: &str, b: &str) -> String {
    match (a.parse::<i64>(), b.parse::<i64>()) {
        (Ok(a), Ok(b)) => b.saturating_sub(a).to_string(),
        _ => "unknown".into(),
    }
}
fn rate(bytes: &str, ms: &str, default: &str) -> String {
    let t = number(ms);
    if t == 0 {
        default.to_owned()
    } else {
        format!(
            "{:.2}",
            (number(bytes) as f64 / 1048576.) / (t as f64 / 1000.)
        )
    }
}
fn size(n: &str) -> String {
    let v = number(n);
    if v >= 1_000_000_000_000_000 {
        return super::shell_helpers::format_human_bytes(v as f64);
    }
    if v < 1024 {
        return format!("{v} bytes");
    }
    let mut cents = v * 100;
    let mut unit = "KB";
    for u in ["KB", "MB", "GB", "TB"] {
        if cents < 102400 {
            break;
        }
        cents /= 1024;
        unit = u
    }
    format!("{}.{:02} {unit}", cents / 100, cents % 100)
}
fn table(dir: &Path, name: &str, header: &str, values: &[&str]) -> io::Result<()> {
    if !dir.is_absolute() || !dir.is_dir() {
        return Ok(());
    }
    append_rows(
        dir,
        name,
        header,
        &[values
            .iter()
            .map(|v| clean(v))
            .collect::<Vec<_>>()
            .join("\t")],
    )
}
fn append_rows(dir: &Path, name: &str, header: &str, rows: &[String]) -> io::Result<()> {
    let mut f = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags(speedbackup_native_rs::O_NOFOLLOW_NATIVE | 0x800)
        .open(dir.join(name))?;
    unsafe extern "C" {
        fn flock(fd: i32, op: i32) -> i32;
    }
    if !f.metadata()?.is_file() || unsafe { flock(f.as_raw_fd(), 2 | 4) } != 0 {
        return Err(io::Error::other("diagnostic table unavailable"));
    }
    let mut body = String::new();
    if f.metadata()?.len() == 0 {
        body.push_str(&header.replace(' ', "\t"));
        body.push('\n');
    }
    for row in rows {
        body.push_str(row);
        body.push('\n');
    }
    f.write_all(body.as_bytes())
}

pub(super) struct Trace {
    dir: Option<std::path::PathBuf>,
    id: String,
    scope: &'static str,
    item: String,
    pkg: String,
    start: std::time::Instant,
    last: u128,
    rows: Vec<String>,
    code: u8,
}
impl Trace {
    pub(super) fn new(scope: &'static str, item: &str, pkg: &str) -> Self {
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let env = crate::native_ui::env;
        let enabled = env("SPEEDBACKUP_RESTORE_TRACE");
        let dir = std::path::PathBuf::from(env("SPEED_DEBUG_RUN_DIR"));
        let active = if enabled.is_empty() {
            env("SPEED_DEBUG_ENABLE") == "1"
        } else {
            enabled == "1"
        };
        Self {
            dir: (active && dir.is_absolute() && dir.is_dir()).then_some(dir),
            id: format!(
                "{}-{}",
                std::process::id(),
                SEQ.fetch_add(1, Ordering::Relaxed)
            ),
            scope,
            item: clean(item),
            pkg: clean(pkg),
            start: std::time::Instant::now(),
            last: 0,
            rows: vec![],
            code: 1,
        }
    }
    pub(super) fn package(&mut self, pkg: &str) {
        self.pkg = clean(pkg);
    }
    pub(super) fn mark(&mut self, stage: &'static str) {
        if self.dir.is_none() {
            return;
        }
        let elapsed = self.start.elapsed().as_millis();
        self.rows.push(format!(
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t-\tmonotonic",
            self.id,
            self.scope,
            self.pkg,
            self.item,
            stage,
            elapsed - self.last,
            elapsed
        ));
        self.last = elapsed;
    }
    pub(super) fn outcome(&mut self, code: u8) {
        self.code = code;
    }
}
impl Drop for Trace {
    fn drop(&mut self) {
        self.mark("return_tail");
        if let Some(dir) = self.dir.take() {
            self.rows.push(format!(
                "{}\t{}\t{}\t{}\ttotal\t{}\t{}\t{}\tmonotonic",
                self.id, self.scope, self.pkg, self.item, self.last, self.last, self.code
            ));
            let _ = append_rows(
                &dir,
                "restore_bottleneck_trace.tsv",
                "id scope package item stage elapsedMs cumulativeMs rc clock",
                &self.rows,
            );
        }
    }
}
#[test]
fn restore_timing_fields_cannot_forge_another_record() {
    let mut trace = Trace::new("payload", "a\tb", "c\nd");
    trace.dir = Some(std::path::PathBuf::new());
    trace.mark("payload_dispatch");
    trace.dir = None;
    assert_eq!(trace.rows.len(), 1);
    assert_eq!(trace.rows[0].split('\t').count(), 9);
    assert_eq!(trace.rows[0].lines().count(), 1);
}
fn receipt(raw: &str, mode: &str, owner: &str, mtime: &str) -> Option<&'static str> {
    let fields: Vec<_> = raw.strip_suffix('\n').unwrap_or(raw).split('\t').collect();
    let ["SBRESULT", "1", "restore-source", state, count, "0", limited, m, o, t, "scope=archive-members-no-content-hash"] =
        fields.as_slice()
    else {
        return None;
    };
    if *m != format!("mode={mode}")
        || *o != format!("owner={owner}")
        || *t != format!("mtime={mtime}")
        || [count, limited]
            .iter()
            .any(|s| s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()))
    {
        return None;
    }
    match (*state, limited.parse::<u64>().ok()?) {
        ("ok", 0) => Some("ok"),
        ("limited", 1..) => Some("limited"),
        _ => None,
    }
}
pub(super) fn verify(args: &[&str]) -> &'static str {
    let [target, prefix, mode, owner, mtime, reuse, base, pid, keep] = args else {
        return "failed";
    };
    let path = |suffix: &str| format!("{prefix}.{suffix}");
    if *reuse != "1" {
        if fs::write(path("verify"), []).is_err()
            || super::tar_source::verify_receipt(target, prefix, mode, owner, mtime, false) != 0
        {
            return "failed";
        }
    }
    let Ok(text) = fs::read_to_string(path("verify")) else {
        return "failed";
    };
    let Some(state) = receipt(&text, mode, owner, mtime) else {
        return "failed";
    };
    if *keep == "0"
        && state == "ok"
        && Path::new(prefix).parent() == Some(Path::new(base))
        && Path::new(prefix)
            .file_name()
            .and_then(|s| s.to_str())
            .and_then(|s| s.strip_prefix(&format!("restore_source_{pid}_")))
            .is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
        && fs::symlink_metadata(path("manifest")).is_ok_and(|m| m.is_file())
        && fs::metadata(path("source")).is_ok_and(|m| m.len() > 0)
        && fs::metadata(path("diff.tsv")).is_ok_and(|m| m.is_file() && m.len() == 0)
    {
        let _ = fs::remove_file(path("manifest"));
    }
    state
}
fn media(s: &str) -> String {
    let mut prev = false;
    s.chars()
        .map(|c| {
            if matches!(c, '\r' | '\t' | '\n') {
                '_'
            } else {
                c
            }
        })
        .filter_map(|c| {
            let space = c.is_ascii_whitespace();
            let skip = space && prev;
            prev = space;
            (!skip).then_some(if space { '_' } else { c })
        })
        .take(500)
        .collect::<String>()
        .replace('=', "％3D")
}
pub(super) fn report(dir: &Path, args: &[&str]) -> String {
    let line=match args{
 ["size",n]=>size(n),
 ["phase",end,stage,start,app,pkg,detail,rc]=>{
 let mut ms=delta(start,end);if ms=="unknown"{ms="0".into()}
 let rc=rc.parse::<i32>().unwrap_or(0).to_string();
 let _=table(dir,"restore_app_phase_timing.tsv","tsMs app package stage elapsedMs rc detail",&[end,app,pkg,stage,&ms,&rc,detail]);
 format!("RESTORE_APP_PHASE_TIMING app={app} package={pkg} stage={stage} elapsedMs={ms} rc={rc} detail={detail}")
 }
 ["apk",pkg,label,bytes,current,backup,action,extract,install,commit,verify,total,reason]=>{
 let [bytes,extract,install,commit,verify,total]=[bytes,extract,install,commit,verify,total].map(|s|number(s).to_string());
 let _=table(dir,"restore_apk_timing.tsv","pkg label apkBytes installedVersion backupVersion apkAction extractMs installSessionMs installCommitMs verifyMs totalMs reason",&[pkg,label,&bytes,current,backup,action,&extract,&install,&commit,&verify,&total,reason]);
 format!("RESTORE_APK_TIMING package={pkg} label={label} apkBytes={bytes} installedVersion={current} backupVersion={backup} apkAction={action} extractMs={extract} installSessionMs={install} installCommitMs={commit} verifyMs={verify} totalMs={total} reason={reason}")
 }
 ["begin",app,pkg,payload,rel,bytes,dest,ext,path]=>format!("RESTORE_STREAM_PERF_BEGIN app={app} package={pkg} payload={payload} rel={rel} bytes={bytes} dest={dest} archiveExt={ext} pathMode={path} trueStream=1 staged=0 scope=download_extract_pipe"),
 ["RESTORE_STREAM_PERF_STAGES",tag,app,pkg,payload,rel,bytes,t0,t1,t2,t3]=>format!("RESTORE_STREAM_PERF_STAGES tag={tag} app={app} package={pkg} payload={payload} rel={rel} bytes={bytes} spawnMs={} firstByteMs=unknown extractMs={} waitMs={} t0={t0} t1={t1} t2={t2} t3={t3}",delta(t0,t1),delta(t1,t2),delta(t2,t3)),
 ["end",end,start,rc,app,pkg,payload,rel,bytes,dest,ext,path]=>{
 let bytes=number(bytes).to_string();let ms=delta(start,end);let avg=rate(&bytes,&ms,"0.00");let path=if path.is_empty(){"original"}else{path};
 let _=table(dir,"restore_stream_perf.tsv","tsMs app package payload rel bytes elapsedMs avgMiBps rc dest archiveExt pathMode trueStream staged scope",&[end,app,pkg,payload,rel,&bytes,&ms,&avg,rc,dest,ext,path,"1","0","download_extract_pipe"]);
 format!("RESTORE_STREAM_PERF_END app={app} package={pkg} payload={payload} rel={rel} bytes={bytes} elapsedMs={ms} avgMiBps={avg} rc={rc} dest={dest} archiveExt={ext} pathMode={path} trueStream=1 staged=0 scope=download_extract_pipe treeFixupSeparate=1")
 }
 ["backup",end,transport,bytes,entry,path,display,actual,stream,start,rc,rel,extra]=>{
 let ms=delta(start,end);let avg=rate(bytes,&ms,"unknown");
 format!("MEDIA_BACKUP_PERF entry={entry} bytes={} elapsedMs={ms} avgMiBps={avg} stream={stream} transport={transport} archiveRel={rel} rc={rc} pathMode={path} displayPath={} actualPath={} {extra}",number(bytes),media(display),media(actual))
 }
 ["restore",end,transport,stream,start,bytes,rc,payload,src,dest,display,actual,path]=>{
 let ms=delta(start,end);let avg=rate(bytes,&ms,"unknown");
 format!("MEDIA_RESTORE_PERF payload={payload} bytes={} elapsedMs={ms} avgMiBps={avg} stream={stream} transport={transport} src={} dest={} rc={rc} pathMode={} displayPath={} actualPath={}",number(bytes),media(src),media(dest),if path.is_empty(){"original"}else{path},media(display),media(actual))
 }
 _=>"INVALID".into()
 };
    clean(&line)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn policy_binding() {
        let line="SBRESULT\t1\trestore-source\tok\t17\t0\t0\tmode=ignore\towner=ignore\tmtime=keep\tscope=archive-members-no-content-hash\n";
        assert_eq!(receipt(line, "ignore", "ignore", "keep"), Some("ok"));
        assert!(receipt(line, "ignore", "ignore", "ignore").is_none());
        assert!(receipt(&line.repeat(2), "ignore", "ignore", "keep").is_none());
        assert!(receipt(
            &line.replace("\tok\t", "\tlimited\t"),
            "ignore",
            "ignore",
            "keep"
        )
        .is_none());
    }
    #[test]
    fn metrics() {
        assert_eq!(size("1023"), "1023 bytes");
        assert_eq!(size("1048575"), "1023.99 KB");
        assert_eq!(rate("1048576", "1000", "-"), "1.00");
        assert_eq!(rate("1", "0", "-"), "-");
    }
}
