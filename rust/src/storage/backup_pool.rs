//! Private local backup worker inputs and ordered, post-drain reduction.
use super::workflow::read_regular;
use speedbackup_native_rs::{O_NOFOLLOW_NATIVE, O_NONBLOCK};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid backup worker evidence")
}
fn optional(path: &Path) -> io::Result<Option<File>> {
    match read_regular(path) {
        Ok(file) => Ok(Some(file)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

fn create(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}
fn copy_private(source: &Path, dest: &Path, required_output: bool) -> io::Result<()> {
    if let Some(mut input) = optional(source)? {
        let size = input.metadata()?.len();
        let mut out = create(dest)?;
        if io::copy(&mut input, &mut out)? != size {
            return Err(invalid());
        }
    } else if required_output {
        create(dest)?;
    }
    Ok(())
}
fn check_pool(run: &Path) -> io::Result<PathBuf> {
    let pool = run.join("local-backup");
    if !run.is_absolute()
        || !fs::symlink_metadata(run)?.is_dir()
        || !fs::symlink_metadata(&pool)?.is_dir()
    {
        return Err(invalid());
    }
    Ok(pool)
}
pub(super) fn prepare(run: &Path, job: &Path, parts: &str, pkg: &str) -> io::Result<()> {
    let pool = check_pool(run)?;
    let index = job
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(invalid)?;
    if job.parent() != Some(&pool)
        || !index.bytes().all(|b| b.is_ascii_digit())
        || !fs::symlink_metadata(job)?.is_dir()
    {
        return Err(invalid());
    }
    if !parts.is_empty()
        && (pkg.is_empty()
            || pkg.starts_with('.')
            || !pkg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._".contains(&b)))
    {
        return Err(invalid());
    }
    // Copy mutable snapshots on one lane, prepare immutable links on the other.
    let snapshots = || -> io::Result<()> {
        for name in [".dir_sizes", ".pkg_apk_paths"] {
            copy_private(&run.join(name), &job.join(name), false)?;
        }
        Ok(())
    };
    let initialize = || -> io::Result<()> {
        for name in [
            ".pkg_appstate",
            ".pkg_uid",
            ".pkg_ver",
            ".dir_fingerprints",
            ".local_dirsize_presize_manifest.tsv",
            ".local_dir_exists.tsv",
            ".dir_size_tar_input_map.tsv",
        ] {
            let src = run.join(name);
            if let Some(mut f) = optional(&src)? {
                let dst = job.join(name);
                let a = f.metadata()?;
                if let Err(e) = fs::hard_link(&src, &dst) {
                    // Android shell and some storage providers deny link(2)
                    // even for files owned by the current worker. Copy from
                    // the pinned read-only descriptor, never overwrite a path.
                    if !matches!(e.raw_os_error(), Some(1 | 13 | 18 | 31 | 95)) {
                        return Err(e);
                    }
                    if io::copy(&mut f, &mut create(&dst)?)? != a.len() {
                        return Err(invalid());
                    }
                    continue;
                }
                let b = fs::symlink_metadata(&dst)?;
                if !b.is_file() || (a.dev(), a.ino()) != (b.dev(), b.ino()) {
                    return Err(invalid());
                }
            }
        }
        if !parts.is_empty() {
            copy_private(
                &Path::new(parts).join(pkg),
                &job.join(".backup_run.plan"),
                true,
            )?;
        }
        for name in [".backup_done", ".backup_run.events", ".changed_apps"] {
            create(&job.join(name))?;
        }
        Ok(())
    };
    std::thread::scope(|scope| {
        let Ok(worker) = std::thread::Builder::new().spawn_scoped(scope, snapshots) else {
            snapshots()?;
            return initialize();
        };
        let setup = initialize();
        worker.join().map_err(|_| invalid())??;
        setup
    })
}

const LOGS: [&str; 6] = [
    ".backup_manifest",
    ".backup_run.events",
    ".backup_done",
    ".update_apks",
    ".add_apks",
    ".changed_apps",
];
fn append(run: &Path, job: &Path, name: &str, out: &mut Option<(File, u64)>) -> io::Result<()> {
    let Some(mut input) = optional(&job.join(name))? else {
        return Ok(());
    };
    let meta = input.metadata()?;
    if meta.len() == 0 {
        return Ok(());
    }
    if out.is_none() {
        let f = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .custom_flags(O_NOFOLLOW_NATIVE | O_NONBLOCK)
            .open(run.join(name))?;
        if !f.metadata()?.is_file() {
            return Err(invalid());
        }
        let length = f.metadata()?.len();
        *out = Some((f, length));
    }
    let (sink, _) = out.as_mut().ok_or_else(invalid)?;
    let m = sink.metadata()?;
    if (m.dev(), m.ino()) == (meta.dev(), meta.ino())
        || io::copy(&mut input, &mut *sink)? != meta.len()
    {
        return Err(invalid());
    }
    Ok(())
}
// Optional diagnostic tail on the existing worker receipt. Legacy six-field
// receipts remain valid. Diagnostics never determine a backup's exit status.
#[derive(Default, Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct FingerprintStats {
    pub before: u64,
    pub after: u64,
    pub checked: u64,
    pub frozen: u64,
    pub changed: u64,
    pub failed: u64,
    pub retries: u64,
    pub before_ns: u64,
    pub after_ns: u64,
}
impl FingerprintStats {
    fn fields(self) -> [u64; 9] {
        [
            self.before,
            self.after,
            self.checked,
            self.frozen,
            self.changed,
            self.failed,
            self.retries,
            self.before_ns,
            self.after_ns,
        ]
    }
    fn from_fields(
        [before, after, checked, frozen, changed, failed, retries, before_ns, after_ns]: [u64; 9],
    ) -> Self {
        Self {
            before,
            after,
            checked,
            frozen,
            changed,
            failed,
            retries,
            before_ns,
            after_ns,
        }
    }
    pub(crate) fn merge(&mut self, other: Self) {
        let mut fields = self.fields();
        for (a, b) in fields.iter_mut().zip(other.fields()) {
            *a = a.saturating_add(b);
        }
        *self = Self::from_fields(fields);
    }
    pub(crate) fn encode(self) -> String {
        format!("\tfp1\t{}", self.fields().map(|n| n.to_string()).join("\t"))
    }
    fn parse(mut fields: std::str::Split<'_, char>) -> Option<Self> {
        let mut values = [0; 9];
        for value in &mut values {
            *value = fields.next()?.parse().ok()?;
        }
        fields.next().is_none().then(|| Self::from_fields(values))
    }
}
fn counts(job: &Path) -> io::Result<([u64; 6], Option<FingerprintStats>)> {
    let mut data = String::new();
    read_regular(&job.join("backup-counts"))?
        .take(512)
        .read_to_string(&mut data)?;
    if data.len() >= 512 {
        return Err(invalid());
    }
    let mut fields = data.strip_suffix('\n').ok_or_else(invalid)?.split('\t');
    let mut values = [0; 6];
    for value in &mut values {
        let text = fields.next().ok_or_else(invalid)?;
        if !text.bytes().all(|b| b.is_ascii_digit()) {
            return Err(invalid());
        }
        *value = text.parse().map_err(|_| invalid())?;
    }
    let stats = match fields.next() {
        None => None,
        Some("fp1") => FingerprintStats::parse(fields),
        Some(_) => return Err(invalid()),
    };
    Ok((values, stats))
}
#[derive(Default)]
pub(super) struct Summary {
    pub(super) fingerprints: FingerprintStats,
    pub(super) measured: usize,
    pub(super) totals: [u64; 6],
    pub(super) incomplete: bool,
    pub(super) partial: bool,
    pub(super) audio: String,
}
pub(super) fn worker_partial(job: &Path) -> bool {
    let marker = job.join("backup-partial");
    match optional(&marker) {
        Ok(file) => file.is_some(),
        Err(e) => {
            eprintln!(
                "BACKUP_PARTIAL_UNREADABLE path={} error={e}",
                marker.display()
            );
            true
        }
    }
}
pub(super) fn collect(run: &Path, first: usize, last: usize) -> io::Result<Summary> {
    let pool = check_pool(run)?;
    if first == 0 {
        return Err(invalid());
    }
    let mut outputs: [Option<(File, u64)>; 6] = Default::default();
    let result = (|| -> io::Result<Summary> {
        let mut summary = Summary::default();
        for index in first..=last {
            let job = pool.join(index.to_string());
            if !fs::symlink_metadata(&job)?.is_dir() {
                return Err(invalid());
            }
            // Preserve evidence of failed attempts but never count them as committed.
            for i in 0..2 {
                append(run, &job, LOGS[i], &mut outputs[i])?;
            }
            if optional(&job.join("backup-reaped"))?.is_none() {
                summary.incomplete = true;
                continue;
            }
            summary.partial |= worker_partial(&job);
            let (row, stats) = match counts(&job) {
                Ok(row) => row,
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::InvalidData | io::ErrorKind::NotFound
                    ) =>
                {
                    summary.incomplete = true;
                    continue;
                }
                Err(e) => return Err(e),
            };
            if let Some(stats) = stats {
                summary.fingerprints.merge(stats);
                summary.measured += 1;
            }
            if let Some(f) = optional(&job.join("audio-skips"))? {
                let label = io::read_to_string(f)?;
                if !label.is_empty() {
                    summary.audio.push_str(label.trim_end_matches('\n'));
                    summary.audio.push('\n');
                }
            }
            for i in 2..LOGS.len() {
                append(run, &job, LOGS[i], &mut outputs[i])?;
            }
            for (sum, n) in summary.totals[..3].iter_mut().zip(&row[..3]) {
                *sum = sum
                    .checked_add(*n)
                    .filter(|v| *v <= i64::MAX as u64)
                    .ok_or_else(invalid)?;
            }
            for (sum, n) in summary.totals[3..].iter_mut().zip(&row[3..]) {
                if *n != 0 {
                    *sum = *n;
                }
            }
        }
        Ok(summary)
    })();
    if result.is_err() {
        for (file, length) in outputs.into_iter().flatten() {
            if let Err(e) = file.set_len(length).and_then(|_| file.sync_data()) {
                eprintln!("BACKUP_POOL_ROLLBACK_FAILED error={e}");
            }
        }
    }
    result
}
fn snapshot(run: &Path, name: &str) -> io::Result<Option<String>> {
    optional(&run.join(name))?
        .map(io::read_to_string)
        .transpose()
}

// No worker may observe an error halfway through plan creation. This directory
// is private to this invocation and the caller reads jobs only on success.
fn partition(run: &Path, dir: &Path) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    if let Some(text) = snapshot(run, ".backup_run.plan")? {
        let rows = super::backup_run::package_rows(&text)?;
        fs::DirBuilder::new().mode(0o700).create(dir)?;
        for (pkg, body) in rows {
            create(&dir.join(pkg))?.write_all(body.as_bytes())?;
        }
    }
    Ok(())
}

pub(super) struct Settings<'a> {
    pub(super) backup: &'a str,
    pub(super) ce: &'a str,
    pub(super) de: &'a str,
    pub(super) external: &'a str,
    pub(super) home: &'a str,
    pub(super) ime: &'a str,
    pub(super) mode: bool,
    pub(super) first: usize,
    pub(super) last: usize,
}

pub(super) struct Job {
    pub(super) index: usize,
    pub(super) uid: u32,
    pub(super) row: String,
    pub(super) label: String,
    pub(super) pkg: String,
    pub(super) dest: String,
    pub(super) extras: Vec<String>,
    pub(super) apks: String,
}

pub(super) fn jobs(
    run: &Path,
    parts: &Path,
    settings: &Settings<'_>,
    selection: &str,
) -> io::Result<Vec<Job>> {
    std::thread::scope(|scope| {
        let split = || partition(run, parts);
        let worker = std::thread::Builder::new().spawn_scoped(scope, split);
        let dispatch = (|| {
            let uids = snapshot(run, ".pkg_uid")?.unwrap_or_default();
            let paths = snapshot(run, ".pkg_apk_paths")?.unwrap_or_default();
            build_jobs(settings, selection, &uids, &paths)
        })();
        match worker {
            Ok(handle) => handle.join().map_err(|_| invalid())??,
            Err(_) => split()?,
        }
        dispatch
    })
}

fn render_jobs(
    settings: &Settings<'_>,
    selection: &str,
    uid_map: &str,
    apk_map: &str,
    mut out: impl Write,
) -> io::Result<()> {
    for job in build_jobs(settings, selection, uid_map, apk_map)? {
        writeln!(
            out,
            "{} {} {} {} {}",
            job.index,
            job.uid,
            job.extras.len(),
            job.apks.lines().count(),
            job.pkg
        )?;
        writeln!(out, "{}\n{}\n{}", job.row, job.label, job.dest)?;
        for path in job.extras {
            writeln!(out, "{path}")?;
        }
        out.write_all(job.apks.as_bytes())?;
    }
    out.flush()
}

fn build_jobs(
    settings: &Settings<'_>,
    selection: &str,
    uid_map: &str,
    apk_map: &str,
) -> io::Result<Vec<Job>> {
    let mut jobs = Vec::new();
    if [
        selection,
        apk_map,
        settings.backup,
        settings.ce,
        settings.de,
        settings.external,
    ]
    .iter()
    .any(|v| v.contains(['\x1c', '\x1d', '\x1e', '\0']))
    {
        return Err(invalid());
    }
    use std::collections::HashMap;
    let s = settings;
    if s.first == 0
        || s.first > s.last
        || selection.contains(['\r', '\0', '\t'])
        || [s.backup, s.ce, s.de, s.external]
            .iter()
            .any(|v| !v.starts_with('/') || v.contains(['\t', '\n', '\r']))
    {
        return Err(invalid());
    }
    let apks = super::backup_run::apk_rows(apk_map)?;
    let mut uids = HashMap::new();
    for row in uid_map.lines() {
        let Some((pkg, raw)) = row.split_once('\t') else {
            continue;
        };
        let uid = raw.parse::<u32>().unwrap_or(0);
        // Conflicting inventory rows cannot authorize overlapping work.
        let previous = uids.entry(pkg).or_insert(uid);
        if *previous != uid {
            *previous = 0;
        }
    }
    let mut total = 0;
    for (offset, row) in selection.lines().enumerate() {
        total = offset + 1;
        if total < s.first {
            continue;
        }
        let (raw, rest) = row.split_once(' ').ok_or_else(invalid)?;
        let pkg = rest.split(' ').next().ok_or_else(invalid)?;
        if raw.is_empty() || !super::backup_run::safe_package(pkg) {
            return Err(invalid());
        }
        let label = if s.mode && raw.starts_with(['!', '！']) {
            raw.replace(['!', '！'], "")
        } else {
            raw.to_owned()
        };
        let name = super::restore_catalog::safe_name(&label, pkg);
        let paths = apks.get(pkg).map(String::as_str).unwrap_or("");
        if paths.contains('\r') {
            return Err(invalid());
        }
        let parent = paths
            .lines()
            .next()
            .filter(|p| p.starts_with('/') && p.ends_with(".apk"))
            .and_then(|p| p.rsplit_once('/'))
            .map(|(p, _)| p)
            .filter(|p| !p.is_empty());
        let mut uid = uids.get(pkg).copied().unwrap_or(0);
        if parent.is_none()
            || pkg == s.home
            || pkg == s.ime
            || matches!(
                pkg,
                "com.google.android.apps.maps"
                    | "github.tornaco.android.thanos"
                    | "org.frknkrc44.hma_oss"
            )
        {
            uid = 0;
        }
        // A zero UID requests an exclusive slot. There is no need to resolve
        // directory aliases when no other worker can run beside this row.
        let mut extras = Vec::new();
        if uid != 0 {
            extras.push(format!("{}/{pkg}", s.ce));
            extras.push(format!("{}/{pkg}", s.de));
            for branch in ["data", "obb", "media"] {
                extras.push(format!("{}/{branch}/{pkg}", s.external));
            }
            extras.push(format!("apk-parent\t{}", parent.ok_or_else(invalid)?));
        }
        jobs.push(Job {
            index: total,
            uid,
            row: row.into(),
            label,
            pkg: pkg.into(),
            dest: format!("{}/{name}", s.backup),
            extras,
            apks: paths.into(),
        });
    }
    if total != s.last {
        return Err(invalid());
    }
    Ok(jobs)
}

#[test]
fn native_dispatch_validates_the_whole_selection() -> io::Result<()> {
    let cfg = Settings {
        backup: "/backup",
        ce: "/ce",
        de: "/de",
        external: "/sd",
        home: "org.home",
        ime: "",
        mode: true,
        first: 1,
        last: 2,
    };
    let rows = "!App org.app\nHome org.home";
    let ids = "org.app\t10200\norg.home\t10201";
    let paths = "org.app\t/app dir/base.apk\norg.home\t/home/base.apk\n";
    let jobs = build_jobs(&cfg, rows, ids, paths)?;
    assert_eq!(jobs[0].label, "App");
    assert_eq!(
        jobs[0].extras.last().map(String::as_str),
        Some("apk-parent\t/app dir")
    );
    assert_eq!(jobs[1].uid, 0);
    assert!(build_jobs(&cfg, "A org.app\nB\x1d org.home", ids, paths).is_err());
    Ok(())
}

fn plan(args: &[String], input: &str) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    let [run, dir, backup, ce, de, external, home, ime, mode, first, last] = args else {
        return Err(invalid());
    };
    let run = Path::new(run);
    let dir = Path::new(dir);
    if !run.is_absolute() || !fs::symlink_metadata(run)?.is_dir() || dir.parent() != Some(run) {
        return Err(invalid());
    }
    let settings = Settings {
        backup,
        ce,
        de,
        external,
        home,
        ime,
        mode: mode == "true",
        first: first.parse().map_err(|_| invalid())?,
        last: last.parse().map_err(|_| invalid())?,
    };
    fs::DirBuilder::new().mode(0o700).create(dir)?;
    let parts = dir.join("parts");
    std::thread::scope(|scope| {
        let split = || partition(run, &parts);
        let worker = std::thread::Builder::new().spawn_scoped(scope, split);
        let dispatch = (|| {
            let uids = snapshot(run, ".pkg_uid")?.unwrap_or_default();
            let paths = snapshot(run, ".pkg_apk_paths")?.unwrap_or_default();
            let output = io::BufWriter::new(create(&dir.join("jobs"))?);
            render_jobs(&settings, input, &uids, &paths, output)
        })();
        match worker {
            Ok(handle) => handle.join().map_err(|_| invalid())??,
            Err(_) => split()?,
        }
        dispatch
    })
}

pub fn run(args: &[String]) -> i32 {
    let result = (|| -> io::Result<()> {
        match args {
            [op, rest @ ..] if op == "backup-worker-plan" => {
                plan(rest, &io::read_to_string(io::stdin().lock())?)
            }
            [op, root, job, parts, pkg] if op == "backup-worker-prepare" => {
                prepare(Path::new(root), Path::new(job), parts, pkg)
            }
            [op, root, first, last] if op == "backup-worker-collect" => {
                let summary = collect(
                    Path::new(root),
                    first.parse().map_err(|_| invalid())?,
                    last.parse().map_err(|_| invalid())?,
                )?;
                let [a, b, c, d, e, f] = summary.totals;
                write!(
                    io::stdout().lock(),
                    "{a} {b} {c} {d} {e} {f} {}\n{}",
                    u8::from(summary.incomplete),
                    summary.audio
                )
            }
            _ => Err(invalid()),
        }
    })();
    match result {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("backup worker: {e}");
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn plan_publishes_matching_jobs_and_partition() {
        let root = std::env::temp_dir().join(format!(
            "sb-backup-plan-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&root).unwrap();
        fs::write(root.join(".pkg_uid"), "org.example\t20001\n").unwrap();
        fs::write(
            root.join(".pkg_apk_paths"),
            "org.example\t/data/app/org.example/base.apk\n",
        )
        .unwrap();
        fs::write(
            root.join(".backup_run.plan"),
            "source\tuser\torg.example\nsource\tuser_de\torg.example\n",
        )
        .unwrap();
        let dir = root.join("dispatch");
        let args = [
            root.display().to_string(),
            dir.display().to_string(),
            "/save".into(),
            "/data/user/0".into(),
            "/data/user_de/0".into(),
            "/sdcard/Android".into(),
            "home.pkg".into(),
            "ime.pkg".into(),
            "true".into(),
            "1".into(),
            "1".into(),
        ];
        plan(&args, "Example org.example\n").unwrap();
        let jobs = fs::read_to_string(dir.join("jobs")).unwrap();
        assert!(jobs
            .starts_with("1 20001 6 1 org.example\nExample org.example\nExample\n/save/Example\n"));
        assert!(jobs.contains("/data/user/0/org.example\n/data/user_de/0/org.example\n"));
        assert!(jobs.ends_with("/data/app/org.example/base.apk\n"));
        assert_eq!(
            fs::read_to_string(dir.join("parts/org.example")).unwrap(),
            fs::read_to_string(root.join(".backup_run.plan")).unwrap()
        );
        let invalid = root.join("invalid");
        let mut invalid_args = args;
        invalid_args[1] = invalid.display().to_string();
        assert!(plan(&invalid_args, "Wrong org.example\nExtra org.example\n").is_err());
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn selection_reserves_only_independent_rows() {
        let cfg = Settings {
            backup: "/save",
            ce: "/ce",
            de: "/de",
            external: "/external",
            home: "a.home",
            ime: "a.ime",
            mode: true,
            first: 1,
            last: 7,
        };
        let selection="!Media a.one\nLauncher a.home\n鍵盤 a.ime\nMaps com.google.android.apps.maps\nMissing a.missing\nOther a.conflict\n！A/B a.two extra\n";
        let mut uids = String::new();
        let mut apks = String::new();
        for pkg in [
            "a.one",
            "a.home",
            "a.ime",
            "com.google.android.apps.maps",
            "a.conflict",
            "a.two",
        ] {
            uids.push_str(&format!("{pkg}\t1234\n"));
            apks.push_str(&format!("{pkg}\t/app dir/{pkg}/base.apk\n"));
        }
        uids.push_str("a.conflict\t9999\n");
        apks.push_str("a.one\t/app dir/a.one/split.apk\n");
        let mut jobs = Vec::new();
        render_jobs(&cfg, selection, &uids, &apks, &mut jobs).unwrap();
        let data = String::from_utf8(jobs).unwrap();
        assert!(data.starts_with("1 1234 6 2 a.one\n!Media a.one\nMedia\n/save/app_Media\n/ce/a.one\n/de/a.one\n/external/data/a.one\n/external/obb/a.one\n/external/media/a.one\napk-parent\t/app dir/a.one\n/app dir/a.one/base.apk\n/app dir/a.one/split.apk\n"));
        for i in 2..=6 {
            assert!(data.contains(&format!("\n{i} 0 0 ")));
        }
        assert!(data.contains("7 1234 6 1 a.two\n！A/B a.two extra\nA/B\n/save/A_B\n"));
        for invalid in ["A ../bad\n", "A a.b\n", "A\tB a.b\n"] {
            assert!(render_jobs(&cfg, invalid, &uids, &apks, io::sink()).is_err());
        }
    }
    #[test]
    fn worker_inputs_and_ordered_reduction() {
        let root = std::env::temp_dir().join(format!("sb-backup-pool-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let pool = root.join("local-backup");
        fs::create_dir(&pool).unwrap();
        fs::write(root.join(".dir_sizes"), "123").unwrap();
        fs::write(root.join(".pkg_uid"), "444").unwrap();
        fs::write(root.join(".backup_done"), "prior\n").unwrap();
        let parts = root.join("parts");
        fs::create_dir(&parts).unwrap();
        fs::write(parts.join("org.test"), "plan\n").unwrap();
        for n in [4, 3, 2, 1] {
            let job = pool.join(n.to_string());
            fs::create_dir(&job).unwrap();
            prepare(&root, &job, parts.to_str().unwrap(), "org.test").unwrap();
            assert_eq!(fs::read(job.join(".backup_run.plan")).unwrap(), b"plan\n");
            assert_eq!(fs::read(job.join(".pkg_uid")).unwrap(), b"444");
            assert!(!fs::symlink_metadata(job.join(".pkg_uid"))
                .unwrap()
                .is_symlink());
            assert!(prepare(&root, &job, parts.to_str().unwrap(), "org.test").is_err());
            fs::write(job.join(".dir_sizes"), "changed").unwrap();
            assert_eq!(fs::read(root.join(".dir_sizes")).unwrap(), b"123");
            for f in [".backup_done", ".backup_run.events", "audio-skips"] {
                fs::write(job.join(f), format!("{n}\n")).unwrap();
            }
            if n == 1 {
                create(&job.join("backup-partial")).unwrap();
            }
            if n == 3 {
                fs::create_dir(job.join("backup-partial")).unwrap();
                assert!(worker_partial(&job));
            }
            if n != 2 {
                create(&job.join("backup-reaped")).unwrap();
            }
            fs::write(
                job.join("backup-counts"),
                match n {
                    1 => "1\t0\t0\t1\t0\t2\tfp1\t2\t2\t2\t1\t1\t0\t1\t1200\t800\n",
                    3 => "1\t\t1\t0\t0\t0\n",
                    _ => "0\t1\t1\t0\t1\t0\n",
                },
            )
            .unwrap();
        }
        let summary = collect(&root, 1, 4).unwrap();
        assert!(summary.incomplete && summary.partial);
        assert_eq!(summary.measured, 1);
        assert_eq!(
            summary.fingerprints.fields(),
            [2, 2, 2, 1, 1, 0, 1, 1200, 800]
        );
        assert_eq!(summary.totals, [1, 1, 1, 1, 1, 2]);
        assert_eq!(summary.audio, "1\n4\n");
        assert_eq!(
            fs::read(root.join(".backup_done")).unwrap(),
            b"prior\n1\n4\n"
        );
        assert_eq!(
            fs::read(root.join(".backup_run.events")).unwrap(),
            b"1\n2\n3\n4\n"
        );
        fs::remove_dir_all(root).unwrap();
    }
}
