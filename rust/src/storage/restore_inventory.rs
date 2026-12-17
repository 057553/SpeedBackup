//! Restore inventory, visibility receipts and UID map ownership.
use super::super::{restore_facts_ops as facts, shell_helpers};
use crate::unixsock::root_daemon_client::Client;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
    time::Duration,
};
type Result<T> = std::result::Result<T, i32>;
const SEP: char = '\x1f';
fn row(values: &[&str]) -> String {
    values
        .iter()
        .map(|s| s.replace(['\n', '\r', SEP, '\0'], " "))
        .collect::<Vec<_>>()
        .join("\x1f")
}
fn numeric(s: &str) -> bool {
    super::digits(s.as_bytes())
}
struct State<'a> {
    user: &'a str,
    root: &'a Path,
    debug: &'a Path,
    client: Client<'a>,
}
#[derive(Debug, Default)]
struct Package<'a> {
    installed: &'a str,
    uid: &'a str,
    version: &'a str,
    data: &'a str,
    de: &'a str,
    reason: &'a str,
}
impl<'a> Package<'a> {
    fn parse(text: &'a str, pkg: &str) -> Option<Self> {
        text.lines().find_map(|line| {
            let c: Vec<_> = line.split('\t').collect();
            if c.get(1) != Some(&pkg)
                || c.len() < 5
                || !matches!(c[2], "true" | "false" | "1" | "0")
            {
                return None;
            }
            Some(Self {
                installed: c[2],
                uid: c[3],
                version: c[4],
                data: c.get(18).copied().unwrap_or(""),
                de: c.get(19).copied().unwrap_or(""),
                reason: c.get(20).copied().unwrap_or(""),
            })
        })
    }
    fn visible(text: &'a str, pkg: &str, user: &str) -> Option<Self> {
        if !text
            .lines()
            .any(|l| l == "#schema\tspeedbackup.pm_visible_after_install.v1")
        {
            return None;
        }
        let c: Vec<_> = text
            .lines()
            .find(|s| s.starts_with("OK\t"))?
            .split('\t')
            .collect();
        if c.len() != 11
            || c[1] != pkg
            || c[2] != user
            || c[3] != "true"
            || c[4] != "true"
            || !numeric(c[5])
        {
            return None;
        }
        Some(Self {
            installed: c[4],
            uid: c[5],
            version: c[7],
            data: c[8],
            de: c[9],
            reason: c[10],
        })
    }
    fn facts(&self) -> PackageFacts {
        PackageFacts {
            installed: self.present(),
            uid: self.uid.to_owned(),
            version: self.version.to_owned(),
            report: row(&[
                self.installed,
                self.uid,
                self.version,
                self.data,
                self.de,
                self.reason,
            ]),
        }
    }
    fn present(&self) -> bool {
        matches!(self.installed, "true" | "1")
    }
}
impl State<'_> {
    fn report(&self, name: &str, body: &str, append: bool) {
        if self.debug.is_absolute() && self.debug.is_dir() {
            use std::os::unix::fs::OpenOptionsExt;
            if let Ok(mut f) = OpenOptions::new()
                .write(true)
                .create(true)
                .append(append)
                .truncate(!append)
                .custom_flags(speedbackup_native_rs::O_NOFOLLOW_NATIVE)
                .open(self.debug.join(name))
            {
                let _ = f.write_all(body.as_bytes());
            }
        }
    }
    fn query(&self, cmd: &str, args: &[&str]) -> Result<String> {
        let mut params = vec![self.user.to_owned()];
        params.extend(args.iter().map(|s| s.to_string()));
        let r = self.client.args("hiddenapi", cmd, &params).map_err(|_| 1)?;
        if r.code != 0 {
            return Err(1);
        }
        String::from_utf8(r.body).map_err(|_| 1)
    }
    fn update(&self, pkg: &str, status: &Package) -> io::Result<()> {
        if status.present() {
            if super::apply(self.root, pkg, status.uid, status.version)
                .map_err(|_| io::ErrorKind::InvalidData)?
                .contains(&super::State::Error)
            {
                return Err(io::Error::other("package maps"));
            }
        } else {
            for file in [".installed_pkgs", ".pkg_uid", ".pkg_ver"] {
                let p = self.root.join(file);
                if !p.try_exists()? {
                    continue;
                }
                let raw = fs::read_to_string(&p)?;
                let mut body = String::new();
                for line in raw.lines().filter(|s| s.split('\t').next() != Some(pkg)) {
                    body.push_str(line);
                    body.push('\n');
                }
                if raw != body {
                    facts::atomic_write(&p, &body)?;
                }
            }
        }
        Ok(())
    }
    fn accept(&self, pkg: &str, status: Package, after: bool) -> Result<PackageFacts> {
        if after && (!status.present() || !numeric(status.uid)) {
            return Err(1);
        }
        self.update(pkg, &status)
            .map_err(|_| if after { 125 } else { 1 })?;
        Ok(status.facts())
    }
    fn live(&self, pkg: &str, after: bool) -> Result<PackageFacts> {
        let text = self.query("appInventoryPackageStatus", &[pkg, "fields", "refresh"])?;
        let lines: Vec<_> = text.lines().collect();
        let ["SPEEDBACKUP_PACKAGE_STATUS_V1", installed, uid, version, data, de, _, reason, json, ..] =
            lines.as_slice()
        else {
            return Err(1);
        };
        if !matches!(*installed, "true" | "false" | "1" | "0") {
            return Err(1);
        }
        self.report("package_status.ndjson", &format!("{json}\n"), true);
        self.accept(
            pkg,
            Package {
                installed,
                uid,
                version,
                data,
                de,
                reason,
            },
            after,
        )
    }
    fn before(&self, pkg: &str) -> Result<PackageFacts> {
        if let Ok(raw) = fs::read_to_string(self.root.join(".restore_package_facts.tsv")) {
            if let Some(state) = Package::parse(&raw, pkg) {
                return self.accept(pkg, state, false);
            }
        }
        self.live(pkg, false)
    }
    fn after(&self, pkg: &str, tries: &str, delay: &str) -> Result<PackageFacts> {
        let params = [
            self.user.to_owned(),
            pkg.to_owned(),
            "refresh".into(),
            self.root.display().to_string(),
        ];
        // A lost reply may mean that the daemon is still rewriting maps. Never retry it.
        let r = self
            .client
            .args("hiddenapi", "restorePackageVisible", &params)
            .map_err(|_| 125)?;
        match r.code {
            0 | 3 => {
                if let Some(state) =
                    Package::visible(&String::from_utf8_lossy(&r.body), pkg, self.user)
                {
                    if r.code == 3 {
                        return self.accept(pkg, state, true);
                    }
                    return Ok(state.facts());
                }
            }
            1 => {}
            _ => return Err(125),
        }
        let sleep = delay
            .parse::<f64>()
            .ok()
            .and_then(|v| Duration::try_from_secs_f64(v).ok())
            .unwrap_or(Duration::from_millis(120));
        for i in 0..tries.parse::<u32>().unwrap_or(5) {
            if i != 0 {
                std::thread::sleep(sleep)
            }
            if let Ok(data) = self.query("appInventoryPostInstallFactsBatch", &[pkg, "refresh"]) {
                self.report("post_install_facts_batch.tsv", &data, true);
                if data
                    .lines()
                    .next()
                    .is_some_and(|s| s == "#schema\tspeedbackup.pm_facts.v1")
                    && data
                        .lines()
                        .any(|s| s.starts_with(&format!("OK\t{pkg}\ttrue\t")))
                {
                    if let Some(state) =
                        Package::parse(&data, pkg).filter(|s| s.present() && numeric(s.uid))
                    {
                        return self.accept(pkg, state, true);
                    }
                }
            }
            match self.live(pkg, true) {
                Err(1) => continue,
                result => return result,
            }
        }
        Err(1)
    }
    fn framework(&self, target: &str, active: &str) -> Result<[String; 6]> {
        let raw = self.query("restoreFrameworkFacts", &[target])?;
        let parts = sections(&raw)?;
        let mut result = [""; 6];
        let mut found = false;
        for (name, lines) in parts {
            if !lines.contains(&format!("#schema\tspeedbackup.{name}.v1").as_str()) {
                continue;
            }
            found = true;
            self.report(
                &format!("{name}.tsv"),
                &format!("{}\n", lines.join("\n")),
                false,
            );
            if name != "home_ime_launcher_facts" || active != self.user {
                continue;
            }
            for line in lines {
                let c: Vec<_> = line.split('\t').collect();
                if let ["OK", key, pkg, label, "true", _, _, source, "OK"] = c.as_slice() {
                    if !pkg.contains('.')
                        || pkg.starts_with("com.android.internal.app")
                        || !pkg
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
                    {
                        continue;
                    }
                    let at = match *key {
                        "defaultHome" => 0,
                        "defaultIme" => 3,
                        _ => continue,
                    };
                    result[at] = pkg;
                    result[at + 1] = if label.is_empty() { pkg } else { label };
                    result[at + 2] = source;
                }
            }
        }
        if !found {
            return Err(1);
        }
        Ok(result.map(str::to_owned))
    }
    fn summary(&self, stage: &str) -> Result<PathBuf> {
        let path = self.root.join(".restore_appdetails_summary.tsv");
        let ctx = self.root.join(".restore_appdetails_summary.context");
        if !Path::new(stage).is_dir() {
            return Err(1);
        }
        if path.is_file()
            && fs::read_to_string(&ctx).is_ok_and(|s| s.trim_end_matches('\n') == stage)
        {
            return Ok(path);
        }
        let _ = fs::remove_file(&ctx);
        super::super::build_appdetails_summary(Path::new(stage), &path).map_err(|_| 1)?;
        facts::atomic_write(&ctx, &format!("{stage}\n")).map_err(|_| 1)?;
        Ok(path)
    }
    fn batch(&self, src: &str) -> Result<()> {
        let path = |name: &str| self.root.join(name);
        let cache = path(".restore_package_facts.tsv");
        let plan = path(".restore_package_compare_map.tsv");
        for p in [&cache, &plan] {
            if p.try_exists().map_err(|_| 1)? {
                fs::remove_file(p).map_err(|_| 1)?;
            }
        }
        let summary = self.summary(&path(".restore_stage").display().to_string());
        let raw = src;
        let mut packages: BTreeSet<_> = raw
            .lines()
            .filter_map(shell_helpers::extract_restore_pkg_from_line)
            .map(str::to_owned)
            .collect();
        if packages.is_empty() {
            let details = fs::read_to_string(summary.as_ref().map_err(|_| 1)?).map_err(|_| 1)?;
            packages.extend(
                details
                    .lines()
                    .filter_map(|l| l.split('\t').nth(1))
                    .filter(|p| !p.is_empty())
                    .map(str::to_owned),
            );
            self.report(
                "package_facts_prefetch_pkgs_stage.tsv",
                &packages
                    .iter()
                    .map(|p| format!("{p}\n"))
                    .collect::<String>(),
                false,
            );
        }
        if packages.is_empty() || packages.iter().any(|p| !super::safe_package(p.as_bytes())) {
            return Err(1);
        }
        let mut args: Vec<_> = packages.iter().map(String::as_str).collect();
        args.push("refresh");
        let data = self
            .query("preRestorePackageStateBatch", &args)
            .and_then(|s| schema(s, "pre_restore_package_state"))
            .or_else(|_| {
                self.query("appInventoryPackageFactsBatch", &args)
                    .and_then(|s| schema(s, "pm_facts"))
            })?;
        facts::atomic_write(&cache, &data).map_err(|_| 1)?;
        self.report("package_facts_map.tsv", &data, false);
        shell_helpers::restore_facts_build_maps(
            &cache,
            &path(".installed_pkgs"),
            &path(".pkg_uid"),
            &path(".pkg_ver"),
        )
        .map_err(|_| 1)?;
        if let Ok(details) = summary {
            let report = path(".restore_package_compare_summary.txt");
            let remote = path(".restore_package_compare_remote.tsv");
            let optional = |p: PathBuf| if p.is_file() { p } else { PathBuf::from("-") };
            let paths = [
                cache,
                details,
                optional(path(".remote_files")),
                if self.debug.is_absolute() {
                    optional(self.debug.join("remote_webdav_propfind_raw.log"))
                } else {
                    PathBuf::from("-")
                },
                plan.clone(),
                report.clone(),
                remote.clone(),
            ];
            if facts::cmd_package_compare(&paths.map(|p| p.display().to_string())) == 0 {
                for (file, name) in [
                    (&plan, "restore_package_compare_map.tsv"),
                    (&report, "restore_package_compare_summary.txt"),
                    (&remote, "restore_package_compare_remote_map.tsv"),
                ] {
                    if let Ok(text) = fs::read_to_string(file) {
                        self.report(name, &text, false);
                    }
                }
            } else {
                let _ = fs::remove_file(&plan);
            }
            let _ = fs::remove_file(remote);
        }
        Ok(())
    }
}
fn schema(text: String, name: &str) -> Result<String> {
    if text
        .lines()
        .next()
        .is_some_and(|s| s == format!("#schema\tspeedbackup.{name}.v1"))
    {
        Ok(text)
    } else {
        Err(1)
    }
}
fn sections(raw: &str) -> Result<BTreeMap<&str, Vec<&str>>> {
    let mut lines = raw.lines();
    if lines.next() != Some("#schema\tspeedbackup.restore_framework_facts.v1") {
        return Err(1);
    }
    let mut parts = BTreeMap::new();
    let mut current = None;
    for line in lines {
        if let Some(name) = line.strip_prefix("#section\t") {
            let key = name.split('\t').next().unwrap_or("");
            current = if matches!(
                key,
                "default_role_facts"
                    | "storage_media_facts"
                    | "storage_volume_facts"
                    | "home_ime_launcher_facts"
            ) && !parts.contains_key(key)
            {
                Some(parts.entry(key).or_insert_with(Vec::new))
            } else {
                None
            };
        } else if let Some(ref mut rows) = current {
            rows.push(line);
        }
    }
    Ok(parts)
}

#[derive(Clone, Copy, PartialEq)]
enum Map {
    Uid,
    Version,
    Paths,
    Installed,
}
impl Map {
    fn spec(self) -> (&'static str, &'static str) {
        match self {
            Self::Uid => (".pkg_uid", "pkgUidMap"),
            Self::Version => (".pkg_ver", "pkgVerMap"),
            Self::Paths => (".pkg_apk_paths", "pkgApkPathMap"),
            Self::Installed => (".installed_pkgs", "pkgName"),
        }
    }
    fn parse(kind: &str) -> Result<Self> {
        match kind {
            "uid" | "owner" => Ok(Self::Uid),
            "version" => Ok(Self::Version),
            "paths" => Ok(Self::Paths),
            "installed" => Ok(Self::Installed),
            _ => Err(2),
        }
    }
    fn value(self, body: &str, pkg: &str) -> Option<String> {
        if self == Self::Installed {
            return Some(body.lines().any(|line| line == pkg).to_string());
        }
        let mut rows = body
            .lines()
            .filter_map(|line| line.split_once('\t'))
            .filter_map(|(key, v)| (key == pkg).then_some(v));
        let first = rows.next()?;
        if self == Self::Paths {
            let paths: Vec<_> = std::iter::once(first).chain(rows).collect();
            return paths
                .iter()
                .all(|s| s.starts_with('/') && !s.contains(['\t', '\r', '\0']))
                .then(|| paths.join("\n"));
        }
        (numeric(first) && rows.all(|v| v == first)).then(|| first.into())
    }
}
fn resolve_uid(raw: &str, user: &str, owner: bool) -> Result<String> {
    let id = raw.parse::<u32>().map_err(|_| 1)?;
    let target = user.parse::<u32>().map_err(|_| 1)?;
    if id == 0 || id > i32::MAX as u32 || (id >= 100000 && id / 100000 != target) {
        return Err(1);
    }
    if !owner {
        return Ok(raw.to_owned());
    }
    let uid = if id < 100000 {
        target
            .checked_mul(100000)
            .and_then(|n| n.checked_add(id))
            .filter(|n| *n <= i32::MAX as u32)
            .ok_or(1)?
    } else {
        id
    };
    Ok(format!("{uid}:{uid}"))
}
impl State<'_> {
    fn snapshot_map(&self, kind: Map, refresh: bool, reset: bool) -> Result<String> {
        let (file, format) = kind.spec();
        let path = self.root.join(file);
        if reset {
            match fs::remove_file(&path) {
                Ok(()) => (),
                Err(e) if e.kind() == io::ErrorKind::NotFound => (),
                Err(_) => return Err(1),
            }
        }
        let body = if refresh {
            self.query("appInventorySnapshot", &[format, "all", "refresh"])?
        } else {
            self.query("appInventorySnapshot", &[format, "all"])?
        };
        if body.trim().is_empty()
            || !body.lines().all(|line| {
                let mut parts = line.split('\t');
                let Some(pkg) = parts.next() else {
                    return false;
                };
                if !super::safe_package(pkg.as_bytes()) {
                    return false;
                }
                let valid = match kind {
                    Map::Installed => true,
                    Map::Paths => parts
                        .next()
                        .is_some_and(|s| s.starts_with('/') && !s.contains(['\r', '\0'])),
                    _ => parts.next().is_some_and(numeric),
                };
                valid && parts.next().is_none()
            })
        {
            return Err(1);
        }
        super::super::publish_file::publish_bytes_guarded(
            body.as_bytes(),
            &path,
            Some(0o600),
            false,
            &mut || Ok(()),
        )
        .map_err(|_| 1)?;
        Ok(body)
    }
    fn value(&self, kind: &str, pkg: &str) -> Result<String> {
        if !super::safe_package(pkg.as_bytes()) {
            return Err(2);
        }
        let map = Map::parse(kind)?;
        let cached = fs::read_to_string(self.root.join(map.spec().0))
            .ok()
            .and_then(|s| map.value(&s, pkg))
            .filter(|v| map != Map::Installed || v != "false");
        let text = match cached {
            Some(v) => v,
            None if map == Map::Uid => self.query("getPackageUid", &[pkg])?.trim().to_owned(),
            None => map
                .value(&self.snapshot_map(map, true, false)?, pkg)
                .ok_or(1)?,
        };
        let result = if map == Map::Uid {
            resolve_uid(&text, self.user, kind == "owner")?
        } else {
            text
        };
        Ok(result)
    }
    fn lookup(&self, kind: &str, pkg: &str) -> Result<()> {
        println!("{}", self.value(kind, pkg)?);
        Ok(())
    }
}
#[test]
fn map_rows_preserve_splits_and_check_owner() {
    assert_eq!(
        Map::Installed
            .value("com.one\ncom.two\n", "com.one")
            .as_deref(),
        Some("true")
    );
    assert_eq!(
        Map::Installed.value("com.one\n", "com.on").as_deref(),
        Some("false")
    );
    assert_eq!(
        Map::Paths
            .value("p\t/base.apk\nx\t/other\np\t/split 1.apk\n", "p")
            .as_deref(),
        Some("/base.apk\n/split 1.apk")
    );
    assert_eq!(Map::Uid.value("p\t10\np\t11\n", "p"), None);
    assert_eq!(
        resolve_uid("10123", "10", true).as_deref(),
        Ok("1010123:1010123")
    );
    assert!(resolve_uid("1010123", "0", true).is_err());
    assert!(resolve_uid("PACKAGE_UID_FAILED_SKIP package=p2", "0", true).is_err());
}
pub(crate) struct PackageFacts {
    pub(crate) installed: bool,
    pub(crate) uid: String,
    pub(crate) version: String,
    report: String,
}
pub(crate) fn package(
    root: &Path,
    pkg: &str,
    after: bool,
) -> std::result::Result<PackageFacts, i32> {
    if !super::safe_package(pkg.as_bytes()) {
        return Err(2);
    }
    state_request(root, |s| {
        if after {
            let env = crate::native_ui::env;
            s.after(
                pkg,
                &env("SPEEDBACKUP_RESTORE_PACKAGE_VISIBLE_TRIES"),
                &env("SPEEDBACKUP_RESTORE_PACKAGE_VISIBLE_SLEEP"),
            )
        } else {
            s.before(pkg)
        }
    })
}
fn state_request<T>(root: &Path, read: impl FnOnce(&State<'_>) -> Result<T>) -> Result<T> {
    use crate::native_ui::env;
    let socket = env("SB_ROOT_SOCKET");
    let user = env("SB_ROOT_USER")
        .parse::<u32>()
        .map_err(|_| 2)?
        .to_string();
    let debug = env("SPEED_DEBUG_RUN_DIR");
    let state = State {
        user: &user,
        root,
        debug: Path::new(&debug),
        client: Client { socket: &socket },
    };
    read(&state)
}
fn with_state<T>(root: &Path, read: impl FnOnce(&State<'_>) -> Result<T>) -> io::Result<T> {
    state_request(root, read)
        .map_err(|rc| io::Error::other(format!("inventory request failed ({rc})")))
}
pub(crate) fn summary(root: &Path, stage: &str) -> io::Result<PathBuf> {
    with_state(root, |s| s.summary(stage))
}
pub(crate) fn roles(root: &Path, target: &str, user: &str) -> io::Result<[String; 6]> {
    with_state(root, |s| s.framework(target, user))
}
pub(crate) fn prefetch(root: &Path, rows: &str) -> io::Result<()> {
    with_state(root, |s| s.batch(rows))
}
pub(crate) fn lookup_value(root: &Path, kind: &str, pkg: &str) -> io::Result<String> {
    with_state(root, |s| s.value(kind, pkg))
}
pub(crate) fn refresh_map(root: &Path, kind: &str) -> io::Result<()> {
    with_state(root, |s| {
        s.snapshot_map(Map::parse(kind)?, true, true).map(drop)
    })
}

fn owned_root(root: &Path, owner: &str, configured: &str) -> bool {
    owner == "1"
        && root.is_absolute()
        && root == Path::new(configured)
        && root.symlink_metadata().is_ok_and(|m| m.is_dir())
}
fn owned(root: &Path) -> bool {
    let env = crate::native_ui::env;
    owned_root(
        root,
        &env("SPEEDBACKUP_RUN_TMPDIR_OWN"),
        &env("SPEEDBACKUP_RUN_TMPDIR"),
    )
}

fn publish_maps(raw: &str, user: &str, stage: &Path, root: &Path, backup: bool) -> io::Result<()> {
    let (schema, third) = if backup {
        ("BACKUP_MAPS_1", ".pkg_apk_paths")
    } else {
        ("RESTORE_MAPS_1", ".installed_pkgs")
    };
    let names = [".pkg_uid", ".pkg_ver", third];
    shell_helpers::inventory_text(raw, user, stage, schema)?;
    for name in names {
        let file = stage.join(name);
        let m = file.symlink_metadata()?;
        if !m.is_file() || m.len() == 0 {
            return Err(io::Error::other("empty inventory map"));
        }
        fs::OpenOptions::new()
            .write(true)
            .open(&file)?
            .sync_data()?;
    }
    // Keep the previous generation until the new directory entries are durable.
    let old = stage.join("previous");
    fs::create_dir(&old)?;
    let mut saved = Vec::new();
    let mut published = Vec::new();
    let update = (|| -> io::Result<()> {
        for name in names {
            let target = root.join(name);
            match target.symlink_metadata() {
                Ok(m) if m.is_file() => {
                    fs::rename(&target, old.join(name))?;
                    saved.push(name);
                }
                Ok(_) => return Err(io::Error::other("invalid inventory target")),
                Err(e) if e.kind() == io::ErrorKind::NotFound => (),
                Err(e) => return Err(e),
            }
            fs::rename(stage.join(name), target)?;
            published.push(name);
        }
        #[cfg(unix)]
        fs::File::open(root)?.sync_all()?;
        Ok(())
    })();
    if update.is_err() {
        let mut rollback = None;
        for name in published {
            if let Err(e) = fs::remove_file(root.join(name)) {
                rollback = Some(e);
            }
        }
        for name in saved {
            if let Err(e) = fs::rename(old.join(name), root.join(name)) {
                rollback = Some(e);
            }
        }
        if let Some(e) = rollback {
            return Err(e);
        }
    }
    update
}

pub(crate) fn backup(root: &Path, stage: &Path) -> io::Result<String> {
    if !owned(root) {
        return Err(io::Error::other("private backup inventory required"));
    }
    with_state(root, |state| {
        let response = state.query("appInventorySnapshot", &["backupMaps", "all", "refresh"])?;
        publish_maps(&response, state.user, stage, root, true).map_err(|_| 1)?;
        // Selection is a separate point in time. Read the authoritative package
        // list again, never substitute stale map keys for a failed refresh.
        state.query("appInventorySnapshot", &["pkgName", "all", "refresh"])
    })
}

#[test]
fn backup_maps_publish_only_a_complete_user_snapshot() -> io::Result<()> {
    let root = std::env::temp_dir().join(format!("backup-inventory-{}", std::process::id()));
    let stage = root.join("stage");
    fs::create_dir_all(&stage)?;
    let raw="BACKUP_MAPS_1\t10\ncom.a\t1012345\t9007199254740993\t/base path/base.apk\t/base path/split.apk\ncom.b\t-1\t0\nandroid\t1000\t-1\t/system/framework/framework-res.apk\nEND_BACKUP_MAPS_1\t3\n";
    publish_maps(raw, "10", &stage, &root, true)?;
    assert_eq!(
        fs::read_to_string(root.join(".pkg_uid"))?,
        "com.a\t1012345\nandroid\t1000\n"
    );
    assert_eq!(
        fs::read_to_string(root.join(".pkg_ver"))?,
        "com.a\t9007199254740993\ncom.b\t0\n"
    );
    assert_eq!(fs::read_to_string(root.join(".pkg_apk_paths"))?,"com.a\t/base path/base.apk\ncom.a\t/base path/split.apk\nandroid\t/system/framework/framework-res.apk\n");
    let original = fs::read(root.join(".pkg_uid"))?;
    fs::remove_dir_all(&stage)?;
    fs::create_dir(&stage)?;
    for bad in [
        raw.replace("_1\t10", "_1\t0"),
        raw.replace("/base path", "relative"),
        raw.replace("END_BACKUP_MAPS_1\t3\n", ""),
    ] {
        assert!(publish_maps(&bad, "10", &stage, &root, true).is_err());
        assert_eq!(fs::read(root.join(".pkg_uid"))?, original);
    }
    fs::remove_file(root.join(".pkg_ver"))?;
    fs::create_dir(root.join(".pkg_ver"))?;
    assert!(publish_maps(
        &raw.replace("1012345", "1012999"),
        "10",
        &stage,
        &root,
        true
    )
    .is_err());
    assert_eq!(fs::read(root.join(".pkg_uid"))?, original);
    fs::remove_dir_all(root)
}

fn publish_restore(state: &State<'_>) -> Result<()> {
    if !owned(state.root) {
        return Err(1);
    }
    let stage = crate::speedscan::remote_ops::Scope::child(state.root, "restore_inventory")
        .map_err(|_| 1)?;
    let raw = state.query("appInventorySnapshot", &["restoreMaps", "all", "refresh"])?;
    publish_maps(&raw, state.user, &stage.0, state.root, false).map_err(|_| 1)
}

pub(crate) fn snapshot_restore(root: &Path) -> io::Result<()> {
    with_state(root, publish_restore)
}

fn run(args: &[String]) -> Result<()> {
    let [op, socket, user, tmp, debug, subject, extra @ ..] = args else {
        return Err(2);
    };
    if user.parse::<u32>().is_err() || !Path::new(tmp).is_absolute() || subject.is_empty() {
        return Err(2);
    }
    let normalized = user.parse::<u32>().map_err(|_| 2)?.to_string();
    let state = State {
        user: &normalized,
        root: Path::new(tmp),
        debug: Path::new(debug),
        client: Client { socket },
    };
    match (op.as_str(), extra) {
        ("snapshot", [refresh]) if subject == "maps" && refresh == "refresh" => {
            publish_restore(&state)
        }
        ("snapshot", [refresh]) => state
            .snapshot_map(Map::parse(subject)?, refresh == "refresh", true)
            .map(|_| ()),
        ("lookup", [pkg]) if super::safe_package(pkg.as_bytes()) => state.lookup(subject, pkg),
        ("framework", [active]) => state
            .framework(subject, active)
            .map(|v| println!("{}", row(&v.each_ref().map(String::as_str)))),
        ("summary", []) => state.summary(subject).map(|_| ()),
        ("batch", []) if Path::new(subject).is_file() => {
            state.batch(&fs::read_to_string(subject).map_err(|_| 1)?)
        }
        ("batch", []) => state.batch(subject),
        ("before", []) if super::safe_package(subject.as_bytes()) => state
            .before(subject)
            .map(|facts| println!("{}", facts.report)),
        ("after", [tries, delay]) if super::safe_package(subject.as_bytes()) => state
            .after(subject, tries, delay)
            .map(|facts| println!("{}", facts.report)),
        _ => Err(2),
    }
}
pub(crate) fn command(args: &[String]) -> i32 {
    run(args).err().unwrap_or(0)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn visible_bound_to_user_and_package() {
        let s="#schema\tspeedbackup.pm_visible_after_install.v1\nOK\tcom.a\t10\ttrue\ttrue\t1012345\ttrue\t89\tfalse\tfalse\tOK\n";
        assert!(Package::visible(s, "com.a", "0").is_none());
        assert!(Package::visible(s, "com.b", "10").is_none());
        assert_eq!(
            Package::visible(s, "com.a", "10").map(|s| s.uid),
            Some("1012345")
        );
        assert_eq!(row(&["a", "", "b\nc"]), "a\x1f\x1fb c");
    }
    #[test]
    fn framework_duplicate_and_unknown() {
        let text="#schema\tspeedbackup.restore_framework_facts.v1\n#section\tdefault_role_facts\nA\n#section\tunknown\nB\n#section\tdefault_role_facts\nC";
        assert_eq!(
            sections(text)
                .ok()
                .and_then(|d| d.get("default_role_facts").cloned()),
            Some(vec!["A"])
        );
    }
}
