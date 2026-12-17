//! Prescan plans and fast-skip joins. Only completed plans can authorize skips.
use super::super::super::{archive_exists_local, shell_helpers as helpers};
use super::*;
use std::{
    os::unix::process::CommandExt,
    process::{Command, Stdio},
    time::Instant,
};
// Selection bodies stay in memory. The slot keeps CLI positional indexes stable.
const INPUT: &str = "";
fn scan(
    name: &str,
    args: &[&str],
    input: Option<&str>,
    options: &[(&str, &str)],
) -> Result<Vec<u8>> {
    use crate::speedscan as engine;
    let argv: Vec<String> = ["speedscan", name]
        .into_iter()
        .chain(args.iter().copied())
        .map(String::from)
        .collect();
    let mut output = Vec::new();
    let mut flow = engine::ScanIo {
        input,
        options,
        output: &mut output,
    };
    let prior = engine::COMMAND_IO_FAILED.replace(false);
    let rc = match name {
        "dir-size-map" if !args.is_empty() => engine::cmd_dir_size_map(&mut flow, &argv[2]),
        "dir-size-manifest" => engine::cmd_dir_size_manifest(&mut flow, &argv),
        "backup-entry-presence-map" => engine::cmd_backup_entry_presence_map(&mut flow, &argv),
        "remote-stream-local-read-final-plan" => {
            engine::cmd_remote_stream_local_read_final_plan(&mut flow, &argv)
        }
        "selected-apps-map" => engine::cmd_selected_apps_map(&mut flow, &argv),
        "appdetails-summary-map" => engine::cmd_appdetails_summary_map(&mut flow, &argv),
        "appstate-match-map" => engine::cmd_appstate_match_map(&mut flow, &argv),
        "local-fastskip-presize-bundle-v1" => {
            engine::cmd_local_fastskip_presize_bundle_v1(&mut flow, &argv)
        }
        "remote-fastskip-presize-bundle-v1" => {
            engine::cmd_remote_fastskip_presize_bundle_v1(&mut flow, &argv)
        }
        "manifest-diff-cache-index" => engine::cmd_manifest_diff_cache_index(&mut flow, &argv),
        "remote-stream-local-read-plan" => engine::cmd_remote_stream_local_read_plan(&argv),
        "remote-stream-local-read-plan-v2" => engine::cmd_remote_stream_local_read_plan_v2(&argv),
        "local-fastskip-join" => engine::cmd_local_fastskip_join(&argv),
        "backup-done-append-dedup" => engine::backup_helpers::run(&argv[1..]),
        _ => 2,
    };
    let failed = engine::COMMAND_IO_FAILED.replace(prior);
    if rc != 0 || failed {
        return Err(error(&format!("{name}: rc={rc} io={failed}")));
    }
    Ok(output)
}
fn invoke(name: &str, args: &[&str]) -> Result {
    scan(name, args, None, &[]).map(drop)
}
fn remove(file: &str) -> Result {
    match fs::remove_file(file) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        other => other,
    }
}
fn has(p: &str) -> bool {
    present(Path::new(p))
}
fn rows(data: &str) -> usize {
    data.lines().filter(|l| !l.trim().is_empty()).count()
}
fn progress(stage: &str, n: usize, done: bool, msg: &str) -> Result {
    if n > 0 {
        progress_step(
            true,
            [
                &if done { n } else { 0 }.to_string(),
                &n.to_string(),
                msg,
                stage,
            ],
        )?;
    }
    Ok(())
}
struct Plan<'a> {
    tmp: &'a str,
    backup: &'a str,
    mode: &'a str,
    blackmode: &'a str,
    roots: [&'a str; 3],
    stream: bool,
    protocol: &'a str,
    entry: bool,
    debug: &'a str,
    work: &'a Path,
    bundle: String,
    empty: PathBuf,
    scope: &'static str,
    raw: &'a str,
    extra: &'a str,
}
// Existing map reducers share the worker snapshot of the blacklist.
fn write_blacklist(path: &str, data: &str) -> Result {
    fs::write(path, if data == "\n" { "" } else { data })
}
impl Plan<'_> {
    fn t(&self, key: &str) -> String {
        format!("{}/.{key}", self.tmp)
    }
    fn p(&self, key: &str) -> String {
        self.t(&format!("{}_{key}", self.scope))
    }
    fn remote(&self) -> bool {
        self.stream && !self.protocol.is_empty()
    }
    fn local(&self) -> bool {
        matches!(self.protocol, "" | "local" | "none")
    }
    fn inventory(&self) -> bool {
        ["remote_files", "remote_filelist_ok"]
            .iter()
            .all(|k| Path::new(&self.t(k)).is_file())
    }
    fn diagnostics(&self, path: &str, name: &str) {
        if self.debug != "-" && Path::new(self.debug).is_dir() && has(path) {
            let _ = fs::copy(path, Path::new(self.debug).join(name));
        }
    }
    fn clear_plan(&self) -> Result {
        for suffix in [
            "fastskip_presize_facts_ok",
            "dirsize_presize_manifest.tsv",
            "dirsize_presize_tiny.tsv",
            "dirsize_presize_stats.tsv",
            "dir_exists_presize.tsv",
            "dirsize_presize_diag.tsv",
            "fastskip_presize_stdout.log",
            "selected_apps.tsv",
            "appdetails_summary.tsv",
            "appstate_match.tsv",
            "archive_set.tsv",
            "blacklist_set.tsv",
        ] {
            remove(&self.p(suffix))?;
        }
        if self.scope == "remote" {
            remove(&self.p("firstfull_presize_active"))?;
            remove(&self.p("payload_set_presize.tsv"))?;
        }
        Ok(())
    }
    fn presize(&self) -> Result {
        self.clear_plan()?;
        let remote = self.scope == "remote";
        if self.entry
            || self.raw.trim().is_empty()
            || if remote {
                !self.remote() || !self.inventory()
            } else {
                !self.local() || self.backup.is_empty()
            }
        {
            return Ok(());
        }
        let start = Instant::now();
        let first = remote && !metadata_index::ready(self.work);
        let rels = self.t("remote_manifest_plan.remote_payload_rels.lst");
        let payload = self.p("payload_set_presize.tsv");
        let root = if first {
            fs::create_dir(&self.empty)?;
            text(&self.empty)?
        } else if remote {
            if !has(&rels) || !Path::new(&self.bundle).is_dir() {
                return Ok(());
            }
            &self.bundle
        } else {
            self.backup
        };
        let black = self.p("blacklist_set.tsv");
        write_blacklist(&black, self.extra)?;
        let state = self.t("pkg_appstate");
        let current = if self.mode == "true" && has(&state) {
            &state
        } else {
            "-"
        };
        let ver = self.t("pkg_ver");
        let mut args = vec![INPUT, &ver, root, current, &black];
        let name = if remote && !first {
            args.extend([rels.as_str(), payload.as_str()]);
            "remote-fastskip-presize-bundle-v1"
        } else {
            args.push(root);
            "local-fastskip-presize-bundle-v1"
        };
        let files = [
            "selected_apps.tsv",
            "appdetails_summary.tsv",
            "appstate_match.tsv",
            "dir_exists_presize.tsv",
            "archive_set.tsv",
            "dirsize_presize_manifest.tsv",
            "dirsize_presize_stats.tsv",
            "dirsize_presize_diag.tsv",
            "dirsize_presize_tiny.tsv",
        ]
        .map(|v| self.p(v));
        args.extend(files.iter().map(String::as_str));
        args.extend([self.mode, self.blackmode]);
        args.extend(self.roots);
        let prep = start.elapsed().as_millis();
        let start = Instant::now();
        let result = scan(name, &args, Some(&self.raw), &[])?;
        let elapsed = start.elapsed().as_millis();
        let output = self.p("fastskip_presize_stdout.log");
        fs::write(&output, result)?;
        let [_, summary, _, exists, archives, manifest, stats, diag, tiny] = files;
        let source = if first {
            "local-firstfull-existence-prune"
        } else if remote {
            "remote-appdetails+remote-payload"
        } else {
            "local"
        };
        let engine = if first {
            "rust-local-firstfull-bundle-v1"
        } else {
            "rust-bundle-v1"
        };
        let schema = if remote && !first {
            "speedscan.remote_fastskip_presize_bundle_v1.v1"
        } else {
            "speedscan.local_fastskip_presize_bundle_v1.v1"
        };
        let timing = format!(
            "{},{prep},{elapsed}",
            if first { "1,disabled" } else { "0,ready" }
        );
        for msg in helpers::presize_plan_finalize(&[
            self.scope.into(),
            stats,
            manifest,
            tiny,
            diag,
            output,
            self.p("fastskip_presize_facts_ok"),
            if remote {
                self.p("firstfull_presize_active")
            } else {
                "-".into()
            },
            summary,
            self.debug.into(),
            exists,
            archives,
            engine.into(),
            schema.into(),
            source.into(),
            timing,
        ])? {
            if (msg.starts_with("REMOTE_FIRST_FULL_PRESIZE_PLAN_OK")
                && msg.contains("rust-local-firstfull-bundle-v1"))
                || msg.starts_with("REMOTE_FIRST_FULL_PRESIZE_FACTS_REUSE_DISABLED")
            {
                log(&format!("{msg} remoteType={}", self.protocol))?;
            } else {
                log(&msg)?;
            }
        }
        Ok(())
    }
    fn selected(&self, out: &str) -> Result {
        scan(
            "selected-apps-map",
            &[INPUT, &self.t("pkg_ver"), out],
            Some(&self.raw),
            &[],
        )?;
        if !has(out) {
            return Err(invalid());
        }
        Ok(())
    }
    fn state(&self, root: &str, out: &str) -> Result {
        let current = self.t("pkg_appstate");
        if self.mode == "true" && has(&current) {
            invoke("appstate-match-map", &[root, &current, out])
        } else {
            fs::write(out, "")
        }
    }
    fn local_join(&self) -> Result {
        let [selected, summary, state, exists, archives, black, map, diag, stats] = [
            "selected_apps.tsv",
            "appdetails_summary.tsv",
            "appstate_match.tsv",
            "dir_exists.tsv",
            "archive_set.tsv",
            "blacklist_set.tsv",
            "fast_skip_ok",
            "fast_skip_batch_diag.tsv",
            "fast_skip_batch_stats.tsv",
        ]
        .map(|v| self.p(v));
        fs::write(&map, "")?;
        if self.stream
            || !self.protocol.is_empty()
            || self.entry
            || self.raw.trim().is_empty()
            || self.backup.is_empty()
        {
            return Ok(());
        }
        if !(Path::new(&self.p("fastskip_presize_facts_ok")).is_file()
            && has(&selected)
            && [&summary, &state, &exists, &archives, &black]
                .iter()
                .all(|p| Path::new(p).is_file()))
        {
            self.selected(&selected)?;
            invoke("appdetails-summary-map", &[self.backup, &summary])?;
            self.state(self.backup, &state)?;
            if !Path::new(&exists).is_file() {
                let [a, u, d] = self.roots;
                invoke(
                    "backup-entry-presence-map",
                    &[&selected, &exists, self.mode, a, u, d],
                )?;
            }
            let mut pairs = String::new();
            for row in read(Path::new(&selected))?.lines() {
                let Some((app, _)) = row.split_once('\t') else {
                    return Err(invalid());
                };
                for entry in ["apk", "data", "obb", "media", "user", "user_de"] {
                    if archive_exists_local(self.backup, app, entry) {
                        pairs.push_str(&format!("{app}\t{entry}\n"))
                    }
                }
            }
            fs::write(&archives, pairs)?;
            write_blacklist(&black, self.extra)?;
        }
        let n = rows(&read(Path::new(&selected))?);
        let stage = "prepare_local_fast_skip_map";
        progress(stage, n, false, "正在批量比對本地備份是否變更")?;
        let result = invoke(
            "local-fastskip-join",
            &[
                &selected,
                &summary,
                &state,
                &self.t("dir_sizes"),
                &exists,
                &archives,
                &black,
                &map,
                &diag,
                &stats,
                self.mode,
                self.blackmode,
            ],
        );
        progress(
            stage,
            n,
            true,
            if result.is_ok() {
                "本地批量比對完成"
            } else {
                "本地批量比對停用"
            },
        )?;
        result?;
        self.diagnostics(&diag, "local_fast_skip_batch.tsv");
        Ok(())
    }

    fn remote_join(&self) -> Result {
        let map = self.p("fast_skip_ok");
        let missing = self.p("payload_missing_map");
        let plan = self.p("stream_local_read_plan.tsv");
        for file in [&map, &missing, &plan] {
            fs::write(file, "")?;
        }
        if !self.remote() {
            return Ok(());
        }
        let selected = self.t("selected_apps.tsv");
        let sizes = self.t("local_dir_sizes.tsv");
        let exists = self.t("local_dir_exists.tsv");
        let summary = self.p("appdetails_summary.tsv");
        let payload = self.p("payload_set.tsv");
        let pre = self.p("selected_apps.tsv");
        let set = self.p("payload_set_presize.tsv");
        let reuse = Path::new(&self.p("fastskip_presize_facts_ok")).is_file()
            && has(&pre)
            && Path::new(&summary).is_file()
            && Path::new(&set).is_file();
        if reuse {
            fs::copy(pre, &selected)?;
            fs::copy(set, &payload)?;
        } else {
            self.selected(&selected)?;
        }
        match fs::copy(self.t("dir_sizes"), &sizes) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => fs::write(&sizes, "")?,
            v => {
                v?;
            }
        }
        let staged = self.p("stream_local_read_final_plan.tsv");
        let stats = self.p("stream_local_read_final_plan.stats");
        remove(&stats)?;
        remove(&staged)?;
        let planlog = self.p("stream_local_read_plan.log");
        fs::write(&planlog, "")?;
        let publish = |name: &str, args: &[&str]| -> Result {
            remove(&staged)?;
            let bytes = scan(name, args, None, &[])?;
            fs::OpenOptions::new()
                .append(true)
                .open(&planlog)?
                .write_all(&bytes)?;
            fs::rename(&staged, &plan)
        };
        let final_plan = || {
            Path::new(&exists).is_file()
                && has(&summary)
                && has(&payload)
                && publish(
                    "remote-stream-local-read-final-plan",
                    &[
                        &selected, &sizes, &exists, &summary, &payload, &staged, &stats, self.mode,
                    ],
                )
                .is_ok()
        };
        let [a, u, d] = self.roots;
        let mut source = if reuse && final_plan() {
            "rust-final-plan-presize-v1"
        } else if Path::new(&exists).is_file()
            && publish(
                "remote-stream-local-read-plan-v2",
                &[&selected, &sizes, &exists, &staged, self.mode],
            )
            .is_ok()
        {
            "rust-v2-conservative"
        } else if publish(
            "remote-stream-local-read-plan",
            &[&selected, &sizes, &staged, self.mode, a, u, d],
        )
        .is_ok()
        {
            "rust-v1-local-dirs-conservative"
        } else {
            "none"
        };
        let ready = self.inventory() && (reuse || metadata_index::ready(self.work));
        if ready && !reuse {
            invoke("appdetails-summary-map", &[&self.bundle, &summary])?;
            let rels = self.t("remote_manifest_plan.remote_payload_rels.lst");
            if has(&rels) {
                fs::copy(rels, &payload)?;
            } else {
                let raw = read(Path::new(&self.t("remote_files")))?;
                let mut out = fs::File::create(&payload)?;
                for row in raw.lines().collect::<BTreeSet<_>>() {
                    writeln!(out, "{row}")?
                }
            }
            if final_plan() {
                source = "rust-final-plan-rebuilt-v1";
            }
        }
        log(&format!(
            "REMOTE_STREAM_LOCAL_READ_PLAN_READY source={source} release=last-entry-only"
        ))?;
        self.diagnostics(&plan, "remote_stream_local_read_plan.tsv");
        if !ready {
            return Ok(());
        }
        let changed = self.t("listver_changed");
        if !Path::new(&changed).is_file() {
            fs::write(&changed, "")?;
        }
        let state = self.p("appstate_match.tsv");
        remove(&state)?;
        if self.mode == "true" {
            self.state(&self.bundle, &state)?;
        }
        let prefix = self.t("manifest_diff_cache_index");
        let n = rows(&read(Path::new(&selected))?);
        let stage = "prepare_remote_fast_skip_map";
        progress(stage, n, false, "正在批量比對遠端是否變更")?;
        let result = invoke(
            "manifest-diff-cache-index",
            &[
                &selected, &summary, &sizes, &payload, &changed, &prefix, self.mode, &state,
            ],
        );
        progress(
            stage,
            n,
            true,
            if result.is_ok() {
                "遠端批量比對完成"
            } else {
                "遠端批量比對停用"
            },
        )?;
        result?;
        let diag = self.p("fast_skip_batch_diag.tsv");
        for (key, target, name) in [
            ("diag.tsv", diag.as_str(), "manifest_diff_cache_diag.tsv"),
            (
                "stats",
                &self.p("fast_skip_batch_stats.tsv"),
                "manifest_diff_cache_index_stats.tsv",
            ),
            (
                "payload_missing_map",
                &missing,
                "manifest_diff_payload_missing_map.tsv",
            ),
            ("fast_skip_ok", &map, "manifest_diff_fast_skip_ok.lst"),
        ] {
            let src = format!("{prefix}.{key}");
            fs::copy(&src, target)?;
            self.diagnostics(&src, name);
        }
        self.diagnostics(
            &format!("{prefix}.diff.tsv"),
            "manifest_diff_cache_index.tsv",
        );
        self.diagnostics(&diag, "remote_fast_skip_batch.tsv");
        Ok(())
    }
    fn reset_sizes(&self) -> Result {
        for k in [
            "dir_fingerprints",
            "dir_fingerprints.part",
            "dir_size_tar_input_map.tsv",
            "dir_size_tar_input_map.tsv.part",
            "dir_sizes_manifest",
            "dir_sizes_stats",
            "dir_sizes_root_stats.tsv",
        ] {
            remove(&self.t(k))?;
        }
        fs::write(self.t("dir_sizes"), "")?;
        fs::write(self.t("local_dir_exists.tsv"), "")
    }
    fn sizes(&self, single: &str, media: bool, workers: &str) -> Result {
        self.reset_sizes()?;
        let packages = if !single.is_empty() {
            format!("{single}\n")
        } else {
            packages(&self.raw)
        };
        if packages.is_empty() {
            return Ok(());
        }
        let exists = self.t("local_dir_exists.tsv");
        let manifest = self.t("dir_sizes_manifest");
        let map = self.t("dir_sizes");
        let stats = self.t("dir_sizes_stats");
        let roots = self.t("dir_sizes_root_stats.tsv");
        let tar = self.t("dir_size_tar_input_map.tsv");
        let filtered = self.p("dirsize_presize_manifest.tsv");
        let tiny = self.p("dirsize_presize_tiny.tsv");
        let reuse =
            !self.entry && (self.local() || self.remote()) && (has(&filtered) || has(&tiny));
        let source = if reuse { self.scope } else { "full" };
        let hints = self.t(if source == "remote" {
            "remote_appdetails_summary.tsv"
        } else {
            "local_appdetails_summary.tsv"
        });
        let (info, label, elapsed) = if reuse {
            fs::copy(&filtered, &manifest)?;
            let old = self.p("dir_exists_presize.tsv");
            if Path::new(&old).is_file() {
                fs::copy(old, &exists)?;
            }
            let info = read(Path::new(&self.p("dirsize_presize_stats.tsv")))
                .unwrap_or_default()
                .replace('\t', "=");
            (
                info,
                format!(
                    "two-phase-{source}-presize-v{}",
                    if has(&tiny) { 4 } else { 3 }
                ),
                "reused".into(),
            )
        } else {
            let [a, u, d] = self.roots;
            let start = Instant::now();
            let out = scan(
                "dir-size-manifest",
                &[INPUT, &manifest, &exists, self.mode, a, u, d],
                Some(&packages),
                &[],
            )?;
            (
                String::from_utf8(out).map_err(io::Error::other)?,
                "rust-dir-size-manifest-v1".into(),
                start.elapsed().as_millis().to_string(),
            )
        };
        let mut out = fs::OpenOptions::new().append(true).open(&manifest)?;
        if media && !self.entry {
            let mut index = 0;
            for path in self.extra.lines().filter_map(media_path) {
                let lower = crate::speedscan::backup_storage::lower(path).unwrap_or_default();
                let actual = if Path::new(&lower).is_dir() {
                    &lower
                } else {
                    path
                };
                if !Path::new(actual).is_dir() {
                    continue;
                }
                index += 1;
                writeln!(out, "__speedbackup_custom_media__\tmedia_{index}\t{actual}")?;
                if Path::new(actual).join("cache").is_dir() {
                    writeln!(
                        out,
                        "__speedbackup_custom_media__\tmedia_{index}_exclude_cache\t{actual}/cache"
                    )?;
                }
            }
        }
        if self.mode == "true" {
            for pkg in packages.lines() {
                let (kind, dir, prefix) = match pkg {
                    "github.tornaco.android.thanos" => ("thanox", "/data/system", "thanos"),
                    "org.frknkrc44.hma_oss" => ("hma", "/data/misc", "hide_my_applist_"),
                    _ => continue,
                };
                let Ok(entries) = fs::read_dir(dir) else {
                    continue;
                };
                let mut entries = entries
                    .flatten()
                    .filter(|v| v.file_type().is_ok_and(|x| x.is_dir()))
                    .filter_map(|v| v.file_name().into_string().ok())
                    .filter(|s| s.starts_with(prefix) && clean(s) && !s.contains('\t'))
                    .collect::<Vec<_>>();
                entries.sort();
                for name in entries {
                    writeln!(out, "{pkg}\t{kind}\t{dir}/{name}")?;
                }
            }
        }
        drop(out);
        let count = rows(&read(Path::new(&manifest))?);
        let tiny_count = if reuse && has(&tiny) {
            rows(&read(Path::new(&tiny))?)
        } else {
            0
        };
        let total = count + tiny_count;
        let stage = "prepare_dir_size_speedscan";
        if count == 0 {
            if tiny_count > 0 {
                fs::copy(tiny, map)?;
                progress(stage, total, true, "數據大小預掃完成")?;
            }
            return Ok(());
        }
        progress(stage, total, false, "正在預掃數據大小")?;
        let data = scan(
            "dir-size-map",
            &[&manifest],
            None,
            &[
                ("SPEEDSCAN_DIRSIZE_TAR_INPUT_MAP_FILE", &tar),
                ("SPEEDSCAN_DIRSIZE_STATS_FILE", &stats),
                ("SPEEDSCAN_DIRSIZE_ROOT_STATS_FILE", &roots),
                (
                    "SPEEDSCAN_DIRSIZE_HINTS_FILE",
                    if has(&hints) { &hints } else { "" },
                ),
            ],
        )?;
        fs::write(&map, data)?;
        let metric = |key: &str| {
            info.split_whitespace()
                .filter_map(|s| s.split_once('='))
                .find(|(k, _)| *k == key)
                .and_then(|(_, v)| v.parse::<usize>().ok())
                .unwrap_or_default()
        };
        let details = format!(
            "{label},{elapsed},{},{}",
            metric("primaryRows"),
            metric("auxiliaryRows")
        );
        let (rc, logs) = helpers::dirsize_map_finalize(&[
            stats,
            map,
            exists,
            if reuse { tiny } else { "-".into() },
            roots,
            self.debug.into(),
            std::env::args().next().ok_or_else(invalid)?,
            count.to_string(),
            tiny_count.to_string(),
            u8::from(reuse).to_string(),
            source.into(),
            details,
            workers.into(),
        ])?;
        for msg in logs {
            if msg.starts_with("DIRSIZE_MAP_STATS_SINGLEPASS") {
                log(&format!(
                    "{msg} SPEEDSCAN_DIRSIZE_HINTS_FILE={}",
                    if has(&hints) { &hints } else { "-" }
                ))?;
            } else {
                log(&msg)?;
            }
        }
        if rc != 0 {
            return Err(error("dirsize finalize"));
        }
        progress(stage, total, true, "數據大小預掃完成")
    }
}
fn packages(raw: &str) -> String {
    let mut data = String::new();
    for pkg in raw.lines().filter_map(|l| l.split_whitespace().nth(1)) {
        data.push_str(pkg);
        data.push('\n');
    }
    data
}
fn media_path(s: &str) -> Option<&str> {
    let s = s.trim_end_matches('/');
    (!s.trim().is_empty() && !s.contains(['#', '＃', '\t']) && clean(s)).then_some(s)
}

fn direct_stats(summary: &str, total: usize) -> Option<Vec<&str>> {
    let cols: Vec<_> = summary.lines().next()?.split('\t').collect();
    if cols.len() < 20
        || cols[0] != "APPSTATE_DIRECT_SUMMARY"
        || cols[5].parse::<usize>().ok()? != total
        || cols[10].parse::<usize>().ok()? == 0
    {
        return None;
    }
    for i in [2, 9, 11, 12, 13, 14, 15, 16, 17, 18, 19] {
        cols[i].parse::<u64>().ok()?;
    }
    Some(cols)
}
fn cleanup_direct(tmp: &Path) -> Result {
    for name in [
        ".appstate_direct_snapshot.ndjson",
        ".appstate_direct_states.tsv",
        ".appstate_direct_errors.tsv",
    ] {
        remove(text(&tmp.join(name))?)?;
    }
    Ok(())
}
fn snapshot(command: &str, packages: &Path, out: &Path, extra: &str) -> Result<bool> {
    let start = Instant::now();
    let (rc, status) = crate::unixsock::root_daemon_client::application(
        command,
        text(packages)?,
        text(out)?,
        extra,
    )?;
    log(&format!("APPSTATE_ROOT_PROTOCOL_TIMING command={command} workerMs={} {status} ensureMode=session requestBytesSource=native-snapshot schema=speedbackup.appstate_root_protocol_timing.v1",start.elapsed().as_millis()))?;
    Ok(rc == 0)
}
pub(super) fn selected_state(
    j: &Session,
    debug: &str,
    pkg: &str,
    selection: &str,
    direct_enabled: bool,
) -> Result {
    let args = [
        if debug.is_empty() {
            "-".into()
        } else {
            debug.into()
        },
        pkg.into(),
    ];
    j.isolated("appstate", |session| {
        appstate(session, &args, Some(selection), direct_enabled)
    })
    .inspect_err(|_| {
        let _ = cleanup_direct(j.tmp);
        let _ = log("APPSTATE_STRUCTURED_PRESCAN_FATAL");
    })
}
fn metadata_packages(packages: &BTreeSet<String>) -> bool {
    !packages.is_empty()
        && packages
            .iter()
            .all(|p| !p.is_empty() && !p.chars().any(|c| c.is_control() || c.is_whitespace()))
}
#[test]
fn metadata_prescan_never_splits_a_package() {
    assert!(metadata_packages(&BTreeSet::from([
        "com.demo".into(),
        "android".into()
    ])));
    assert!(!metadata_packages(&BTreeSet::new()));
    for name in ["", "two words", "pkg\nextra", "pkg\x1dextra"] {
        assert!(!metadata_packages(&BTreeSet::from([name.into()])));
    }
}
pub(super) fn metadata_state(j: &Session, packages: BTreeSet<String>) -> Result {
    if !metadata_packages(&packages) {
        return Err(invalid());
    }
    startup::start(j.tmp)?;
    let features = appstate_run::verified_features(j)?;
    let debug = crate::native_ui::env("SPEED_DEBUG_RUN_DIR");
    let mut args = vec![if debug.is_empty() { "-".into() } else { debug }];
    args.extend(packages);
    j.isolated("metadata-prescan", |scope| {
        appstate(scope, &args, Some(""), features)
    })
    .inspect_err(|_| {
        let _ = cleanup_direct(j.tmp);
        let _ = log("APPSTATE_STRUCTURED_PRESCAN_FATAL");
    })
}
fn appstate(j: &Session, args: &[String], selection: Option<&str>, direct_enabled: bool) -> Result {
    let [debug, explicit @ ..] = args else {
        return Err(invalid());
    };
    let start = Instant::now();
    ui(
        "2",
        "預掃應用狀態中... (AppState daemon: 權限/特殊存取/安裝來源/電池/SSAID)",
    )?;
    let pkgs = j.root.join("requests");
    let state = j.tmp.join(".pkg_appstate");
    let list = if explicit.first().is_some_and(|s| !s.is_empty()) {
        explicit.to_vec()
    } else {
        let rows;
        let raw = match selection {
            Some(s) => s,
            None => {
                rows = descriptor_lines(SessionInput::Selection)?;
                &rows
            }
        };
        packages(raw).lines().map(str::to_owned).collect()
    };
    if list.is_empty() {
        return Ok(());
    }
    let prep = helpers::appstate_prescan_prep(&pkgs, &state, &list)?;
    if !present(&pkgs) {
        return Ok(());
    }
    let total = rows(&read(&pkgs)?);
    let stage = "prepare_appstate_prescan";
    progress(stage, total, false, "正在預掃應用狀態")?;
    if prep.split_whitespace().any(|s| s == "cacheHit=1") {
        log(&format!("APPSTATE_PRESCAN_CACHE_HIT packages={total}"))?;
        return progress(stage, total, true, "應用狀態預掃完成（快取命中）");
    }
    let summary = j.root.join("summary");
    let direct = j.tmp.join(".appstate_direct_snapshot.ndjson");
    let errors = j.tmp.join(".appstate_snapshot_errors");
    let relay = j.root.join("snapshot.ndjson");
    let daemon = Instant::now();
    let request = direct_enabled
        && snapshot(
            "snapshotAppStateBatchPublish",
            &pkgs,
            &summary,
            &format!("{}|{total}", text(j.tmp)?),
        )?;
    let raw = read(&summary).unwrap_or_default();
    let valid = direct_stats(&raw, total)
        .filter(|_| request && present(&direct) && present(&state) && errors.is_file());
    let (snapshot, published) = if let Some(fields) = valid {
        log(&format!("APPSTATE_PRESCAN_DIRECT_FILES_OK workers={} dexBatchElapsedMs={} snapshotBytes={} stateRows={} errorRows={} dexTotalMs={} publishMs={}",fields[1],fields[2],fields[9],fields[10],fields[11],fields[14],fields[13]))?;
        (direct, fields.get(20) == Some(&"published=1"))
    } else {
        log("APPSTATE_PRESCAN_DIRECT_FILES_FALLBACK action=relay-reducer")?;
        cleanup_direct(j.tmp)?;
        if !snapshot("snapshotAppStateBatch", &pkgs, &relay, "")? {
            diagnostic(debug, &relay, "appstate_snapshot_invalid.ndjson");
            return Err(error("AppState daemon"));
        }
        (relay.clone(), false)
    };
    let daemon_ms = daemon.elapsed().as_millis();
    let engine = if published {
        "dex-direct-publish-v1".to_owned()
    } else {
        if let Err(e) = super::appstate_run::publish_snapshot(j, &snapshot) {
            diagnostic(debug, &snapshot, "appstate_snapshot_invalid.ndjson");
            return Err(e);
        }
        "rust-json-onepass".to_owned()
    };
    if debug != "-" && Path::new(debug).is_dir() {
        let dest = Path::new(debug).join("appstate_snapshot.ndjson");
        let _ = fs::remove_file(&dest);
        let method = if fs::hard_link(&snapshot, &dest).is_ok() {
            "hardlink"
        } else if fs::copy(&snapshot, &dest).is_ok() {
            "copy"
        } else {
            "failed"
        };
        if let Ok(mut f) = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(Path::new(debug).join("appstate_prescan_batch.log"))
        {
            let _ = writeln!(
                f,
                "APPSTATE_SNAPSHOT_OK packages={total} reducer={engine} debugPersist={method}"
            );
        }
    }
    if published || snapshot != relay {
        let _ = fs::remove_file(snapshot);
    }
    progress(stage, total, true, "應用狀態預掃完成")?;
    log(&format!("APPSTATE_PRESCAN_WRAPPER_TIMING daemonCallMs={daemon_ms} requestBodyBytes={} reducer={engine} internalTotalMs={}",pkgs.metadata()?.len(),start.elapsed().as_millis()))
}
fn diagnostic(dir: &str, src: &Path, name: &str) {
    if dir != "-" && Path::new(dir).is_dir() && present(src) {
        let _ = fs::copy(src, Path::new(dir).join(name));
    }
}
fn download_brand(
    bin: &str,
    base: &str,
    url: &str,
    out: &Path,
    remaining: std::time::Duration,
) -> Result<bool> {
    use super::super::super::command_lifecycle::{parent_guard, wait_checked, OwnedChild};
    use std::time::Duration;
    let mut cmd = Command::new(bin);
    cmd.args([base, "com.xayah.dex.HttpUtil", "get", url])
        .stdin(Stdio::null())
        .stdout(
            fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(out)?,
        );
    parent_guard(&mut cmd);
    let mut child = OwnedChild::spawn(&mut cmd)?;
    match wait_checked(
        &mut child,
        remaining.min(Duration::from_secs(90)),
        || Ok(()),
    ) {
        Ok(status) => Ok(status.success() && present(out)),
        Err(e) => {
            let _ = child.kill();
            let _ = child.wait();
            if e.kind() == io::ErrorKind::TimedOut {
                remove(text(out)?)?;
                Ok(false)
            } else {
                Err(e)
            }
        }
    }
}
fn device_list(j: &Session, args: &[String]) -> Result {
    let [tools, lang, bin, base, script_lang] = args else {
        return Err(invalid());
    };
    if tools.is_empty()
        || bin.is_empty()
        || base.is_empty()
        || std::env::var_os("CLASSPATH").is_none()
    {
        return Err(invalid());
    }
    let body = j.root.join("brand.md");
    let mut models = String::new();
    let mut seen = std::collections::HashSet::new();
    const BRANDS: &[(&str, &str)] = &[
        ("xiaomi", "xiaomi"),
        ("xiaomi_en", "xiaomi_en"),
        ("samsung", "samsung_cn"),
        ("samsung_global", "samsung_global_en"),
        ("asus", "asus_cn"),
        ("Black_Shark", "blackshark"),
        ("Black_Shark_en", "blackshark_en"),
        ("google", "google"),
        ("Lenovo", "lenovo_cn"),
        ("MEIZU", "meizu"),
        ("MEIZU_en", "meizu_en"),
        ("Motorola", "motorola_cn"),
        ("Nokia", "nokia_cn"),
        ("nothing", "nothing"),
        ("nubia", "nubia"),
        ("OnePlus", "oneplus"),
        ("OnePlus_en", "oneplus_en"),
        ("Sony", "sony_cn"),
        ("realme", "realme_cn"),
        ("realme_en", "realme_global_en"),
        ("vivo", "vivo_cn"),
        ("vivo_en", "vivo_global_en"),
        ("oppo", "oppo_cn"),
        ("oppo_en", "oppo_global_en"),
    ];
    let deadline = Instant::now() + std::time::Duration::from_secs(300);
    for (event, display) in [("dex", "Dex 獲取品牌"), ("retry", "獲取品牌")] {
        let mut good = 0;
        for &(brand, file) in BRANDS {
            remove(text(&body)?)?;
            ui_raw("", &format!("{display}{brand}"))?;
            let url=format!("https://raw.githubusercontent.com/KHwang9883/MobileModels/refs/heads/master/brands/{file}.md");
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return fail("下載機型逾時，保留原有機型表");
            }
            if download_brand(bin, base, &url, &body, remaining)? {
                let data = fs::read(&body)?;
                let before = seen.len();
                super::super::super::backup_helpers::append_models(
                    String::from_utf8_lossy(&data).lines().map(str::to_owned),
                    &mut seen,
                    &mut models,
                );
                if seen.len() == before {
                    continue;
                }
                good += 1;
            } else {
                log(&format!("DEVICE_LIST_BRAND_FAIL name={brand}"))?;
            }
        }
        if !models.is_empty() {
            log(&format!(
                "DEVICE_LIST_OK mode={event} okBrands={good} failedBrands={}",
                BRANDS.len() - good
            ))?;
            break;
        }
    }
    if models.is_empty() {
        return fail("下載機型失敗，保留原有機型表");
    }
    let data = if lang == "zh-TW" {
        let source = models;
        if script_lang.contains("CN") || script_lang.contains("cn") {
            super::super::super::opencc::t2s(&source).into_bytes()
        } else {
            super::super::super::opencc::s2t(&source).into_bytes()
        }
    } else {
        models.into_bytes()
    };
    if data.is_empty() {
        return Err(invalid());
    }
    let dest = Path::new(tools).join("Device_List");
    publish_file::publish_bytes_guarded(&data, &dest, Some(0o600), false, &mut || Ok(()))?;
    ui_raw(
        "",
        &format!("{text0}{}", text(&dest)?, text0 = tr("已下載機型列表在")),
    )
}

pub(super) fn collapse(
    j: &Session,
    args: &[String],
    raw: String,
) -> Result<(String, Option<usize>)> {
    let [kind, stream, entry, mode, blacklist, codec] = args else {
        return Err(invalid());
    };
    if !matches!(kind.as_str(), "remote" | "local") {
        return Err(invalid());
    }
    let remote = kind == "remote";
    if Path::new(entry).join("app_details.json").is_file()
        || if remote {
            stream != "1" || j.protocol.is_empty()
        } else {
            stream == "1" || !j.protocol.is_empty()
        }
    {
        return Ok((raw, None));
    }
    let fast = j.tmp.join(format!(".{kind}_fast_skip_ok"));
    let selected = j.tmp.join(if remote {
        ".selected_apps.tsv"
    } else {
        ".local_selected_apps.tsv"
    });
    if !present(&fast) || !present(&selected) {
        return Ok((raw, None));
    }
    let keep = j.root.join("keep");
    let pairs = j.root.join("pairs");
    let (skipped, remaining) = helpers::local_fast_skip_collapse(
        &selected,
        &fast,
        &raw,
        &keep,
        &j.root.join("skip"),
        &pairs,
    )?;
    if skipped == 0 {
        return Ok((raw, None));
    }
    let done = j.tmp.join(".backup_done");
    let black = j.tmp.join(format!(".{kind}_blacklist_set.tsv"));
    let events = j.tmp.join(".backup_run.events");
    if !present(&pairs) || !present(&selected) {
        return Err(invalid());
    }
    {
        let data = mode == "true";
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(io::Error::other)?
            .as_millis();
        let rc = super::super::super::backup_helpers::append_fast_batch(
            &[
                text(&pairs)?.into(),
                if black.is_file() { text(&black)? } else { "-" }.into(),
                text(&selected)?.into(),
                text(&events)?.into(),
                if data {
                    "|apk|user|user_de|data|obb|media|"
                } else {
                    "|apk|"
                }
                .into(),
                "|apk|".into(),
                if data && blacklist == "true" {
                    "|"
                } else {
                    "|apk|"
                }
                .into(),
                codec.clone(),
                if remote {
                    j.protocol.clone()
                } else {
                    "local".into()
                },
                ts.to_string(),
            ],
            true,
        );
        if rc != 0 {
            return Err(error("backup event append failed"));
        }
    }
    invoke("backup-done-append-dedup", &[text(&done)?, text(&pairs)?])?;
    if remote && remaining == 0 {
        fs::write(j.tmp.join(".stream_all_apps_fast_skipped"), "")?;
    }
    let place = if remote { "遠端" } else { "本地" };
    j.accounting.merge([0, skipped as u64, 0, 0, 0, 0])?;
    let total = skipped.checked_add(remaining).ok_or_else(invalid)?;
    ui(
        "2",
        &format!("{place}無變化應用 {skipped} 個，已批量快速跳過；剩餘 {remaining} 個進一步檢查"),
    )?;
    crate::native_ui::session_notify(
        "progress",
        &total.to_string(),
        &skipped.to_string(),
        &tr(&format!("已快速跳過 {skipped}/{total} 個{place}無變化應用")),
    );
    log(&format!(
        "FAST_SKIP_BATCH_COLLAPSE scope={kind} skipped={skipped} remain={remaining}"
    ))?;
    Ok((read(&keep)?, Some(remaining)))
}

pub(super) fn run(j: &mut Session, args: &[String]) -> Result {
    if let Some((name, rest)) = args.split_first() {
        match name.as_str() {
            "device-list" => return device_list(j, rest),
            "catalog" => return catalog(j, rest),
            "selection" => return selection(j, rest),
            "appstate" => {
                let result = appstate(j, rest, None, appstate_run::verified_features(j)?);
                if result.is_err() {
                    let _ = cleanup_direct(j.tmp);
                    let _ = log("APPSTATE_STRUCTURED_PRESCAN_FATAL");
                }
                return result;
            }
            "collapse" => {
                return collapse(j, rest, descriptor_lines(SessionInput::Selection)?).map(drop)
            }
            _ => {}
        }
    }
    prepare(
        j,
        args,
        &descriptor_lines(SessionInput::Selection)?,
        &descriptor_lines(SessionInput::Extra)?,
    )
}

pub(super) fn prepare(j: &Session, args: &[String], raw: &str, extra: &str) -> Result {
    let [op, backup, mode, blackmode, a, u, d, stream, entry, debug, single, media, workers] = args
    else {
        return Err(invalid());
    };
    let remote = stream == "1" && !j.protocol.is_empty();
    let scope = match op.as_str() {
        "remote-fastskip-presize-bundle-v1" | "remote-stream-local-read-plan-v2" => "remote",
        "sizes" if remote => "remote",
        _ => "local",
    };
    let p = Plan {
        tmp: text(j.tmp)?,
        backup,
        mode,
        blackmode,
        roots: [a, u, d],
        stream: stream == "1",
        protocol: &j.protocol,
        entry: Path::new(entry).join("app_details.json").is_file(),
        debug,
        work: j.work,
        bundle: text(&j.work.join(".stream_appdetails_bundle"))?.into(),
        empty: j.root.join("empty"),
        scope,
        raw,
        extra,
    };
    let kind = op.as_str();
    let result = (|| match kind {
        "local-fastskip-presize-bundle-v1" | "remote-fastskip-presize-bundle-v1" => p.presize(),
        "local-join" => p.local_join(),
        "remote-stream-local-read-plan-v2" => p.remote_join(),
        "sizes" => p.sizes(single, media == "true", workers),
        _ => Err(invalid()),
    })();
    if let Err(e) = result {
        match kind {
            "local-join" => fs::write(p.p("fast_skip_ok"), "")?,
            "remote-stream-local-read-plan-v2" => {
                fs::write(p.p("fast_skip_ok"), "")?;
                fs::write(p.p("payload_missing_map"), "")?;
            }
            "sizes" => p.reset_sizes()?,
            _ => p.clear_plan()?,
        }
        log(&format!("PRESCAN_FALLBACK op={kind} reason={e}"))?;
    }
    if kind == "sizes" {
        for k in [
            "dir_sizes_manifest",
            "dir_sizes_stats",
            "dir_sizes_root_stats.tsv",
        ] {
            remove(&p.t(k))?;
        }
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn prescan_selection_is_in_memory_and_failures_are_local() -> Result {
        let root = std::env::temp_dir().join(format!("sb-prescan-{}", std::process::id()));
        fs::create_dir(&root)?;
        let ver = root.join("versions");
        let selected = root.join("selected");
        fs::write(&ver, b"")?;
        let args = [INPUT, text(&ver)?, text(&selected)?];
        assert!(scan("dir-size-map", &[text(&root.join("not-found"))?], None, &[]).is_err());
        let reply = scan(
            "selected-apps-map",
            &args,
            Some("!Test a.b\n#comment\n"),
            &[],
        )?;
        assert!(reply.starts_with(b"SELECTED_APPS_MAP\tOK\trows=1\t"));
        assert!(fs::read_to_string(&selected)?.contains("\ta.b\t1\t"));
        fs::remove_dir_all(root)?;
        Ok(())
    }
    #[test]
    fn package_order() {
        assert_eq!(packages("foo a.b true\nbad\n\n中文\tc.d\n"), "a.b\nc.d\n");
    }
    #[test]
    fn custom_paths() {
        assert_eq!(media_path("/a b///"), Some("/a b"));
        for v in ["/", "＃註解", "a#b", "a\tb", " \t"] {
            assert_eq!(media_path(v), None)
        }
    }
}

fn catalog_user(path: &str) -> &str {
    path.rsplit('/')
        .find_map(|s| {
            let tail = s
                .strip_prefix("Backup_zstd_")
                .or_else(|| s.strip_prefix("Backup_tar_"))?;
            let n = tail.bytes().take_while(u8::is_ascii_digit).count();
            (n > 0).then_some(&tail[..n])
        })
        .unwrap_or("0")
}
fn metadata_only(path: &Path) -> Result<bool> {
    if !path.join("app_details.json").is_file() {
        return Ok(false);
    }
    for entry in fs::read_dir(path)? {
        let e = entry?;
        if !e.file_type()?.is_file()
            || !matches!(
                e.file_name().to_str(),
                Some("app_details.json" | "recover.sh" | "backup.sh" | "upload.sh")
            )
        {
            return Ok(false);
        }
    }
    Ok(true)
}
fn compare_catalog(root: &Path, list: &Path) -> Result<bool> {
    let mut dirs = BTreeSet::new();
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        if !entry.file_type()?.is_dir() {
            continue;
        }
        let name = entry.file_name().into_string().map_err(|_| invalid())?;
        if !name.starts_with('.')
            && !matches!(
                name.as_str(),
                "wifi" | "communications" | "Media" | "tools" | "log"
            )
            && !metadata_only(&entry.path())?
        {
            dirs.insert(name);
        }
    }
    let names = crate::speedscan::restore_catalog::folder_names(list)?
        .into_iter()
        .collect::<BTreeSet<_>>();
    if names == dirs {
        ui("1", "一致性檢查通過: 資料夾與清單完全對應")?;
        return Ok(true);
    }
    ui("0", "一致性檢查發現異常:")?;
    for (lhs, rhs, label) in [
        (&dirs, &names, "有資料夾但不在清單:"),
        (&names, &dirs, "在清單但無資料夾:"),
    ] {
        if !lhs.is_subset(rhs) {
            ui("0", label)?;
            for name in lhs.difference(rhs) {
                ui_raw("", name)?;
            }
        }
    }
    Ok(false)
}
pub(super) fn installed_set(raw: &str) -> Result<BTreeSet<&str>> {
    let mut installed = BTreeSet::new();
    for line in raw.trim_end_matches('\n').lines() {
        if !crate::speedscan::process_helpers::is_valid_android_pkg(line) {
            return Err(invalid());
        }
        if crate::speedscan::process_helpers::included_in_plain_inventory(line) {
            installed.insert(line);
        }
    }
    if installed.is_empty() {
        return Err(error("empty package inventory"));
    }
    Ok(installed)
}

// AppInventoryUtil caches package names for the daemon lifetime. A new
// request by itself does not invalidate the cache after install/uninstall.
fn inventory_request(user: &str) -> [String; 4] {
    [
        user.into(),
        "pkgName".into(),
        "all".into(),
        "refresh".into(),
    ]
}
#[test]
fn restore_inventory_requires_fresh_names() {
    assert_eq!(inventory_request("10"), ["10", "pkgName", "all", "refresh"]);
}
pub(super) fn current_installed() -> Result<String> {
    let socket = crate::native_ui::env("SB_ROOT_SOCKET");
    let client = crate::unixsock::root_daemon_client::Client { socket: &socket };
    let reply = client
        .inventory(
            "appInventorySnapshot",
            &inventory_request(&crate::native_ui::env("SB_ROOT_USER")),
        )
        .map_err(|_| error("package inventory unavailable"))?;
    if reply.code != 0 {
        return Err(invalid());
    }
    let names = installed_set(std::str::from_utf8(&reply.body).map_err(io::Error::other)?)?;
    Ok(names.into_iter().collect::<Vec<_>>().join("\n"))
}

#[test]
fn fresh_installed_names_are_all_or_nothing() -> Result {
    for bad in [
        "",
        "com.example\nbad entry",
        "../path",
        "ice.message\ncom.topjohnwu.magisk",
        "a.b\n\nc.d",
    ] {
        assert!(installed_set(bad).is_err());
    }
    let names = installed_set("com.demo\nice.message\nandroid\ncom.demo\ncom.topjohnwu.magisk\n")?;
    assert_eq!(
        names.into_iter().collect::<Vec<_>>(),
        ["android", "com.demo"]
    );
    Ok(())
}

fn archive_identity(path: &Path) -> Result<String> {
    if let Some(reply) =
        crate::speedscan::applist_web::snapshot("apk-identity", text(path)?, 8192, 90)
    {
        let row = reply?;
        if row.is_empty() || !clean(&row) {
            return Err(invalid());
        }
        return Ok(format!("{row}\n"));
    }
    // CLI-only fallback when no daemon can be reached.
    let mut cmd = Command::new(
        std::env::var_os("DEX_APP_PROCESS_BIN").unwrap_or_else(|| "/system/bin/app_process".into()),
    );
    cmd.arg(std::env::var_os("DEX_APP_PROCESS_BASE").unwrap_or_else(|| "/system/bin".into()))
        .args(["com.xayah.dex.HiddenApiUtil", "getPackageArchiveInfo"])
        .arg(path);
    crate::speedscan::command_lifecycle::parent_guard(&mut cmd);
    let (status, body) = crate::speedscan::applist_web::bounded_output(&mut cmd, 90)?;
    if !status.success() || !clean(body.trim_end_matches('\n')) {
        return Err(invalid());
    }
    Ok(body)
}

#[test]
fn catalog_inventory_admission() -> Result {
    assert!(installed_set("bad entry\n").is_err());
    assert!(installed_set("ice.message\n").is_err());
    assert_eq!(installed_set("android\norg.test\nandroid\n")?.len(), 2);
    Ok(())
}

fn catalog(j: &Session, args: &[String]) -> Result {
    use super::super::super::{archive_pipeline, restore_catalog as cat};
    let [kind, root, apps, media, user, script, skip] = args else {
        return Err(invalid());
    };
    let convert = match kind.as_str() {
        "Apkname" => false,
        "convert" => true,
        _ => return Err(invalid()),
    };
    let root = Path::new(root);
    let apps = Path::new(apps);
    let user = if user.is_empty() {
        catalog_user(script)
    } else {
        user
    };
    if !convert {
        ui("3", "列出全部資料夾內應用名與自定義目錄壓縮包名稱")?
    }
    let user_root = Path::new("/data/user/0");
    let user_root_valid = user_root.is_dir()
        && user_root
            .canonicalize()
            .is_ok_and(|p| p == user_root || p == Path::new("/data/data"));
    let socket = std::env::var("SB_ROOT_SOCKET").map_err(io::Error::other)?;
    let client = crate::unixsock::root_daemon_client::Client { socket: &socket };
    let (reply, details) = speedbackup_native_rs::read_pair(
        || {
            client
                .inventory("appInventorySnapshot", &inventory_request(user))
                .map_err(|_| error("package inventory unavailable"))
        },
        || cat::scan_details(root),
    )?;
    let reply = reply?;
    if reply.code != 0 {
        return fail("無法讀取已安裝應用清單");
    }
    let installed = std::str::from_utf8(&reply.body).map_err(io::Error::other)?;
    let present_pkgs = installed_set(installed)?;
    let inventory = cat::format_rows(details?, &present_pkgs)?;
    let mut seen = BTreeSet::new();
    let mut orphans = String::new();
    let mut renames = String::new();
    let mut rows = String::new();
    let mut failed = false;
    let mut index = 0;
    let mut skipped = 0usize;
    let mut errors = 0usize;
    for row in inventory.lines() {
        let fields = row.split('\t').collect::<Vec<_>>();
        let [archive, name, pkg, _] = fields.as_slice() else {
            return Err(invalid());
        };
        let path = Path::new(archive);
        let folder = path.parent().ok_or_else(invalid)?;
        let old = folder
            .file_name()
            .and_then(|v| v.to_str())
            .ok_or_else(invalid)?;
        if seen.contains(folder) {
            continue;
        }
        let (name, pkg) = if *name == "-" || *pkg == "-" {
            ui("0", &format!("{old}包名獲取失敗，解壓縮獲取包名中..."))?;
            let probe = j.root.join("base.apk");
            remove(text(&probe)?)?;
            if archive_pipeline::probe_base_apk(path, &probe).is_err() || !present(&probe) {
                ui("0", "APK 解壓縮失敗")?;
                skipped += 1;
                continue;
            }
            let response = archive_identity(&probe);
            fs::remove_file(probe)?;
            let Ok(body) = response else {
                ui("0", "appinfo輸出失敗")?;
                skipped += 1;
                continue;
            };
            let mut fields = body.split_whitespace();
            let (Some(label), Some(pkg)) = (fields.next(), fields.next()) else {
                ui("0", "appinfo輸出失敗")?;
                skipped += 1;
                continue;
            };
            (cat::safe_name(label, pkg), pkg.to_owned())
        } else {
            (name.to_string(), pkg.to_string())
        };
        if !helpers::is_alpha_pkg_name(&pkg) || !user_root_valid {
            ui("0", "包名不安全，略過此目錄")?;
            skipped += 1;
            continue;
        }
        seen.insert(folder.to_owned());
        let mut label = old.to_owned();
        if convert {
            match cat::rename_one(folder, &name, &pkg) {
                Ok(result) => {
                    if let Some((from, to)) = result {
                        renames.push_str(&format!("{from}\t{to}\t{pkg}\n"));
                        label = to;
                    }
                    ui("", &format!("資料夾名稱已處理：{old}"))?;
                }
                Err(_) => {
                    failed = true;
                    errors += 1;
                    ui("0", &format!("資料夾轉換失敗：{old}"))?;
                    continue;
                }
            }
        } else {
            let legacy = folder.join(format!("{pkg}.sh"));
            if legacy.symlink_metadata().is_ok_and(|m| m.is_file()) {
                fs::remove_file(legacy)?;
            }
            index += 1;
            ui_raw("", &format!("{index}:{name} {pkg}"))?;
            rows.push_str(&format!("{old}\t{pkg}\n"));
        }
        if !present_pkgs.contains(pkg.as_str()) {
            ui_raw(
                "",
                &format!(
                    "{name}{text0}{user}{text1}",
                    text0 = tr("已經不存在"),
                    text1 = tr("使用者中")
                ),
            )?;
            if folder.parent() == Some(root) {
                orphans.push_str(&format!("{label}\t{pkg}\t{}\n", text(&root.join(&label))?));
            }
        }
    }
    let converted = renames.lines().count();
    let records = j.root.join("records");
    if convert {
        fs::write(&records, renames)?;
        failed |= cat::retarget(&records, apps).is_err();
    } else {
        fs::write(&records, rows)?;
        cat::apps(&records, apps)?;
    }
    if apps.is_file() && !compare_catalog(root, apps)? && convert {
        failed = true;
    }
    cat::media(root, Path::new(media), !convert)?;
    if skip != "1" && !orphans.is_empty() {
        let hint = j.root.join("orphans");
        fs::write(&hint, orphans)?;
        if let Err(e) = local_session::orphans(j, root, apps, Some(&hint)) {
            log(&format!(
                "ORPHAN_BACKUP_CLEANUP_SKIP context=restore_list_regen error={e}"
            ))?;
        }
    }
    align_generated(apps)?;
    if convert {
        crate::speedscan::applist_web::tool_result(
            "convert",
            serde_json::json!({"converted":converted,"skipped":skipped,"failed":errors,"metadataOk":!failed,"total":seen.len()+skipped}),
        );
    }
    if failed {
        return Err(error("catalog conversion incomplete"));
    }
    Ok(())
}

fn selection_mode(cmd: &str) -> Option<&'static str> {
    match cmd {
        "backup" | "backup_update_apk" | "backup; exit" | "backup_update_apk; exit $?" => {
            Some("backup")
        }
        s if s.starts_with("remote_stream_restore") || s.starts_with("remote_download_restore") => {
            Some("remote")
        }
        s if s == "Restore" || s == "Restore; exit" || s.starts_with("ssaid_mode") => {
            Some("restore")
        }
        s if s.starts_with("Restore3") => Some("media"),
        _ => None,
    }
}
fn extras(mode: &str, root: &Path, ssaid: bool, values: &[String]) -> Result<String> {
    let [calls, messages, media, wifi, restore_calls, restore_messages] = values else {
        return Err(invalid());
    };
    let flag = |v: &String| {
        if matches!(v.as_str(), "true" | "1") {
            '1'
        } else {
            '0'
        }
    };
    Ok(match mode {
        "backup" => [calls, messages, media, wifi]
            .into_iter()
            .map(flag)
            .collect(),
        "restore" if !ssaid => {
            let option = |key: &str, v: &String| {
                if root.join(format!("communications/{key}.current")).is_file() {
                    flag(v)
                } else {
                    '-'
                }
            };
            format!(
                "{}{}--",
                option("calls", restore_calls),
                option("messages", restore_messages)
            )
        }
        _ => "----".into(),
    })
}
struct PreparingPage {
    child: super::super::super::command_lifecycle::OwnedChild,
    state: PathBuf,
}
impl PreparingPage {
    fn start(dir: &Path, mode: &str, ssaid: bool) -> Result<Self> {
        let input = dir.join("preparing");
        let title = tr("正在同步清單…");
        let cancel = tr("取消");
        fs::write(&input, format!("{title}\nMODE\tprompt\t1\nMODE\tpreparing\t1\nCHOICE\t0\t{cancel}\nROLE\t0\taction\n"))?;
        let log = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(dir.join("ui.log"))?;
        let mut cmd = Command::new("/proc/self/exe");
        cmd.arg0("speedscan")
            .arg("menu-web")
            .arg(input)
            .arg(dir.join("preparing-result"))
            .arg("--open")
            .env("SPEEDBACKUP_SELECTION_FLOW", mode)
            .env("SPEEDBACKUP_SSAID_SELECTION", if ssaid { "1" } else { "0" })
            .env("SPEEDBACKUP_SELECTION_REPORT", dir)
            .stdin(Stdio::null())
            .stdout(log.try_clone()?)
            .stderr(log);
        Self::spawn(dir, cmd)
    }
    fn spawn(dir: &Path, mut cmd: Command) -> Result<Self> {
        use super::super::super::command_lifecycle::{parent_guard, OwnedChild};
        parent_guard(&mut cmd);
        let page = Self {
            child: OwnedChild::spawn(&mut cmd)?,
            state: dir.join("state"),
        };
        let id = page.child.id();
        let birth = crate::unixsock::root_daemon_client::birth(id).ok_or_else(invalid)?;
        let opened = dir.join("opened");
        if speedbackup_native_rs::event_condition::path_pid(
            &opened,
            "exists",
            id as i32,
            &birth.to_string(),
            std::time::Duration::from_secs(40),
        ) != 0
            || !opened.symlink_metadata()?.is_file()
        {
            return Err(error("selection preparation did not open"));
        }
        Ok(page)
    }
    fn finish(mut self, state: &str) -> Result<u8> {
        // Keep the UI's 15 second native-open handshake, with bounded teardown.
        super::super::super::publish_file::publish_bytes_guarded(
            state.as_bytes(),
            &self.state,
            Some(0o600),
            false,
            &mut || Ok(()),
        )?;
        let status = super::super::super::command_lifecycle::wait_checked(
            &mut self.child,
            std::time::Duration::from_secs(40),
            || Ok(()),
        )?;
        Ok(status.code().unwrap_or(65) as u8)
    }
}
impl Drop for PreparingPage {
    fn drop(&mut self) {
        if !matches!(self.child.try_wait(), Ok(Some(_))) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}
fn selector_inventory(dir: &Path) -> u8 {
    use crate::unixsock::root_daemon_client::{current_user, Client};
    let Ok(socket) = std::env::var("SB_ROOT_SOCKET") else {
        return 125;
    };
    let client = Client { socket: &socket };
    let Ok(reply) = client.inventory(
        "appInventoryGetlist",
        &[current_user(), String::new(), "refresh".into()],
    ) else {
        return 125;
    };
    if reply.code != 0 {
        return reply.code;
    }
    u8::from(
        super::super::super::publish_file::publish_bytes_guarded(
            &reply.body,
            &dir.join("inventory"),
            Some(0o600),
            false,
            &mut || Ok(()),
        )
        .is_err(),
    )
}
pub(super) fn align_generated(path: &Path) -> Result {
    let user = std::env::var("SPEEDBACKUP_HOST_USER").unwrap_or_else(|_| "0".into());
    let dir = PathBuf::from(format!("/data/media/{user}/Download"));
    if user.parse::<u32>().is_err() || publish_file::align_list_owner(path, &dir).is_err() {
        log(&format!(
            "GENERATED_LIST_OWNER_WARNING rc=1 path={}",
            path.display()
        ))?;
        ui_raw(
            "0",
            &format!(
                "{}{}（rc=1）",
                tr("清單內容已保留，但擁有者對齊失敗："),
                path.display()
            ),
        )?;
    }
    Ok(())
}
fn sync_restore(root: &Path, report: &Path) -> Result {
    let targets = [("appList.json", "apps"), ("mediaList.json", "media")];
    for (file, kind) in targets {
        crate::speedscan::applist_web::sync_selection(&[
            "--sync".into(),
            text(&root.join(file))?.into(),
            text(&report.join(kind))?.into(),
            kind.into(),
        ])?;
    }
    for (file, _) in targets {
        align_generated(&root.join(file))?;
    }
    Ok(())
}
fn regenerate(j: &Session, root: &Path, report: &Path, user: &str) -> Result {
    catalog(
        j,
        &[
            "Apkname".into(),
            text(root)?.into(),
            text(&report.join("apps"))?.into(),
            text(&report.join("media"))?.into(),
            user.into(),
            String::new(),
            "1".into(),
        ],
    )?;
    sync_restore(root, report)
}
pub(super) fn download_lists(j: &Session, root: &Path) -> Result {
    let fallback = crate::unixsock::root_daemon_client::current_user();
    let name = root
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(invalid)?;
    let user = name
        .strip_prefix("Backup_zstd_")
        .map(|s| &s[..s.bytes().take_while(u8::is_ascii_digit).count()])
        .filter(|s| !s.is_empty())
        .unwrap_or(&fallback);
    let report = Scope::child(j.tmp, "download-lists")?;
    regenerate(j, root, &report.0, user)
}
// Transfer ownership only after the launcher acknowledges the entire selection.
#[derive(Default)]
struct Receipts {
    files: Vec<PathBuf>,
    modules: Option<PathBuf>,
    handed_off: bool,
}
impl Receipts {
    fn copy(&mut self, from: &Path, to: &Path) -> Result {
        let mut source = fs::OpenOptions::new()
            .read(true)
            .custom_flags(
                speedbackup_native_rs::O_NOFOLLOW_NATIVE | speedbackup_native_rs::O_NONBLOCK,
            )
            .open(from)?;
        if !source.metadata()?.is_file() {
            return Err(invalid());
        }
        let mut dest = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(to)?;
        self.files.push(to.to_owned());
        io::copy(&mut source, &mut dest)?;
        dest.sync_all()
    }
}
impl Drop for Receipts {
    fn drop(&mut self) {
        if !self.handed_off {
            for path in &self.files {
                let _ = fs::remove_file(path);
            }
            if let Some(dir) = &self.modules {
                let _ = fs::remove_dir_all(dir);
            }
        }
    }
}
#[test]
fn picker_receipts_fail_closed() -> Result {
    let root = Scope::child(&std::env::temp_dir(), "picker-receipts")?;
    let src = root.0.join("input");
    let dst = root.0.join("dest");
    let other = root.0.join("other");
    fs::write(&src, "approved")?;
    fs::write(&other, "original")?;
    {
        let mut staged = Receipts::default();
        staged.copy(&src, &dst)?;
        assert!(staged.copy(&src, &other).is_err());
    }
    assert!(!dst.exists());
    assert_eq!(read(&other)?, "original");
    Ok(())
}
fn picker_blacklist(root: &Path, value: &str) -> Result<String> {
    let android = ["/storage/emulated", "/data/media"].iter().any(|base| {
        let Ok(relative) = root.strip_prefix(base) else {
            return false;
        };
        let mut components = relative.iter();
        components.next().is_some_and(|id| {
            !id.is_empty() && id.as_encoded_bytes().iter().all(u8::is_ascii_digit)
        }) && components.next() == Some(std::ffi::OsStr::new("Android"))
    });
    if android || root.starts_with("/sdcard/Android") {
        return Err(invalid());
    }
    match value {
        "1" | "true" | "True" | "TRUE" => Ok("true".into()),
        "0" | "false" | "False" | "FALSE" => Ok("false".into()),
        _ => Err(invalid()),
    }
}

fn edit_selection(
    report: &Path,
    mode: &str,
    root: &Path,
    list: &str,
    before: &str,
    offered: &str,
    ssaid: bool,
) -> Result<u8> {
    use super::super::super::command_lifecycle::{parent_guard, OwnedChild};
    let apps = matches!(mode, "backup" | "restore");
    let mut cmd = Command::new("/proc/self/exe");
    cmd.arg0("speedscan")
        .arg(if apps { "applist-web" } else { "selection-web" })
        .arg(list)
        .arg("--open")
        .arg(crate::unixsock::root_daemon_client::current_user());
    if apps {
        cmd.arg(root).arg(mode).arg("apps");
    } else {
        cmd.arg(mode);
    }
    let origin = if mode == "remote" {
        {
            let link = Endpoint::current()?;
            format!("{}|{}|{}", link.protocol, link.raw, link.user)
        }
    } else if std::env::var("SB_PICKER_SCHEDULE").is_ok_and(|s| !s.is_empty()) {
        std::env::var("SB_SCHEDULE_ORIGIN").map_err(io::Error::other)?
    } else {
        text(root)?.to_owned()
    };
    let output = fs::OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .custom_flags(speedbackup_native_rs::O_NOFOLLOW_NATIVE | speedbackup_native_rs::O_NONBLOCK)
        .open(report.join("ui.log"))?;
    cmd.env("SPEEDBACKUP_SELECTION_ORIGIN", origin)
        .env("SPEEDBACKUP_SELECTION_BEFORE", before)
        .env("SPEEDBACKUP_SELECTION_REPORT", report)
        .env("SPEEDBACKUP_SELECTION_FLOW", mode)
        .env("SPEEDBACKUP_PICKER_EXTRAS", offered)
        .env("SPEEDBACKUP_SSAID_SELECTION", if ssaid { "1" } else { "0" })
        .stdin(Stdio::null())
        .stdout(output.try_clone()?)
        .stderr(output);
    parent_guard(&mut cmd);
    let status = OwnedChild::spawn(&mut cmd)?.wait()?;
    Ok(status.code().unwrap_or(65) as u8)
}

#[path = "../ui/selection_report.rs"]
mod selection_report;
fn selection(j: &mut Session, args: &[String]) -> Result {
    let [command, root, values @ ..] = args else {
        return Err(invalid());
    };
    let mode = selection_mode(command).unwrap_or("");
    let stage = match mode {
        "backup" => "取得本機應用並合併既有清單",
        "remote" => "取得遠端備份並同步清單",
        _ => "掃描本機備份清單",
    };
    let owner = selection_report::Report::open(j, mode, stage)?;
    if mode.is_empty() {
        return writeln!(io::stdout().lock(), "none");
    }
    let ssaid = command.starts_with("ssaid_mode");
    let root = Path::new(root);
    let report = owner.path().to_owned();
    let mut page = PreparingPage::start(&report, mode, ssaid)?;
    let cancel = |rc: u8| -> Result { session_code(if rc == 21 { "21" } else { "130" }) };
    let list = match mode {
        "backup" => {
            let schedule = std::env::var("SB_PICKER_SCHEDULE").unwrap_or_default();
            if schedule.is_empty() {
                crate::speedscan::applist_web::resolve_list(
                    root,
                    &std::env::var("SB_PICKER_LIST").unwrap_or_default(),
                )?
            } else {
                PathBuf::from(schedule)
            }
        }
        "media" => root.join("mediaList.json"),
        "remote" => root.join("appList_network.json"),
        _ => root.join("appList.json"),
    };
    if mode != "backup" {
        let old = match list.symlink_metadata() {
            Ok(m) if m.is_file() => fs::read(&list)?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
            _ => return Err(invalid()),
        };
        fs::write(report.join("old"), old)?;
    }
    let list = text(&list)?;
    let (snapshot, started) = startup::with_snapshot(j.tmp, || {
        crate::speedscan::applist_web::selection_revision(Path::new(list))
    })?;
    let before = snapshot.unwrap_or_else(|_| "missing".into());
    let mut rc = u8::from(started.is_err() && mode != "remote");
    let mut blackmode = String::new();
    if mode == "backup" {
        match picker_blacklist(
            root,
            &std::env::var("SB_PICKER_BLACK_MODE").unwrap_or_default(),
        ) {
            Ok(value) => blackmode = value,
            Err(_) => rc = 2,
        }
    }
    let mut remote_inventory = None;
    if rc == 0 {
        let user = crate::unixsock::root_daemon_client::current_user();
        let prepared = match mode {
            "backup" => {
                let env = |key| std::env::var(key).unwrap_or_default();
                list_session::generate(
                    j,
                    &[
                        list.into(),
                        env("SB_PICKER_WHITE"),
                        env("SB_PICKER_BLACK"),
                        blackmode,
                        user,
                        env("SB_PICKER_SYSTEM"),
                        "1".into(),
                        text(&report)?.into(),
                    ],
                )
            }
            "remote" => {
                let base = std::env::var("SB_PICKER_BACKUP").map_err(io::Error::other)?;
                let suffix = std::env::var("SB_PICKER_SUFFIX").unwrap_or_default();
                let (inventory, result) = speedbackup_native_rs::read_pair(
                    || selector_inventory(&report),
                    || {
                        j.open_catalog("catalog").and_then(|_| {
                            j.catalog(&[base.clone(), suffix.clone(), list.into()], Some(&report))
                        })
                    },
                )?;
                remote_inventory = Some(inventory);
                result
            }
            _ => regenerate(j, root, &report, &user),
        };
        if let Err(e) = prepared {
            log(&format!("SELECTION_SYNC_FAILED mode={mode} error={e}"))?;
            rc = 65;
        }
    }
    if rc != 0 {
        if let Err(e) = page.finish("failed") {
            let _ = log(&format!("SELECTION_PREPARATION_CLOSE_FAILED error={e}"));
        }
        owner.failure(rc)?;
        return cancel(130);
    }
    if matches!(mode, "restore" | "remote") {
        if let Some(status) = page.child.try_wait()? {
            return cancel(status.code().unwrap_or(65) as u8);
        }
        // The session thread alone owns the event channel. Optional badges
        // are fetched on an independent RootDaemon socket and joined before cleanup.
        let (timeline, inventory) = if let Some(rc) = remote_inventory {
            (timeline_session::picker(j, mode, list, &report, ""), rc)
        } else {
            std::thread::scope(|scope| {
                let worker = std::thread::Builder::new()
                    .name("picker-inventory".into())
                    .spawn_scoped(scope, || selector_inventory(&report));
                let timeline = timeline_session::picker(j, mode, list, &report, "");
                let inventory = worker.ok().and_then(|h| h.join().ok()).unwrap_or(125);
                (timeline, inventory)
            })
        };
        log(&format!("SELECTION_INVENTORY_JOIN rc={inventory}"))?;
        if timeline.is_err() {
            fs::write(
                report.join("timeline-error"),
                tr("時間軸帳號選項讀取失敗；請重新同步後再設定跨帳號恢復。"),
            )?;
        }
    } else if mode == "media" {
        let _ = selector_inventory(&report);
    }
    let rc = page.finish("ready")?;
    if rc != 0 {
        return cancel(rc);
    }
    let offered = extras(mode, root, ssaid, values)?;
    let rc = edit_selection(&report, mode, root, list, &before, &offered, ssaid)?;
    if rc != 20 {
        return cancel(rc);
    }
    let confirmed = if offered != "----" {
        let raw = read(&report.join("extras"))?;
        let flags = raw.trim_end_matches('\n');
        if flags.len() != 4 || !flags.bytes().all(|c| matches!(c, b'0' | b'1' | b'-')) {
            return Err(invalid());
        }
        flags.to_owned()
    } else {
        String::new()
    };
    let mut receipts = Receipts::default();
    let suffix = report
        .file_name()
        .and_then(|s| s.to_str())
        .and_then(|s| s.strip_prefix("selection-flow."))
        .ok_or_else(invalid)?;
    if suffix.is_empty() || !suffix.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err(invalid());
    }
    let mut approved = String::new();
    if mode == "remote" || ssaid {
        let path = j.tmp.join(format!("selection-approved.{suffix}"));
        receipts.copy(&report.join("approved"), &path)?;
        approved = text(&path)?.to_owned();
    }
    let choice = report.join("timeline-choice");
    let mut timeline = String::new();
    if choice.try_exists()? || choice.is_symlink() {
        let path = j.tmp.join(format!("timeline-choice.{suffix}"));
        receipts.copy(&choice, &path)?;
        timeline = text(&path)?.to_owned();
    }
    let mut modules = String::new();
    if mode == "backup" {
        let path = j.tmp.join(format!("module-facts.{suffix}"));
        fs::DirBuilder::new().mode(0o700).create(&path)?;
        receipts.modules = Some(path.clone());
        crate::speedscan::applist_web::selection_plan::build_module_map(
            text(&report.join("inventory"))?,
            &path,
        )?;
        modules = text(&path)?.to_owned();
    }
    // Publish a single terminal result. No controller requests are accepted
    // after the picker closes. The caller refreshes settings before use.
    let fields = [mode, &confirmed, &approved, &timeline, &modules, "ready"];
    if fields.iter().any(|s| !clean(s)) {
        return Err(invalid());
    }
    let mut output = io::stdout().lock();
    writeln!(output, "{}", fields.join("\x1c"))?;
    output.flush()?;
    receipts.handed_off = true;
    Ok(())
}
#[cfg(test)]
mod additional_tests {
    use super::*;
    #[test]
    fn picker_fixture_child() -> Result {
        let Some(dir) = std::env::var_os("SB_TEST_PICKER_DIR") else {
            return Ok(());
        };
        let dir = PathBuf::from(dir);
        fs::write(dir.join("opened"), "1")?;
        let state = dir.join("state");
        let start = Instant::now();
        while !state.exists() {
            if start.elapsed().as_secs() > 5 {
                return Err(invalid());
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        let value = read(&state)?;
        fs::write(dir.join("observed"), value)?;
        Ok(())
    }
    #[test]
    fn preparation_closes_and_reaps() -> Result {
        for action in ["ready", "failed", "cancel"] {
            let dir = std::env::temp_dir().join(format!("picker-{action}-{}", std::process::id()));
            fs::create_dir(&dir)?;
            let mut command = Command::new("/proc/self/exe");
            command
                .arg("picker_fixture_child")
                .env("SB_TEST_PICKER_DIR", &dir)
                .stdin(Stdio::null())
                .stdout(Stdio::null());
            let page = PreparingPage::spawn(&dir, command)?;
            let pid = page.child.id();
            let start = crate::unixsock::root_daemon_client::birth(pid);
            if action == "cancel" {
                drop(page);
                assert_ne!(crate::unixsock::root_daemon_client::birth(pid), start);
            } else {
                assert_eq!(page.finish(action)?, 0);
                assert_eq!(read(&dir.join("observed"))?, action);
                fs::remove_file(dir.join("observed"))?;
                fs::remove_file(dir.join("state"))?;
            }
            fs::remove_file(dir.join("opened"))?;
            fs::remove_dir(dir)?;
        }
        Ok(())
    }
    #[test]
    fn brand_merge_keeps_first_entry() {
        let mut seen = std::collections::HashSet::new();
        let mut rows = String::new();
        for row in ["`Model`: Name", "`Model`: Duplicate", "`Code`: Name: Plus"] {
            super::super::super::super::backup_helpers::append_models(
                [row.to_owned()],
                &mut seen,
                &mut rows,
            );
        }
        assert_eq!(rows, "\"Model\" \"Name\"\n\"Code\" \"Name:Plus\"\n");
    }
    #[test]
    fn cleanup_preserves_published_maps() -> io::Result<()> {
        let dir = std::env::temp_dir().join(format!("prescan-cleanup-{}", std::process::id()));
        fs::create_dir(&dir)?;
        let direct = dir.join(".appstate_direct_snapshot.ndjson");
        let published = dir.join(".pkg_appstate");
        fs::write(&direct, b"partial")?;
        fs::write(&published, b"old")?;
        cleanup_direct(&dir)?;
        cleanup_direct(&dir)?;
        assert!(!direct.exists());
        assert_eq!(fs::read(&published)?, b"old");
        fs::remove_file(published)?;
        fs::remove_dir(dir)
    }
    #[test]
    fn summary_validation() {
        let s="APPSTATE_DIRECT_SUMMARY\t1\t2\tpolicy\torder\t1\t1\t0\t0\t32\t1\t0\t1\t2\t3\t4\t5\t6\t7\t8\tpublished=1";
        assert!(direct_stats(s, 1).is_some());
        assert!(direct_stats(s, 2).is_none());
        assert!(direct_stats(&s.replace("32", "invalid"), 1).is_none());
        assert!(direct_stats("APPSTATE_DIRECT_SUMMARY", 1).is_none());
    }
    #[test]
    fn blacklist_validation() -> Result {
        assert_eq!(
            picker_blacklist(Path::new("/data/local/backup"), "TRUE")?,
            "true"
        );
        assert_eq!(
            picker_blacklist(Path::new("/sdcard/AndroidBackup"), "0")?,
            "false"
        );
        assert!(picker_blacklist(Path::new("/sdcard/Android/data"), "0").is_err());
        assert!(picker_blacklist(Path::new("/storage/emulated/11/Android/data"), "1").is_err());
        assert!(picker_blacklist(Path::new("/data/media/10/Android/obb"), "1").is_err());
        assert!(picker_blacklist(Path::new("/data"), "yes").is_err());
        Ok(())
    }
    #[test]
    fn selection_routes() {
        assert_eq!(selection_mode("ssaid_mode; exit"), Some("restore"));
        assert_eq!(
            selection_mode("remote_download_restore; exit"),
            Some("remote")
        );
        assert_eq!(selection_mode("backup; exit now"), None);
        assert_eq!(selection_mode("Restore3; exit"), Some("media"));
        assert_eq!(catalog_user("/x/Backup_zstd_10_a/start.sh"), "10");
        assert_eq!(catalog_user("/x/Backup_tar_33/start.sh"), "33");
    }
}
