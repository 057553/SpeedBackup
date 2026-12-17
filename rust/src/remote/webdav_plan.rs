//! Local WebDAV planning and validation. Network I/O remains with Dex.
use std::{
    collections::{BTreeSet, HashSet},
    fs::{self, File, OpenOptions},
    io::{self, BufRead, BufReader, BufWriter, Read, Write},
    path::Path,
};

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid WebDAV plan or receipt")
}
fn create(path: &Path) -> io::Result<BufWriter<File>> {
    Ok(BufWriter::new(
        OpenOptions::new().create_new(true).write(true).open(path)?,
    ))
}
pub(super) fn valid(s: &str) -> bool {
    !s.is_empty()
        && !s.contains(['\t', '\n', '\r', '\0'])
        && s.split('/').all(|p| !matches!(p, "" | "." | ".."))
}
fn size_label(n: u64) -> String {
    let n = n as f64;
    if n >= 1073741824.0 {
        format!("{:.2}GB", n / 1073741824.0)
    } else if n >= 1048576.0 {
        format!("{:.1}MB", n / 1048576.0)
    } else if n >= 1024.0 {
        format!("{:.0}KB", n / 1024.0)
    } else {
        format!("{n}B")
    }
}
// Materialize only the manifests actually consumed by Dex. The index is written
// in input order, and is not usable until prepare publishes the final summary.
struct Batches<'a> {
    work: &'a Path,
    index: BufWriter<File>,
    number: usize,
    top: String,
    kind: &'static str,
    rows: usize,
    bytes: u128,
    manifest: Vec<u8>,
}

impl<'a> Batches<'a> {
    fn new(work: &'a Path) -> io::Result<Self> {
        Ok(Self {
            work,
            index: create(&work.join("batches"))?,
            number: 0,
            top: String::new(),
            kind: "",
            rows: 0,
            bytes: 0,
            manifest: Vec::new(),
        })
    }

    fn add(&mut self, base: &str, rel: &str, file: &str, bytes: u64) -> io::Result<()> {
        let (top, kind) = rel
            .split_once('/')
            .map_or((rel, "file"), |(dir, _)| (dir, "dir"));
        if top != self.top || self.rows == 12 {
            self.flush_batch()?;
        }
        if self.rows == 0 {
            self.top = top.to_owned();
            self.kind = kind;
        }
        writeln!(self.manifest, "{base}/{rel}\t{file}")?;
        self.rows += 1;
        self.bytes += u128::from(bytes);
        Ok(())
    }

    fn flush_batch(&mut self) -> io::Result<()> {
        if self.rows == 0 {
            return Ok(());
        }
        self.number += 1;
        let path = self.work.join(format!("put.{}", self.number));
        let mut file = create(&path)?;
        file.write_all(&self.manifest)?;
        file.flush()?;
        writeln!(
            self.index,
            "{}\t{}\t{}\t{}\t{}",
            self.number, self.kind, self.rows, self.bytes, self.top
        )?;
        self.manifest.clear();
        self.rows = 0;
        self.bytes = 0;
        Ok(())
    }

    fn finish(mut self) -> io::Result<()> {
        self.flush_batch()?;
        self.index.flush()
    }
}

pub(super) fn prepare(
    list: &Path,
    root: &Path,
    base: &str,
    work: &Path,
    parallel: bool,
) -> io::Result<()> {
    if !root.is_absolute() || !valid(base) || !std::fs::symlink_metadata(work)?.is_dir() {
        return Err(invalid());
    }
    let input = BufReader::new(super::workflow::read_regular(list)?);
    let mut ledger = super::upload_ledger::Ledger::new(work)?;
    let mut payload = create(&work.join("payload"))?;
    let mut media = create(&work.join("media"))?;
    let mut batches = parallel.then(|| Batches::new(work)).transpose()?;
    let mut directories = BTreeSet::new();
    let mut tops = HashSet::new();
    let (mut count, mut bytes, mut has_media) = (0usize, 0u128, false);
    super::ordered_stat::visit(input, |path, stat| {
        let file = std::str::from_utf8(path).map_err(|_| invalid())?;
        let m = stat?;
        if !m.is_file() {
            return Err(invalid());
        }
        let rel = Path::new(file)
            .strip_prefix(root)
            .ok()
            .and_then(Path::to_str)
            .filter(|s| valid(s))
            .ok_or_else(invalid)?;
        if let Some((dir, _)) = rel.rsplit_once('/') {
            directories.insert(dir.to_owned());
        }
        let top = rel.split('/').next().ok_or_else(invalid)?;
        if top != "wifi" {
            tops.insert(top.to_owned());
        }
        if rel == "Media/app_details.json" {
            if has_media {
                return Ok(());
            }
            has_media = true;
            writeln!(media, "{file}")?;
        } else {
            if let Some(writer) = &mut batches {
                writer.add(base, rel, file, m.len())?;
            }
            writeln!(payload, "{}\t{}\t{file}", m.len(), size_label(m.len()))?;
        }
        ledger.add(path, &m)?;
        count += 1;
        bytes += u128::from(m.len());
        Ok(())
    })?;
    if let Some(writer) = batches {
        writer.finish()?;
    }
    ledger.finish()?;
    payload.flush()?;
    media.flush()?;
    let mut dirs = create(&work.join("dirs"))?;
    for dir in directories {
        writeln!(dirs, "{base}/{dir}")?;
    }
    dirs.flush()?;
    // The consumer may open these files only after command success.
    let mut summary = create(&work.join("summary"))?;
    writeln!(summary, "{count} {bytes} {}", tops.len())?;
    summary.flush()
}
fn read(path: &str) -> io::Result<String> {
    // Bound both managed PUT receipts and the small WiFi sidecar manifest.
    let mut s = String::new();
    super::workflow::read_regular(Path::new(path))?
        .take(1024 * 1024 + 1)
        .read_to_string(&mut s)?;
    if s.len() > 1024 * 1024 || !s.ends_with('\n') || s.contains(['\r', '\0']) {
        return Err(invalid());
    }
    Ok(s)
}
struct Receipt<'a> {
    status: &'a str,
    remote: &'a str,
    local: &'a str,
    code: &'a str,
}

fn verify<'a>(manifest: &str, reply: &'a str, rc: i32) -> io::Result<Vec<Receipt<'a>>> {
    let mut receipts = Vec::with_capacity(12);
    let mut expected = HashSet::new();
    for line in manifest.lines() {
        let (remote, local) = line.split_once('\t').ok_or_else(invalid)?;
        if !valid(remote)
            || !local.starts_with('/')
            || local.contains('\t')
            || !expected.insert((remote, local))
        {
            return Err(invalid());
        }
    }
    let total = expected.len();
    if !(1..=12).contains(&total) {
        return Err(invalid());
    }
    let (mut success, mut failures, mut summary, mut parents) = (0usize, 0usize, false, false);
    for line in reply.lines() {
        if summary {
            return Err(invalid());
        }
        let fields: Vec<_> = line.split('\t').collect();
        match fields.as_slice() {
            ["PARENTS", ..] if !parents && expected.len() == total => parents = true,
            ["SUMMARY", n, ok, bad, ..] if expected.is_empty() => {
                if *n != format!("total={total}")
                    || *ok != format!("ok={success}")
                    || *bad != format!("failed={failures}")
                {
                    return Err(invalid());
                }
                summary = true;
            }
            [status, remote, local, code, _] => {
                if !expected.remove(&(*remote, *local))
                    || code.is_empty()
                    || !code.bytes().all(|c| c.is_ascii_digit())
                {
                    return Err(invalid());
                }
                receipts.push(Receipt {
                    status,
                    remote,
                    local,
                    code,
                });
                let good = code.len() == 3 && code.starts_with('2');
                match (*status, good) {
                    ("OK", true) => success += 1,
                    ("FAIL" | "RETRY", false) => failures += 1,
                    _ => return Err(invalid()),
                }
            }
            _ => return Err(invalid()),
        }
    }
    if !summary || rc != 0 && failures == 0 {
        return Err(invalid());
    }
    Ok(receipts)
}

// Emit no success until the entire reply, including the terminal SUMMARY, is valid.
pub(super) fn actions(
    manifest: &str,
    reply: &str,
    rc: i32,
    base: &str,
    out: &mut dyn Write,
) -> io::Result<()> {
    if !valid(base) {
        return Err(invalid());
    }
    let rows = verify(manifest, reply, rc)?;
    let prefix = format!("{base}/");
    if rows.iter().any(|row| !row.remote.starts_with(&prefix)) {
        return Err(invalid());
    }
    for row in rows {
        writeln!(
            out,
            "{}\t{}\t{}\t{}",
            row.status,
            &row.remote[prefix.len()..],
            row.local,
            row.code
        )?;
    }
    Ok(())
}
// Dex putBatchRel preserves input order, even with concurrent workers.
// The WiFi batch must contain the required JSON and every visible sidecar.
pub(super) fn wifi_plan(root: &Path) -> io::Result<(String, Vec<(String, u64)>)> {
    if !root.is_absolute() || !fs::symlink_metadata(root)?.is_dir() {
        return Err(invalid());
    }
    let mut files = Vec::new();
    let mut required = false;
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        let name = entry.file_name().into_string().map_err(|_| invalid())?;
        if name.starts_with('.') {
            continue;
        }
        let m = fs::symlink_metadata(entry.path())?;
        if m.is_dir() {
            continue;
        }
        if !m.is_file() || !valid(&name) || name.contains("..") || name.trim_end() != name {
            return Err(invalid());
        }
        if name == "wifi.json" {
            required = m.len() > 0;
        }
        files.push((format!("wifi/{name}"), m.len()));
    }
    if !required {
        return Err(invalid());
    }
    files.sort_unstable();
    let mut manifest = String::new();
    for (rel, _) in &files {
        let path = root.join(&rel["wifi/".len()..]);
        let path = path.to_str().ok_or_else(invalid)?;
        if path.contains(['\r', '\n', '\t']) {
            return Err(invalid());
        }
        manifest.push_str(&format!("{rel}\t{path}\n"));
        if manifest.len() > 1024 * 1024 {
            return Err(invalid());
        }
    }
    Ok((manifest, files))
}

pub(super) fn wifi_confirm(
    root: &Path,
    manifest: &str,
    reply: &str,
    cache: &Path,
) -> io::Result<usize> {
    let (current, files) = wifi_plan(root)?;
    if current != manifest {
        return Err(invalid());
    }
    let mut receipts = reply.lines();
    for (rel, len) in &files {
        let mut row = receipts.next().ok_or_else(invalid)?.split('\t');
        let code = match (row.next(), row.next(), row.next(), row.next(), row.next()) {
            (Some(name), Some(code), Some(size), Some("OK"), None)
                if name == rel && size == len.to_string() =>
            {
                code
            }
            _ => return Err(invalid()),
        };
        if code.len() != 3 || !code.starts_with('2') || !code.bytes().all(|b| b.is_ascii_digit()) {
            return Err(invalid());
        }
    }
    let n = files.len();
    let summary = format!("SUMMARY\t200\t{n}\tok={n} fail=0");
    if receipts.next() != Some(summary.as_str()) || receipts.next().is_some() {
        return Err(invalid());
    }
    // Only update a listing already initialized by the current job.
    let f = match super::workflow::read_regular(cache) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(n),
        Err(e) => return Err(e),
    };
    let mut seen = HashSet::new();
    let mut merged = Vec::new();
    for item in BufReader::new(f)
        .split(b'\n')
        .chain(files.into_iter().map(|(rel, _)| Ok(rel.into_bytes())))
    {
        let item = item?;
        if !seen.contains(&item) {
            merged.extend_from_slice(&item);
            merged.push(b'\n');
            seen.insert(item);
        }
    }
    super::publish_file::publish_bytes_guarded(&merged, cache, Some(0o600), false, &mut || Ok(()))?;
    Ok(n)
}

pub fn run(args: &[String]) -> io::Result<()> {
    match args {
        [op, root] if op == "webdav-wifi-plan" => io::stdout()
            .lock()
            .write_all(wifi_plan(Path::new(root))?.0.as_bytes()),
        [op, root, manifest, reply, cache] if op == "webdav-wifi-confirm" => {
            let n = wifi_confirm(
                Path::new(root),
                &read(manifest)?,
                &read(reply)?,
                Path::new(cache),
            )?;
            writeln!(io::stdout().lock(), "{n}")
        }
        [op, list, root, base, work]
            if matches!(op.as_str(), "webdav-plan" | "webdav-plan-batched") =>
        {
            prepare(
                Path::new(list),
                Path::new(root),
                base,
                Path::new(work),
                op == "webdav-plan-batched",
            )
        }
        [op, manifest, reply, rc, base] if op == "webdav-batch-actions" => {
            let mut output = BufWriter::new(io::stdout().lock());
            actions(
                &read(manifest)?,
                &read(reply)?,
                rc.parse().map_err(|_| invalid())?,
                base,
                &mut output,
            )?;
            output.flush()
        }
        [op, manifest, reply, rc] if op == "webdav-check-batch" => verify(
            &read(manifest)?,
            &read(reply)?,
            rc.parse().map_err(|_| invalid())?,
        )
        .map(|_| ()),
        _ => Err(invalid()),
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn wifi_requires_all_receipts_before_cache_update() {
        let root = std::env::temp_dir().join(format!(
            "sb-wifi-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let stage = root.join("test fixture");
        fs::create_dir_all(&stage).unwrap();
        fs::write(stage.join("wifi.json"), []).unwrap();
        assert!(wifi_plan(&stage).is_err());
        fs::write(stage.join("wifi.json"), b"{}").unwrap();
        fs::write(stage.join("a b"), b"test").unwrap();
        fs::write(stage.join(".hidden"), b"ignored").unwrap();
        let (plan, files) = wifi_plan(&stage).unwrap();
        assert_eq!(files.len(), 2);
        let cache = root.join("cache");
        let good =
            "wifi/a b\t201\t4\tOK\nwifi/wifi.json\t204\t2\tOK\nSUMMARY\t200\t2\tok=2 fail=0\n";
        let check = |s: &str| wifi_confirm(&stage, &plan, s, &cache);
        assert_eq!(check(good).unwrap(), 2);
        assert!(!cache.exists());
        let original = b"old\nwifi/a b\nold\n";
        fs::write(&cache, original).unwrap();
        for bad in [
            good.replace("wifi/wifi.json", "wifi/a b"),
            good.replace("201", "500"),
            good.replace("204\t2", "204\t3"),
            good.replace("ok=2", "ok=1"),
            good.split("SUMMARY").next().unwrap().to_owned(),
            good.replace("wifi/a b\t201\t4\tOK\n", ""),
            format!("{good}{good}"),
        ] {
            assert!(check(&bad).is_err());
            assert_eq!(fs::read(&cache).unwrap(), original);
        }
        assert_eq!(check(good).unwrap(), 2);
        assert_eq!(
            fs::read(&cache).unwrap(),
            b"old\nwifi/a b\nwifi/wifi.json\n"
        );
        std::os::unix::fs::symlink(&cache, stage.join("link")).unwrap();
        assert!(wifi_plan(&stage).is_err());
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn batches_preserve_order_limits_and_large_sizes() -> io::Result<()> {
        let dir = std::env::temp_dir().join(format!("sb-webdav-groups-{}", std::process::id()));
        fs::create_dir(&dir)?;
        let mut plan = Batches::new(&dir)?;
        for i in 0..13 {
            plan.add(
                "B",
                &format!("A B/{i}"),
                &format!("/data/A B/{i}"),
                u64::MAX,
            )?;
        }
        plan.add("B", "index", "/data/index", 3)?;
        plan.finish()?;
        assert_eq!(
            fs::read_to_string(dir.join("batches"))?,
            format!(
                "1\tdir\t12\t{}\tA B\n2\tdir\t1\t{}\tA B\n3\tfile\t1\t3\tindex\n",
                12 * u128::from(u64::MAX),
                u64::MAX
            )
        );
        assert_eq!(
            fs::read_to_string(dir.join("put.2"))?,
            "B/A B/12\t/data/A B/12\n"
        );
        fs::remove_dir_all(dir)
    }

    #[test]
    fn exact_batch() {
        let manifest = "r/a\t/tmp/a\nr/b\t/tmp/b\n";
        let good="PARENTS\tcode=200\nOK\tr/a\t/tmp/a\t201\tok\nRETRY\tr/b\t/tmp/b\t503\tlater\nSUMMARY\ttotal=2\tok=1\tfailed=1\tworkers=3\n";
        let mut out = Vec::new();
        actions(manifest, good, 1, "r", &mut out).unwrap();
        assert_eq!(out, b"OK\ta\t/tmp/a\t201\nRETRY\tb\t/tmp/b\t503\n");
        out.clear();
        assert!(actions(manifest, good, 1, "other", &mut out).is_err());
        assert!(out.is_empty());
        assert!(verify(manifest, good, 1).is_ok());
        let ok = good
            .replace("RETRY", "OK")
            .replace("503", "200")
            .replace("ok=1\tfailed=1", "ok=2\tfailed=0");
        assert!(verify(manifest, &ok, 0).is_ok());
        assert!(verify(manifest, &ok, 1).is_err());
        for malformed in [
            good.replace("/tmp/b", "/tmp/c"),
            good.replace("201", "404"),
            good.replace("503", "201"),
            good.replace("total=2", "total=1"),
            good.replace("r/b\t/tmp/b", "r/a\t/tmp/a"),
            format!("{good}OK\tr/b\t/tmp/b\t201\tok\n"),
            good.split("SUMMARY").next().unwrap().to_owned(),
        ] {
            assert!(verify(manifest, &malformed, 0).is_err());
            assert!(actions(manifest, &malformed, 0, "r", &mut out).is_err());
            assert!(out.is_empty());
        }
        assert!(verify(&manifest.repeat(2), good, 0).is_err());
    }
    #[test]
    fn media_is_last_and_sizes_match() {
        let root = std::env::temp_dir().join(format!(
            "sb-webdav-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&root).unwrap();
        let list = root.join("input");
        let mut rows = String::new();
        for name in [
            "Media/app_details.json",
            "-A B/data",
            "wifi/info",
            "Media/app_details.json",
        ] {
            let file = root.join(name);
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::write(&file, b"xyz").unwrap();
            rows.push_str(&format!("{}\n", file.display()));
        }
        std::fs::write(&list, rows).unwrap();
        prepare(&list, &root, "backup", &root, true).unwrap();
        let value = |p: &str| std::fs::read_to_string(root.join(p)).unwrap();
        assert_eq!(value("summary"), "3 9 2\n");
        assert_eq!(value("dirs"), "backup/-A B\nbackup/Media\nbackup/wifi\n");
        assert_eq!(
            value("media"),
            format!("{}/Media/app_details.json\n", root.display())
        );
        assert_eq!(
            value("payload"),
            format!(
                "3\t3B\t{0}/-A B/data\n3\t3B\t{0}/wifi/info\n",
                root.display()
            )
        );
        assert_eq!(size_label(1024), "1KB");
        assert_eq!(size_label(1048576), "1.0MB");
        assert_eq!(size_label(1073741824), "1.00GB");
        std::fs::remove_dir_all(root).unwrap();
    }
}
