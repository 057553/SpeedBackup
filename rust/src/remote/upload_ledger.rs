//! Match local upload success records to the exact plan before publishing
//! receipts or retiring any local payload. Never follow a replaced directory.
use speedbackup_native_rs::{O_NOFOLLOW_NATIVE, O_NONBLOCK};
use std::{
    collections::HashMap,
    ffi::{OsStr, OsString},
    fs::{self, File, Metadata, OpenOptions},
    io::{self, BufRead, BufReader, BufWriter, Read, Write},
    os::{
        fd::AsRawFd,
        unix::{
            ffi::OsStrExt,
            fs::{MetadataExt, OpenOptionsExt},
        },
    },
    path::{Path, PathBuf},
};
fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "missing or conflicting upload evidence",
    )
}
pub(super) fn stamp(m: &Metadata) -> String {
    format!(
        "{}:{}:{}:{}:{}:{}:{}",
        m.dev(),
        m.ino(),
        m.len(),
        m.mtime(),
        m.mtime_nsec(),
        m.ctime(),
        m.ctime_nsec()
    )
}
pub struct Ledger(BufWriter<File>);
impl Ledger {
    pub fn new(dir: &Path) -> io::Result<Self> {
        Ok(Self(BufWriter::new(
            OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(dir.join("identities"))?,
        )))
    }
    pub fn add(&mut self, path: &[u8], m: &Metadata) -> io::Result<()> {
        if !m.is_file() || path.contains(&b'\n') || path.contains(&b'\r') {
            return Err(invalid());
        }
        write!(self.0, "{}\t", stamp(m))?;
        self.0.write_all(path)?;
        self.0.write_all(b"\n")
    }
    pub fn finish(mut self) -> io::Result<()> {
        self.0.flush()
    }
}
fn rows(path: &Path, mut handle: impl FnMut(&[u8]) -> io::Result<()>) -> io::Result<usize> {
    let mut f = BufReader::new(super::workflow::read_regular(path)?);
    let mut row = Vec::new();
    let mut count = 0;
    loop {
        row.clear();
        if f.read_until(b'\n', &mut row)? == 0 {
            break;
        }
        if row.pop() != Some(b'\n') || row.is_empty() || row.contains(&0) || row.contains(&b'\r') {
            return Err(invalid());
        }
        handle(&row)?;
        count += 1;
    }
    Ok(count)
}
fn relative<'a>(root: &[u8], path: &'a [u8]) -> io::Result<&'a [u8]> {
    let rel = path
        .strip_prefix(root)
        .and_then(|s| s.strip_prefix(b"/"))
        .ok_or_else(invalid)?;
    if rel
        .split(|b| *b == b'/')
        .any(|part| matches!(part, b"" | b"." | b".."))
    {
        return Err(invalid());
    }
    Ok(rel)
}
fn open_dir(path: &Path) -> io::Result<File> {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW_NATIVE | O_NONBLOCK)
        .open(path)?;
    if !f.metadata()?.is_dir() {
        return Err(invalid());
    }
    Ok(f)
}
fn child(dir: &File, name: &OsStr) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd())).join(name)
}
fn retire(root: &File, rel: &[u8], identity: &[u8]) -> io::Result<()> {
    if matches!(
        rel,
        b"start.sh" | b"backup_settings.conf" | b"backup_settings.json"
    ) || rel.split(|&b| b == b'/').any(|p| p == b"tools")
    {
        return Ok(());
    }
    let mut parent = None;
    let mut parts = rel.split(|&b| b == b'/').peekable();
    while let Some(part) = parts.next() {
        let path = child(parent.as_ref().unwrap_or(root), OsStr::from_bytes(part));
        if parts.peek().is_some() {
            parent = Some(open_dir(&path)?);
            continue;
        }
        let m = fs::symlink_metadata(&path)?;
        if !m.is_file() || stamp(&m).as_bytes() != identity {
            return Err(invalid());
        }
        fs::remove_file(path)?;
    }
    Ok(())
}
fn output(tmp: &Path, name: &str) -> io::Result<File> {
    let f = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags(O_NOFOLLOW_NATIVE | O_NONBLOCK)
        .open(tmp.join(name))?;
    if !f.metadata()?.is_file() {
        return Err(invalid());
    }
    Ok(f)
}
struct Evidence {
    items: HashMap<Vec<u8>, (Vec<u8>, usize)>,
    count: usize,
    receipt: Vec<u8>,
    keys: Vec<u8>,
}
fn verify(
    dir: &Path,
    root: &[u8],
    ok: &Path,
    stream: bool,
    exact: &[u8],
    deferred: Option<&Path>,
) -> io::Result<Evidence> {
    let mut items = HashMap::<Vec<u8>, (Vec<u8>, usize)>::new();
    let planned = rows(&dir.join("identities"), |row| {
        let sep = row.iter().position(|&b| b == b'\t').ok_or_else(invalid)?;
        let key = relative(root, &row[sep + 1..])?;
        let id = &row[..sep];
        let entry = items
            .entry(key.to_vec())
            .or_insert_with(|| (id.to_vec(), 0));
        if entry.0 != id {
            return Err(invalid());
        }
        entry.1 += 1;
        Ok(())
    })?;
    let mut receipt = Vec::new();
    let mut keys = Vec::new();
    let mut accept = |path: &[u8]| {
        let rel = relative(root, path)?;
        let (_, pending) = items.get_mut(rel).ok_or_else(invalid)?;
        *pending = pending.checked_sub(1).ok_or_else(invalid)?;
        if !stream {
            receipt.extend_from_slice(rel);
            receipt.push(b'\n');
        }
        if !exact.is_empty() && rel.strip_prefix(exact).is_some_and(|s| s.starts_with(b"/")) {
            if let Some(key) = rel
                .strip_suffix(b".tar.zst")
                .or_else(|| rel.strip_suffix(b".tar"))
            {
                keys.extend_from_slice(key);
                keys.push(b'\n');
            }
        }
        Ok(())
    };
    let mut count = rows(ok, &mut accept)?;
    if let Some(path) = deferred {
        let deferred_count = rows(path, |p| {
            if relative(root, p)? != b"Media/app_details.json" {
                return Err(invalid());
            }
            accept(p)
        })?;
        count += deferred_count;
        if deferred_count != 1 {
            return Err(invalid());
        }
    }
    if count == 0 || count != planned {
        return Err(invalid());
    }
    Ok(Evidence {
        items,
        count,
        receipt,
        keys,
    })
}
pub(super) fn check_media(dir: &Path, base: &Path, ok: &Path, media: &Path) -> io::Result<()> {
    verify(dir, base.as_os_str().as_bytes(), ok, true, b"", Some(media)).map(drop)
}
pub fn before_media(args: &[OsString]) -> i32 {
    let [dir, base, ok, media] = args else {
        return 2;
    };
    match check_media(
        Path::new(dir),
        Path::new(base),
        Path::new(ok),
        Path::new(media),
    ) {
        Ok(_) => 0,
        Err(e) => {
            eprintln!("media payload receipts: {e}");
            1
        }
    }
}
pub(super) fn complete(
    dir: &Path,
    base: &Path,
    ok: &Path,
    failed: &Path,
    tmp: &Path,
    stream: bool,
    exact: &[u8],
    keep: bool,
) -> io::Result<(usize, usize, usize)> {
    let result = verify_and_record(dir, base, ok, failed, tmp, stream, exact, keep);
    if result.is_err() && !stream && fs::symlink_metadata(tmp).is_ok_and(|m| m.is_dir()) {
        let _ = output(tmp, ".nonstream_metadata_upload_failed");
    }
    result
}
fn verify_and_record(
    dir: &Path,
    base: &Path,
    ok: &Path,
    failed: &Path,
    tmp: &Path,
    stream: bool,
    exact: &[u8],
    keep: bool,
) -> io::Result<(usize, usize, usize)> {
    let root = base.as_os_str().as_bytes();
    if !base.is_absolute()
        || base.parent().is_none()
        || !fs::symlink_metadata(dir)?.is_dir()
        || !fs::symlink_metadata(tmp)?.is_dir()
    {
        return Err(invalid());
    }
    let errors = rows(failed, |_| Ok(()))?;
    if errors > 0 {
        if !stream {
            output(tmp, ".nonstream_metadata_upload_failed")?;
        }
        return Ok((rows(ok, |_| Ok(()))?, errors, 0));
    }
    let Evidence {
        items,
        count,
        receipt,
        keys,
    } = verify(dir, root, ok, stream, exact, None)?;
    let mut resume = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(dir.join("resume"))?;
    resume.write_all(&keys)?;
    resume.sync_all()?;
    if !stream {
        let published = output(tmp, ".nonstream_uploaded_files")?;
        (&published).write_all(&receipt)?;
        published.sync_all()?;
    }
    let mut retained = 0;
    if !keep {
        if let Ok(root) = open_dir(base) {
            for (rel, (identity, _)) in items {
                if retire(&root, &rel, &identity).is_err() {
                    retained += 1
                }
            }
        } else {
            retained = items.len();
        }
    }
    Ok((count, 0, retained))
}
pub fn run(args: &[OsString]) -> i32 {
    let [dir, base, ok, failed, tmp, stream, exact, keep] = args else {
        return 2;
    };
    let streaming = stream == "1";
    let keep = !matches!(keep.as_bytes(), b"0" | b"false" | b"False" | b"FALSE");
    let tmp = Path::new(tmp);
    match complete(
        Path::new(dir),
        Path::new(base),
        Path::new(ok),
        Path::new(failed),
        tmp,
        streaming,
        exact.as_bytes(),
        keep,
    ) {
        Ok((count, errors, retained)) => {
            println!("{count} {errors} {retained}");
            0
        }
        Err(e) => {
            eprintln!("upload completion: {e}");
            1
        }
    }
}

const BUNDLE: &str = "app_details_bundle.tar.zst";
const LEGACY: &str = "app_details_bundle.tar";

fn positive_decimal(value: &str, expected: &str) -> bool {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let actual = value.trim_start_matches('0');
    if actual.is_empty() {
        return false;
    }
    expected.is_empty()
        || (expected.bytes().all(|b| b.is_ascii_digit())
            && actual == expected.trim_start_matches('0'))
}

// Parse only a fresh transport stat result for the final filename. A cached
// listing or a .part suffix cannot prove that the published bundle exists.
pub(super) fn remote_bundle_stat(protocol: &str, name: &str, expected: &str, output: &str) -> bool {
    if name.is_empty() || name.contains(['\n', '\r', '\t']) || expected.contains(['\n', '\r', '\t'])
    {
        return false;
    }
    match protocol {
        "webdav" => {
            let mut fields = output.lines().next().unwrap_or_default().split('\t');
            let href = fields.next().unwrap_or_default();
            let size = fields.next().unwrap_or_default();
            let kind = fields.next().unwrap_or_default();
            let leaf = name.rsplit('/').next().unwrap_or_default();
            !leaf.is_empty()
                && href
                    .strip_suffix(leaf)
                    .is_some_and(|prefix| prefix.ends_with('/'))
                && kind == "F"
                && positive_decimal(size, expected)
        }
        "smb" => {
            let prefix = format!("  {name}");
            output.lines().any(|line| {
                let Some(rest) = line.strip_prefix(&prefix) else {
                    return false;
                };
                if !rest.starts_with([' ', '\t']) {
                    return false;
                }
                let mut fields = rest.split_ascii_whitespace();
                let attrs = fields.next().unwrap_or_default();
                let size = fields.next().unwrap_or_default();
                !attrs.is_empty() && !attrs.contains('D') && positive_decimal(size, expected)
            })
        }
        _ => false,
    }
}

// An exact root listing is required for publication. Restore also accepts
// legacy listings with directory prefixes and trailing stat columns.
pub(super) fn resolve_bundle(list: &Path, exact: bool) -> io::Result<&'static str> {
    let mut input = BufReader::new(super::workflow::read_regular(list)?);
    let mut line = Vec::new();
    let mut found = "";
    loop {
        line.clear();
        if input.read_until(b'\n', &mut line)? == 0 {
            break;
        }
        if line.last() == Some(&b'\n') {
            line.pop();
        }
        let name = if exact {
            line.as_slice()
        } else {
            let field = line
                .split(|c| matches!(c, b' ' | b'\t'))
                .find(|s| !s.is_empty())
                .unwrap_or_default();
            field.rsplit(|&c| c == b'/').next().unwrap_or_default()
        };
        if name == BUNDLE.as_bytes() {
            return Ok(BUNDLE);
        }
        if name == LEGACY.as_bytes() {
            found = LEGACY;
        }
    }
    Ok(found)
}

// Feed GNU tar its original flat, NUL-delimited list. Keep path bytes intact.
pub(super) fn bundle_tarlist(root: &Path, list: &Path) -> io::Result<usize> {
    let dir = open_dir(root)?;
    let pinned = PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd()));
    let count = rows(&pinned.join("manifest.tsv"), |_| Ok(()))?;
    let mut out = BufWriter::new(
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(list)?,
    );
    let mut manifest = false;
    for entry in fs::read_dir(pinned)? {
        let entry = entry?;
        let name = entry.file_name();
        if name == "manifest.tsv" {
            manifest = entry.file_type()?.is_file();
        }
        out.write_all(name.as_bytes())?;
        out.write_all(&[0])?;
    }
    if !manifest {
        return Err(invalid());
    }
    out.flush()?;
    Ok(count)
}

pub fn bundle(args: &[OsString]) -> i32 {
    if let [op, protocol, name, expected] = args {
        if op == "stat" {
            let values = [protocol, name, expected].map(|value| value.to_str());
            if let [Some(protocol), Some(name), Some(expected)] = values {
                let mut output = String::new();
                if io::stdin()
                    .lock()
                    .take(1_048_577)
                    .read_to_string(&mut output)
                    .is_ok()
                    && output.len() <= 1_048_576
                    && remote_bundle_stat(protocol, name, expected, &output)
                {
                    return 0;
                }
            }
            return 1;
        }
    }
    let [op, path, arg] = args else { return 2 };
    let path = Path::new(path);
    let result = match op.as_bytes() {
        b"tarlist" => bundle_tarlist(path, Path::new(arg)).map(|n| n.to_string()),
        b"resolve" if matches!(arg.as_bytes(), b"exact" | b"restore") => {
            resolve_bundle(path, arg == "exact").map(str::to_owned)
        }
        _ => return 2,
    };
    match result {
        Ok(value) => {
            println!("{value}");
            0
        }
        Err(e) => {
            eprintln!("bundle plan: {e}");
            1
        }
    }
}

pub(super) fn index_plan(tmp: &Path, remote: &Path, bundled: bool) -> io::Result<()> {
    use std::collections::HashSet;
    fn optional(path: PathBuf, f: impl FnMut(&[u8]) -> io::Result<()>) -> io::Result<()> {
        match fs::symlink_metadata(&path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
            Ok(_) => rows(&path, f).map(|_| ()),
        }
    }
    fn app(row: &[u8]) -> io::Result<Option<(&[u8], &[u8])>> {
        let Some(pos) = row.iter().position(|b| *b == b'/') else {
            return Ok(None);
        };
        let (name, tail) = (&row[..pos], &row[pos + 1..]);
        if tail.contains(&b'/')
            || matches!(
                name,
                b"Media" | b"wifi" | b"communications" | b"log" | b"tools"
            )
        {
            return Ok(None);
        }
        if matches!(name, b"" | b"." | b"..") || name.contains(&b'\t') {
            return Err(invalid());
        }
        Ok(Some((name, tail)))
    }
    let mut seen = HashSet::new();
    let mut selected = Vec::new();
    let mut select = |row: &[u8], src: u8| {
        if row.ends_with(b"/app_details.json") && app(row)?.is_some() && seen.insert(row.to_vec()) {
            selected.extend_from_slice(&[src, b'\t']);
            selected.extend_from_slice(row);
            selected.push(b'\n');
        }
        Ok(())
    };
    optional(tmp.join(".nonstream_metadata_uploaded"), |row| {
        select(row, b'1')
    })?;
    if !bundled {
        rows(remote, |row| select(row, b'0'))?;
    }
    seen.clear();
    let mut expected = Vec::new();
    optional(tmp.join(".nonstream_uploaded_files"), |row| {
        if let Some((name, file)) = app(row)? {
            if (file == b"app_details.json"
                || [b".apk".as_slice(), b".tar", b".tar.zst", b".sbtimeline"]
                    .iter()
                    .any(|s| file.ends_with(s)))
                && seen.insert(name.to_vec())
            {
                expected.extend_from_slice(name);
                expected.push(b'\n');
            }
        }
        Ok(())
    })?;
    for (name, data) in [
        (".nonstream_metadata_selected", selected),
        (".nonstream_appdetails_expected", expected),
    ] {
        super::publish_file::publish_bytes_guarded(
            &data,
            &tmp.join(name),
            Some(0o600),
            false,
            &mut || Ok(()),
        )?;
    }
    Ok(())
}
pub fn index(args: &[OsString]) -> i32 {
    let [tmp, remote, has] = args else { return 2 };
    if !matches!(has.as_bytes(), b"0" | b"1") {
        return 2;
    }
    match index_plan(Path::new(tmp), Path::new(remote), has == "1") {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("upload index: {e}");
            1
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fresh_remote_stat_requires_final_regular_positive_file() {
        let name = "app_details_bundle.tar.zst";
        assert!(remote_bundle_stat(
            "webdav",
            name,
            "00042",
            "/Backup/app_details_bundle.tar.zst\t42\tF\n"
        ));
        for listing in [
            "/Backup/app_details_bundle.tar.zst\t0\tF\n",
            "/Backup/app_details_bundle.tar.zst\t42\tD\n",
            "/Backup/app_details_bundle.tar.zst.part\t42\tF\n",
            "\t42\tF\n",
        ] {
            assert!(!remote_bundle_stat("webdav", name, "42", listing));
        }
        assert!(!remote_bundle_stat(
            "webdav",
            name,
            "41",
            "/Backup/app_details_bundle.tar.zst\t42\tF\n"
        ));
        let good = format!("  {name} A 42 Tue Dec 13 08:00:00 2026\n");
        assert!(remote_bundle_stat("smb", name, "", &good));
        assert!(remote_bundle_stat("smb", name, "42", &good));
        for listing in [
            format!("  {name}.part A 42\n"),
            format!("  {name} D 42\n"),
            format!("  {name} A 0\n"),
        ] {
            assert!(!remote_bundle_stat("smb", name, "", &listing));
        }
        assert!(!remote_bundle_stat("smb", name, "43", &good));
    }
    struct Temp(PathBuf);
    impl Drop for Temp {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap()
        }
    }
    fn fixture() -> Temp {
        let dir = std::env::temp_dir().join(format!(
            "sb-receipt-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&dir).unwrap();
        let root = dir.join("local");
        fs::create_dir_all(root.join("App A")).unwrap();
        let mut ledger = Ledger::new(&dir).unwrap();
        let mut ok = String::new();
        for rel in [
            "App A/data.tar",
            "App A/user.tar.zst",
            "App A/keep ",
            "backup_settings.json",
        ] {
            let file = root.join(rel);
            fs::write(&file, b"test fixture").unwrap();
            ledger
                .add(file.as_os_str().as_bytes(), &fs::metadata(&file).unwrap())
                .unwrap();
            ok.push_str(&format!("{}\n", file.display()));
        }
        ledger.finish().unwrap();
        fs::write(dir.join("ok"), ok).unwrap();
        fs::write(dir.join("fail"), []).unwrap();
        Temp(dir)
    }
    #[test]
    fn index_preserves_bundle_ownership() {
        let t = fixture();
        let d = &t.0;
        let list = d.join("remote");
        let selected = d.join(".nonstream_metadata_selected");
        fs::write(&list,b"A/app_details.json\nB/app_details.json\nMedia/app_details.json\nA/nested/app_details.json\n").unwrap();
        index_plan(d, &list, false).unwrap();
        assert_eq!(
            fs::read(&selected).unwrap(),
            b"0\tA/app_details.json\n0\tB/app_details.json\n"
        );
        fs::write(
            d.join(".nonstream_metadata_uploaded"),
            b"B/app_details.json\nB/app_details.json\n",
        )
        .unwrap();
        fs::write(
            d.join(".nonstream_uploaded_files"),
            b"B/a.tar.zst\nB/a.apk\nC/a.sbtimeline\nMedia/a.tar\nA/nested/a.tar\n",
        )
        .unwrap();
        index_plan(d, &list, false).unwrap();
        assert_eq!(
            fs::read(&selected).unwrap(),
            b"1\tB/app_details.json\n0\tA/app_details.json\n"
        );
        index_plan(d, &list, true).unwrap();
        assert_eq!(fs::read(&selected).unwrap(), b"1\tB/app_details.json\n");
        assert_eq!(
            fs::read(d.join(".nonstream_appdetails_expected")).unwrap(),
            b"B\nC\n"
        );
        fs::write(&list, b"../app_details.json\n").unwrap();
        assert!(index_plan(d, &list, false).is_err());
    }
    #[test]
    fn media_requires_exact_payload() {
        let t = fixture();
        let d = &t.0;
        let base = d.join("local");
        let ok = d.join("ok");
        let media = d.join("media");
        let path = base.join("Media/app_details.json");
        fs::write(&media, format!("{}\n", path.display())).unwrap();
        writeln!(
            OpenOptions::new()
                .append(true)
                .open(d.join("identities"))
                .unwrap(),
            "stamp\t{}",
            path.display()
        )
        .unwrap();
        let check = || verify(d, base.as_os_str().as_bytes(), &ok, true, b"", Some(&media));
        assert!(check().is_ok());
        let orig = fs::read_to_string(&ok).unwrap();
        fs::write(&ok, orig.replace("App A/data.tar", "App A/user.tar.zst")).unwrap();
        assert!(check().is_err());
        fs::write(&ok, orig.lines().next().unwrap()).unwrap();
        assert!(check().is_err());
        fs::write(&ok, orig).unwrap();
        fs::write(&media, []).unwrap();
        assert!(check().is_err());
    }
    #[test]
    fn resolve_prefers_canonical_but_publish_requires_root() {
        let t = fixture();
        let file = t.0.join("listing");
        fs::write(&file, format!("{LEGACY}\nfolder/{BUNDLE}\t123\n")).unwrap();
        assert_eq!(resolve_bundle(&file, false).unwrap(), BUNDLE);
        assert_eq!(resolve_bundle(&file, true).unwrap(), LEGACY);
        fs::write(&file, format!("{LEGACY}\n{BUNDLE}\n")).unwrap();
        assert_eq!(resolve_bundle(&file, true).unwrap(), BUNDLE);
        fs::write(&file, format!("{BUNDLE}.part\n")).unwrap();
        assert_eq!(resolve_bundle(&file, false).unwrap(), "");
        fs::remove_file(&file).unwrap();
        assert!(resolve_bundle(&file, true).is_err());
    }
    #[test]
    fn tarlist_preserves_flat_names_and_empty_delete() {
        let t = fixture();
        let stage = t.0.join("stage");
        let list = t.0.join("list");
        fs::create_dir(&stage).unwrap();
        assert!(bundle_tarlist(&stage, &list).is_err());
        fs::write(stage.join("manifest.tsv"), []).unwrap();
        assert_eq!(bundle_tarlist(&stage, &list).unwrap(), 0);
        assert_eq!(fs::read(&list).unwrap(), b"manifest.tsv\0");
        fs::create_dir(stage.join("-App A")).unwrap();
        fs::write(stage.join("-App A/app_details.json"), "{}").unwrap();
        fs::write(stage.join("manifest.tsv"), b"-App A\tpkg\t2\tsha\n").unwrap();
        assert!(bundle_tarlist(&stage, &list).is_err());
        fs::remove_file(&list).unwrap();
        assert_eq!(bundle_tarlist(&stage, &list).unwrap(), 1);
        let bytes = fs::read(&list).unwrap();
        assert!(bytes == b"manifest.tsv\0-App A\0" || bytes == b"-App A\0manifest.tsv\0");
    }
    fn summary(dir: &Path, keep: bool) -> io::Result<(usize, usize, usize)> {
        verify_and_record(
            dir,
            &dir.join("local"),
            &dir.join("ok"),
            &dir.join("fail"),
            dir,
            false,
            b"App A",
            keep,
        )
    }
    #[test]
    fn incomplete_receipts_never_retire_payloads() {
        let tmp = fixture();
        let d = &tmp.0;
        let ok = fs::read_to_string(d.join("ok")).unwrap();
        let first = ok.lines().next().unwrap();
        for bad in [
            format!("{first}\n"),
            format!("{first}\n").repeat(4),
            ok.trim_end().to_owned(),
            ok.replace("data.tar", "../data.tar"),
            ok.replace("data.tar", "not-found.tar"),
        ] {
            fs::write(d.join("ok"), bad).unwrap();
            assert!(summary(d, false).is_err());
            assert!(Path::new(first).is_file());
            assert!(!d.join(".nonstream_uploaded_files").exists());
        }
        fs::write(d.join("ok"), ok.as_bytes()).unwrap();
        fs::write(d.join("fail"), b"failed\n").unwrap();
        assert_eq!(summary(d, false).unwrap(), (4, 1, 0));
        assert!(d.join(".nonstream_metadata_upload_failed").is_file());
        assert!(Path::new(first).is_file());
    }
    #[test]
    fn unchanged_only_and_preserve_settings() {
        for keep in [true, false] {
            let tmp = fixture();
            let d = &tmp.0;
            let root = d.join("local");
            fs::write(root.join("App A/user.tar.zst"), b"newer local version").unwrap();
            assert_eq!(summary(d, keep).unwrap(), (4, 0, if keep { 0 } else { 1 }));
            assert_eq!(
                fs::read(d.join("resume")).unwrap(),
                b"App A/data\nApp A/user\n"
            );
            assert_eq!(
                fs::read(d.join(".nonstream_uploaded_files")).unwrap(),
                b"App A/data.tar\nApp A/user.tar.zst\nApp A/keep \nbackup_settings.json\n"
            );
            assert!(root.join("backup_settings.json").is_file());
            assert!(root.join("App A/user.tar.zst").is_file());
            assert_eq!(root.join("App A/keep ").exists(), keep);
            assert_eq!(root.join("App A/data.tar").exists(), keep);
        }
    }
    #[test]
    fn replaced_parent_is_not_followed() {
        let tmp = fixture();
        let d = &tmp.0;
        fs::rename(d.join("local/App A"), d.join("moved")).unwrap();
        std::os::unix::fs::symlink(d.join("moved"), d.join("local/App A")).unwrap();
        assert_eq!(summary(d, false).unwrap(), (4, 0, 3));
        assert!(d.join("moved/data.tar").is_file());
    }
}
