//! Local grouping only. No network connection or credentials belong here.
//! Use complete directory bytes as the key; no truncated digest collisions.
use std::collections::HashMap;
use std::ffi::OsString;
use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, BufReader, BufWriter, Write};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid SMB group path")
}
fn safe(p: &[u8]) -> bool {
    !p.iter().any(|b| b";!\"\x60|<>\r\n\0".contains(b))
}
fn create(path: &Path) -> io::Result<BufWriter<File>> {
    Ok(BufWriter::new(
        OpenOptions::new().create_new(true).write(true).open(path)?,
    ))
}
#[derive(Default)]
struct Directories(std::collections::HashSet<Vec<u8>>);
impl Directories {
    fn add(&mut self, dir: &[u8], output: &mut impl Write) -> io::Result<()> {
        if !safe(dir) {
            return Err(invalid());
        }
        let mut prefix = Vec::new();
        for segment in dir
            .split(|&b| b == b'/' || b == b'\\')
            .filter(|s| !s.is_empty())
        {
            if matches!(segment, b"." | b"..") {
                return Err(invalid());
            }
            if !prefix.is_empty() {
                prefix.push(b'\\')
            }
            prefix.extend_from_slice(segment);
            if !self.0.contains(&prefix) {
                self.0.insert(prefix.clone());
                output.write_all(b"mkdir \"")?;
                output.write_all(&prefix)?;
                output.write_all(b"\"\n")?;
            }
        }
        Ok(())
    }
}
pub(super) fn directory_script(path: &str) -> io::Result<Vec<u8>> {
    let mut data = Vec::new();
    Directories::default().add(path.as_bytes(), &mut data)?;
    data.extend_from_slice(b"exit\n");
    Ok(data)
}
pub(super) fn batch_script(paths: &std::collections::BTreeSet<String>) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut dirs = Directories::default();
    for path in paths {
        dirs.add(path.as_bytes(), &mut out)?;
    }
    out.extend_from_slice(b"exit\n");
    Ok(out)
}
fn mkdir_plan(kind: &OsString, source: &OsString) -> io::Result<()> {
    let mut out = BufWriter::new(io::stdout().lock());
    let mut dirs = Directories::default();
    if kind == "path" {
        dirs.add(source.as_bytes(), &mut out)?;
    } else if kind == "list" {
        for row in BufReader::new(File::open(source)?).split(b'\n') {
            dirs.add(&row?, &mut out)?;
        }
        out.write_all(b"exit\n")?;
    } else {
        return Err(invalid());
    }
    out.flush()
}
pub fn mkdir(args: &[OsString]) -> i32 {
    let [kind, source] = args else { return 2 };
    match mkdir_plan(kind, source) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("smb-mkdir-plan: {e}");
            1
        }
    }
}
#[test]
fn ancestors_are_deduplicated_and_ordered() {
    let mut dirs = Directories::default();
    let mut out = Vec::new();
    dirs.add(b"/base/A B/x", &mut out).unwrap();
    dirs.add(b"base\\A B/y", &mut out).unwrap();
    assert_eq!(
        out,
        b"mkdir \"base\"\nmkdir \"base\\A B\"\nmkdir \"base\\A B\\x\"\nmkdir \"base\\A B\\y\"\n"
    );
    for p in [
        b"/a/../x".as_slice(),
        b"/a/..\\x",
        b"/a\";x",
        b"/a\nx",
        b"/a|x",
    ] {
        assert!(dirs.add(p, &mut out).is_err());
    }
}

struct Group {
    remote: Vec<u8>,
    count: usize,
    bytes: u128,
    wifi: bool,
}
fn group(
    input: impl BufRead,
    root: &[u8],
    remote: &[u8],
    out: &Path,
    mut size: impl FnMut(&[u8]) -> io::Result<u64>,
) -> io::Result<()> {
    if root.is_empty() || !safe(root) || !safe(remote) {
        return Err(invalid());
    }
    let mut dirs = Directories::default();
    let mut ids = HashMap::<Vec<u8>, usize>::new();
    let mut groups = Vec::<Group>::new();
    let mut commands = Vec::new();
    // Keep one open writer even for inventories with thousands of directories.
    let mut active: Option<(usize, BufWriter<File>)> = None;
    for line in input.split(b'\n') {
        let file = line?;
        if file.is_empty() {
            continue;
        }
        let rel = file
            .strip_prefix(root)
            .and_then(|v| v.strip_prefix(b"/"))
            .ok_or_else(invalid)?;
        if !safe(rel)
            || rel
                .split(|&b| b == b'/')
                .any(|p| matches!(p, b"" | b"." | b".."))
        {
            return Err(invalid());
        }
        let dir = rel
            .iter()
            .rposition(|&b| b == b'/')
            .map_or(&rel[..0], |at| &rel[..at]);
        let (id, new) = match ids.get(dir) {
            Some(&id) => (id, false),
            None => {
                let mut path = remote.to_vec();
                if !dir.is_empty() {
                    if !path.is_empty() {
                        path.push(b'/')
                    }
                    path.extend_from_slice(dir);
                    dirs.add(&path, &mut commands)?;
                }
                if path.is_empty() {
                    path.push(b'/')
                }
                let wifi = path.split(|&b| b == b'/').any(|c| c == b"wifi");
                let id = groups.len();
                ids.insert(dir.to_vec(), id);
                groups.push(Group {
                    remote: path,
                    count: 0,
                    bytes: 0,
                    wifi,
                });
                (id, true)
            }
        };
        if active.as_ref().map(|a| a.0) != Some(id) {
            if let Some((_, mut w)) = active.take() {
                w.flush()?;
            }
            let path = out.join(format!("{id:016x}"));
            let writer = if new {
                create(&path)?
            } else {
                BufWriter::new(OpenOptions::new().append(true).open(path)?)
            };
            active = Some((id, writer));
        }
        let w = &mut active.as_mut().ok_or(std::io::ErrorKind::InvalidData)?.1;
        w.write_all(&file)?;
        w.write_all(b"\n")?;
        groups[id].count += 1;
        groups[id].bytes += u128::from(size(&file)?);
    }
    if let Some((_, mut w)) = active {
        w.flush()?;
    }
    // Publish only after all group files were flushed successfully. Consumer
    // iterates first occurrence order and retains per-directory file order.
    let mut script = create(&out.join("mkdir"))?;
    if !commands.is_empty() {
        script.write_all(&commands)?;
        script.write_all(b"exit\n")?;
    }
    script.flush()?;
    let mut summary = create(&out.join("summary"))?;
    writeln!(
        summary,
        "{} {}",
        groups.iter().map(|g| g.count).sum::<usize>(),
        groups.iter().map(|g| g.bytes).sum::<u128>()
    )?;
    summary.flush()?;
    let mut plan = create(&out.join("plan"))?;
    writeln!(plan, "{}", groups.iter().filter(|g| !g.wifi).count())?;
    for (id, g) in groups.iter().enumerate() {
        writeln!(
            plan,
            "{id:016x} {} {} {}",
            g.count,
            u8::from(g.wifi),
            g.bytes
        )?;
        plan.write_all(&g.remote)?;
        plan.write_all(b"\n")?;
    }
    plan.flush()
}
pub fn run(args: &[OsString]) -> i32 {
    let [list, root, remote, out] = args else {
        return 2;
    };
    let result = File::open(list).and_then(|f| {
        let mut ledger = super::upload_ledger::Ledger::new(Path::new(out))?;
        group(
            BufReader::new(f),
            root.as_bytes(),
            remote.as_bytes(),
            Path::new(out),
            |p| {
                let m = std::fs::symlink_metadata(std::ffi::OsStr::from_bytes(p))?;
                if m.is_file() {
                    ledger.add(p, &m)?;
                    Ok(m.len())
                } else {
                    Err(invalid())
                }
            },
        )?;
        ledger.finish()
    });
    if let Err(e) = result {
        eprintln!("SMB group plan: {e}");
        1
    } else {
        0
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn groups_and_paths() {
        let dir = std::env::temp_dir().join(format!(
            "sbgroup-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&dir).unwrap();
        for line in [
            b"/srcX/a".as_slice(),
            b"/src/../a",
            b"/src//a",
            b"/src/a;b",
            b"/src/a\r",
            b"/src/a/",
        ] {
            assert!(group(line, b"/src", b"remote", &dir, |_| Ok(7)).is_err());
            assert!(!dir.join("plan").exists());
        }
        let lines = b"/src/a b/x\n/src/wifi/sub/b\n/src/top\n/src/a b/\xff ";
        group(lines.as_slice(), b"/src", b"r", &dir, |_| Ok(7)).unwrap();
        assert_eq!(
            std::fs::read(dir.join("0000000000000000")).unwrap(),
            b"/src/a b/x\n/src/a b/\xff \n"
        );
        assert_eq!(std::fs::read(dir.join("plan")).unwrap(),b"2\n0000000000000000 2 0 14\nr/a b\n0000000000000001 1 1 7\nr/wifi/sub\n0000000000000002 1 0 7\nr\n");
        assert!(group(lines.as_slice(), b"/src", b"r", &dir, |_| Ok(7)).is_err());
        assert_eq!(std::fs::read(dir.join("summary")).unwrap(), b"4 28\n");
        assert_eq!(
            std::fs::read(dir.join("mkdir")).unwrap(),
            b"mkdir \"r\"\nmkdir \"r\\a b\"\nmkdir \"r\\wifi\"\nmkdir \"r\\wifi\\sub\"\nexit\n"
        );
        for f in [
            "mkdir",
            "summary",
            "0000000000000000",
            "0000000000000001",
            "0000000000000002",
            "plan",
        ] {
            std::fs::remove_file(dir.join(f)).unwrap()
        }
        std::fs::remove_dir(dir).unwrap();
    }
}
