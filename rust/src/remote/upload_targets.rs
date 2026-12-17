//! Select non-streaming upload inputs. Only directory discovery may run
//! concurrently. Keep the caller's order for staging, publishing and cleanup.
use speedbackup_native_rs::{walk_no_follow_except, ScanResult};
use std::sync::mpsc::sync_channel;
use std::{
    fs,
    io::{self, BufRead, BufWriter, Write},
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
};
struct Job {
    root: PathBuf,
    prefix: &'static [u8],
}
fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid upload path")
}
fn folder(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_symlink() => Err(invalid()),
        Ok(m) => Ok(m.is_dir()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}
fn jobs(args: &[String], input: impl BufRead) -> io::Result<Vec<Job>> {
    let [base, full, exact, apps, media, wifi, communications] = args else {
        return Err(invalid());
    };
    let root = Path::new(base);
    if !root.is_absolute() || !folder(root)? {
        return Err(invalid());
    }
    if full == "1" {
        return Ok(vec![Job {
            root: root.to_owned(),
            prefix: b"",
        }]);
    }
    let mut list = Vec::new();
    if !exact.is_empty() {
        if exact == "." || exact == ".." || exact.contains(['/', '\r', '\n']) {
            return Err(invalid());
        }
        let dir = root.join(exact);
        if !folder(&dir)? || !dir.join("app_details.json").is_file() {
            return Err(invalid());
        }
        list.push(Job {
            root: dir,
            prefix: b"",
        });
    }
    let mut add = |name: &str, prefix: &'static [u8]| -> io::Result<()> {
        let dir = root.join(name);
        if folder(&dir)? {
            list.push(Job { root: dir, prefix })
        }
        Ok(())
    };
    if apps == "1" {
        for line in input.lines() {
            let line = line?;
            let line = line.trim_matches([' ', '\t']);
            if line.is_empty() || line.starts_with(['#', '＃', '!']) {
                continue;
            }
            let (name, rest) = line.split_once(' ').unwrap_or((line, line));
            let safe =
                super::restore_catalog::safe_name(name, rest.split(' ').next().unwrap_or(""));
            add(&safe, b"")?;
        }
    }
    if media == "1" {
        add("Media", b"")?;
    }
    if wifi == "1" {
        add("wifi", b"")?;
    }
    match communications.as_str() {
        "all" => add("communications", b"")?,
        "calls" => add("communications", b"calls.")?,
        "messages" => add("communications", b"messages.")?,
        "both" => {
            add("communications", b"calls.")?;
            add("communications", b"messages.")?;
        }
        "none" => (),
        _ => return Err(invalid()),
    }
    Ok(list)
}
fn scan(job: &Job, exclude: &Path, out: &mut impl Write) -> io::Result<()> {
    let mut stats = ScanResult::default();
    walk_no_follow_except(
        &job.root,
        &job.root,
        0,
        None,
        &mut stats,
        &mut |path, m, _, _| {
            if m.is_file()
                && path
                    .file_name()
                    .is_some_and(|n| n.as_bytes().starts_with(job.prefix))
            {
                let bytes = path.as_os_str().as_bytes();
                if bytes.contains(&b'\n') || bytes.contains(&b'\r') {
                    return Err(invalid());
                }
                out.write_all(bytes)?;
                out.write_all(b"\n")?;
            }
            Ok(())
        },
        exclude,
    )
}
// The helper streams at most two 64 KiB blocks ahead of the main walker.
struct Pipe(std::sync::mpsc::SyncSender<io::Result<Vec<u8>>>);
impl Write for Pipe {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.0
            .send(Ok(data.to_vec()))
            .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))?;
        Ok(data.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
fn collect(jobs: &[Job], exclude: &Path, out: &mut impl Write) -> io::Result<()> {
    if jobs.len() <= 1 {
        for job in jobs {
            scan(job, exclude, out)?;
        }
        return Ok(());
    }
    std::thread::scope(|scope| {
        let (tx, rx) = sync_channel(2);
        let child = std::thread::Builder::new()
            .name("sb-upload-scan".into())
            .spawn_scoped(scope, move || {
                for job in jobs.iter().skip(1).step_by(2) {
                    let mut pipe = BufWriter::with_capacity(65536, Pipe(tx.clone()));
                    let r = scan(job, exclude, &mut pipe).and_then(|_| pipe.flush());
                    if tx.send(r.map(|_| Vec::new())).is_err() {
                        break;
                    }
                }
            });
        if child.is_err() {
            for job in jobs {
                scan(job, exclude, out)?;
            }
            return Ok(());
        }
        for pair in jobs.chunks(2) {
            scan(&pair[0], exclude, out)?;
            if pair.len() == 2 {
                loop {
                    let data = rx
                        .recv()
                        .map_err(|_| io::Error::other("upload scanner stopped"))??;
                    if data.is_empty() {
                        break;
                    }
                    out.write_all(&data)?;
                }
            }
        }
        Ok(())
    })
}
pub(super) fn manifest(args: &[String], input: impl BufRead, output: impl Write) -> io::Result<()> {
    if args.len() != 10 {
        return Err(invalid());
    }
    let jobs = jobs(&args[..7], input)?;
    let exclude = if args[1] == "1" {
        Path::new(&args[0]).join("log")
    } else {
        PathBuf::new()
    };
    let mut out = super::upload_manifest::Selection::new(
        Path::new(&args[0]),
        BufWriter::with_capacity(65536, output),
    );
    collect(&jobs, &exclude, &mut out)?;
    out.finish(
        Path::new(&args[7]),
        args[8] == "1",
        &args[2],
        Path::new(&args[9]),
    )
}
pub fn run(args: &[String]) -> i32 {
    if args.len() != 10 {
        return 2;
    }
    let result = manifest(args, io::stdin().lock(), io::stdout().lock());
    match result {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("upload-targets: {e}");
            1
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn scopes_order_and_symlinks() {
        let root = std::env::temp_dir().join(format!(
            "sb-targets-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&root).unwrap();
        let files = [
            "app_Media/data",
            "Media/info",
            "wifi/f",
            "log/x",
            "communications/calls.json",
            "communications/messages.xml",
        ];
        for file in files {
            let p = root.join(file);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, []).unwrap();
        }
        std::os::unix::fs::symlink(root.join("log"), root.join("wifi/link")).unwrap();
        let mut args = [root.to_str().unwrap(), "0", "", "1", "1", "1", "calls"].map(String::from);
        let plan = jobs(&args, b"#skip\nMedia pkg\n".as_slice()).unwrap();
        let mut out = Vec::new();
        collect(&plan, Path::new(""), &mut out).unwrap();
        let expected = [0, 1, 2, 4]
            .into_iter()
            .map(|i| format!("{}/{}\n", root.display(), files[i]))
            .collect::<String>();
        assert_eq!(out, expected.as_bytes());
        args[2] = "../".into();
        assert!(jobs(&args, io::empty()).is_err());
        args[1] = "1".into();
        out.clear();
        collect(
            &jobs(&args, io::empty()).unwrap(),
            &root.join("log"),
            &mut out,
        )
        .unwrap();
        assert_eq!(out.iter().filter(|&&b| b == b'\n').count(), 5);
        fs::remove_dir_all(root).unwrap();
    }
}
