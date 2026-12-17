//! Read-only diagnostic report. Only aliases of this running ELF share a hash;
//! foreign files are always read again. No digest is persisted or authorizes execution.
use std::{
    collections::HashMap,
    fs::{self, File, Metadata, OpenOptions},
    io,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
    process::Command,
};
fn identity(m: &Metadata) -> String {
    format!(
        "{}:{}:{}:{}:{}:{}:{}:{}:{}:{}:{}",
        m.dev(),
        m.ino(),
        m.len(),
        m.mode(),
        m.uid(),
        m.gid(),
        m.nlink(),
        m.mtime(),
        m.mtime_nsec(),
        m.ctime(),
        m.ctime_nsec()
    )
}
use crate::speedscan::{command_lifecycle as lifecycle, terminal_text};
use std::{
    io::{Read, Write},
    path::PathBuf,
    process::Stdio,
    time::{Duration, Instant},
};

fn head(path: &Path, args: &[&str], count: usize) -> io::Result<String> {
    use std::os::{fd::OwnedFd, unix::net::UnixStream};
    let (mut source, sink) = UnixStream::pair()?;
    let mut cmd = Command::new(path);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::from(OwnedFd::from(sink.try_clone()?)))
        .stderr(Stdio::from(OwnedFd::from(sink)));
    lifecycle::parent_guard(&mut cmd);
    let mut child = lifecycle::OwnedChild::spawn(&mut cmd)?;
    drop(cmd);
    let until = Instant::now() + Duration::from_secs(4);
    let mut data = Vec::new();
    let mut buf = [0u8; 4096];
    let mut lines = 0;
    while lines < count && data.len() < 65536 {
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        source.set_read_timeout(Some(left))?;
        let n = match source.read(&mut buf) {
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if n == 0 {
            break;
        }
        lines += buf[..n].iter().filter(|&&v| v == b'\n').count();
        data.extend_from_slice(&buf[..n]);
    }
    drop(source);
    let _ = lifecycle::wait_checked(
        &mut child,
        until.saturating_duration_since(Instant::now()),
        || Ok(()),
    );
    Ok(String::from_utf8_lossy(&data)
        .lines()
        .take(count)
        .collect::<Vec<_>>()
        .join("\n"))
}
fn first_lines(path: &str, operation: &str, count: usize) {
    match head(Path::new(path), &[operation], count) {
        Ok(s) if !s.is_empty() => println!("{s}"),
        Err(e) => eprintln!("tool-diagnostics: {path}: {e}"),
        _ => (),
    }
}
fn executable(path: &Path) -> bool {
    path.metadata()
        .is_ok_and(|m| m.is_file() && m.mode() & 0o111 != 0)
}
fn locate(name: &str, root: &Path) -> Option<PathBuf> {
    let path = root.join(name);
    executable(&path).then_some(path)
}
fn dex_version(raw: &str) -> Option<String> {
    let v = raw.split_whitespace().find(|v| {
        v.strip_prefix('v')
            .is_some_and(|s| s.as_bytes().first().is_some_and(u8::is_ascii_digit))
    })?;
    let build = raw
        .split_whitespace()
        .find(|v| v.starts_with("build=") && v.len() > 6);
    Some(match build {
        Some(b) => format!("{v} {b}"),
        None => v.to_owned(),
    })
}
fn cached_version(path: &Path, dex: &Path) -> Option<String> {
    let meta = path.symlink_metadata().ok()?;
    if !meta.is_file()
        || meta.len() > 4 * 1024 * 1024
        || meta.modified().ok()? < dex.metadata().ok()?.modified().ok()?
    {
        return None;
    }
    let value: serde_json::Value = serde_json::from_slice(&fs::read(path).ok()?).ok()?;
    let component = |key: &str| {
        let field = value.get(key)?.as_str()?;
        let n = field.strip_prefix('v')?;
        (!n.is_empty() && n.bytes().all(|c| c.is_ascii_digit())).then_some(field)
    };
    Some(format!(
        "{} build={}",
        component("dexVersion")?,
        component("buildVersion")?
    ))
}
fn digest(out: &mut impl Write, path: &Path) -> io::Result<()> {
    let sha = crate::speedscan::sha256_file_hex(path).unwrap_or_default();
    writeln!(out, "sha256: {sha}\n")
}
fn report(args: &[String]) -> io::Result<i32> {
    let [tools, _root, debug, abi, sdk, release, version, script, stamp, cached, query, stage, smb] =
        args
    else {
        return Ok(2);
    };
    let tools = Path::new(tools);
    let dex = tools.join("classes.dex");
    let mut source = "HiddenApiUtil --version / DexBuildInfo";
    let mut line = cached.clone();
    if line.is_empty() && dex.is_file() && query == "1" {
        if let Some(v) = cached_version(&Path::new(debug).join("appstate_capabilities.json"), &dex)
        {
            line = v;
            source = "AppState capabilities / DexBuildInfo";
        } else if stage == "1" {
            return Ok(1);
        } else {
            let bin = crate::native_ui::env("DEX_APP_PROCESS_BIN");
            let base = crate::native_ui::env("DEX_APP_PROCESS_BASE");
            line = if !bin.is_empty()
                && !base.is_empty()
                && !crate::native_ui::env("CLASSPATH").is_empty()
            {
                head(
                    Path::new(&bin),
                    &[&base, "com.xayah.dex.HiddenApiUtil", "--version"],
                    16,
                )
                .ok()
                .and_then(|v| dex_version(&v))
            } else {
                None
            }
            .unwrap_or_else(|| terminal_text("無法取得"));
        }
    }
    if line.is_empty() {
        line = terminal_text("未查詢（SPEEDBACKUP_TOOLS_VERSION_DEX_QUERY=0）")
    }
    let mut out = io::stdout().lock();
    writeln!(
        out,
        "===== Tools version on {stamp} =====\nabi={abi} sdk={sdk} release={release}\n"
    )?;
    writeln!(
        out,
        "[speednative]\nbackup_version={version}\ncomponent_version={script}"
    )?;
    digest(&mut out, &tools.join("speednative"))?;
    for name in ["zstd", "tar", "smbclient"] {
        let path = if name == "smbclient" {
            if smb.is_empty() {
                continue;
            }
            PathBuf::from(smb)
        } else if let Some(path) = locate(name, tools) {
            path
        } else {
            continue;
        };
        writeln!(out, "[{name}]")?;
        let args = &["--version"][..];
        match head(
            &path,
            args,
            if matches!(name, "tar" | "zstd") { 2 } else { 1 },
        ) {
            Ok(s) => writeln!(out, "{s}\n")?,
            Err(e) => writeln!(out, "{e}\n")?,
        }
    }
    out.flush()?;
    drop(out);
    let mut pairs = Vec::new();
    let native = tools.join("speednative");
    for name in crate::multicall::APPLETS {
        pairs.push(name.to_owned());
        pairs.push(native.to_string_lossy().into_owned());
    }
    let rc = run(&pairs);
    if rc != 0 {
        return Ok(rc);
    }
    let mut out = io::stdout().lock();
    writeln!(out, "[volume-watch] native eventwait")?;
    if dex.is_file() {
        writeln!(out, "[classes.dex]")?;
        digest(&mut out, &dex)?;
        writeln!(out, "[dex runtime]\nversion: {line}\nsource: {source}\n")?;
    }
    Ok(0)
}
pub(crate) fn versions(args: &[String]) -> i32 {
    match report(args) {
        Ok(rc) => rc,
        Err(e) => {
            eprintln!("tool versions: {e}");
            1
        }
    }
}
#[test]
fn version_fields_and_argv() {
    assert_eq!(
        dex_version("x v1559 build=v1558\n").as_deref(),
        Some("v1559 build=v1558")
    );
    assert_eq!(dex_version("version info"), None);
    assert_eq!(
        head(
            Path::new("/system/bin/echo"),
            &["$HOME; (literal)\nsecond"],
            1
        )
        .ok()
        .as_deref(),
        Some("$HOME; (literal)")
    );
}
pub fn run(args: &[String]) -> i32 {
    if args.len() % 2 != 0
        || args.len() > 16
        || args
            .chunks(2)
            .any(|p| !crate::multicall::APPLETS.contains(&p[0].as_str()))
    {
        eprintln!("tool-diagnostics: invalid applet/path pairs");
        return 2;
    }
    let own = fs::metadata("/proc/self/exe").ok().map(|m| identity(&m));
    let mut hashes: HashMap<String, String> = HashMap::new();
    for pair in args.chunks(2) {
        let name = &pair[0];
        let path = &pair[1];
        println!("[{name}]");
        let opened = OpenOptions::new().read(true).custom_flags(2048).open(path);
        let same = opened
            .as_ref()
            .ok()
            .and_then(|f| f.metadata().ok())
            .is_some_and(|m| Some(identity(&m)) == own)
            && Path::new(path)
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n == "speednative" || n == name);
        if same {
            if let Some((_, version)) = speedbackup_native_rs::APPLET_VERSIONS
                .iter()
                .find(|(n, _)| *n == name)
            {
                println!(
                    "{name} {version} build={}",
                    speedbackup_native_rs::BUILD_VERSION
                );
            }
        } else {
            first_lines(path, "--version", 1);
        }
        println!("path: {path}");
        let digest = (|| -> io::Result<String> {
            let mut file: File = opened?;
            let before = file.metadata()?;
            if !before.is_file() {
                return Err(io::Error::other("not a regular file"));
            }
            let key = identity(&before);
            let sha = match if same { hashes.get(&key) } else { None } {
                Some(s) => s.clone(),
                None => crate::speedscan::sha256_reader_hex(&mut file)?,
            };
            if identity(&file.metadata()?) != key || identity(&fs::metadata(path)?) != key {
                return Err(io::Error::other("file changed during diagnostic hash"));
            }
            if same {
                hashes.insert(key, sha.clone());
            }
            Ok(sha)
        })();
        match digest {
            Ok(sha) => println!("sha256: {sha}"),
            Err(e) => {
                println!("sha256: ");
                eprintln!("tool-diagnostics: {path}: {e}");
            }
        }
        if name == "cgfreezer" {
            if Path::new(path).ends_with("speednative") {
                if let Ok(text) = head(Path::new(path), &["cgfreezer", "backend-probe"], 2) {
                    println!("{text}");
                }
            } else {
                first_lines(path, "backend-probe", 2);
            }
        }
        println!();
    }
    0
}
