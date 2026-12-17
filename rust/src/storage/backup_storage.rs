//! Backup destination and statistics. Display paths stay separate from filesystem paths.
use super::{applist_web::terminal_text, shell_helpers as helpers};
use std::{
    fs,
    io::{self, Write},
    path::Path,
};
pub(crate) fn leaf(method: &str, user: &str, suffix: &str, ts: &str) -> String {
    let take = |a: usize, n: usize| ts.chars().skip(a).take(n).collect::<String>();
    let mut name = suffix.to_owned();
    for (token, start, len) in [
        ("%yyyymmddhhmmss", 0, 14),
        ("%yyyymmdd", 0, 8),
        ("%hhmmss", 8, 6),
        ("%yyyy", 0, 4),
        ("%mm", 4, 2),
        ("%dd", 6, 2),
    ] {
        name = name.replace(token, &take(start, len));
    }
    format!("Backup_{method}_{user}{name}")
}
pub(crate) fn lower(path: &str) -> Option<String> {
    let host = speedbackup_native_rs::host_user();
    let tail = if let Some(rest) = path.strip_prefix("/storage/emulated/") {
        let (id, relative) = rest.split_once('/')?;
        id.parse::<u32>().ok()?;
        format!("{id}/{relative}")
    } else if let Some(rest) = path
        .strip_prefix("/sdcard/")
        .or_else(|| path.strip_prefix(&format!("/mnt/user/{host}/emulated/{host}/")))
    {
        format!("{host}/{rest}")
    } else {
        format!(
            "0/{}",
            path.strip_prefix("/mnt/pass_through/0/emulated/0/")?
        )
    };
    if tail.split('/').any(|part| part == "..") {
        return None;
    }
    Some(format!("/data/media/{tail}"))
}
// Android's POSIX regex ABI, from the NDK regex.h. Reuse the configured ERE.
#[cfg(target_os = "android")]
fn excluded(expr: &str, value: &str) -> bool {
    use std::ffi::{c_char, c_void, CString};
    #[repr(C)]
    struct Regex {
        i: i32,
        n: usize,
        end: *const c_char,
        g: *mut c_void,
    }
    unsafe extern "C" {
        fn regcomp(re: *mut Regex, s: *const c_char, flags: i32) -> i32;
        fn regexec(re: *const Regex, s: *const c_char, n: usize, m: *mut c_void, flags: i32)
            -> i32;
        fn regfree(re: *mut Regex);
    }
    if expr.is_empty() {
        return false;
    }
    let (Ok(expr), Ok(value)) = (CString::new(expr), CString::new(value)) else {
        return true;
    };
    let mut re = std::mem::MaybeUninit::<Regex>::zeroed();
    // Only a successfully compiled expression can be passed to regexec/regfree.
    unsafe {
        if regcomp(re.as_mut_ptr(), expr.as_ptr(), 1) != 0 {
            return true;
        }
        let skip = regexec(re.as_ptr(), value.as_ptr(), 0, std::ptr::null_mut(), 0) == 0;
        regfree(re.as_mut_ptr());
        skip
    }
}
#[cfg(not(target_os = "android"))]
fn excluded(expr: &str, value: &str) -> bool {
    !expr.is_empty() && value.contains(expr)
}
fn usb(mounts: &str, exclude: &str) -> Option<(String, String)> {
    let mut rows = mounts.lines().filter_map(|l| {
        let mut fields = l.split_whitespace();
        let mp = super::unescape_mountinfo(fields.nth(1)?);
        let kind = fields.next()?;
        let name = mp.strip_prefix("/mnt/media_rw/")?;
        if name.is_empty() || name.contains('/') || excluded(exclude, &format!("{mp} {kind}")) {
            return None;
        }
        Some((mp, kind.to_owned()))
    });
    let one = rows.next()?;
    rows.next().is_none().then_some(one)
}
fn mapped(path: &str) -> Option<String> {
    let r = super::resolved_mount(path);
    (r != path && !Path::new(&r).starts_with("/data") && Path::new(&r).exists()).then_some(r)
}
pub(super) fn summary(path: &str, source: &str) -> String {
    let real = mapped(source);
    let mut stats = real.as_deref().unwrap_or(source).to_owned();
    if super::storage_capacity(&stats).is_err() {
        stats = source.to_owned();
        if super::storage_capacity(&stats).is_err() {
            if let Some((parent, _)) = source.rsplit_once('/') {
                stats = super::resolved_mount(parent);
            }
        }
    }
    let (_, mp, _) = super::mountinfo_lookup_rs(&stats);
    let mut output = super::storage_summary(&stats, "");
    output.push_str(&terminal_text("\n 備份目錄輸出位置↓\n "));
    output.push_str(path);
    if !mp.is_empty() {
        output.push_str(&terminal_text("\n -└─ 掛載點: "));
        output.push_str(&mp);
    }
    let resolved = if source == path { real } else { mapped(path) };
    let label = if resolved.is_some() {
        "實際統計路徑"
    } else {
        "底層對應"
    };
    if let Some(p) = resolved
        .or_else(|| lower(path).filter(|s| Path::new(s).exists()))
        .filter(|s| s != path)
    {
        output.push_str(&terminal_text(&format!("\n-└─ {label}: ")));
        output.push_str(&p);
    }
    output
}
pub(super) fn plan(
    base: &str,
    output: &str,
    entry: &str,
    name: &str,
    filter: &str,
    choose: &str,
) -> Option<String> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains(['/', '\\'])
        || Path::new(output)
            .components()
            .any(|v| v == std::path::Component::ParentDir)
    {
        return None;
    }
    let dest = output.strip_suffix('/').unwrap_or(output);
    let (mut path, mut note) = if !output.is_empty() {
        if dest.starts_with('/') {
            (format!("{dest}/{name}"), "使用自定義目錄(絕對路徑)")
        } else {
            (format!("{base}/{dest}/{name}"), "使用自定義目錄(相對路徑)")
        }
    } else {
        (
            format!("{base}/{name}"),
            if Path::new(entry).join("app_details.json").is_file() {
                "使用上層路徑作為備份目錄"
            } else {
                "使用當前路徑作為備份目錄"
            },
        )
    };
    let mut mode = "local";
    let mounts = fs::read_to_string("/proc/self/mounts").unwrap_or_default();
    if let Some((mp, kind)) = usb(&mounts, filter).filter(|(mp, _)| Path::new(mp).is_dir()) {
        let active = Path::new(base).starts_with(&mp);
        if !active && choose == "ask" {
            mode = "ask"
        }
        if (active && choose == "ask") || choose == mp {
            path = format!("{}/{name}", if active { base } else { &mp });
            mode = if kind == "vfat" { "vfat" } else { "usb" };
            note = "於隨身碟備份";
        }
        if mode == "ask" {
            path = mp
        }
    } else if !matches!(choose, "ask" | "local") {
        return None;
    }
    if !matches!(choose, "ask" | "local") && mode == "local" {
        return None;
    }
    if !Path::new(&path).is_absolute() || path.contains(['\t', '\n', '\r', '\0']) {
        return None;
    }
    Some(format!("{mode}\t{path}\t{}", terminal_text(note)))
}
pub(super) fn format_amount(raw: &str, full: bool) -> String {
    let bytes = raw.parse::<u128>().unwrap_or_else(|_| {
        fs::symlink_metadata(raw)
            .map(|m| u128::from(m.len()))
            .unwrap_or(0)
    });
    let human = helpers::format_human_bytes(bytes as f64);
    if full {
        terminal_text(&format!(
            "{human} ({} 位元組)",
            helpers::format_commas_u128(bytes)
        ))
    } else {
        human
    }
}
fn total(path: &str, before: &str) -> Option<String> {
    let scan = super::scan(Path::new(path));
    if scan.errors != 0 {
        return None;
    }
    let old = before.parse::<u128>().unwrap_or(0);
    let bytes = u128::from(scan.bytes);
    let delta = helpers::format_human_bytes(bytes.abs_diff(old) as f64);
    let text = match bytes.cmp(&old) {
        std::cmp::Ordering::Less => format!("本次備份減少 {delta}"),
        std::cmp::Ordering::Equal => "文件大小未改變".into(),
        std::cmp::Ordering::Greater => format!("本次備份增加 {delta}"),
    };
    Some(format!(
        "{}\t{}",
        format_amount(&bytes.to_string(), true),
        terminal_text(&text)
    ))
}
pub(super) fn run(args: &[String]) -> Option<String> {
    let (action, rest) = args.split_first()?;
    match (action.as_str(), rest) {
        ("leaf", [method, user, suffix, ts]) => Some(leaf(method, user, suffix, ts)),
        ("plan", [base, output, entry, name, exclude, choose]) => {
            plan(base, output, entry, name, exclude, choose)
        }
        ("prepare", [path, stream]) => {
            let dir = Path::new(path);
            if !dir.is_absolute() {
                return None;
            }
            if stream == "1" {
                if dir.symlink_metadata().is_ok_and(|m| m.is_dir())
                    && dir
                        .file_name()
                        .is_some_and(|s| s.as_encoded_bytes().starts_with(b"Backup_"))
                {
                    // remove_dir cannot recurse or remove a nonempty directory.
                    let _ = fs::remove_dir(dir);
                }
            } else {
                fs::create_dir_all(dir).ok()?
            }
            Some(String::new())
        }
        ("summary", [path, source]) => Some(summary(path, source)),
        ("size" | "full", [input]) => Some(format_amount(input, action == "full")),
        ("total", [path, before]) => total(path, before),
        _ => None,
    }
}
pub(super) fn command(args: &[String]) -> i32 {
    match run(args) {
        Some(s) if s.is_empty() => 0,
        Some(s) => i32::from(writeln!(io::stdout().lock(), "{s}").is_err()),
        None => 1,
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn paths() {
        assert_eq!(
            leaf("zstd", "10", "_%yyyymmddhhmmss-%mm%dd", "20261213093045"),
            "Backup_zstd_10_20261213093045-1213"
        );
        assert_eq!(
            lower("/storage/emulated/10/A b").as_deref(),
            Some("/data/media/10/A b")
        );
        assert!(lower("/storage/emulated/10/../0/a").is_none());
    }
    #[test]
    fn mounts() {
        let mounts = "dev /mnt/media_rw/ABC exfat rw\ndev /mnt/media_rw/DEF vfat rw\n";
        assert!(usb(mounts, "").is_none());
        assert_eq!(usb(mounts, "ABC").map(|x| x.1), Some("vfat".into()));
    }
}
