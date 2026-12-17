//! Bind checkbox positions to the original private deletion snapshot.
use super::*;
use crate::speedscan::{publish_file, remote_ops};
use std::os::unix::fs::DirBuilderExt;
struct Draft(PathBuf);
impl Drop for Draft {
    fn drop(&mut self) {
        let _ = clear_icon_map(&self.0.join("remote_delete.json"));
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn selected(raw: &str, json: &str) -> io::Result<String> {
    let rows = selection_rows(json, "remote-delete")?;
    if raw.lines().count() != rows.len() {
        return Err(err("candidate count changed"));
    }
    let mut out = String::new();
    for (i, (line, row)) in raw.lines().zip(rows).enumerate() {
        let name = line
            .split('\t')
            .next()
            .ok_or_else(|| err("missing candidate"))?;
        if row.label != format!("{}. {name}", i + 1) {
            return Err(err("candidate order changed"));
        }
        if row.enabled {
            out.push_str(line);
            out.push('\n');
        }
    }
    Ok(out)
}
fn edit_snapshot(args: &[String]) -> io::Result<i32> {
    let [list, source, cache, hash, view, key, user] = args else {
        return Err(err("invalid editor request"));
    };
    let tmp = PathBuf::from(std::env::var_os("TMPDIR").ok_or_else(|| err("missing TMPDIR"))?);
    if !tmp.is_absolute() || !tmp.symlink_metadata()?.is_dir() {
        return Err(err("invalid TMPDIR"));
    }
    let dir = tmp.join(format!("remote-delete.{}", random_hex()?));
    fs::DirBuilder::new().mode(0o700).create(&dir)?;
    let guard = Draft(dir);
    let path = guard.0.join("remote_delete.json");
    let draft = path
        .to_str()
        .ok_or_else(|| err("invalid draft path"))?
        .to_owned();
    let (raw, meta) = read(Path::new(list))?;
    let unchanged = || {
        let (now, m) = read(Path::new(list))?;
        if now != raw || stamp(&m) != stamp(&meta) {
            return Err(err("deletion snapshot changed"));
        }
        Ok(())
    };
    selection_flow::from_tsv(&[
        "--from-tsv".into(),
        list.clone(),
        draft.clone(),
        "remote-delete".into(),
    ])?;
    unchanged()?;
    let icons = raw
        .lines()
        .enumerate()
        .map(|(i, line)| format!("{}. {line}\n", i + 1))
        .collect::<String>();
    fs::write(guard.0.join("remote_delete.json.icons.tsv"), icons)?;
    if !cache.is_empty() {
        if copy_remote_delete_icon_map(&Path::new(cache).join("remote_delete.json"), &path)
            .as_ref()
            .ok()
            != Some(hash)
        {
            return Ok(5);
        }
    } else if build_icon_map(&[
        "--icon-map".into(),
        draft.clone(),
        source.clone(),
        "remote-delete".into(),
    ])
    .is_ok()
        && !key.is_empty()
    {
        let _ = remote_ops::view_store(Path::new(view), key, Path::new(list), &path);
    }
    let rc = selection(&[draft, "--open".into(), user.clone(), "remote-delete".into()]);
    let out = match rc {
        0 => selected(&raw, &read(&path)?.0)?,
        21 | 130 => String::new(),
        _ => return Ok(rc),
    };
    publish_file::publish_bytes_guarded(
        out.as_bytes(),
        Path::new(list),
        Some(0o600),
        false,
        &mut || unchanged(),
    )?;
    if rc == 21 {
        let icons = clear_icon_map(&path).is_ok();
        let dir = guard.0.clone();
        drop(guard);
        if !icons || dir.try_exists()? {
            return Ok(130);
        }
    }
    Ok(rc)
}
pub(super) fn run(args: &[String]) -> i32 {
    match edit_snapshot(args) {
        Ok(rc) => rc,
        Err(e) => {
            ui_error("delete-picker", &e.to_string());
            65
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn choices_are_exact() -> io::Result<()> {
        let raw = "a\tcom.a\nb\tcom.b\n";
        let build =
            |s: &str| serialize_json_rows(&selection_rows(s, "remote-delete")?, "remote-delete");
        let json = build("#1. a\n2. b\n")?;
        assert_eq!(selected(raw, &json)?, "b\tcom.b\n");
        assert!(selected("b\tcom.b\na\tcom.a\n", &json).is_err());
        assert!(selected("a\tcom.a\n", &json).is_err());
        Ok(())
    }
}
