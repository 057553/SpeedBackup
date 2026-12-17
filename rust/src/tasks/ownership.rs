//! One ownership mutation per admitted restore. The response belongs to
//! this socket request, so parallel rows cannot consume each other's UID.
use super::*;
use crate::io_trace::IoTrace;
use crate::native_ui::env;
use std::os::unix::fs::OpenOptionsExt;

fn owns(root: &Path, tmp: &Path, worker: &str, index: &str) -> bool {
    if !root.is_absolute() || !root.symlink_metadata().is_ok_and(|m| m.is_dir()) {
        return false;
    }
    if tmp == root {
        return worker.is_empty();
    }
    index
        .parse::<usize>()
        .is_ok_and(|n| n != 0 && n.to_string() == index)
        && tmp == Path::new(worker)
        && tmp == root.join("local-restore").join(index)
        && root
            .join("local-restore")
            .symlink_metadata()
            .is_ok_and(|m| m.is_dir())
        && tmp.symlink_metadata().is_ok_and(|m| m.is_dir())
}
fn decimal(s: &str) -> Result<u32> {
    if s.is_empty() || !s.bytes().all(|c| c.is_ascii_digit()) {
        return Err(invalid());
    }
    s.parse().map_err(|_| invalid())
}
fn repair(
    args: [&str; 5],
    prefix: Option<&str>,
    send: impl FnOnce(&[String]) -> Result<Vec<u8>>,
) -> Result<String> {
    let [user, pkg, owner, dest, sdk] = args;
    let (uid, gid) = owner.split_once(':').ok_or_else(invalid)?;
    if uid != gid
        || decimal(uid)? == 0
        || decimal(uid)? / 100000 != decimal(user)?
        || decimal(sdk)? == 0
        || !crate::speedscan::process_helpers::is_valid_android_pkg(pkg)
        || Path::new(dest).file_name() != Some(pkg.as_ref())
        || !Path::new(dest).is_absolute()
    {
        return Err(invalid());
    }
    let mut fields = [user, pkg, uid, "auto", dest].map(String::from).to_vec();
    if let Some(base) = prefix {
        if !Path::new(base).is_absolute() {
            return Err(invalid());
        }
        // Each extraction gets a fresh prefix. Preserve even an empty
        // reservation after a transport error: Dex may still be writing it.
        fs::OpenOptions::new()
            .write(true)
            .mode(0o600)
            .create_new(true)
            .open(format!("{base}.verify"))
            .trace("ownership.reserve", "verification-file")?;
        fields.push(base.into());
    }
    // This command may have modified the tree before the connection failed.
    let body = send(&fields).at("ownership.restoreInternalPermissions", Path::new(dest))?;
    let old = decimal(
        std::str::from_utf8(&body)
            .map_err(|_| invalid())?
            .trim_end_matches('\n'),
    )?;
    Ok(format!("android:{uid}:{old}:{sdk}"))
}
pub(super) fn apply(
    j: &Session,
    user: &str,
    pkg: &str,
    entry: &str,
    dest: &Path,
    prefix: Option<&str>,
) -> Result<String> {
    let clock = Instant::now();
    let owner = inventory::lookup_value(j.tmp, "owner", pkg)?;
    let lookup = clock.elapsed().as_millis();
    let dest = text(dest)?;
    let key = match entry {
        "user" => "path2",
        "user_de" => "path3",
        _ => return Err(invalid()),
    };
    if Path::new(dest) != Path::new(&env(key)).join(pkg)
        || !Path::new(dest).symlink_metadata()?.is_dir()
    {
        return Err(invalid());
    }
    let worker = env("LOCAL_POOL_JOB_DIR");
    let index = Path::new(&worker)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or_default();
    if env("SPEEDBACKUP_RUN_TMPDIR_OWN") != "1"
        || !owns(
            Path::new(&env("SPEEDBACKUP_RUN_TMPDIR")),
            j.tmp,
            &env("LOCAL_POOL_JOB_DIR"),
            &index,
        )
    {
        return Err(invalid());
    }
    let start = Instant::now();
    let socket = env("SB_ROOT_SOCKET");
    let result = repair([user, pkg, &owner, dest, &env("sdk")], prefix, |args| {
        let client = crate::unixsock::root_daemon_client::Client { socket: &socket };
        let reply = client
            .args("hiddenapi", "restoreInternalPermissions", args)
            .map_err(|_| error("ownership RPC incomplete"))?;
        if reply.code != 0 {
            return Err(error("ownership mutation rejected"));
        }
        Ok(reply.body)
    });
    let native = start.elapsed().as_millis();
    let started = Instant::now();
    let mode = if result.is_err() {
        let _ = ui("0", "用戶組或selinux上下文設置失敗");
        "failure"
    } else {
        let group = format!("{}{owner}", tr("設置用戶組"));
        let context = tr("selinux上下文設置");
        let ok = tr("成功");
        let pair = env("SPEEDBACKUP_RESTORE_PERMISSION_STATUS_PAIR") != "0";
        let paired = pair
            && crate::native_ui::paired_status(
                [&format!("{group}{ok}"), &format!("{context}{ok}")],
                log,
            )?;
        for msg in [&group, &context] {
            if !paired {
                ui_raw("1", &format!("{msg}{}", tr("成功")))?;
            }
            log(&format!("OK: {msg}"))?;
        }
        if paired {
            "paired"
        } else {
            "separate"
        }
    };
    log(&format!("RESTORE_PERMISSIONS_WRAPPER_TIMING package={pkg} payload={entry} uidLookupMs={lookup} nativeCallMs={native} statusMs={} mode={mode} rc={} timingRelation=within-ownership_selinux_and_status",started.elapsed().as_millis(),u8::from(result.is_err())))?;
    result
}
#[test]
fn rows_and_live_uid_are_bound_before_mutation() -> Result {
    let dir = Scope::child(&std::env::temp_dir(), "owner")?;
    let tmp = &dir.0;
    assert!(owns(tmp, tmp, "", ""));
    for i in ["1", "2"] {
        let row = tmp.join("local-restore").join(i);
        fs::create_dir_all(&row)?;
        assert!(owns(tmp, &row, text(&row)?, i));
        assert!(!owns(tmp, &row, text(&row)?, "3"));
        let prefix = row.join("source");
        let args = [
            "1",
            "com.test",
            "110234:110234",
            "/data/user/1/com.test",
            "34",
        ];
        let policy = repair(args, Some(text(&prefix)?), |fields| {
            assert_eq!(fields[3], "auto");
            assert!(prefix.with_extension("verify").is_file());
            Ok(b"12000\n".to_vec())
        })?;
        assert_eq!(policy, "android:110234:12000:34");
        let calls = std::cell::Cell::new(0);
        assert!(repair(args, Some(text(&prefix)?), |_| {
            calls.set(1);
            Ok(vec![])
        })
        .is_err());
        assert_eq!(calls.get(), 0);
        for body in ["", "123\n42", "10\0", "-4", "4294967296"] {
            assert!(repair(args, None, |_| Ok(body.as_bytes().to_vec())).is_err());
        }
        assert!(repair(args, None, |_| {
            calls.set(calls.get() + 1);
            Err(invalid())
        })
        .is_err());
        assert_eq!(calls.get(), 1);
    }
    Ok(())
}

/// Only the missing Android/media parent may inherit these directory bits.
pub(super) fn media_root(path: &Path, user: &str) -> Result {
    use std::os::unix::fs::{fchown, DirBuilderExt, MetadataExt, PermissionsExt};
    let id = decimal(user)?;
    if user != id.to_string() || path != Path::new(&format!("/data/media/{id}/Android/media")) {
        return Err(invalid());
    }
    let parent = path.parent().ok_or_else(invalid)?;
    if parent.canonicalize().at("ownership.resolve", parent)? != parent {
        return Err(invalid());
    }
    let attrs = parent.symlink_metadata().at("ownership.stat", parent)?;
    if !attrs.is_dir() {
        return Err(invalid());
    }
    let gate = fs::File::open(parent)?;
    gate.lock()?;
    let fresh = match fs::DirBuilder::new().mode(0o700).create(path) {
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => false,
        Err(e) => return Err(e),
        Ok(()) => true,
    };
    let created = path.symlink_metadata()?;
    if !created.is_dir() {
        return Err(invalid());
    }
    if !fresh {
        let same = (created.uid(), created.gid()) == (attrs.uid(), attrs.gid());
        if created.mode() & 0o7777 != 0o700 {
            return Ok(());
        }
        if !same && (created.uid(), created.gid()) != (0, 0) {
            return Err(invalid());
        }
        eprintln!(
            "MEDIA_ROOT_REPAIR path={} owner={}:{} mode=0700",
            path.display(),
            created.uid(),
            created.gid()
        );
    }
    let configure = || -> Result {
        let dir = fs::OpenOptions::new()
            .read(true)
            .custom_flags(
                speedbackup_native_rs::O_NOFOLLOW_NATIVE
                    | speedbackup_native_rs::O_NONBLOCK
                    | speedbackup_native_rs::O_DIRECTORY_NATIVE,
            )
            .open(path)
            .at("ownership.open", path)?;
        let before = dir.metadata().at("ownership.stat", path)?;
        if !before.is_dir() || (before.dev(), before.ino()) != (created.dev(), created.ino()) {
            return Err(invalid());
        }
        let result = fchown(&dir, Some(attrs.uid()), Some(attrs.gid()))
            .at("ownership.fchown", path)
            .and_then(|_| {
                dir.set_permissions(fs::Permissions::from_mode(attrs.mode() & 0o7777))
                    .at("ownership.chmod", path)
            });
        let after = path.symlink_metadata()?;
        if (before.dev(), before.ino()) != (after.dev(), after.ino()) {
            return Err(invalid());
        }
        result
    };
    let result = configure();
    if fresh
        && result.is_err()
        && path
            .symlink_metadata()
            .is_ok_and(|m| (m.dev(), m.ino()) == (created.dev(), created.ino()))
    {
        let _ = fs::remove_dir(path).optional_at("ownership.rollback", path);
    }
    result
}
#[test]
fn media_parent_rejects_aliases_and_other_users() {
    for path in [
        "/data/media/1/Android/media",
        "/storage/emulated/0/Android/media",
        "/data/media/0/Android/obb",
    ] {
        assert!(media_root(Path::new(path), "0").is_err());
    }
}
