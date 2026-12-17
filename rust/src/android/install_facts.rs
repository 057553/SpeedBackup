//! Validate the two related RootDaemon fact tables as one request-local snapshot.
use std::{fs::OpenOptions, io::Write, os::unix::fs::OpenOptionsExt, path::Path};
const STORE: &str = "com.android.vending";
fn row<'a, const N: usize>(body: &'a str, schema: &str) -> Option<[&'a str; N]> {
    let mut rows = body.lines();
    if rows.next()? != schema {
        return None;
    }
    let mut fields = rows.next()?;
    if fields.starts_with("#fields\t") {
        fields = rows.next()?
    }
    let values: [&str; N] = fields.split('\t').collect::<Vec<_>>().try_into().ok()?;
    if !matches!(values.first()?, &"OK" | &"MISSING") || rows.next().is_some() {
        return None;
    }
    Some(values)
}
struct Snapshot<'a> {
    plan: &'a str,
    context: &'a str,
    store: [&'a str; 16],
}
fn parse<'a>(body: &'a str, pkg: &str, user: &str, kind: &str) -> Option<Snapshot<'a>> {
    if body.contains(['\r', '\0']) {
        return None;
    }
    let (plan, context) = body
        .strip_prefix("#schema\tspeedbackup.restore_install_facts.v1\n#section\tplan\n")?
        .split_once("#section\tcontext\n")?;
    if !plan.ends_with('\n') {
        return None;
    }
    let p = row::<18>(plan, "#schema\tspeedbackup.restore_install_plan.v1")?;
    let store = row::<16>(context, "#schema\tspeedbackup.installer_context_facts.v1")?;
    if p[1..5] != [pkg, user, kind, STORE] || store[1..4] != [pkg, STORE, user] {
        return None;
    }
    Some(Snapshot {
        plan,
        context,
        store,
    })
}
pub(crate) fn vending_dir(user: &str, dir: &str) -> bool {
    dir == format!("/data/user/{user}/{STORE}")
}
fn select<'a>(c: &[&'a str; 16]) -> Result<(u32, &'a str), &'static str> {
    if c[6] == "false" {
        return Err("package_missing");
    }
    if c[7] == "false" {
        return Err("package_disabled");
    }
    if c[0] != "OK" || c[6] != "true" || c[7] != "true" {
        return Err("invalid_context");
    }
    let uid = c[8].parse::<u32>().map_err(|_| "uid_missing")?;
    if c[8] != uid.to_string()
        || uid > i32::MAX as u32
        || uid % 100000 < 10000
        || c[3] != (uid / 100000).to_string()
    {
        return Err("uid_user_mismatch");
    }
    let dir = c[9];
    let data = if c[14] == "true" && vending_dir(c[3], dir) {
        dir
    } else {
        ""
    };
    Ok((uid, data))
}
fn save(dir: &Path, name: &str, body: &str) {
    if !dir.is_dir() {
        return;
    }
    if let Ok(mut output) = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags(speedbackup_native_rs::O_NOFOLLOW_NATIVE)
        .open(dir.join(name))
    {
        let _ = output.write_all(body.as_bytes());
    }
}
pub(crate) fn lookup(
    socket: &str,
    user: &str,
    pkg: &str,
    kind: &str,
    dir: &str,
) -> Result<Result<(u32, String), &'static str>, i32> {
    let request = [user, pkg, kind, STORE, "facts-only", "refresh"].map(str::to_owned);
    let response = match crate::unixsock::fetch_install_facts(socket, &request) {
        Ok((0, bytes)) => bytes,
        Ok(_) | Err(2) => return Err(1),
        Err(_) => return Err(125),
    };
    let Ok(body) = std::str::from_utf8(&response) else {
        return Err(1);
    };
    let dir = Path::new(dir);
    let Some(snapshot) = parse(body, pkg, user, kind) else {
        save(dir, "restore_install_facts_failed.tsv", body);
        return Err(1);
    };
    save(dir, "restore_install_plan.tsv", snapshot.plan);
    save(dir, "installer_context_facts.tsv", snapshot.context);
    Ok(select(&snapshot.store).map(|(uid, data)| (uid, data.to_owned())))
}

pub(crate) fn run(args: &[String]) -> i32 {
    let [socket, user, pkg, kind, dir] = args else {
        return 2;
    };
    let selected = match lookup(socket, user, pkg, kind, dir) {
        Ok(value) => value,
        Err(code) => return code,
    };
    let mut out = std::io::stdout().lock();
    let result = match selected {
        Ok((uid, data)) => writeln!(out, "OK\t{uid}\t{data}"),
        Err(reason) => writeln!(out, "{reason}"),
    };
    if result.is_ok() {
        0
    } else {
        1
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const SAMPLE:&str=concat!(
 "#schema\tspeedbackup.restore_install_facts.v1\n#section\tplan\n",
 "#schema\tspeedbackup.restore_install_plan.v1\n#fields\tstatus\n",
 "OK\tcom.test\t10\tsingle\tcom.android.vending\tpm\tfalse\ttrue\ttrue\ttrue\tfalse\tfalse\ttrue\t1012345\ttrue\tfalse\t-1\tOK\n",
 "#section\tcontext\n#schema\tspeedbackup.installer_context_facts.v1\n",
 "OK\tcom.test\tcom.android.vending\t10\tfalse\t\ttrue\ttrue\t1012345\t/data/user/10/com.android.vending\t\t1\ttrue\ttrue\ttrue\tOK\n");
    #[test]
    fn matching_pair() -> Result<(), String> {
        let s = parse(SAMPLE, "com.test", "10", "single").ok_or("missing pair")?;
        assert_eq!(
            select(&s.store),
            Ok((1012345, "/data/user/10/com.android.vending"))
        );
        assert!(parse(SAMPLE, "com.test", "0", "single").is_none());
        assert!(parse(SAMPLE, "other", "10", "single").is_none());
        assert!(parse(&SAMPLE.repeat(2), "com.test", "10", "single").is_none());
        let mut c = s.store;
        c[9] = "/data/user/11/com.android.vending";
        assert_eq!(select(&c), Ok((1012345, "")));
        c[9] = s.store[9];
        c[14] = "false";
        assert_eq!(select(&c), Ok((1012345, "")));
        c[8] = "12345";
        assert_eq!(select(&c), Err("uid_user_mismatch"));
        c[7] = "false";
        assert_eq!(select(&c), Err("package_disabled"));
        Ok(())
    }
}
