//! Frame a WebDavUtil request without putting credentials in argv.
//! File descriptor 4 carries only the final receipt. stdout is binary.
use std::{
    ffi::OsString,
    fs::File,
    io::Write,
    os::{fd::FromRawFd, unix::ffi::OsStrExt},
};

#[derive(Debug, PartialEq)]
struct Policy {
    body: bool,
    replay: bool,
}
fn policy(cmd: &str) -> Option<Policy> {
    match cmd {
        "putstdinmanagedrel"
        | "putstdinchunkedrel"
        | "putbatchrel"
        | "getbatchrel"
        | "managedbatchputrelwithparents"
        | "ensuredirsbatchrel"
        | "preparedirsplanrel"
        | "downloadmanifestrel"
        | "verifyuploadmaprel" => Some(Policy {
            body: true,
            replay: false,
        }),
        "publishownedpartrel" | "recoverownedpartrel" | "getstdoutrel" => Some(Policy {
            body: false,
            replay: false,
        }),
        "putmanagedrel" | "moverel" | "copyrel" | "deleterel" | "putrel" | "retryownedpartsrel"
        | "cleanownedpartrel" => Some(Policy {
            body: false,
            replay: false,
        }),
        "managedlistclassifyrel"
        | "directchildrenrel"
        | "orphanrootsrel"
        | "managedproberel"
        | "compatProbeRel"
        | "backendprofilerel"
        | "ensurebaserel"
        | "ensuredirrel"
        | "optionspreflightrel"
        | "mkdirsrel"
        | "statrel"
        | "listrel"
        | "classifylistrel"
        | "getrel"
        | "mkdirrel"
        | "propfindrel"
        | "optionsrel" => Some(Policy {
            body: false,
            replay: true,
        }),
        _ => None,
    }
}

fn frame(command: &str, auth: &[OsString; 3], extra: &[OsString], body: bool) -> Option<Vec<u8>> {
    let mut request = command.as_bytes().to_vec();
    for field in auth {
        let bytes = field.as_bytes();
        if bytes.iter().any(|b| matches!(b, b'\r' | b'\n')) {
            return None;
        }
        request.push(b'\n');
        request.extend_from_slice(bytes);
    }
    request.push(b'\n');
    for (index, field) in extra.iter().enumerate() {
        if index > 0 {
            request.push(b'\t')
        }
        if field
            .as_bytes()
            .iter()
            .any(|b| matches!(b, b'\r' | b'\n' | b'\t'))
        {
            return None;
        }
        request.extend_from_slice(field.as_bytes());
    }
    request.extend_from_slice(if body { b"\n-1\n" } else { b"\n0\n" });
    Some(request)
}

fn take(name: &str) -> Option<OsString> {
    let value = std::env::var_os(name);
    std::env::remove_var(name);
    value
}
pub(super) struct Request {
    prefix: Vec<u8>,
    policy: Policy,
}
impl Request {
    pub(super) fn prepare(args: &[OsString]) -> Option<Self> {
        let [command, extra @ ..] = args else {
            return None;
        };
        let cmd = command.to_str()?;
        let auth = [
            take("SB_DAV_USER")?,
            take("SB_DAV_PASSWORD")?,
            take("SB_DAV_BASE")?,
        ];
        Self::authenticated(cmd, &auth, extra)
    }
    pub(super) fn authenticated(
        cmd: &str,
        auth: &[OsString; 3],
        extra: &[OsString],
    ) -> Option<Self> {
        let policy = policy(cmd)?;
        let prefix = frame(cmd, auth, extra, policy.body)?;
        Some(Self { prefix, policy })
    }
    pub(super) fn exchange(
        &self,
        path: &str,
        sink: Option<&mut dyn Write>,
    ) -> Result<(String, String), i32> {
        let mut receipt = None;
        let transport = match super::connect_unix_socket(path) {
            Ok(conn) => super::relay_with_receipt(
                conn,
                Some(String::new()),
                false,
                Some(&self.prefix),
                self.policy.body,
                true,
                Some(&mut receipt),
                sink,
            ),
            Err(_) => 3,
        };
        match (transport, receipt) {
            (0, Some(pair)) => Ok(pair),
            (_, None) if self.policy.replay => Err(69),
            _ => Err(75),
        }
    }
}
pub(super) fn control() -> Option<File> {
    extern "C" {
        fn dup(fd: i32) -> i32;
    }
    let fd = unsafe { dup(4) };
    (fd >= 0).then(|| unsafe { File::from_raw_fd(fd) })
}
pub(super) fn run(args: &[OsString]) -> i32 {
    let [path, fields @ ..] = args else {
        return 125;
    };
    let (Some(path), Some(request), Some(mut out)) =
        (path.to_str(), Request::prepare(fields), control())
    else {
        return 125;
    };
    match request.exchange(path, None) {
        Ok((http, len)) => {
            if writeln!(out, "{http}|{len}").is_ok() {
                0
            } else {
                75
            }
        }
        Err(code) => code,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn framing_preserves_empty_fields_and_path_bytes() {
        use std::os::unix::ffi::OsStringExt;
        let auth = ["u".into(), "p".into(), "url".into()];
        let extra = [
            OsString::from_vec(b"a\tb\r\n\xff".to_vec()),
            "".into(),
            "x".into(),
        ];
        assert_eq!(frame("putbatchrel", &auth, &extra, true), None);
        assert_eq!(
            frame(
                "putbatchrel",
                &auth,
                &[OsString::from_vec(b"a\xff".to_vec()), "".into(), "x".into()],
                true
            ),
            Some(b"putbatchrel\nu\np\nurl\na\xff\t\tx\n-1\n".to_vec())
        );
        assert_eq!(
            frame("optionsrel", &auth, &[], false),
            Some(b"optionsrel\nu\np\nurl\n\n0\n".to_vec())
        );
        assert!(frame(
            "statrel",
            &["".into(), "pass\nfield".into(), "".into()],
            &[],
            false
        )
        .is_none());
    }
    #[test]
    fn streams_and_publication_are_never_replayed() {
        for cmd in [
            "putstdinmanagedrel",
            "putbatchrel",
            "getbatchrel",
            "managedbatchputrelwithparents",
            "ensuredirsbatchrel",
            "putstdinchunkedrel",
            "downloadmanifestrel",
            "preparedirsplanrel",
            "verifyuploadmaprel",
        ] {
            assert_eq!(
                policy(cmd),
                Some(Policy {
                    body: true,
                    replay: false
                })
            );
        }
        for cmd in [
            "publishownedpartrel",
            "recoverownedpartrel",
            "getstdoutrel",
            "putmanagedrel",
            "moverel",
            "copyrel",
            "deleterel",
            "putrel",
            "retryownedpartsrel",
            "cleanownedpartrel",
        ] {
            assert_eq!(
                policy(cmd),
                Some(Policy {
                    body: false,
                    replay: false
                })
            );
        }
        assert_eq!(
            policy("optionsrel"),
            Some(Policy {
                body: false,
                replay: true
            })
        );
        assert_eq!(policy("get"), None);
    }
}
