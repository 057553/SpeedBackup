use std::io::{self, Read};
use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const OUTPUT_LIMIT: usize = 1024 * 1024;
pub(crate) const NOT_STARTED: i32 = -1;

pub(crate) fn seal_inherited_fds() -> io::Result<()> {
    unsafe extern "C" {
        fn fcntl(fd: i32, command: i32, ...) -> i32;
    }
    for entry in std::fs::read_dir("/proc/self/fd")? {
        let entry = entry?;
        let Some(descriptor) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<i32>().ok())
        else {
            continue;
        };
        if descriptor < 3 {
            continue;
        }
        let flags = unsafe { fcntl(descriptor, 1) };
        if flags < 0 || unsafe { fcntl(descriptor, 2, flags | 1) } < 0 {
            let error = io::Error::last_os_error();
            // A concurrent close after readdir leaves nothing to inherit.
            if error.raw_os_error() == Some(9) {
                continue;
            }
            return Err(error);
        }
    }
    Ok(())
}

#[repr(C)]
struct PollFd {
    fd: i32,
    events: i16,
    revents: i16,
}

pub(crate) fn classify(
    mode: &str,
    code: i32,
    output: &[u8],
    complete: bool,
) -> (&'static str, String) {
    if !complete {
        return ("unknown", "-".into());
    }
    let Ok(text) = std::str::from_utf8(output) else {
        return ("unknown", "-".into());
    };
    if mode == "create" {
        let mut session = None;
        if code == 0 {
            for line in text.lines() {
                if line.starts_with("Failure [") {
                    return ("unknown", "-".into());
                }
                if let Some(value) = line
                    .strip_prefix("Success: created install session [")
                    .and_then(|value| value.strip_suffix(']'))
                {
                    if !value.is_empty()
                        && value.bytes().all(|byte| byte.is_ascii_digit())
                        && value.parse::<u32>().is_ok()
                    {
                        if session.replace(value.to_string()).is_some() {
                            return ("unknown", "-".into());
                        }
                    }
                }
            }
        }
        if let Some(session) = session {
            return ("created", session);
        }
        return ("unknown", "-".into());
    }
    // One pass retains both terminal facts: seeing Success alone must not
    // short-circuit before a contradictory Failure later in the same capture.
    let (mut success, mut failure, mut older_sdk, mut not_apk) = (false, false, false, false);
    for line in text.lines() {
        success |= line == "Success";
        if let Some(reason) = line
            .strip_prefix("Failure [")
            .and_then(|s| s.strip_suffix(']'))
        {
            failure = true;
            older_sdk |= reason.starts_with("INSTALL_FAILED_OLDER_SDK:");
            not_apk |= reason.starts_with("INSTALL_PARSE_FAILED_NOT_APK:");
        }
        if success && failure {
            break;
        }
    }
    match (code, success, failure) {
        (0, true, false) => ("success", "-".into()),
        (1 | 7, false, true) if older_sdk && !not_apk => ("older_sdk", "-".into()),
        (1 | 4, false, true) if not_apk && !older_sdk => ("parse_failure", "-".into()),
        (1, false, true) => ("failure", "-".into()),
        _ => ("unknown", "-".into()),
    }
}

pub(crate) fn capture_command(
    mut command: Command,
    timeout: Duration,
) -> io::Result<(i32, Vec<u8>, bool)> {
    capture_both(&mut command, timeout).map(|(rc, stdout, ok, stderr)| {
        if !stderr.is_empty() {
            let _ = std::io::Write::write_all(&mut std::io::stderr().lock(), &stderr);
        }
        (rc, stdout, ok)
    })
}

pub(crate) fn capture_both(
    command: &mut Command,
    timeout: Duration,
) -> io::Result<(i32, Vec<u8>, bool, Vec<u8>)> {
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    unsafe {
        command.pre_exec(|| {
            unsafe extern "C" {
                fn setpgid(pid: i32, group: i32) -> i32;
            }
            if setpgid(0, 0) != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = command.spawn()?;
    unsafe extern "C" {
        fn fcntl(fd: i32, command: i32, ...) -> i32;
        fn kill(pid: i32, signal: i32) -> i32;
        fn poll(fds: *mut PollFd, count: usize, timeout: i32) -> i32;
    }
    let mut out = Vec::new();
    let mut err = Vec::new();
    let start = Instant::now();
    let mut complete = true;
    let mut drain = |stream: &mut dyn Read,
                     buf: &mut Vec<u8>,
                     fd: &mut PollFd,
                     is_output: bool|
     -> io::Result<()> {
        if fd.fd < 0 {
            return Ok(());
        }
        let mut chunk = [0; 8192];
        for _ in 0..32 {
            match stream.read(&mut chunk) {
                Ok(0) => {
                    fd.fd = -1;
                    break;
                }
                Ok(n) => {
                    let keep = n.min(OUTPUT_LIMIT.saturating_sub(buf.len()));
                    buf.extend_from_slice(&chunk[..keep]);
                    if is_output && n > keep {
                        complete = false;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => return Err(e),
            }
        }
        Ok(())
    };
    let result = (|| -> io::Result<i32> {
        let mut stdout = child.stdout.take().ok_or(io::ErrorKind::BrokenPipe)?;
        let mut stderr = child.stderr.take().ok_or(io::ErrorKind::BrokenPipe)?;
        let mut fds = [stdout.as_raw_fd(), stderr.as_raw_fd()].map(|fd| PollFd {
            fd,
            events: 1,
            revents: 0,
        });
        for p in &fds {
            let flags = unsafe { fcntl(p.fd, 3) };
            if flags < 0 || unsafe { fcntl(p.fd, 4, flags | 0x800) } < 0 {
                return Err(io::Error::last_os_error());
            }
        }
        loop {
            drain(&mut stdout, &mut out, &mut fds[0], true)?;
            drain(&mut stderr, &mut err, &mut fds[1], false)?;
            let eof = fds.iter().all(|p| p.fd < 0);
            if eof {
                if let Some(status) = child.try_wait()? {
                    return Ok(status.code().unwrap_or(125));
                }
            }
            if start.elapsed() >= timeout {
                return Err(io::ErrorKind::TimedOut.into());
            }
            let ms = timeout
                .saturating_sub(start.elapsed())
                .as_millis()
                .clamp(1, if eof { 1 } else { 100 });
            if unsafe { poll(fds.as_mut_ptr(), 2, ms as i32) } < 0
                && io::Error::last_os_error().kind() != io::ErrorKind::Interrupted
            {
                return Err(io::Error::last_os_error());
            }
        }
    })();
    let code = match result {
        Ok(rc) => rc,
        Err(e) => {
            unsafe {
                kill(-(child.id() as i32), 9);
            }
            let _ = child.kill();
            let _ = child.wait();
            complete = false;
            if e.kind() == io::ErrorKind::TimedOut {
                124
            } else {
                125
            }
        }
    };
    Ok((code, out, complete, err))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inherited_descriptors_are_closed_on_exec() {
        unsafe extern "C" {
            fn pipe(descriptors: *mut i32) -> i32;
            fn fcntl(descriptor: i32, command: i32, ...) -> i32;
            fn close(descriptor: i32) -> i32;
        }
        let mut descriptors = [-1; 2];
        assert_eq!(unsafe { pipe(descriptors.as_mut_ptr()) }, 0);
        seal_inherited_fds().unwrap();
        for descriptor in descriptors {
            assert_eq!(unsafe { fcntl(descriptor, 1) } & 1, 1);
            unsafe {
                close(descriptor);
            }
        }
    }

    #[test]
    fn capture_faults_never_confirm_commit() {
        for (script, timeout) in [
            ("echo Success; sleep 2", 30),
            ("sleep 2 & echo Success", 30),
            ("echo Success; kill -9 $$", 1000),
            ("head -c 1100000 /dev/zero; echo Success", 3000),
        ] {
            let mut command = Command::new("/system/bin/sh");
            command.args(["-c", script]);
            let (status, output, complete) =
                capture_command(command, Duration::from_millis(timeout)).unwrap();
            assert_eq!(classify("commit", status, &output, complete).0, "unknown");
        }
        assert!(capture_command(
            Command::new("/nonexistent/speedbackup-test"),
            Duration::from_secs(1)
        )
        .is_err());
    }

    #[test]
    fn capture_keeps_arguments_and_stdin_isolated() {
        let mut command = Command::new("/system/bin/sh");
        command.args([
            "-c",
            "[ \"$1\" = 'a b;*' ] && [ \"$2\" = '' ] && ! read value && echo Success",
            "_",
            "a b;*",
            "",
        ]);
        let (status, output, complete) = capture_command(command, Duration::from_secs(1)).unwrap();
        assert_eq!(classify("commit", status, &output, complete).0, "success");
    }

    #[test]
    fn commit_requires_consistent_terminal_evidence() {
        for (code, output, complete, expected) in [
            (0, "Success\n", true, "success"),
            (0, "Success\r\n", true, "success"),
            (1, "Failure [denied]\n", true, "failure"),
            (
                7,
                "Failure [INSTALL_FAILED_OLDER_SDK: requires API 32]\n",
                true,
                "older_sdk",
            ),
            (
                1,
                "Failure [INSTALL_FAILED_OLDER_SDK: requires API 32]\n",
                true,
                "older_sdk",
            ),
            (
                7,
                "Failure [INSTALL_FAILED_OLDER_SDK: requires API 32]\nSuccess\n",
                true,
                "unknown",
            ),
            (
                7,
                "Failure [INSTALL_FAILED_OLDER_SDK: requires API 32]\n",
                false,
                "unknown",
            ),
            (7, "Failure [denied]\n", true, "unknown"),
            (
                4,
                "Failure [INSTALL_PARSE_FAILED_NOT_APK: invalid name]\n",
                true,
                "parse_failure",
            ),
            (
                1,
                "Failure [INSTALL_PARSE_FAILED_NOT_APK: invalid name]\n",
                true,
                "parse_failure",
            ),
            (
                4,
                "Failure [INSTALL_PARSE_FAILED_NOT_APK: invalid name]\n",
                false,
                "unknown",
            ),
            (124, "Success\n", true, "unknown"),
            (0, "Success\nFailure [bad]\n", true, "unknown"),
            (1, "Failure [bad]\nSuccess\n", true, "unknown"),
            (0, "Success\nSuccess\n", true, "success"),
            (1, "Failure [bad]\nFailure [bad]\n", true, "failure"),
            (0, "Success\nFailure [unterminated\n", true, "success"),
            (0, "", true, "unknown"),
            (1, "Failure [bad]\n", false, "unknown"),
            (127, "Failure [bad]\n", true, "unknown"),
        ] {
            assert_eq!(
                classify("commit", code, output.as_bytes(), complete).0,
                expected
            );
        }
    }

    #[test]
    fn create_requires_success_and_valid_session() {
        assert_eq!(
            classify(
                "create",
                0,
                b"Success: created install session [42]\n",
                true
            ),
            ("created", "42".into())
        );
        for output in [
            b"error [42]".as_slice(),
            b"Success: created install session [4294967296]",
            b"Success: created install session []",
            b"Success: created install session [42]\nFailure [bad]",
            b"Success: created install session [42]\nSuccess: created install session [43]",
        ] {
            assert_eq!(classify("create", 0, output, true).0, "unknown");
        }
        assert_eq!(
            classify("create", 1, b"Success: created install session [42]", true).0,
            "unknown"
        );
    }
}
