#![deny(clashing_extern_declarations, unused_unsafe)]
// stdout/stderr can disappear while a worker still owns leases. Standard
// print macros panic on EPIPE, which aborts a release build before cleanup.
use speedbackup_native_rs::{output_status, OUTPUT_FAILED};
macro_rules! checked_output {
    ($op:ident, $($arg:tt)*) => {{
        use std::io::Write as _;
        if $op!(std::io::stdout().lock(), $($arg)*).is_err() {
            $crate::OUTPUT_FAILED.store(true, std::sync::atomic::Ordering::Relaxed);
        }
    }};
}
macro_rules! println {
    () => { checked_output!(writeln, "") };
    ($($arg:tt)*) => { checked_output!(writeln, $($arg)*) };
}
macro_rules! print {
    ($($arg:tt)*) => { checked_output!(write, $($arg)*) };
}
macro_rules! eprintln {
    ($($arg:tt)*) => {{
        use std::io::Write as _;
        let _ = writeln!(std::io::stderr().lock(), $($arg)*);
    }};
}
#[path = "android/android_settings.rs"]
mod android_settings;
#[path = "ui/applist.rs"]
mod applist;
#[path = "bin/cgfreezer.rs"]
mod cgfreezer;
#[path = "android/dex_client.rs"]
mod dex_client;
#[path = "bin/eventwait.rs"]
mod eventwait;
#[path = "storage/file_rpc.rs"]
mod file_rpc;
#[path = "bin/filewatch.rs"]
mod filewatch;
#[path = "android/install_facts.rs"]
mod install_facts;
#[path = "runtime/io_trace.rs"]
mod io_trace;
#[path = "runtime/multicall.rs"]
mod multicall;
#[path = "ui/native_ui.rs"]
mod native_ui;
#[path = "bin/netwatch.rs"]
mod netwatch;
#[path = "android/pm_process.rs"]
mod pm_process;
#[path = "android/pm_session.rs"]
mod pm_session;
#[path = "bin/procwait.rs"]
mod procwait;
#[path = "runtime/runtime_cache.rs"]
mod runtime_cache;
#[path = "runtime/runtime_layout.rs"]
mod runtime_layout;
#[path = "remote/smb_publisher.rs"]
mod smb_publisher;
#[path = "bin/speedscan.rs"]
mod speedscan;
#[path = "runtime/tool_diagnostics.rs"]
mod tool_diagnostics;
#[path = "ui/ui_context_resolver.rs"]
mod ui_context_resolver;
#[path = "bin/uidexec.rs"]
mod uidexec;
#[path = "bin/unixsock.rs"]
mod unixsock;

fn main() {
    native_ui::init_timer();
    dispatch();
    std::process::exit(output_status(0));
}
fn dispatch() {
    let args: Vec<_> = std::env::args_os().collect();
    let native = args
        .first()
        .and_then(|s| std::path::Path::new(s).file_name())
        == Some(std::ffi::OsStr::new("speednative"));
    if native && args.len() == 2 && args.get(1).is_some_and(|s| s == "--console-worker") {
        std::process::exit(output_status(speedscan::controller::entry()));
    }
    if native && args.get(1).is_some_and(|s| s == "--resolve-ui-context") {
        let values: Result<Vec<_>, _> = args.into_iter().skip(2).map(|s| s.into_string()).collect();
        std::process::exit(output_status(match values {
            Ok(v) => ui_context_resolver::run(&v),
            Err(_) => 2,
        }));
    }
    if args.get(1).is_some_and(|s| s == "--diagnostic-tools")
        && args
            .first()
            .and_then(|s| std::path::Path::new(s).file_name())
            == Some(std::ffi::OsStr::new("speednative"))
    {
        let values: Result<Vec<_>, _> = args.into_iter().skip(2).map(|s| s.into_string()).collect();
        std::process::exit(output_status(match values {
            Ok(v) => tool_diagnostics::run(&v),
            Err(_) => 2,
        }));
    }

    if args.get(1).and_then(|value| value.to_str()) == Some("--pm-session")
        && args
            .first()
            .and_then(|value| std::path::Path::new(value).file_name())
            == Some(std::ffi::OsStr::new("speednative"))
    {
        pm_session::run(args.into_iter().skip(2).collect());
        return;
    }
    let (name, argv) = match multicall::select(std::env::args_os().collect()) {
        Ok(invocation) => invocation,
        Err(argv) => {
            let command = argv.get(1).and_then(|s| s.to_str());
            if argv.len() == 2 {
                match command {
                    Some("--list") => {
                        for name in multicall::APPLETS {
                            println!("{name}");
                        }
                        std::process::exit(output_status(0));
                    }
                    Some("--capabilities") => {
                        println!("speednative.multicall.v1 speednative.argv0_dispatch.v1");
                        std::process::exit(output_status(0));
                    }
                    Some("--versions") => {
                        for (name, version) in speedbackup_native_rs::APPLET_VERSIONS {
                            println!(
                                "{name} {version} build={}",
                                speedbackup_native_rs::BUILD_VERSION
                            );
                        }
                        std::process::exit(output_status(0));
                    }
                    Some("--version") => {
                        println!("speednative build={}", speedbackup_native_rs::BUILD_VERSION);
                        std::process::exit(output_status(0));
                    }
                    _ => {}
                }
            }
            eprintln!(
                "Usage: speednative APPLET [ARGS...]\nApplets: {}",
                multicall::APPLETS.join(" ")
            );
            std::process::exit(output_status(if command == Some("--help") {
                0
            } else {
                127
            }));
        }
    };
    multicall::initialize(argv);
    // comm remains the applet name for existing diagnostics; argv[0] is already
    // the symlink name on the production path. Each invocation is its own process.
    #[cfg(any(target_os = "android", target_os = "linux"))]
    unsafe {
        extern "C" {
            fn prctl(
                option: i32,
                arg2: std::os::raw::c_ulong,
                arg3: std::os::raw::c_ulong,
                arg4: std::os::raw::c_ulong,
                arg5: std::os::raw::c_ulong,
            ) -> i32;
        }
        let comm = match std::ffi::CString::new(name.as_str()) {
            Ok(v) => v,
            Err(_) => std::process::exit(2),
        };
        prctl(15, comm.as_ptr() as std::os::raw::c_ulong, 0, 0, 0);
    }
    match name.as_str() {
        "cgfreezer" => cgfreezer::run(),
        "eventwait" => eventwait::run(),
        "filewatch" => filewatch::run(),
        "netwatch" => netwatch::run(),
        "procwait" => procwait::run(),
        "speedscan" => speedscan::run(),
        "uidexec" => uidexec::run(),
        "unixsock" => unixsock::run(),
        _ => unreachable!(),
    }
}
