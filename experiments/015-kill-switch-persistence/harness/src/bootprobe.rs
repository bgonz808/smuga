//! A Windows service that starts as early as a service can and records,
//! several times a second, whether the filtering service (BFE) is running
//! and what happens to an outbound connection. It answers: is there a
//! time during boot when traffic can leave before our persistent filters
//! are loaded, and do boot-time filters close it?
//!
//! Registered by scripts/run-boot.ps1 with:
//!   smuga-exp-015.exe bootprobe <IP:PORT> <LOG FILE> [HOLD SECONDS] [leave-safe-mode] [wg=DLL]
//!
//! With `leave-safe-mode`, a run that finds itself in Safe Mode ends by
//! clearing the Safe Mode boot option and restarting, so an unattended
//! test does not strand the machine there.
//!
//! It can only see the part of boot after services begin to start. Earlier
//! than that, no program of ours runs.

use std::{
    fs::OpenOptions,
    io::Write,
    net::{SocketAddr, TcpStream},
    sync::OnceLock,
    time::{Duration, Instant},
};

use windows_sys::Win32::System::{Services::*, SystemInformation::GetTickCount64};

pub(crate) const SERVICE_NAME: &str = "smuga-bootprobe";
pub(crate) struct Args {
    pub(crate) target: SocketAddr,
    pub(crate) log: String,
    /// Keep sampling until the filtering service has run this long.
    pub(crate) hold: Duration,
    pub(crate) leave_safe_mode: bool,
    /// In Safe Mode, also try the WireGuard driver with this wireguard.dll.
    pub(crate) wg_dll: Option<String>,
}
static ARGS: OnceLock<Args> = OnceLock::new();

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Called from `main` when the service manager starts the process.
pub(crate) fn run(args: Args) -> anyhow::Result<()> {
    let _ = ARGS.set(args);
    let mut name = wide(SERVICE_NAME);
    let table = [
        SERVICE_TABLE_ENTRYW { lpServiceName: name.as_mut_ptr(), lpServiceProc: Some(service_main) },
        SERVICE_TABLE_ENTRYW { lpServiceName: std::ptr::null_mut(), lpServiceProc: None },
    ];
    // SAFETY: a NULL-terminated table that outlives the call.
    if unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } == 0 {
        anyhow::bail!("not started by the service manager: {}", std::io::Error::last_os_error());
    }
    Ok(())
}

unsafe extern "system" fn handler(_control: u32) {}

unsafe extern "system" fn service_main(_argc: u32, _argv: *mut windows_sys::core::PWSTR) {
    let name = wide(SERVICE_NAME);
    // SAFETY: NUL-terminated name; the handler is a plain function.
    let handle = unsafe { RegisterServiceCtrlHandlerW(name.as_ptr(), Some(handler)) };
    let report = |state| {
        let status = SERVICE_STATUS {
            dwServiceType: SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState: state,
            dwControlsAccepted: 0,
            dwWin32ExitCode: 0,
            dwServiceSpecificExitCode: 0,
            dwCheckPoint: 0,
            dwWaitHint: 0,
        };
        // SAFETY: valid handle and struct.
        unsafe { SetServiceStatus(handle, &status) };
    };
    // Report "running" at once so the service manager moves on to the
    // next service and boot is not held up by the sampling.
    report(SERVICE_RUNNING);
    if let Some(args) = ARGS.get() {
        let safe = safe_mode();
        let _ = sample(args, &safe);
        if args.leave_safe_mode && safe != "none" {
            let _ = std::process::Command::new("bcdedit").args(["/deletevalue", "{current}", "safeboot"]).status();
            let _ = std::process::Command::new("shutdown").args(["/r", "/t", "0"]).status();
        }
    }
    report(SERVICE_STOPPED);
}

/// The state of the filtering service, as the service manager reports it.
fn bfe_state() -> String {
    // SAFETY: plain calls with NUL-terminated names; handles closed below.
    unsafe {
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
        if scm.is_null() {
            return "scm-unavailable".into();
        }
        let name = wide("BFE");
        let svc = OpenServiceW(scm, name.as_ptr(), SERVICE_QUERY_STATUS);
        let state = if svc.is_null() {
            "unknown".to_owned()
        } else {
            let mut status: SERVICE_STATUS = std::mem::zeroed();
            let ok = QueryServiceStatus(svc, &mut status) != 0;
            CloseServiceHandle(svc);
            match (ok, status.dwCurrentState) {
                (false, _) => "unknown".into(),
                (_, SERVICE_STOPPED) => "stopped".into(),
                (_, SERVICE_START_PENDING) => "starting".into(),
                (_, SERVICE_RUNNING) => "running".into(),
                (_, other) => format!("state-{other}"),
            }
        };
        CloseServiceHandle(scm);
        state
    }
}

/// "none", or Windows' Safe Mode option: 1 minimal, 2 with networking.
/// The registry value exists only while in Safe Mode.
fn safe_mode() -> String {
    let out = std::process::Command::new("reg")
        .args(["query", r"HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot\Option", "/v", "OptionValue"])
        .output();
    match out {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout)
            .split_whitespace()
            .last()
            .map(|v| v.trim_start_matches("0x").to_owned())
            .unwrap_or_else(|| "unknown".into()),
        _ => "none".into(),
    }
}

fn sample(args: &Args, safe: &str) -> std::io::Result<()> {
    let target = args.target;
    let mut file = OpenOptions::new().create(true).append(true).open(&args.log)?;
    // SAFETY: no arguments.
    writeln!(file, "start uptime_ms={} target={target} safeboot={safe}", unsafe { GetTickCount64() })?;
    let began = Instant::now();
    let mut running_since: Option<Instant> = None;
    // Until the filtering service has been running for the hold time, at most 120 s.
    while began.elapsed() < Duration::from_secs(120) {
        let bfe = bfe_state();
        if bfe == "running" {
            let since = *running_since.get_or_insert_with(Instant::now);
            if since.elapsed() > args.hold {
                break;
            }
        }
        // 10013: refused by a firewall filter. 10051/10065: no route yet.
        // 10060 or "timeout": nothing answered within the limit.
        let result = match TcpStream::connect_timeout(&target, Duration::from_millis(400)) {
            Ok(_) => "connected".to_owned(),
            Err(e) => match e.raw_os_error() {
                Some(code) => format!("error-{code}"),
                None => format!("{:?}", e.kind()).to_lowercase(),
            },
        };
        // SAFETY: no arguments.
        writeln!(file, "uptime_ms={} bfe={bfe} connect={result}", unsafe { GetTickCount64() })?;
        file.flush()?;
        std::thread::sleep(Duration::from_millis(100));
    }
    // Are our filters in the engine? Needs the filtering service.
    match crate::Engine::open().and_then(|e| e.our_filters()) {
        Ok(f) => writeln!(file, "filters={}", f.len())?,
        Err(e) => writeln!(file, "filters=unavailable ({e})")?,
    }
    if let (Some(dll), true) = (&args.wg_dll, safe != "none") {
        // On another thread with a limit: if creating the adapter hangs,
        // the machine must still leave Safe Mode.
        let (tx, rx) = std::sync::mpsc::channel();
        let dll = dll.clone();
        std::thread::spawn(move || tx.send(crate::wg::test(&dll)));
        match rx.recv_timeout(Duration::from_secs(90)) {
            Ok(lines) => {
                for line in lines {
                    writeln!(file, "{line}")?;
                }
            }
            Err(_) => writeln!(file, "wg timed-out after 90 s")?,
        }
    }
    writeln!(file, "done")?;
    Ok(())
}
