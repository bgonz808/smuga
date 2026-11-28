//! Experiment 017: the privileged half. A Windows service, running as
//! SYSTEM, that owns the tunnel, the routes, the firewall rules and the
//! key, and does what a small set of requests on a named pipe ask.
//!
//!   smuga-service install     copy to Program Files, store the key, register and start
//!   smuga-service uninstall   stop, unregister, remove the files
//!   smuga-service run         what the service manager starts
//!
//! `install` and `uninstall` ask for elevation themselves.

#[allow(dead_code)]
#[cfg(test)]
mod fuzz;
mod harden;
mod client;
mod helpers;
#[cfg(feature = "winhttp")]
#[path = "../../shared/http.rs"]
mod http;
mod history;
mod log;
mod net;
#[cfg(test)]
mod neptun_tests;
mod pipe;
#[path = "../../shared/proto.rs"]
#[allow(dead_code)]
mod proto;
#[allow(dead_code)]
mod telio_log;
mod verify;
mod wfp;
mod worker;

use std::{
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicPtr, Ordering},
        mpsc, Arc, Mutex, OnceLock,
    },
    time::{Duration, Instant},
};

use anyhow::{bail, Context, Result};
use windows_sys::Win32::{
    Foundation::{CloseHandle, GetLastError, LocalFree, ERROR_SERVICE_EXISTS},
    Security::{Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW, SECURITY_ATTRIBUTES},
    Storage::FileSystem::CreateDirectoryW,
    System::{
        Services::*,
        Threading::{
            GetExitCodeProcess, OpenProcess, QueryFullProcessImageNameW, TerminateProcess, WaitForSingleObject, INFINITE,
            PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
        },
    },
    UI::{
        Shell::{ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW},
        WindowsAndMessaging::{FindWindowW, GetWindowThreadProcessId, PostMessageW, WM_CLOSE},
    },
};

use proto::{Phase, Request, Response, Status};
use worker::{Command, Shared};

const SERVICE_NAME: &str = "smuga-poc";
const DISPLAY_NAME: &str = "smuga (proof of concept)";
const INSTALL_FOLDER: &str = "smuga-poc";
/// Only SYSTEM and administrators, and nothing inherited from above.
const SECRET_SDDL: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

static DATA_DIR: OnceLock<PathBuf> = OnceLock::new();

/// Where the log, settings and key live: `data` beside the program. The
/// program is installed under Program Files, which only administrators
/// can change.
pub(crate) fn data_dir() -> PathBuf {
    DATA_DIR
        .get_or_init(|| {
            std::env::current_exe().ok().and_then(|p| p.parent().map(|d| d.join("data"))).unwrap_or_else(|| "data".into())
        })
        .clone()
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn install_dir() -> Result<PathBuf> {
    Ok(PathBuf::from(std::env::var_os("ProgramFiles").context("ProgramFiles is not set")?).join(INSTALL_FOLDER))
}

/// The two DLL defences from experiment 009: restrict the search path and
/// preload wireguard.dll from beside the exe by its full path.
fn dll_defences() -> Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::System::LibraryLoader::{
        LoadLibraryExW, SetDefaultDllDirectories, LOAD_LIBRARY_SEARCH_SYSTEM32,
    };
    let dll = std::env::current_exe()?.parent().context("exe has no folder")?.join("wireguard.dll");
    if !dll.exists() {
        bail!("wireguard.dll is not beside the program");
    }
    verify::wireguard_dll(&dll)?;
    let wide: Vec<u16> = dll.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    // SAFETY: plain flags; NUL-terminated absolute path. The module handle
    // is kept for the life of the process on purpose.
    unsafe {
        // System32 only, for every library asked for by name from here
        // on, including those wireguard.dll brings in later by itself.
        // Our own folder is not searched: wireguard.dll is the one file
        // we need from it, and it is loaded just below by its full path.
        // libtelio later asks for "wireguard.dll" by bare name and gets
        // this loaded copy (tried with this search setting: the bare name
        // fails before the preload and returns the same module after).
        if SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) == 0 {
            bail!("SetDefaultDllDirectories failed");
        }
        if LoadLibraryExW(wide.as_ptr(), std::ptr::null_mut(), 0).is_null() {
            bail!("preloading wireguard.dll by full path failed");
        }
    }
    Ok(())
}

/// Start the worker and the pipe. Returns the way to stop the worker and
/// the thread to wait for.
/// Name of the thread that owns the tunnel and the rules.
const WORKER: &str = "worker";

fn start() -> Result<(mpsc::Sender<Command>, std::thread::JoinHandle<()>)> {
    log::event(
        "start",
        &format!(
            "service version {} commit {} pid {} boot {}",
            env!("CARGO_PKG_VERSION"),
            option_env!("SMUGA_COMMIT").unwrap_or("unknown"),
            std::process::id(),
            log::boot_id()
        ),
    );
    dll_defences()?;
    // After wireguard.dll is loaded, before anything from outside is read.
    harden::apply();
    telio_log::listen();
    log::event("history", &history::summary());
    // One cryptography library for TLS: the one WireGuard already uses.
    #[cfg(feature = "own-tls")]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let (kill_switch, recover) = worker::load_settings();
    let shared = Arc::new(Mutex::new(Shared {
        phase: Phase::Disconnected,
        session: false,
        at: None,
        current: None,
        kill_switch,
        recover,
        kill_switch_engaged: false,
        notice: None,
        // Numbered from the clock, not from 1, so that a message from a
        // service that has just restarted still counts as new to a tray
        // that saw the earlier service's messages.
        step: None,
        stats: None,
        version: 1,
        notices: std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0),
        last_notice: None,
    }));
    let (tx, rx) = mpsc::channel();
    let for_worker = shared.clone();
    let worker = std::thread::Builder::new().name(WORKER.into()).spawn(move || worker::run(rx, for_worker))?;
    worker::set_waker(tx.clone());
    let shared_for_feed = shared.clone();
    let commands = Mutex::new(tx.clone());
    let handler = move |request: Request, who: pipe::Caller| -> Response {
        let send = |command: Command| match commands.lock().map(|tx| tx.send(command)) {
            Ok(Ok(())) => Response::Accepted,
            _ => Response::Refused("the service is stopping".into()),
        };
        match request {
            Request::Status => match shared.lock() {
                Ok(s) => Response::Status(status_of(&s)),
                Err(_) => Response::Refused("status not available".into()),
            },
            // Answered by the pipe itself, which keeps the connection.
            Request::Watch => Response::Refused("not on this pipe".into()),
            Request::Connect { target, label } => {
                if let proto::Target::Group(group) = &target {
                    if !proto::GROUPS.contains(&group.as_str()) {
                        return Response::Refused("unknown server group".into());
                    }
                }
                send(Command::Connect(target, proto::tidy(&label, 80)))
            }
            Request::Disconnect => send(Command::Disconnect),
            Request::Probe => send(Command::Probe),
            Request::Recover { on } => send(Command::Recover(on)),
            Request::KillSwitch { on } => {
                if who.elevated {
                    send(Command::KillSwitch(on))
                } else {
                    log::event("refused", &format!("kill switch {}: the caller is not an elevated administrator", if on { "on" } else { "off" }));
                    Response::Refused("Changing the kill switch needs an administrator.".into())
                }
            }
        }
    };
    let handler: Arc<dyn Fn(Request, pipe::Caller) -> Response + Send + Sync> = Arc::new(handler);
    // For `Watch`: wait until the status is not the one the client has,
    // or until told to stop. No timer: an idle service does not wake.
    let (for_feed, for_wake) = (shared_for_feed.clone(), shared_for_feed.clone());
    let feed = Arc::new(pipe::Feed {
        next: Box::new(move |seen, stop| {
            let mut s = for_feed.lock().ok()?;
            while s.version == seen && !stop.load(Ordering::Relaxed) {
                s = worker::CHANGED.wait(s).ok()?;
            }
            (!stop.load(Ordering::Relaxed)).then(|| (s.version, Response::Status(status_of(&s))))
        }),
        // With the lock held, so a waiter between its check and its
        // wait cannot miss this.
        wake: Box::new(move || {
            let _held = for_wake.lock();
            worker::CHANGED.notify_all();
        }),
    });
    for (name, sddl, ordinary) in [(proto::PIPE, pipe::USER_SDDL, true), (proto::PIPE_ADMIN, pipe::ADMIN_SDDL, false)] {
        if let Err(e) = pipe::serve(name, sddl, ordinary, handler.clone(), feed.clone()) {
            // Most likely another program made a pipe of this name while
            // we were not running. We do not join it (it could then pose
            // as us), and we do not give up either: when that program
            // goes, the name is ours again.
            log::event("error", &format!("pipe {name}: {e:#}; trying again every 5 s"));
            let (handler, feed) = (handler.clone(), feed.clone());
            std::thread::spawn(move || loop {
                std::thread::sleep(Duration::from_secs(5));
                if pipe::serve(name, sddl, ordinary, handler.clone(), feed.clone()).is_ok() {
                    log::event("pipe", &format!("{name} is ours now"));
                    break;
                }
            });
        }
    }
    Ok((tx, worker))
}

/// What clients are told, from what the worker has written.
fn status_of(s: &Shared) -> Status {
    Status {
        phase: s.phase.clone(),
        session: s.session,
        at: s.at,
        current: s.current.clone(),
        kill_switch: s.kill_switch,
        kill_switch_engaged: s.kill_switch_engaged,
        recover: s.recover,
        notice: s.last_notice.clone(),
        service_version: option_env!("SMUGA_COMMIT").unwrap_or("unknown").to_owned(),
        step: s.step.clone(),
        stats: s.stats.clone(),
    }
}

// ---- Under the service manager ----

static STATUS_HANDLE: AtomicPtr<core::ffi::c_void> = AtomicPtr::new(std::ptr::null_mut());
static STOP: OnceLock<Mutex<mpsc::Sender<Command>>> = OnceLock::new();

fn report(state: u32) {
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: if state == SERVICE_RUNNING { SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN } else { 0 },
        dwWin32ExitCode: 0,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: 0,
        dwWaitHint: if state == SERVICE_RUNNING || state == SERVICE_STOPPED { 0 } else { 10_000 },
    };
    // SAFETY: the handle came from RegisterServiceCtrlHandlerExW.
    unsafe { SetServiceStatus(STATUS_HANDLE.load(Ordering::Relaxed), &status) };
}

unsafe extern "system" fn control(
    control: u32,
    _event: u32,
    _data: *mut core::ffi::c_void,
    _context: *mut core::ffi::c_void,
) -> u32 {
    match control {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            log::event("service", if control == SERVICE_CONTROL_STOP { "asked to stop" } else { "Windows is shutting down" });
            report(SERVICE_STOP_PENDING);
            if let Some(Ok(tx)) = STOP.get().map(|m| m.lock()) {
                let _ = tx.send(Command::Quit);
            }
            0
        }
        SERVICE_CONTROL_INTERROGATE => 0,
        _ => 120, // ERROR_CALL_NOT_IMPLEMENTED
    }
}

unsafe extern "system" fn service_main(_count: u32, _arguments: *mut *mut u16) {
    // SAFETY: NUL-terminated name; the callback lives for the process.
    let handle = unsafe { RegisterServiceCtrlHandlerExW(wide(SERVICE_NAME).as_ptr(), Some(control), std::ptr::null()) };
    STATUS_HANDLE.store(handle, Ordering::Relaxed);
    report(SERVICE_START_PENDING);
    match start() {
        Ok((tx, worker)) => {
            let _ = STOP.set(Mutex::new(tx));
            report(SERVICE_RUNNING);
            let _ = worker.join();
            log::event("stop", "clean exit");
        }
        Err(e) => log::event("error", &format!("could not start: {e:#}")),
    }
    report(SERVICE_STOPPED);
}

fn run_as_service() -> Result<()> {
    let mut name = wide(SERVICE_NAME);
    let table = [
        SERVICE_TABLE_ENTRYW { lpServiceName: name.as_mut_ptr(), lpServiceProc: Some(service_main) },
        SERVICE_TABLE_ENTRYW { lpServiceName: std::ptr::null_mut(), lpServiceProc: None },
    ];
    // SAFETY: a NULL-terminated table that outlives the call, which
    // returns when the service has stopped.
    if unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } == 0 {
        bail!("not started by the service manager: {}", std::io::Error::last_os_error());
    }
    Ok(())
}

// ---- Install and uninstall ----

/// Run this program again elevated with the same argument and wait.
/// The tray's hidden window (`tray.rs`), by its class name.
const TRAY_CLASS: &str = "smuga-tray-poc";
const TRAY_FILE: &str = "smuga-tray.exe";

/// Ask running trays in this session to quit, so their file can be
/// replaced or removed. One that does not go within three seconds (a
/// build from before it understood the request) is ended.
fn close_trays() -> bool {
    let mut closed = false;
    for _ in 0..4 {
        // SAFETY: NUL-terminated class name, NULL matches any title; the
        // process handle is closed
        // below; the name buffer and its length are passed together.
        unsafe {
            let window = FindWindowW(wide(TRAY_CLASS).as_ptr(), std::ptr::null());
            if window.is_null() {
                return closed;
            }
            let mut pid = 0u32;
            GetWindowThreadProcessId(window, &mut pid);
            let process = OpenProcess(PROCESS_SYNCHRONIZE | PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if process.is_null() {
                log::event("install", &format!("a tray is running but cannot be opened: {}", std::io::Error::last_os_error()));
                return closed;
            }
            // Anyone can make a window with that class name: only touch
            // a program with the tray's file name.
            let mut name = [0u16; 600];
            let mut length = name.len() as u32;
            let named = QueryFullProcessImageNameW(process, 0, name.as_mut_ptr(), &mut length) != 0;
            let path = String::from_utf16_lossy(&name[..length as usize]);
            if !named || !path.to_ascii_lowercase().ends_with(&format!("\\{TRAY_FILE}")) {
                log::event("install", &format!("a window with the tray's class belongs to {path}: left alone"));
                CloseHandle(process);
                return closed;
            }
            PostMessageW(window, WM_CLOSE, 0, 0);
            if WaitForSingleObject(process, 3000) == 0 {
                log::event("install", "the running tray closed when asked");
            } else {
                TerminateProcess(process, 1);
                WaitForSingleObject(process, 2000);
                log::event("install", "the running tray did not close when asked; ended it");
            }
            CloseHandle(process);
            closed = true;
        }
    }
    closed
}

/// Start the tray again after an install, as the person at the desktop.
///
/// The installer is elevated, and the tray must not be: it is the
/// unprivileged side of the pipe. So the tray is started with a copy of
/// the desktop shell's token (Explorer's), which is that person's
/// ordinary one, and with their environment. This is also right when a
/// standard user installed by giving an administrator's password: the
/// shell is the standard user's.
///
/// The file started is the one just installed, by its full path, in a
/// folder only administrators can change.
fn start_tray_as_desktop_user() -> Result<()> {
    use windows_sys::Win32::{
        Security::{DuplicateTokenEx, SecurityImpersonation, TokenPrimary, TOKEN_ADJUST_DEFAULT, TOKEN_ADJUST_SESSIONID, TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE, TOKEN_QUERY},
        System::{
            Environment::{CreateEnvironmentBlock, DestroyEnvironmentBlock},
            Threading::{CreateProcessWithTokenW, OpenProcessToken, CREATE_UNICODE_ENVIRONMENT, PROCESS_INFORMATION, STARTUPINFOW},
        },
        UI::WindowsAndMessaging::GetShellWindow,
    };
    let tray = wide(&install_dir()?.join(TRAY_FILE).to_string_lossy());
    // SAFETY: every handle opened here is closed here; the structs are
    // valid zeroed; `tray` is NUL-terminated and outlives the call.
    unsafe {
        let shell = GetShellWindow();
        if shell.is_null() {
            bail!("there is no desktop shell in this session");
        }
        let mut pid = 0u32;
        GetWindowThreadProcessId(shell, &mut pid);
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if process.is_null() {
            bail!("the desktop shell cannot be opened: {}", std::io::Error::last_os_error());
        }
        let mut theirs = std::ptr::null_mut();
        let opened = OpenProcessToken(process, TOKEN_DUPLICATE, &mut theirs);
        let why = std::io::Error::last_os_error();
        CloseHandle(process);
        if opened == 0 {
            bail!("the desktop shell's token cannot be opened: {why}");
        }
        let mut token = std::ptr::null_mut();
        let rights = TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY | TOKEN_DUPLICATE | TOKEN_ADJUST_DEFAULT | TOKEN_ADJUST_SESSIONID;
        let copied = DuplicateTokenEx(theirs, rights, std::ptr::null(), SecurityImpersonation, TokenPrimary, &mut token);
        let why = std::io::Error::last_os_error();
        CloseHandle(theirs);
        if copied == 0 {
            bail!("the desktop shell's token cannot be copied: {why}");
        }
        // Their environment, not the installer's (which may be an
        // administrator's). Without it the tray is not started.
        let mut environment = std::ptr::null_mut();
        if CreateEnvironmentBlock(&mut environment, token, 0) == 0 {
            let why = std::io::Error::last_os_error();
            CloseHandle(token);
            bail!("their environment cannot be made: {why}");
        }
        let mut startup: STARTUPINFOW = std::mem::zeroed();
        startup.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
        let mut made: PROCESS_INFORMATION = std::mem::zeroed();
        let started = CreateProcessWithTokenW(token, 0, tray.as_ptr(), std::ptr::null_mut(), CREATE_UNICODE_ENVIRONMENT, environment, std::ptr::null(), &startup, &mut made);
        let why = std::io::Error::last_os_error();
        DestroyEnvironmentBlock(environment);
        CloseHandle(token);
        if started == 0 {
            bail!("it did not start: {why}");
        }
        CloseHandle(made.hThread);
        CloseHandle(made.hProcess);
    }
    Ok(())
}

fn elevate(argument: &str) -> Result<()> {
    let exe = wide(&std::env::current_exe()?.to_string_lossy());
    let (verb, argument) = (wide("runas"), wide(argument));
    // SAFETY: zeroed is valid for this struct; the strings outlive the
    // call; the process handle is closed after the wait.
    unsafe {
        let mut info: SHELLEXECUTEINFOW = std::mem::zeroed();
        info.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
        info.fMask = SEE_MASK_NOCLOSEPROCESS;
        info.lpVerb = verb.as_ptr();
        info.lpFile = exe.as_ptr();
        info.lpParameters = argument.as_ptr();
        info.nShow = 0; // hidden: the result goes to the log
        if ShellExecuteExW(&mut info) == 0 || info.hProcess.is_null() {
            bail!("elevation was refused or failed");
        }
        WaitForSingleObject(info.hProcess, INFINITE);
        let mut code = 1u32;
        GetExitCodeProcess(info.hProcess, &mut code);
        CloseHandle(info.hProcess);
        if code != 0 {
            bail!("the elevated half failed (exit code {code}); the reason is in the service log");
        }
    }
    Ok(())
}

struct Handle(SC_HANDLE);
impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: a handle from the service manager, closed once.
        unsafe { CloseServiceHandle(self.0) };
    }
}

fn manager() -> Result<Handle> {
    // SAFETY: NULLs select this computer and the active database.
    let handle = unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_ALL_ACCESS) };
    if handle.is_null() {
        bail!("cannot open the service manager: {}", std::io::Error::last_os_error());
    }
    Ok(Handle(handle))
}

fn open(manager: &Handle) -> Option<Handle> {
    // SAFETY: NUL-terminated name.
    let handle = unsafe { OpenServiceW(manager.0, wide(SERVICE_NAME).as_ptr(), SERVICE_ALL_ACCESS) };
    (!handle.is_null()).then_some(Handle(handle))
}

fn state(service: &Handle) -> u32 {
    // SAFETY: zeroed is valid; filled by the call.
    unsafe {
        let mut status: SERVICE_STATUS = std::mem::zeroed();
        QueryServiceStatus(service.0, &mut status);
        status.dwCurrentState
    }
}

fn stop(service: &Handle) -> Result<()> {
    if state(service) == SERVICE_STOPPED {
        return Ok(());
    }
    // SAFETY: zeroed is valid; filled by the call.
    unsafe {
        let mut status: SERVICE_STATUS = std::mem::zeroed();
        ControlService(service.0, SERVICE_CONTROL_STOP, &mut status);
    }
    let started = Instant::now();
    while state(service) != SERVICE_STOPPED {
        if started.elapsed() > Duration::from_secs(30) {
            bail!("the service did not stop within 30 s");
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    Ok(())
}

/// Set a folder's permissions to exactly these, and those of what is in
/// it by inheritance: nothing from the folder above carries over.
fn set_permissions(path: &Path, sddl: &str) -> Result<()> {
    use windows_sys::Win32::Security::{
        Authorization::{SetNamedSecurityInfoW, SE_FILE_OBJECT},
        GetSecurityDescriptorDacl, DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
    };
    let mut descriptor = std::ptr::null_mut();
    // SAFETY: NUL-terminated strings; the access list points into the
    // descriptor, which is freed after its last use.
    unsafe {
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(wide(sddl).as_ptr(), 1, &mut descriptor, std::ptr::null_mut()) == 0 {
            bail!("folder permissions could not be built: {}", std::io::Error::last_os_error());
        }
        let (mut present, mut defaulted, mut list) = (0, 0, std::ptr::null_mut());
        let mut status = 1;
        if GetSecurityDescriptorDacl(descriptor, &mut present, &mut list, &mut defaulted) != 0 && present != 0 {
            status = SetNamedSecurityInfoW(
                wide(&path.to_string_lossy()).as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                list,
                std::ptr::null(),
            );
        }
        LocalFree(descriptor);
        if status != 0 {
            bail!("cannot set the permissions of {}: Windows error {status}", path.display());
        }
    }
    Ok(())
}

fn make_dir(path: &Path, sddl: Option<&str>) -> Result<()> {
    if path.is_dir() {
        // There already: do not take its permissions on trust.
        return match sddl {
            Some(sddl) => set_permissions(path, sddl),
            None => Ok(()),
        };
    }
    let mut descriptor = std::ptr::null_mut();
    // SAFETY: NUL-terminated strings; the descriptor is freed after use.
    unsafe {
        if let Some(sddl) = sddl {
            if ConvertStringSecurityDescriptorToSecurityDescriptorW(wide(sddl).as_ptr(), 1, &mut descriptor, std::ptr::null_mut()) == 0 {
                bail!("folder permissions could not be built: {}", std::io::Error::last_os_error());
            }
        }
        let attributes = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor,
            bInheritHandle: 0,
        };
        let ok = CreateDirectoryW(wide(&path.to_string_lossy()).as_ptr(), if sddl.is_some() { &attributes } else { std::ptr::null() });
        let error = std::io::Error::last_os_error();
        if !descriptor.is_null() {
            LocalFree(descriptor);
        }
        if ok == 0 {
            bail!("cannot create {}: {error}", path.display());
        }
    }
    Ok(())
}

/// A description for the Services list, and: if the service dies, start
/// it again: after 2 s, then 5 s, then every 10 s. The count of failures
/// starts again after an hour without one.
fn describe(service: &Handle) {
    let mut text = wide("smuga proof of concept (experiment 021): VPN tunnel and kill switch. If the internet stays blocked: smuga-service unblock. Remove with: smuga-service uninstall");
    let description = SERVICE_DESCRIPTIONW { lpDescription: text.as_mut_ptr() };
    let mut actions = [
        SC_ACTION { Type: SC_ACTION_RESTART, Delay: 2_000 },
        SC_ACTION { Type: SC_ACTION_RESTART, Delay: 5_000 },
        // The last entry repeats for every later failure. A service that
        // stays dead with its rules in place would leave the computer
        // offline with nothing working to fix it. While it is dead and the
        // rules hold, the internet is blocked, so the wait is kept short: a
        // service that dies at every start costs one process start per 10 s.
        SC_ACTION { Type: SC_ACTION_RESTART, Delay: 10_000 },
    ];
    let failure = SERVICE_FAILURE_ACTIONSW {
        dwResetPeriod: 3_600,
        lpRebootMsg: std::ptr::null_mut(),
        lpCommand: std::ptr::null_mut(),
        cActions: actions.len() as u32,
        lpsaActions: actions.as_mut_ptr(),
    };
    // SAFETY: both structs and what they point to outlive the calls.
    let ok = unsafe {
        ChangeServiceConfig2W(service.0, SERVICE_CONFIG_DESCRIPTION, (&description as *const SERVICE_DESCRIPTIONW).cast()) != 0
            && ChangeServiceConfig2W(service.0, SERVICE_CONFIG_FAILURE_ACTIONS, (&failure as *const SERVICE_FAILURE_ACTIONSW).cast()) != 0
    };
    log::event("install", if ok { "restarts itself if it dies (after 2 s, 5 s, then every 10 s)" } else { "restart-on-failure could not be set" });
    // An identity of its own (NT SERVICE followed by the service's name)
    // beside SYSTEM, so that permissions can later name this service
    // and not every program that runs as SYSTEM. It changes nothing
    // about what the service may do today.
    let own = SERVICE_SID_INFO { dwServiceSidType: SERVICE_SID_TYPE_UNRESTRICTED };
    // SAFETY: a plain struct that outlives the call.
    let ok = unsafe { ChangeServiceConfig2W(service.0, SERVICE_CONFIG_SERVICE_SID_INFO, (&own as *const SERVICE_SID_INFO).cast()) != 0 };
    log::event("install", if ok { "the service has its own identity beside SYSTEM" } else { "the service's own identity could not be set" });
}

fn install() -> Result<()> {
    let target = install_dir()?;
    let source = std::env::current_exe()?.parent().context("exe has no folder")?.to_path_buf();
    let manager = manager()?;
    if let Some(existing) = open(&manager) {
        stop(&existing)?;
    }
    make_dir(&target, None)?;
    make_dir(&target.join("data"), None)?;
    make_dir(&target.join("data").join("secret"), Some(SECRET_SDDL))?;
    let _ = DATA_DIR.set(target.join("data"));
    let _ = log::init();
    log::event("install", &format!("from {}", log::discreet(&source)));
    // Before anything is replaced: the library we are about to install
    // for a SYSTEM service is the one this program was built to use.
    verify::wireguard_dll(&source.join("wireguard.dll"))?;
    log::event("install", "wireguard.dll is the expected file (SHA-256 matches)");
    let tray_was_running = close_trays();
    for (file, required) in [("smuga-service.exe", true), ("wireguard.dll", true), ("smuga-tray.exe", false)] {
        // A service that has just reported "stopped" can hold its own
        // file for a moment longer: try for a few seconds.
        let mut copied = std::fs::copy(source.join(file), target.join(file));
        for _ in 0..25 {
            if !matches!(&copied, Err(e) if e.raw_os_error() == Some(32)) {
                break;
            }
            std::thread::sleep(Duration::from_millis(200));
            copied = std::fs::copy(source.join(file), target.join(file));
        }
        match copied {
            Ok(bytes) => log::event("install", &format!("{file}: {bytes} bytes")),
            Err(e) if required => bail!("cannot copy {file}: {e}"),
            Err(e) => log::event("install", &format!("{file} not copied: {e}")),
        }
    }
    // Earlier builds kept the remembered servers where any user could read
    // them. They now live in `data\secret`; remove the old copy.
    let stale = target.join("data").join("last-servers");
    if stale.exists() {
        match std::fs::remove_file(&stale) {
            Ok(()) => log::event("install", "removed the old remembered-servers file"),
            Err(e) => log::event("install", &format!("old remembered-servers file not removed: {e}")),
        }
    }
    // The key experiment 007 cached is encrypted to the user. We are
    // elevated but still that user, so we can read it and store it again
    // encrypted to the machine, where SYSTEM can read it.
    match helpers::load_cached_key()? {
        Some(key) => {
            helpers::store_machine_key(&key)?;
            log::event("install", "key stored for the service");
        }
        None if helpers::machine_key_path().exists() => log::event("install", "no user key found; keeping the installed one"),
        // For the virtual machine checks, which hold and resume without
        // ever having a key to connect with.
        None if std::env::args().any(|a| a == "--without-key") => log::event("install", "no key, as asked: connecting will fail"),
        None => bail!("no cached NordLynx key; run experiment 007 once to create it"),
    }
    let command = wide(&format!("\"{}\" run", target.join("smuga-service.exe").display()));
    // SAFETY: NUL-terminated strings that outlive the call. NULL account
    // means LocalSystem.
    let created = unsafe {
        CreateServiceW(
            manager.0,
            wide(SERVICE_NAME).as_ptr(),
            wide(DISPLAY_NAME).as_ptr(),
            SERVICE_ALL_ACCESS,
            SERVICE_WIN32_OWN_PROCESS,
            SERVICE_AUTO_START,
            SERVICE_ERROR_NORMAL,
            command.as_ptr(),
            std::ptr::null(),
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
        )
    };
    let service = if created.is_null() {
        // SAFETY: no arguments.
        if unsafe { GetLastError() } != ERROR_SERVICE_EXISTS {
            bail!("cannot register the service: {}", std::io::Error::last_os_error());
        }
        open(&manager).context("the service exists but cannot be opened")?
    } else {
        log::event("install", "service registered: starts with Windows, runs as LocalSystem");
        Handle(created)
    };
    describe(&service);
    // SAFETY: no arguments passed to the service.
    if unsafe { StartServiceW(service.0, 0, std::ptr::null()) } == 0 {
        bail!("the service did not start: {}", std::io::Error::last_os_error());
    }
    log::event("install", "service started");
    // By this, the elevated half, whether it was reached through our
    // own elevation prompt or started elevated (an administrator's
    // terminal, sudo). Until 2026-11-28 the unelevated half did it, so
    // an install started elevated left the tray closed.
    if tray_was_running {
        match start_tray_as_desktop_user() {
            Ok(()) => log::event("install", "the tray was running: started again as the desktop's user, not elevated"),
            Err(e) => {
                log::event("install", &format!("the tray was closed and replaced but not started again: {e:#}"));
                println!("the tray was closed and replaced but not started again ({e:#}); start it from {}", target.join(TRAY_FILE).display());
            }
        }
    }
    Ok(())
}

fn uninstall() -> Result<()> {
    let manager = manager()?;
    if let Some(service) = open(&manager) {
        stop(&service)?;
        // SAFETY: our handle.
        if unsafe { DeleteService(service.0) } == 0 {
            bail!("cannot unregister the service: {}", std::io::Error::last_os_error());
        }
    }
    let gone = wfp::purge(true)?;
    println!("removed {gone} firewall rules, the sublayer and the provider");
    // A tray running from the folder would keep it from being removed.
    close_trays();
    let target = install_dir()?;
    if target.is_dir() {
        // The key goes with the folder.
        std::fs::remove_dir_all(&target).with_context(|| format!("cannot remove {}", target.display()))?;
    }
    Ok(())
}

/// The way out when the service cannot run: remove every rule of ours
/// and the saved request, so a restart does not put them back. Does not
/// need the service, only this program and an administrator.
fn unblock() -> Result<()> {
    let _ = std::fs::remove_file(install_dir()?.join("data").join("secret").join("intent"));
    let gone = wfp::purge(false)?;
    log::event("unblock", &format!("removed {gone} rules and the saved request, by hand"));
    println!("removed {gone} firewall rules. If the service is running it may still show as connected: use Disconnect.");
    Ok(())
}

fn main() {
    let argument = std::env::args().nth(1).unwrap_or_default();
    let result = match argument.as_str() {
        "run" => {
            let _ = log::init();
            std::panic::set_hook(Box::new(|info| {
                log::event("panic", &info.to_string());
                // Without its worker the service is a shell that answers
                // and does nothing. End the process instead, leaving the
                // rules: Windows starts it again and it resumes.
                if std::thread::current().name() == Some(WORKER) {
                    log::event("panic", "the worker died; ending the process so Windows restarts it. Rules stay in place");
                    std::process::exit(70);
                }
            }));
            run_as_service()
        }
        "install" | "uninstall" | "unblock" | "drop-rule" | "drop-route" | "change-dns" if !helpers::is_elevated() => elevate(&argument),
        "unblock" => unblock(),
        // A test: remove one rule from outside the service, to see that
        // it notices and puts the set back.
        "change-dns" => net::change_dns().map(|()| log::event("test", "change-dns: set 192.0.2.53 as the tunnel adapter's resolver by hand, from outside the service")),
        "drop-route" => net::drop_route().map(|()| log::event("test", "drop-route: removed the tunnel's route for 0.0.0.0/1 by hand, from outside the service")),
        "drop-rule" => wfp::drop_one().map(|id| match id {
            Some(id) => log::event("test", &format!("drop-rule: removed filter {id} by hand, from outside the service")),
            None => log::event("test", "drop-rule: no rules of ours are installed"),
        }),
        "install" => install(),
        "uninstall" => uninstall(),
        _ => Err(anyhow::anyhow!("usage: smuga-service install | uninstall | unblock")),
    };
    if let Err(e) = result {
        log::event("error", &format!("{argument}: {e:#}"));
        eprintln!("{e:#}");
        std::process::exit(1);
    }
}
