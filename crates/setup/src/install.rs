//! Putting the service on the computer and taking it off: the files,
//! the folders and who may open them, the registration with Windows, and
//! the tray, which is closed while its file is replaced and started
//! again as the person at the desktop.
//!
//! All of it runs elevated, as an administrator, in a process that ends
//! when the work is done. `elevate` is the exception: it is the
//! unelevated start, which raises the prompt and waits.

use std::{
    path::Path,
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

use crate::place::{INSTALLED_FILES, INSTALL_OPEN_SDDL, INSTALL_SDDL, LOG_OPEN_SDDL, LOG_SDDL, LOG_USERS_SDDL, SECRET_OPEN_SDDL};
use crate::{install_dir, keys, log, verify, wfp, wide, DATA_DIR, DISPLAY_NAME, SECRET_SDDL, SERVICE_NAME};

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
    run_tray_as_desktop_user(None).map(|_| ())
}

/// The same, with an argument, waiting (up to ten seconds) for it to
/// end: gives its exit code.
fn run_tray_as_desktop_user(argument: Option<&str>) -> Result<Option<u32>> {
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
        // The command line is the program's quoted path and the argument;
        // Windows may write into it, so it is ours to give.
        let mut command = wide(&format!("\"{}\"{}", install_dir()?.join(TRAY_FILE).display(), argument.map(|a| format!(" {a}")).unwrap_or_default()));
        let started = CreateProcessWithTokenW(token, 0, tray.as_ptr(), command.as_mut_ptr(), CREATE_UNICODE_ENVIRONMENT, environment, std::ptr::null(), &startup, &mut made);
        let why = std::io::Error::last_os_error();
        DestroyEnvironmentBlock(environment);
        CloseHandle(token);
        if started == 0 {
            bail!("it did not start: {why}");
        }
        CloseHandle(made.hThread);
        let mut code = None;
        if argument.is_some() && WaitForSingleObject(made.hProcess, 10_000) == 0 {
            let mut exit = 1u32;
            if GetExitCodeProcess(made.hProcess, &mut exit) != 0 {
                code = Some(exit);
            }
        }
        CloseHandle(made.hProcess);
        Ok(code)
    }
}

/// The options `install` takes. Passed on to the elevated half as
/// they are, so only these exact words are.
pub(crate) const OPTIONS: [&str; 3] = ["--without-key", "--few-privileges", "--keep-user-data"];

/// The settings the service and the tray read from `data\options`,
/// and what each may be set to. Only these are written.
const SETTINGS: [(&str, &[&str]); 8] = [
    // Ask Nord's API for a server at every connect, as before the kept list.
    ("ask_nord_first", &["0", "1"]),
    // How old the copy of Nord's whole server list may grow; 0: keep none up to date.
    ("server_list_days", &["0", "1", "7", "30"]),
    // Who may read the service's log.
    ("log_readers", &["admins", "users"]),
    // Servers registered in a country but not in it: used and marked, or refused.
    ("virtual_locations", &["use", "refuse"]),
    // How old the tray's saved country list may be before Nord is asked again.
    ("list_refresh_days", &["0", "1", "7", "30", "90"]),
    ("post_quantum", &["0", "1"]),
    ("link_on_network_change", &["0", "1"]),
    ("no_reports", &["0", "1"]),
];

/// `name=value`, if it is one of the settings above with a value it takes.
fn setting(argument: &str) -> Option<(&'static str, &'static str)> {
    let (name, value) = argument.split_once('=')?;
    let (name, values) = SETTINGS.iter().find(|(n, _)| *n == name)?;
    values.iter().find(|v| **v == value).map(|value| (*name, *value))
}

pub(crate) fn is_setting(argument: &str) -> bool {
    setting(argument).is_some()
}

/// `smuga-setup option name=value`: set one line of `data\options`,
/// which since 2026-11-29 an administrator can no longer edit directly.
pub(crate) fn option() -> Result<()> {
    let known = || SETTINGS.iter().map(|(n, v)| format!("{n}={}", v.join("|"))).collect::<Vec<_>>().join(", ");
    let Some((name, value)) = std::env::args().nth(2).as_deref().and_then(setting) else {
        bail!("usage: smuga-setup option name=value, with one of: {}", known());
    };
    let target = install_dir()?;
    if !target.join("data").is_dir() {
        bail!("smuga is not installed");
    }
    open_installation(&target)?;
    let _ = DATA_DIR.set(target.join("data"));
    let _ = log::init();
    let path = target.join("data").join("options");
    let old = std::fs::read_to_string(&path).unwrap_or_default();
    let mut lines: Vec<String> = old.lines().filter(|l| l.split('=').next().map(str::trim) != Some(name)).map(str::to_owned).collect();
    lines.push(format!("{name}={value}"));
    let written = std::fs::write(&path, lines.join("
") + "
");
    let sealed = seal_installation(&target);
    written.with_context(|| format!("cannot write {}", path.display()))?;
    sealed?;
    log::event("option", &format!("{name}={value}, by the set-up program"));
    println!("{name}={value}. The service reads it at its next use; the tray at its next start.");
    Ok(())
}

pub(crate) fn elevate(argument: &str) -> Result<()> {
    let exe = wide(&std::env::current_exe()?.to_string_lossy());
    let options: Vec<String> = std::env::args().skip(2).filter(|a| OPTIONS.contains(&a.as_str()) || setting(a).is_some()).collect();
    let (verb, argument) = (wide("runas"), wide(&[&[argument.to_owned()][..], &options[..]].concat().join(" ")));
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
        if code == NoKey::EXIT_CODE {
            // Said here, where the person installing can read it: the
            // elevated half has no window.
            return Err(NoKey.into());
        }
        if code != 0 {
            bail!("the elevated half failed (exit code {code}); the reason is in the service log");
        }
    }
    Ok(())
}

/// Why an install stopped: there is no key to give the service, here or
/// already installed. Its own kind of error, so that the elevated half
/// can end with a code of its own and the half the person sees can say
/// what to do.
#[derive(Debug)]
pub(crate) struct NoKey;

impl NoKey {
    pub(crate) const EXIT_CODE: u32 = 3;
}

impl std::fmt::Display for NoKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("there is no NordLynx key on this computer yet. Run `smuga key` first (the smuga.exe beside this program; it asks for your Nord access token), then `smuga-setup install` again")
    }
}

impl std::error::Error for NoKey {}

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

/// Let administrators into the installation, for as long as this
/// program works in it. A folder that is not there is not an error.
fn open_installation(target: &Path) -> Result<()> {
    if target.is_dir() {
        set_permissions(target, INSTALL_OPEN_SDDL)?;
    }
    let secret = target.join("data").join("secret");
    if secret.is_dir() {
        set_permissions(&secret, SECRET_OPEN_SDDL)?;
    }
    let log = target.join("data").join("log");
    if log.is_dir() {
        set_permissions(&log, LOG_OPEN_SDDL)?;
    }
    Ok(())
}

/// Who may read the log, by the owner's setting: administrators, or
/// (`log_readers=users`) every user as before.
fn log_permissions(target: &Path) -> &'static str {
    let options = std::fs::read_to_string(target.join("data").join("options")).unwrap_or_default();
    if options.lines().any(|l| l.trim() == "log_readers=users") {
        LOG_USERS_SDDL
    } else {
        LOG_SDDL
    }
}

/// Leave the installation as the service expects to find it: SYSTEM
/// alone may write. The inner folder first, so that at no moment is the
/// outer one sealed with the inner still open.
fn seal_installation(target: &Path) -> Result<()> {
    set_permissions(&target.join("data").join("secret"), SECRET_SDDL)?;
    let log = target.join("data").join("log");
    if log.is_dir() {
        set_permissions(&log, log_permissions(target))?;
    }
    set_permissions(target, INSTALL_SDDL)
}

/// Write down, beside the key, the SHA-256 of each file just installed.
/// The service compares at each start (`intact.rs`).
fn record_installed(target: &Path) -> Result<()> {
    let mut lines = String::new();
    for file in INSTALLED_FILES {
        let path = target.join(file);
        if path.is_file() {
            lines.push_str(&format!("{}  {file}\n", verify::sha256(&path)?));
        }
    }
    let record = target.join("data").join("secret").join("installed");
    std::fs::write(&record, lines).with_context(|| format!("cannot write {}", record.display()))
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
    let mut text = wide("smuga proof of concept (experiment 021): VPN tunnel and kill switch. If the internet stays blocked: smuga-setup unblock. Remove with: smuga-setup uninstall");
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
    few_privileges(service);
}

/// A trial, on only with `install --few-privileges`: tell Windows which
/// privileges the service needs, so that it starts the service without
/// the others. As installed otherwise, the service has every privilege
/// SYSTEM has (act as part of the operating system, debug any program,
/// take ownership of anything, and some thirty more), and uses few.
///
/// Which few is not established. This list is a first guess: pass
/// through folders (every program needs it), load a driver (WireGuard's)
/// and make objects all sessions can see (Windows' own libraries do).
/// If the guess is short, the adapter will not come up. To go back:
/// `smuga-setup uninstall`, then `install` without the option
/// (removing the registration is what clears the list).
const FEW_PRIVILEGES: [&str; 3] = ["SeChangeNotifyPrivilege", "SeLoadDriverPrivilege", "SeCreateGlobalPrivilege"];

fn few_privileges(service: &Handle) {
    if !std::env::args().any(|a| a == "--few-privileges") {
        return;
    }
    // Names one after another, each ended by a NUL, the list by one more.
    let mut list: Vec<u16> = FEW_PRIVILEGES.iter().flat_map(|name| name.encode_utf16().chain(std::iter::once(0))).collect();
    list.push(0);
    let wanted = SERVICE_REQUIRED_PRIVILEGES_INFOW { pmszRequiredPrivileges: list.as_mut_ptr() };
    // SAFETY: a plain struct pointing at a list that outlives the call.
    let ok = unsafe { ChangeServiceConfig2W(service.0, SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO, (&wanted as *const SERVICE_REQUIRED_PRIVILEGES_INFOW).cast()) != 0 };
    log::event(
        "install",
        &if ok { format!("a trial: the service is started with these privileges only: {}", FEW_PRIVILEGES.join(", ")) } else { format!("the privilege list could not be set: {}", std::io::Error::last_os_error()) },
    );
}

pub(crate) fn install() -> Result<()> {
    let target = install_dir()?;
    let source = std::env::current_exe()?.parent().context("exe has no folder")?.to_path_buf();
    // The installed copy of this program can remove the product but not
    // install it: there is nothing beside it to install but itself.
    if let (Ok(from), Ok(to)) = (source.canonicalize(), target.canonicalize()) {
        if from == to {
            bail!("this is the installed copy; run the smuga-setup that came with the new files");
        }
    }
    let manager = manager()?;
    if let Some(existing) = open(&manager) {
        stop(&existing)?;
    }
    make_dir(&target, Some(INSTALL_OPEN_SDDL))?;
    make_dir(&target.join("data"), None)?;
    make_dir(&target.join("data").join("secret"), Some(SECRET_OPEN_SDDL))?;
    make_dir(&target.join("data").join("log"), Some(LOG_OPEN_SDDL))?;
    // The log used to lie in `data`, readable by every user. Take it
    // along; the sealing below gives it its new folder's permissions.
    for name in ["service.log", "service.log.1"] {
        let (old, new) = (target.join("data").join(name), target.join("data").join("log").join(name));
        if old.is_file() && !new.exists() {
            let _ = std::fs::rename(&old, &new);
        }
        let _ = std::fs::remove_file(&old);
    }
    let _ = DATA_DIR.set(target.join("data"));
    let _ = log::init();
    log::event("install", &format!("from {}", log::discreet(&source)));
    // Before anything is replaced: the library we are about to install
    // for a SYSTEM service is the one this program was built to use.
    verify::wireguard_dll(&source.join("wireguard.dll"))?;
    log::event("install", "wireguard.dll is the expected file (SHA-256 matches)");
    let tray_was_running = close_trays();
    // This program too: it stays as the way to remove the product, and
    // for `unblock`.
    for (file, required) in [("smuga-service.exe", true), ("wireguard.dll", true), ("smuga-setup.exe", true), ("smuga-tray.exe", false), ("smuga.exe", false)] {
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
    match keys::load_cached_key()? {
        Some(mut key) => {
            let stored = keys::store_machine_key(&key);
            key.fill(0);
            stored?;
            log::event("install", "key stored for the service");
        }
        None if keys::machine_key_path().exists() => log::event("install", "no user key found; keeping the installed one"),
        // For the virtual machine checks, which hold and resume without
        // ever having a key to connect with.
        None if std::env::args().any(|a| a == "--without-key") => log::event("install", "no key, as asked: connecting will fail"),
        // `smuga key` makes it (until 2026-12-07 only experiment 007's
        // test program did).
        None => return Err(NoKey.into()),
    }
    // Before the service starts and looks: what was installed, written
    // down; then the folders closed to all but SYSTEM. If anything above
    // failed, they stay open, and the service says so when it next runs.
    record_installed(&target)?;
    seal_installation(&target)?;
    log::event("install", "installed files recorded (SHA-256); the folders are now writable by SYSTEM alone");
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
    // Said once, here, to the person installing. Not fear: what the
    // permissions above do and do not cover.
    match crate::encryption::system_disk() {
        crate::encryption::Disk::Protected => log::event("install", "the Windows disk is protected by encryption"),
        crate::encryption::Disk::NotProtected(status) => {
            log::event("install", &format!("the Windows disk is not protected by encryption (Windows' status {status})"));
            println!("note: Windows reports that this disk is not protected by encryption. smuga keeps other users and programs on this computer away from the VPN key and its own files, but someone who has the disk itself (a stolen laptop, another system started from a USB stick) can read the key and change the programs. Device encryption or BitLocker, in Windows' settings, is what prevents that.");
        }
        crate::encryption::Disk::Unknown(why) => log::event("install", &format!("whether the Windows disk is encrypted could not be found out: {why}")),
    }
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

pub(crate) fn uninstall() -> Result<()> {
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
    // Left in Windows only if the service died while connected with
    // dns_over_https set; it removes it itself otherwise.
    match install_dir().ok().and_then(|folder| crate::dns_https::forget_noted(&folder.join("data"))) {
        Some(Ok(true)) => println!("removed the DNS-over-HTTPS setting Windows had kept for the tunnel's adapter"),
        Some(Err(e)) => println!("the DNS-over-HTTPS setting Windows kept for the tunnel's adapter was not removed: {e:#}"),
        _ => {}
    }
    // A tray running from the folder would keep it from being removed.
    close_trays();
    // What the tray left in the account of the person at the desktop:
    // only that person's own program can take it away. Before the
    // program itself goes.
    if std::env::args().any(|a| a == "--keep-user-data") {
        println!("left in place, as asked: the desktop user's smuga folder (with their copy of the Nord key, if any) and start-at-sign-in entry");
    } else {
        match run_tray_as_desktop_user(Some("--forget")) {
            Ok(Some(0)) => println!("removed for the person at the desktop: their smuga folder (tray log, recent places, and their copy of the Nord key if it was there) and the start-at-sign-in entry"),
            Ok(_) => println!("could not confirm that the desktop user's smuga folder and start-at-sign-in entry are gone: look in their LOCALAPPDATA folder, under smuga"),
            Err(e) => println!("the desktop user's smuga folder and start-at-sign-in entry were not removed ({e:#}): look in their LOCALAPPDATA folder, under smuga"),
        }
    }
    // Sealed against administrators since 2026-11-29: open it to remove it.
    open_installation(&install_dir()?)?;
    println!("not removed, and why:");
    println!("  - the same folder and entry in other users' accounts, if they used the tray: this program cannot reach them");
    println!("  - the WireGuard kernel driver: other WireGuard programs on this computer share it");
    println!("  - Windows' own records of devices installed");
    let target = install_dir()?;
    if !target.is_dir() {
        return Ok(());
    }
    // Run from the installed copy, this program cannot delete its own
    // file while it runs. Everything else goes now (the key with it);
    // this file and the folder are handed to Windows to delete at the
    // next restart.
    let myself = std::env::current_exe().ok().filter(|exe| exe.parent().and_then(|d| d.canonicalize().ok()) == target.canonicalize().ok());
    let Some(myself) = myself else {
        return std::fs::remove_dir_all(&target).with_context(|| format!("cannot remove {}", target.display()));
    };
    for entry in std::fs::read_dir(&target).with_context(|| format!("cannot list {}", target.display()))? {
        let path = entry?.path();
        if path.file_name() == myself.file_name() {
            continue;
        }
        let removed = if path.is_dir() { std::fs::remove_dir_all(&path) } else { std::fs::remove_file(&path) };
        removed.with_context(|| format!("cannot remove {}", path.display()))?;
    }
    for path in [&myself, &target] {
        // SAFETY: a NUL-terminated path; no new name means "delete".
        let queued = unsafe { windows_sys::Win32::Storage::FileSystem::MoveFileExW(wide(&path.to_string_lossy()).as_ptr(), std::ptr::null(), windows_sys::Win32::Storage::FileSystem::MOVEFILE_DELAY_UNTIL_REBOOT) } != 0;
        if !queued {
            bail!("cannot queue {} for removal at restart: {}", path.display(), std::io::Error::last_os_error());
        }
    }
    println!("removed everything but this program; Windows deletes it and its folder at the next restart");
    Ok(())
}

/// The way out when the service cannot run: remove every rule of ours
/// and the saved request, so a restart does not put them back. Does not
/// need the service, only this program and an administrator.
pub(crate) fn unblock() -> Result<()> {
    // So that the line below reaches the log: without this it was
    // written nowhere, and an unblock left no trace (2026-11-29).
    let target = install_dir()?;
    // The folders are closed to administrators; this is the set-up
    // program's own way in, and it closes them again below whatever
    // else happens.
    let opened = open_installation(&target);
    let _ = DATA_DIR.set(target.join("data"));
    let _ = log::init();
    let _ = std::fs::remove_file(target.join("data").join("secret").join("intent"));
    let _ = std::fs::remove_file(target.join("data").join("secret").join("died-connecting"));
    let purged = wfp::purge(false);
    let sealed = if target.is_dir() { seal_installation(&target) } else { Ok(()) };
    let gone = purged?;
    opened.and(sealed).context("the rules are removed, but the saved request may still be there: the installation's permissions could not be changed and put back")?;
    log::event("unblock", &format!("removed {gone} rules and the saved request, by hand"));
    println!("removed {gone} firewall rules. If the service is running it may still show as connected: use Disconnect.");
    Ok(())
}
