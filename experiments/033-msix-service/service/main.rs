//! Experiment 033's test service: started by Windows' service manager, it
//! asks WireGuard's library (the wireguard.dll beside it) for an adapter,
//! which makes the library bring its driver in, and writes down what
//! happened. Then it stops.
//!
//! The same program is run two ways in the test machine: registered the
//! ordinary way (`sc create`), and as the service of an MSIX package.
//! What differs between the two reports is what a package changes.
//!
//!   msixlab.exe          only as a service: does the work, writes the report
//!   msixlab.exe say      at a prompt: where it is and what privileges it
//!                        holds. Touches no library, driver or adapter.
//!
//! No crates: the few Windows functions are declared here, so that it
//! builds with the compiler alone.
#![allow(non_snake_case)]

use std::ffi::c_void;
use std::fmt::Write as _;
use std::ptr::{null, null_mut};
use std::sync::Mutex;

type Handle = *mut c_void;

/// The service's name, here and in the package's manifest.
const NAME: &str = "smugamsixlab";
const REPORTS: [&str; 2] = [r"C:\ProgramData\smuga-msixlab\report.txt", r"C:\Windows\Temp\smuga-msixlab-report.txt"];

#[repr(C)]
struct ServiceTableEntry {
    name: *const u16,
    main: Option<unsafe extern "system" fn(u32, *mut *mut u16)>,
}

#[repr(C)]
struct ServiceStatus {
    kind: u32,
    state: u32,
    accepted: u32,
    exit: u32,
    specific: u32,
    checkpoint: u32,
    wait: u32,
}

#[repr(C)]
struct Guid(u32, u16, u16, [u8; 8]);

#[link(name = "advapi32")]
extern "system" {
    fn StartServiceCtrlDispatcherW(table: *const ServiceTableEntry) -> i32;
    fn RegisterServiceCtrlHandlerExW(name: *const u16, handler: unsafe extern "system" fn(u32, u32, *mut c_void, *mut c_void) -> u32, context: *mut c_void) -> Handle;
    fn SetServiceStatus(service: Handle, status: *const ServiceStatus) -> i32;
    fn OpenProcessToken(process: Handle, access: u32, token: *mut Handle) -> i32;
    fn GetTokenInformation(token: Handle, class: i32, info: *mut c_void, length: u32, needed: *mut u32) -> i32;
    fn LookupPrivilegeNameW(system: *const u16, luid: *const c_void, name: *mut u16, length: *mut u32) -> i32;
}

#[link(name = "kernel32")]
extern "system" {
    fn GetLastError() -> u32;
    fn GetCurrentProcess() -> Handle;
    fn CloseHandle(handle: Handle) -> i32;
    fn LoadLibraryExW(name: *const u16, file: Handle, flags: u32) -> Handle;
    fn GetProcAddress(module: Handle, name: *const u8) -> *mut c_void;
}

/// What wireguard.dll said while it worked (it is given `heard` to call).
static SAID: Mutex<Vec<String>> = Mutex::new(Vec::new());

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// # Safety
/// `text` is null or points at UTF-16 ended by a zero.
unsafe fn from_wide(text: *const u16) -> String {
    if text.is_null() {
        return String::new();
    }
    let mut length = 0;
    while *text.add(length) != 0 {
        length += 1;
    }
    String::from_utf16_lossy(std::slice::from_raw_parts(text, length))
}

/// wireguard.dll's logger: level (0 information, 1 warning, 2 error), a
/// time, the message.
unsafe extern "system" fn heard(level: i32, _when: u64, message: *const u16) {
    let kind = ["info", "warning", "error"].get(level as usize).copied().unwrap_or("?");
    if let Ok(mut said) = SAID.lock() {
        said.push(format!("{kind}: {}", from_wide(message)));
    }
}

/// The privileges in this process's token, each "(off)" if held but not
/// switched on.
fn privileges() -> String {
    // SAFETY: the buffer is as long as Windows said it needs; each entry
    // is a LUID (8 bytes) and its attributes (4), after a count (4).
    unsafe {
        let mut token = null_mut();
        if OpenProcessToken(GetCurrentProcess(), 8, &mut token) == 0 {
            return format!("the token cannot be opened: error {}", GetLastError());
        }
        let mut needed = 0u32;
        GetTokenInformation(token, 3, null_mut(), 0, &mut needed);
        let mut info = vec![0u8; needed as usize];
        if GetTokenInformation(token, 3, info.as_mut_ptr().cast(), needed, &mut needed) == 0 {
            CloseHandle(token);
            return format!("the privileges cannot be read: error {}", GetLastError());
        }
        CloseHandle(token);
        let count = u32::from_le_bytes([info[0], info[1], info[2], info[3]]) as usize;
        let mut names = Vec::new();
        for i in 0..count {
            let entry = info.as_ptr().add(4 + i * 12);
            let mut name = [0u16; 128];
            let mut length = name.len() as u32;
            LookupPrivilegeNameW(null(), entry.cast(), name.as_mut_ptr(), &mut length);
            let on = u32::from_le_bytes([*entry.add(8), *entry.add(9), *entry.add(10), *entry.add(11)]) & 2 != 0;
            names.push(format!("{}{}", String::from_utf16_lossy(&name[..length as usize]), if on { "" } else { " (off)" }));
        }
        names.sort();
        format!("{count} privileges: {}", names.join(", "))
    }
}

fn version(packed: u32) -> String {
    format!("{}.{}", packed >> 16, packed & 0xFFFF)
}

/// Where this program is and what it holds. Touches nothing.
fn about() -> String {
    let mut report = String::new();
    let exe = std::env::current_exe().ok();
    let _ = writeln!(report, "this program: {}", exe.as_ref().map(|p| p.display().to_string()).unwrap_or_else(|| "unknown".into()));
    let _ = writeln!(report, "account, as Windows names it to the program: {}", std::env::var("USERNAME").unwrap_or_else(|_| "not said".into()));
    let _ = writeln!(report, "token: {}", privileges());
    if let Some(folder) = exe.as_ref().and_then(|p| p.parent()) {
        let probe = folder.join("smuga-msixlab-write-test.tmp");
        match std::fs::write(&probe, b"x") {
            Ok(()) => {
                let _ = std::fs::remove_file(&probe);
                let _ = writeln!(report, "its own folder can be written to: yes");
            }
            Err(e) => {
                let _ = writeln!(report, "its own folder can be written to: no ({e})");
            }
        }
    }
    report
}

/// Ask wireguard.dll for an adapter and say what came of it.
fn adapter() -> String {
    let mut report = String::new();
    let Some(folder) = std::env::current_exe().ok().and_then(|p| p.parent().map(|d| d.to_path_buf())) else {
        return "this program's folder is not known\n".into();
    };
    let dll = folder.join("wireguard.dll");
    // SAFETY: strings are NUL-ended and outlive the calls; each function
    // is called as wireguard.h declares it.
    unsafe {
        // 0x8: the libraries wireguard.dll names are looked for beside it first.
        let library = LoadLibraryExW(wide(&dll.display().to_string()).as_ptr(), null_mut(), 0x8);
        if library.is_null() {
            let _ = writeln!(report, "wireguard.dll could not be loaded from {}: error {}", dll.display(), GetLastError());
            return report;
        }
        let _ = writeln!(report, "wireguard.dll loaded from {}", dll.display());
        let find = |name: &[u8]| GetProcAddress(library, name.as_ptr());
        let (create, close, running, logger) = (find(b"WireGuardCreateAdapter\0"), find(b"WireGuardCloseAdapter\0"), find(b"WireGuardGetRunningDriverVersion\0"), find(b"WireGuardSetLogger\0"));
        if create.is_null() || close.is_null() || running.is_null() || logger.is_null() {
            let _ = writeln!(report, "wireguard.dll lacks a function this program calls");
            return report;
        }
        let create: unsafe extern "system" fn(*const u16, *const u16, *const Guid) -> Handle = std::mem::transmute(create);
        let close: unsafe extern "system" fn(Handle) = std::mem::transmute(close);
        let running: unsafe extern "system" fn() -> u32 = std::mem::transmute(running);
        let logger: unsafe extern "system" fn(unsafe extern "system" fn(i32, u64, *const u16)) = std::mem::transmute(logger);
        logger(heard);

        let before = running();
        let _ = writeln!(report, "driver running before: {}", if before == 0 { format!("none (error {})", GetLastError()) } else { version(before) });
        let name = wide("msixlab");
        let made = create(name.as_ptr(), name.as_ptr(), &Guid(0x5d1f_6b2c, 0x0033, 0x4e0e, [0xa3, 0xa8, 0x7d, 0x0c, 0x3a, 0x52, 0x91, 0xb4]));
        let error = GetLastError();
        if made.is_null() {
            let _ = writeln!(report, "ADAPTER NOT MADE: error {error}");
        } else {
            let _ = writeln!(report, "ADAPTER MADE");
        }
        let after = running();
        let _ = writeln!(report, "driver running after: {}", if after == 0 { format!("none (error {})", GetLastError()) } else { version(after) });
        if !made.is_null() {
            close(made);
            let _ = writeln!(report, "adapter closed");
        }
    }
    if let Ok(said) = SAID.lock() {
        let _ = writeln!(report, "wireguard.dll said {} things:", said.len());
        for line in said.iter() {
            let _ = writeln!(report, "  {line}");
        }
    }
    report
}

fn write_report(text: &str) {
    for path in REPORTS {
        let path = std::path::Path::new(path);
        if let Some(folder) = path.parent() {
            let _ = std::fs::create_dir_all(folder);
        }
        if std::fs::write(path, text).is_ok() {
            return;
        }
    }
}

unsafe extern "system" fn control(_control: u32, _kind: u32, _data: *mut c_void, _context: *mut c_void) -> u32 {
    0
}

unsafe extern "system" fn service_main(_count: u32, _arguments: *mut *mut u16) {
    let name = wide(NAME);
    let service = RegisterServiceCtrlHandlerExW(name.as_ptr(), control, null_mut());
    // 0x10: a service in a process of its own. 4: running. 1: stopped.
    let status = |state: u32| ServiceStatus { kind: 0x10, state, accepted: 0, exit: 0, specific: 0, checkpoint: 0, wait: 0 };
    SetServiceStatus(service, &status(4));
    let mut report = String::from("started by Windows' service manager: yes\n");
    report.push_str(&about());
    // The report so far is written before the library is touched, so
    // that something is left if the rest never returns.
    write_report(&report);
    report.push_str(&adapter());
    report.push_str("ran to the end\n");
    write_report(&report);
    SetServiceStatus(service, &status(1));
}

fn main() {
    if std::env::args().nth(1).as_deref() == Some("say") {
        print!("{}", about());
        return;
    }
    let name = wide(NAME);
    let table = [ServiceTableEntry { name: name.as_ptr(), main: Some(service_main) }, ServiceTableEntry { name: null(), main: None }];
    // SAFETY: the table ends with an empty entry and outlives the call,
    // which returns when the service has stopped.
    if unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } == 0 {
        // SAFETY: no arguments.
        eprintln!("not started by Windows' service manager (error {}): nothing done. `msixlab say` says where this is and what it holds.", unsafe { GetLastError() });
        std::process::exit(1);
    }
}
