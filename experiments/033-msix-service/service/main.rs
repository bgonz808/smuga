//! Experiment 033's test service. Started by Windows' service manager, it
//! does what a file of words tells it, writes down what happened, and
//! stops (or stays, if told to).
//!
//! The same program is run two ways in the test machine: registered the
//! ordinary way (`sc create`), and as the service of an MSIX package.
//! What differs between the two reports is what a package changes.
//!
//! The words, in C:\ProgramData\smuga-msixlab\do.txt (none: it only says
//! where it is and what it holds):
//!   drop            first of all, remove from its own token every
//!                   privilege but the three experiment 032 found enough
//!   adapter         ask the wireguard.dll beside it for an adapter, which
//!                   makes the library bring its driver in
//!   rules-unnamed   add a firewall provider, a sublayer and one rule that
//!                   blocks every outgoing IPv4 connection, all three kept
//!                   across restarts: as the product adds its own today
//!   rules-named     the same, with the provider naming this service
//!   stay            then stay running until told to stop
//!
//! At a prompt:
//!   msixlab.exe say       where it is, what it holds. Touches nothing.
//!   msixlab.exe rules     the provider and the rule as Windows has them
//!   msixlab.exe unblock   remove the rule, the sublayer and the provider
//!
//! The rule cuts a computer off. It is for the test machine, which is put
//! back from a checkpoint; `rules-*` is obeyed only as a service.
//!
//! No crates: the few Windows functions are declared here, so that it
//! builds with the compiler alone.
#![allow(non_snake_case)]

use std::ffi::c_void;
use std::fmt::Write as _;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

type Handle = *mut c_void;

/// The service's name, here and in the package's manifest.
const NAME: &str = "smugamsixlab";
/// Which build this is: the package's version, given at compile time.
const VERSION: &str = match option_env!("LAB_VERSION") {
    Some(version) => version,
    None => "not said",
};
const FOLDER: &str = r"C:\ProgramData\smuga-msixlab";
const KEEP: [&str; 3] = ["SeChangeNotifyPrivilege", "SeLoadDriverPrivilege", "SeCreateGlobalPrivilege"];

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
#[derive(Clone, Copy)]
struct Guid(u32, u16, u16, [u8; 8]);

// Windows Filtering Platform, as fwpmtypes.h and fwptypes.h lay them out.
#[repr(C)]
struct DisplayData {
    name: *const u16,
    description: *const u16,
}
#[repr(C)]
struct Blob {
    size: u32,
    data: *mut u8,
}
#[repr(C)]
struct Provider {
    key: Guid,
    display: DisplayData,
    flags: u32,
    data: Blob,
    service_name: *const u16,
}
#[repr(C)]
struct Sublayer {
    key: Guid,
    display: DisplayData,
    flags: u32,
    provider_key: *const Guid,
    data: Blob,
    weight: u16,
}
#[repr(C)]
struct Value {
    kind: u32,
    value: u64,
}
#[repr(C)]
struct Action {
    kind: u32,
    filter_type: Guid,
}
#[repr(C)]
struct Filter {
    key: Guid,
    display: DisplayData,
    flags: u32,
    provider_key: *const Guid,
    provider_data: Blob,
    layer_key: Guid,
    sublayer_key: Guid,
    weight: Value,
    conditions: u32,
    condition: *const c_void,
    action: Action,
    context: [u64; 2],
    reserved: *const Guid,
    id: u64,
    effective_weight: Value,
}
// As the header's own size on a 64-bit Windows: a wrong layout would be
// passed to the firewall as it is.
const _: () = assert!(std::mem::size_of::<Filter>() == 200 && std::mem::size_of::<Provider>() == 64 && std::mem::size_of::<Sublayer>() == 72);

const PROVIDER: Guid = Guid(0x5d1f_6b2c, 0x0033, 0x4e0e, [0xa3, 0xa8, 0x7d, 0x0c, 0x3a, 0x52, 0x00, 0x01]);
const SUBLAYER: Guid = Guid(0x5d1f_6b2c, 0x0033, 0x4e0e, [0xa3, 0xa8, 0x7d, 0x0c, 0x3a, 0x52, 0x00, 0x02]);
const RULE: Guid = Guid(0x5d1f_6b2c, 0x0033, 0x4e0e, [0xa3, 0xa8, 0x7d, 0x0c, 0x3a, 0x52, 0x00, 0x03]);
/// FWPM_LAYER_ALE_AUTH_CONNECT_V4: where an outgoing IPv4 connection is allowed or not.
const CONNECT_V4: Guid = Guid(0xc38d_57d1, 0x05a7, 0x4c33, [0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82]);
const PERSISTENT: u32 = 1;
const BLOCK: u32 = 0x1001;
const ALREADY_EXISTS: u32 = 0x8032_0009;

#[link(name = "advapi32")]
extern "system" {
    fn StartServiceCtrlDispatcherW(table: *const ServiceTableEntry) -> i32;
    fn RegisterServiceCtrlHandlerExW(name: *const u16, handler: unsafe extern "system" fn(u32, u32, *mut c_void, *mut c_void) -> u32, context: *mut c_void) -> Handle;
    fn SetServiceStatus(service: Handle, status: *const ServiceStatus) -> i32;
    fn OpenProcessToken(process: Handle, access: u32, token: *mut Handle) -> i32;
    fn GetTokenInformation(token: Handle, class: i32, info: *mut c_void, length: u32, needed: *mut u32) -> i32;
    fn LookupPrivilegeNameW(system: *const u16, luid: *const c_void, name: *mut u16, length: *mut u32) -> i32;
    fn AdjustTokenPrivileges(token: Handle, disable_all: i32, new: *const c_void, length: u32, previous: *mut c_void, returned: *mut u32) -> i32;
}

#[link(name = "kernel32")]
extern "system" {
    fn GetLastError() -> u32;
    fn GetCurrentProcess() -> Handle;
    fn CloseHandle(handle: Handle) -> i32;
    fn LoadLibraryExW(name: *const u16, file: Handle, flags: u32) -> Handle;
    fn GetProcAddress(module: Handle, name: *const u8) -> *mut c_void;
}

#[link(name = "fwpuclnt")]
extern "system" {
    fn FwpmEngineOpen0(server: *const u16, authentication: u32, identity: *const c_void, session: *const c_void, engine: *mut Handle) -> u32;
    fn FwpmEngineClose0(engine: Handle) -> u32;
    fn FwpmProviderAdd0(engine: Handle, provider: *const Provider, security: *const c_void) -> u32;
    fn FwpmSubLayerAdd0(engine: Handle, sublayer: *const Sublayer, security: *const c_void) -> u32;
    fn FwpmFilterAdd0(engine: Handle, filter: *const Filter, security: *const c_void, id: *mut u64) -> u32;
    fn FwpmProviderGetByKey0(engine: Handle, key: *const Guid, provider: *mut *mut Provider) -> u32;
    fn FwpmFilterGetByKey0(engine: Handle, key: *const Guid, filter: *mut *mut Filter) -> u32;
    fn FwpmFilterDeleteByKey0(engine: Handle, key: *const Guid) -> u32;
    fn FwpmSubLayerDeleteByKey0(engine: Handle, key: *const Guid) -> u32;
    fn FwpmProviderDeleteByKey0(engine: Handle, key: *const Guid) -> u32;
    fn FwpmFreeMemory0(memory: *mut *mut c_void);
}

/// What wireguard.dll said while it worked (it is given `heard` to call).
static SAID: Mutex<Vec<String>> = Mutex::new(Vec::new());
static STOP: AtomicBool = AtomicBool::new(false);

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

/// The privileges in this process's token: each one's 12 bytes as
/// Windows gives them (a LUID, then its attributes), and its name.
fn held() -> Result<Vec<([u8; 12], String)>, String> {
    // SAFETY: the buffer is as long as Windows said it needs; after a
    // count of four bytes come entries of twelve.
    unsafe {
        let mut token = null_mut();
        if OpenProcessToken(GetCurrentProcess(), 8, &mut token) == 0 {
            return Err(format!("the token cannot be opened: error {}", GetLastError()));
        }
        let mut needed = 0u32;
        GetTokenInformation(token, 3, null_mut(), 0, &mut needed);
        let mut info = vec![0u8; needed as usize];
        let read = GetTokenInformation(token, 3, info.as_mut_ptr().cast(), needed, &mut needed);
        let error = GetLastError();
        CloseHandle(token);
        if read == 0 {
            return Err(format!("the privileges cannot be read: error {error}"));
        }
        let count = u32::from_le_bytes([info[0], info[1], info[2], info[3]]) as usize;
        let mut list = Vec::new();
        for i in 0..count {
            let mut entry = [0u8; 12];
            entry.copy_from_slice(&info[4 + i * 12..16 + i * 12]);
            let mut name = [0u16; 128];
            let mut length = name.len() as u32;
            LookupPrivilegeNameW(null(), entry.as_ptr().cast(), name.as_mut_ptr(), &mut length);
            list.push((entry, String::from_utf16_lossy(&name[..length as usize])));
        }
        Ok(list)
    }
}

fn privileges() -> String {
    match held() {
        Err(why) => why,
        Ok(list) => {
            let mut names: Vec<String> = list.iter().map(|(entry, name)| format!("{name}{}", if entry[8] & 2 != 0 { "" } else { " (off)" })).collect();
            names.sort();
            format!("{} privileges: {}", names.len(), names.join(", "))
        }
    }
}

/// Remove from this process's token every privilege not in `KEEP`. It
/// cannot be undone for the life of the process.
fn drop_privileges() -> String {
    let list = match held() {
        Ok(list) => list,
        Err(why) => return format!("privileges not dropped: {why}\n"),
    };
    let going: Vec<&([u8; 12], String)> = list.iter().filter(|(_, name)| !KEEP.contains(&name.as_str())).collect();
    // A count, then each LUID with the attribute "removed" (4).
    let mut new = Vec::with_capacity(4 + going.len() * 12);
    new.extend_from_slice(&(going.len() as u32).to_le_bytes());
    for (entry, _) in &going {
        new.extend_from_slice(&entry[..8]);
        new.extend_from_slice(&4u32.to_le_bytes());
    }
    // SAFETY: `new` is a TOKEN_PRIVILEGES of the length passed. 0x28:
    // adjust privileges, and query.
    unsafe {
        let mut token = null_mut();
        if OpenProcessToken(GetCurrentProcess(), 0x28, &mut token) == 0 {
            return format!("privileges not dropped: the token cannot be opened for it: error {}\n", GetLastError());
        }
        let done = AdjustTokenPrivileges(token, 0, new.as_ptr().cast(), new.len() as u32, null_mut(), null_mut());
        let error = GetLastError();
        CloseHandle(token);
        if done == 0 || error != 0 {
            return format!("privileges not dropped: error {error}\n");
        }
    }
    format!("dropped {} privileges from its own token; token now: {}\n", going.len(), privileges())
}

fn version(packed: u32) -> String {
    format!("{}.{}", packed >> 16, packed & 0xFFFF)
}

/// Where this program is and what it holds. Touches nothing.
fn about() -> String {
    let mut report = String::new();
    let exe = std::env::current_exe().ok();
    let _ = writeln!(report, "this program: version {VERSION}, {}", exe.as_ref().map(|p| p.display().to_string()).unwrap_or_else(|| "unknown".into()));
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

fn engine() -> Result<Handle, String> {
    let mut engine = null_mut();
    // SAFETY: an ordinary session on this computer's own firewall
    // engine; 10 is RPC_C_AUTHN_WINNT.
    let code = unsafe { FwpmEngineOpen0(null(), 10, null(), null(), &mut engine) };
    if code == 0 {
        Ok(engine)
    } else {
        Err(format!("the firewall engine cannot be opened: {code:#010x}"))
    }
}

/// A provider, a sublayer and one rule that blocks every outgoing IPv4
/// connection, all kept across restarts. With `named`, the provider says
/// which service it belongs to.
fn add_rules(named: bool) -> String {
    let mut report = String::new();
    let engine = match engine() {
        Ok(engine) => engine,
        Err(why) => return format!("{why}\n"),
    };
    let (label, service) = (wide("smuga MSIX lab"), wide(NAME));
    let display = || DisplayData { name: label.as_ptr(), description: label.as_ptr() };
    let none = || Blob { size: 0, data: null_mut() };
    let said = |code: u32| if code == 0 { "added".to_owned() } else if code == ALREADY_EXISTS { "was already there".to_owned() } else { format!("NOT ADDED: {code:#010x}") };
    // SAFETY: each structure is whole, its pointers outlive the call.
    unsafe {
        let provider = Provider { key: PROVIDER, display: display(), flags: PERSISTENT, data: none(), service_name: if named { service.as_ptr() } else { null() } };
        let _ = writeln!(report, "provider ({}): {}", if named { format!("naming the service {NAME}") } else { "naming no service".into() }, said(FwpmProviderAdd0(engine, &provider, null())));
        let sublayer = Sublayer { key: SUBLAYER, display: display(), flags: PERSISTENT, provider_key: &PROVIDER, data: none(), weight: 0xF000 };
        let _ = writeln!(report, "sublayer: {}", said(FwpmSubLayerAdd0(engine, &sublayer, null())));
        let rule = Filter {
            key: RULE,
            display: display(),
            flags: PERSISTENT,
            provider_key: &PROVIDER,
            provider_data: none(),
            layer_key: CONNECT_V4,
            sublayer_key: SUBLAYER,
            weight: Value { kind: 0, value: 0 },
            conditions: 0,
            condition: null(),
            action: Action { kind: BLOCK, filter_type: Guid(0, 0, 0, [0; 8]) },
            context: [0; 2],
            reserved: null(),
            id: 0,
            effective_weight: Value { kind: 0, value: 0 },
        };
        let mut id = 0u64;
        let _ = writeln!(report, "rule blocking every outgoing IPv4 connection: {}", said(FwpmFilterAdd0(engine, &rule, null(), &mut id)));
        FwpmEngineClose0(engine);
    }
    report
}

/// The provider and the rule as Windows has them now.
fn rules_state() -> String {
    let mut report = String::new();
    let engine = match engine() {
        Ok(engine) => engine,
        Err(why) => return format!("{why}\n"),
    };
    // SAFETY: on success Windows hands back a structure it allocated,
    // read here and then freed by its own function.
    unsafe {
        let mut provider: *mut Provider = null_mut();
        let code = FwpmProviderGetByKey0(engine, &PROVIDER, &mut provider);
        if code == 0 {
            // 0x10 is FWPM_PROVIDER_FLAG_DISABLED in fwpmtypes.h.
            let _ = writeln!(report, "provider: there; names the service '{}'; flags {:#x}{}", from_wide((*provider).service_name), (*provider).flags, if (*provider).flags & 0x10 != 0 { " (Windows marks it disabled)" } else { "" });
            FwpmFreeMemory0((&mut provider as *mut *mut Provider).cast());
        } else {
            let _ = writeln!(report, "provider: not there ({code:#010x})");
        }
        let mut rule: *mut Filter = null_mut();
        let code = FwpmFilterGetByKey0(engine, &RULE, &mut rule);
        if code == 0 {
            // 0x20 is FWPM_FILTER_FLAG_DISABLED.
            let _ = writeln!(report, "rule: there; flags {:#x}{}", (*rule).flags, if (*rule).flags & 0x20 != 0 { " (Windows marks it disabled)" } else { "" });
            FwpmFreeMemory0((&mut rule as *mut *mut Filter).cast());
        } else {
            let _ = writeln!(report, "rule: not there ({code:#010x})");
        }
        FwpmEngineClose0(engine);
    }
    report
}

fn unblock() -> String {
    let engine = match engine() {
        Ok(engine) => engine,
        Err(why) => return format!("{why}\n"),
    };
    // SAFETY: keys of our own; the engine is open.
    let codes = unsafe {
        let codes = [FwpmFilterDeleteByKey0(engine, &RULE), FwpmSubLayerDeleteByKey0(engine, &SUBLAYER), FwpmProviderDeleteByKey0(engine, &PROVIDER)];
        FwpmEngineClose0(engine);
        codes
    };
    format!("removed (0 is done): rule {:#x}, sublayer {:#x}, provider {:#x}\n", codes[0], codes[1], codes[2])
}

fn write_report(text: &str) {
    let folder = std::path::Path::new(FOLDER);
    let _ = std::fs::create_dir_all(folder);
    if std::fs::write(folder.join("report.txt"), text).is_err() {
        let _ = std::fs::write(r"C:\Windows\Temp\smuga-msixlab-report.txt", text);
    }
}

unsafe extern "system" fn control(what: u32, _kind: u32, _data: *mut c_void, _context: *mut c_void) -> u32 {
    // 1: stop.
    if what == 1 {
        STOP.store(true, Ordering::SeqCst);
    }
    0
}

unsafe extern "system" fn service_main(_count: u32, _arguments: *mut *mut u16) {
    let name = wide(NAME);
    let service = RegisterServiceCtrlHandlerExW(name.as_ptr(), control, null_mut());
    // 0x10: a service in a process of its own. 4: running. 1: stopped.
    // Accepted: 1, being told to stop.
    let status = |state: u32, accepted: u32| ServiceStatus { kind: 0x10, state, accepted, exit: 0, specific: 0, checkpoint: 0, wait: 0 };
    let told = std::fs::read_to_string(std::path::Path::new(FOLDER).join("do.txt")).unwrap_or_default();
    let words: Vec<&str> = told.split_whitespace().collect();
    let stay = words.contains(&"stay");
    SetServiceStatus(service, &status(4, u32::from(stay)));

    let mut report = format!("started by Windows' service manager: yes; told to: {}\n", if words.is_empty() { "nothing".to_owned() } else { words.join(" ") });
    report.push_str(&about());
    // What is known so far is written before anything is touched, so
    // that something is left if the rest never returns.
    write_report(&report);
    if words.contains(&"drop") {
        report.push_str(&drop_privileges());
    }
    for word in &words {
        match *word {
            "adapter" => report.push_str(&adapter()),
            "rules-unnamed" => report.push_str(&add_rules(false)),
            "rules-named" => report.push_str(&add_rules(true)),
            _ => {}
        }
    }
    report.push_str("did all it was told\n");
    write_report(&report);
    while stay && !STOP.load(Ordering::SeqCst) {
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
    if stay {
        report.push_str("told to stop, and stopped\n");
        write_report(&report);
    }
    SetServiceStatus(service, &status(1, 0));
}

fn main() {
    match std::env::args().nth(1).as_deref() {
        Some("say") => print!("{}", about()),
        Some("rules") => print!("{}", rules_state()),
        Some("unblock") => print!("{}", unblock()),
        _ => {
            let name = wide(NAME);
            let table = [ServiceTableEntry { name: name.as_ptr(), main: Some(service_main) }, ServiceTableEntry { name: null(), main: None }];
            // SAFETY: the table ends with an empty entry and outlives the
            // call, which returns when the service has stopped.
            if unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } == 0 {
                // SAFETY: no arguments.
                eprintln!("not started by Windows' service manager (error {}): nothing done. `msixlab say` says where this is and what it holds.", unsafe { GetLastError() });
                std::process::exit(1);
            }
        }
    }
}
