//! Experiment 038's test service: where can a service that arrived in a
//! package keep something, so that it outlives an update and goes with
//! the package?
//!
//! Started by Windows as the package's service (LocalSystem), it goes
//! through the places below. In each: was the folder there, was a marker
//! of an earlier start there (and whose); if not, it makes the folder
//! and writes one, saying which version wrote it. For each it also
//! writes down where the marker really lies (Windows may put a
//! packaged program's files somewhere other than where it asked) and
//! who may do what in the folder. Then it stays, as a service does.
//!
//!   beside       `data` beside the program: where the product keeps
//!                its own today
//!   programdata  C:\ProgramData\smuga-datalab
//!   local        the service account's own %LOCALAPPDATA%
//!   localstate   the package's own data folder for that account:
//!                %LOCALAPPDATA%\Packages\<family>\LocalState
//!   machine      the package's folder for the whole computer, which the
//!                manifest asks for:
//!                %ProgramData%\Microsoft\Windows\AppRepository\Families\ApplicationData\<family>\Machine
//!   registry     HKLM\SOFTWARE\smuga-datalab
//!
//! At a prompt, `datalab.exe look <family>` says, for whoever runs it
//! and without changing anything, what is in those places as named:
//! the lab runs it from outside the package.
//!
//! No crates: the few Windows functions are declared here, so that it
//! builds with the compiler alone.
#![allow(non_snake_case)]

use std::ffi::c_void;
use std::fmt::Write as _;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, AtomicPtr, Ordering};

type Handle = *mut c_void;

/// The service's name, here and in the package's manifest.
const NAME: &str = "smugadatalab";
/// Which build this is: the package's version, given at compile time.
const VERSION: &str = match option_env!("LAB_VERSION") {
    Some(version) => version,
    None => "not said",
};
/// Where each start writes what it found: the lab's own folder, which
/// is none of the places under test.
const REPORT: &str = r"C:\smuga\datalab\report.txt";
const KEY: &str = r"SOFTWARE\smuga-datalab";
const HKLM: Handle = 0x8000_0002_usize as Handle;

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

#[link(name = "kernel32")]
extern "system" {
    fn GetCurrentPackageFamilyName(length: *mut u32, name: *mut u16) -> i32;
    fn GetCurrentPackageFullName(length: *mut u32, name: *mut u16) -> i32;
    fn GetFinalPathNameByHandleW(file: Handle, path: *mut u16, length: u32, flags: u32) -> u32;
    fn LocalFree(memory: *mut c_void) -> *mut c_void;
}

#[link(name = "advapi32")]
extern "system" {
    fn StartServiceCtrlDispatcherW(table: *const ServiceTableEntry) -> i32;
    fn RegisterServiceCtrlHandlerExW(name: *const u16, handler: unsafe extern "system" fn(u32, u32, *mut c_void, *mut c_void) -> u32, context: *mut c_void) -> Handle;
    fn SetServiceStatus(handle: Handle, status: *const ServiceStatus) -> i32;
    fn GetNamedSecurityInfoW(name: *const u16, kind: u32, which: u32, owner: *mut *mut c_void, group: *mut *mut c_void, dacl: *mut *mut c_void, sacl: *mut *mut c_void, descriptor: *mut *mut c_void) -> u32;
    fn ConvertSecurityDescriptorToStringSecurityDescriptorW(descriptor: *mut c_void, revision: u32, which: u32, text: *mut *mut u16, length: *mut u32) -> i32;
    fn RegCreateKeyExW(parent: Handle, name: *const u16, reserved: u32, class: *const u16, options: u32, access: u32, security: *const c_void, key: *mut Handle, disposition: *mut u32) -> u32;
    fn RegOpenKeyExW(parent: Handle, name: *const u16, options: u32, access: u32, key: *mut Handle) -> u32;
    fn RegQueryValueExW(key: Handle, name: *const u16, reserved: *mut u32, kind: *mut u32, data: *mut u8, length: *mut u32) -> u32;
    fn RegSetValueExW(key: Handle, name: *const u16, reserved: u32, kind: u32, data: *const u8, length: u32) -> u32;
    fn RegCloseKey(key: Handle) -> u32;
}

static STOP: AtomicBool = AtomicBool::new(false);
static STATUS: AtomicPtr<c_void> = AtomicPtr::new(null_mut());

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(Some(0)).collect()
}

fn from_wide(text: &[u16]) -> String {
    String::from_utf16_lossy(&text[..text.iter().position(|&unit| unit == 0).unwrap_or(text.len())])
}

/// The package's family name, if this program runs as part of one.
fn family() -> Option<String> {
    let (mut name, mut length) = ([0u16; 256], 256u32);
    // SAFETY: a buffer of the length given.
    (unsafe { GetCurrentPackageFamilyName(&mut length, name.as_mut_ptr()) } == 0).then(|| from_wide(&name))
}

fn full_name() -> String {
    let (mut name, mut length) = ([0u16; 256], 256u32);
    // SAFETY: a buffer of the length given.
    match unsafe { GetCurrentPackageFullName(&mut length, name.as_mut_ptr()) } {
        0 => from_wide(&name),
        15700 => "none: this program has no package identity".to_string(),
        code => format!("could not be asked: error {code}"),
    }
}

/// The places with folders, as this program would name them. `family`:
/// the package's, for the two places that are a package's own.
fn places(family: Option<&str>) -> Vec<(&'static str, PathBuf)> {
    let variable = |name: &str| PathBuf::from(std::env::var_os(name).unwrap_or_default());
    let beside = std::env::current_exe().ok().and_then(|exe| exe.parent().map(|folder| folder.join("data"))).unwrap_or_default();
    let mut places = vec![("beside", beside), ("programdata", variable("ProgramData").join("smuga-datalab")), ("local", variable("LOCALAPPDATA").join("smuga-datalab"))];
    if let Some(family) = family {
        places.push(("localstate", variable("LOCALAPPDATA").join("Packages").join(family).join("LocalState")));
        places.push(("machine", variable("ProgramData").join(r"Microsoft\Windows\AppRepository\Families\ApplicationData").join(family).join("Machine")));
    }
    places
}

/// Where a file really lies, as Windows names it once it is open.
fn really_at(path: &Path) -> String {
    let Ok(file) = std::fs::File::open(path) else {
        return "could not be opened".to_string();
    };
    let mut name = [0u16; 1024];
    // SAFETY: an open file's handle and a buffer of the length given.
    let length = unsafe { GetFinalPathNameByHandleW(file.as_raw_handle() as Handle, name.as_mut_ptr(), name.len() as u32, 0) } as usize;
    if length == 0 || length >= name.len() {
        return "Windows would not say".to_string();
    }
    String::from_utf16_lossy(&name[..length]).trim_start_matches(r"\\?\").to_string()
}

/// Who owns a folder and who may do what in it, in Windows' own
/// written form.
fn who_may(path: &Path) -> String {
    let mut descriptor = null_mut();
    // SAFETY: a NUL-terminated path; what Windows allocates is freed.
    unsafe {
        // A file or folder (1); its owner and its list of permissions (1 | 4).
        let code = GetNamedSecurityInfoW(wide(&path.to_string_lossy()).as_ptr(), 1, 1 | 4, null_mut(), null_mut(), null_mut(), null_mut(), &mut descriptor);
        if code != 0 {
            return format!("could not be read: error {code}");
        }
        let (mut text, mut length) = (null_mut::<u16>(), 0u32);
        let converted = ConvertSecurityDescriptorToStringSecurityDescriptorW(descriptor, 1, 1 | 4, &mut text, &mut length);
        let said = if converted != 0 && !text.is_null() { from_wide(std::slice::from_raw_parts(text, length as usize)) } else { "could not be written out".to_string() };
        if !text.is_null() {
            LocalFree(text.cast());
        }
        LocalFree(descriptor);
        said
    }
}

fn registry_marker(write: Option<&str>) -> String {
    let (key_name, value_name) = (wide(KEY), wide("marker"));
    // SAFETY: NUL-terminated names, buffers of the lengths given, the key closed.
    unsafe {
        let mut key: Handle = null_mut();
        // KEY_QUERY_VALUE.
        let found = if RegOpenKeyExW(HKLM, key_name.as_ptr(), 0, 0x1, &mut key) == 0 {
            let (mut data, mut length) = ([0u16; 128], 256u32);
            let code = RegQueryValueExW(key, value_name.as_ptr(), null_mut(), null_mut(), data.as_mut_ptr().cast(), &mut length);
            RegCloseKey(key);
            (code == 0).then(|| from_wide(&data))
        } else {
            None
        };
        match (found, write) {
            (Some(found), _) => format!("marker found: '{found}'"),
            (None, None) => "no marker".to_string(),
            (None, Some(text)) => {
                // KEY_SET_VALUE; a string (1).
                let code = RegCreateKeyExW(HKLM, key_name.as_ptr(), 0, null(), 0, 0x2, null(), &mut key, null_mut());
                if code != 0 {
                    return format!("no marker; the key could not be made: error {code}");
                }
                let data = wide(text);
                let code = RegSetValueExW(key, value_name.as_ptr(), 0, 1, data.as_ptr().cast(), (data.len() * 2) as u32);
                RegCloseKey(key);
                format!("no marker; written now: {}", if code == 0 { "done".to_string() } else { format!("error {code}") })
            }
        }
    }
}

/// One start's look at every place, writing a marker where none is.
fn go_through() -> String {
    let mut report = String::new();
    let family = family();
    let _ = writeln!(report, "== a start of version {VERSION}; package: {}", full_name());
    let _ = writeln!(report, "   %LOCALAPPDATA% for this service: {}", std::env::var("LOCALAPPDATA").unwrap_or_else(|_| "not set".to_string()));
    for (name, folder) in places(family.as_deref()) {
        let was_there = folder.is_dir();
        let marker = folder.join("marker.txt");
        let found = std::fs::read_to_string(&marker).ok();
        let did = match &found {
            Some(text) => format!("marker found: '{}'", text.trim()),
            None => {
                let made = std::fs::create_dir_all(&folder).and_then(|()| std::fs::write(&marker, format!("written by version {VERSION}")));
                format!("no marker; written now: {}", made.map_or_else(|e| format!("FAILED: {e}"), |()| "done".to_string()))
            }
        };
        let _ = writeln!(report, "   {name}: {}", folder.display());
        let _ = writeln!(report, "      the folder was there: {}; {did}", if was_there { "yes" } else { "no" });
        let _ = writeln!(report, "      the marker really lies at: {}", really_at(&marker));
        let _ = writeln!(report, "      who may do what in the folder: {}", who_may(&folder));
    }
    let _ = writeln!(report, "   registry: HKLM\\{KEY}");
    let _ = writeln!(report, "      {}", registry_marker(Some(&format!("written by version {VERSION}"))));
    report
}

/// The same places, only looked at, by whoever runs this.
fn look(family: Option<&str>) -> String {
    let mut report = String::new();
    for (name, folder) in places(family).into_iter().filter(|(name, _)| *name != "beside") {
        let marker = std::fs::read_to_string(folder.join("marker.txt")).ok();
        let _ = writeln!(report, "{name}: folder {}; {}  [{}]", if folder.is_dir() { "there" } else { "NOT THERE" }, marker.map_or("no marker".to_string(), |text| format!("marker: '{}'", text.trim())), folder.display());
    }
    let _ = writeln!(report, "registry: {}  [HKLM\\{KEY}]", registry_marker(None));
    report
}

fn set_status(state: u32) {
    // An own-process service; accepts "stop" while running (4).
    let status = ServiceStatus { kind: 0x10, state, accepted: if state == 4 { 1 } else { 0 }, exit: 0, specific: 0, checkpoint: 0, wait: 0 };
    // SAFETY: the handle Windows gave this service; a whole status.
    unsafe { SetServiceStatus(STATUS.load(Ordering::SeqCst), &status) };
}

unsafe extern "system" fn handler(control: u32, _: u32, _: *mut c_void, _: *mut c_void) -> u32 {
    // "Stop" (1) or "Windows is shutting down" (5).
    if control == 1 || control == 5 {
        STOP.store(true, Ordering::SeqCst);
    }
    0
}

unsafe extern "system" fn service_main(_: u32, _: *mut *mut u16) {
    // SAFETY: a NUL-terminated name and a handler that lives as long as the program.
    STATUS.store(unsafe { RegisterServiceCtrlHandlerExW(wide(NAME).as_ptr(), handler, null_mut()) }, Ordering::SeqCst);
    set_status(4);
    let report = go_through();
    // Added to what earlier starts wrote: the lab reads it and takes it away.
    let written = std::fs::OpenOptions::new().create(true).append(true).open(REPORT).and_then(|mut file| std::io::Write::write_all(&mut file, report.as_bytes()));
    if written.is_err() {
        let _ = std::fs::write(r"C:\Windows\Temp\smuga-datalab-report.txt", report);
    }
    while !STOP.load(Ordering::SeqCst) {
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
    set_status(1);
}

fn main() {
    let arguments: Vec<String> = std::env::args().collect();
    match arguments.get(1).map(String::as_str) {
        Some("look") => print!("{}", look(arguments.get(2).map(String::as_str))),
        Some("say") => println!("datalab {VERSION}: experiment 038's test service; package: {}", full_name()),
        _ => {
            let name = wide(NAME);
            let table = [ServiceTableEntry { name: name.as_ptr(), main: Some(service_main) }, ServiceTableEntry { name: null(), main: None }];
            // SAFETY: a table ending in an empty entry, alive for the call.
            if unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } == 0 {
                eprintln!("datalab: run by Windows as a service; at a prompt: datalab say | look <family>");
            }
        }
    }
}
