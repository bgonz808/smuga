//! Experiment 017: the unprivileged half. The notification-area icon,
//! its menu and the map, running as the signed-in user with no
//! elevation. It reads Nord's public country list itself and asks the
//! service, over a named pipe, for everything else.
//!
//!   smuga-tray                       the icon
//!   smuga-tray --kill-switch on|off  send that one request and exit;
//!                                    the tray starts this elevated
//!   smuga-tray --write-countries FILE  fetch Nord's list and write the
//!                                    copy that is compiled in
//!   smuga-tray --check               exit 0 if the service answers and
//!                                    is believed, 1 if not
#![windows_subsystem = "windows"]

#[path = "../../shared/http.rs"]
mod http;
mod link;
mod log;
mod map;
mod net;
#[path = "../../shared/proto.rs"]
#[allow(dead_code)]
mod proto;
mod tray;

use std::{
    path::PathBuf,
    sync::{mpsc, Arc, Mutex},
    time::Duration,
};

pub(crate) use proto::{Current, Phase};
use proto::{Request, Response};

const POLL_LIVELY: Duration = Duration::from_secs(1);
const POLL_SETTLED: Duration = Duration::from_secs(5);
const LIVELY_AFTER_REQUEST: Duration = Duration::from_secs(15);

pub(crate) enum Command {
    /// Connect to Nord's recommendation for the target; the label is for display.
    Connect(net::Target, String),
    Disconnect,
    /// Needs an administrator: the tray starts an elevated copy of itself.
    KillSwitch(bool),
    Recover(bool),
    /// The user is looking (pointer over the icon): ask for the status now.
    Refresh,
    /// The menu is open: have the service measure the round trip now.
    Probe,
    /// Close the icon. The service, and any connection, stay as they are.
    Quit,
}

/// What the menu and map show: the service's status plus what the tray
/// keeps itself.
pub(crate) struct Shared {
    pub(crate) phase: Phase,
    pub(crate) session: bool,
    pub(crate) at: Option<(f64, f64)>,
    pub(crate) current: Option<Current>,
    pub(crate) kill_switch: bool,
    pub(crate) kill_switch_engaged: bool,
    pub(crate) recover: bool,
    pub(crate) step: Option<String>,
    pub(crate) stats: Option<proto::Stats>,
    pub(crate) countries: Vec<net::Country>,
    /// Most recent first, at most five. The user's own list, kept in the
    /// user's own folder.
    pub(crate) recent: Vec<(net::Target, String)>,
    /// A message to show once as a notification.
    pub(crate) notice: Option<String>,
    pub(crate) quit: bool,
}

fn recent_path() -> PathBuf {
    PathBuf::from(std::env::var_os("LOCALAPPDATA").unwrap_or_else(|| ".".into())).join("smuga").join("tray.recent")
}

/// One line each: kind, id or identifier, label; tab-separated.
fn load_recent() -> Vec<(net::Target, String)> {
    let text = std::fs::read_to_string(recent_path()).unwrap_or_default();
    text.lines()
        .filter_map(|line| {
            let mut parts = line.splitn(3, '\t');
            let (kind, value, label) = (parts.next()?, parts.next()?, parts.next()?);
            let target = match kind {
                "country" => net::Target::Country(value.parse().ok()?),
                "city" => net::Target::City(value.parse().ok()?),
                "group" if proto::GROUPS.contains(&value) => net::Target::Group(value.to_owned()),
                _ => return None,
            };
            Some((target, proto::tidy(label, 80)))
        })
        .take(5)
        .collect()
}

fn save_recent(list: &[(net::Target, String)]) {
    let text: String = list
        .iter()
        .filter_map(|(target, label)| match target {
            net::Target::Fastest => None,
            net::Target::Country(id) => Some(format!("country\t{id}\t{label}\n")),
            net::Target::City(id) => Some(format!("city\t{id}\t{label}\n")),
            net::Target::Group(g) => Some(format!("group\t{g}\t{label}\n")),
        })
        .collect();
    let path = recent_path();
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let _ = std::fs::write(path, text);
}

/// Start an elevated copy of this program to change the kill switch.
/// Windows asks the user; the service checks the caller for itself.
fn ask_elevated(on: bool) {
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    let Ok(exe) = std::env::current_exe() else { return };
    let (verb, exe) = (tray::wide("runas"), tray::wide(&exe.to_string_lossy()));
    let arguments = tray::wide(if on { "--kill-switch on" } else { "--kill-switch off" });
    // SAFETY: NUL-terminated strings that outlive the call.
    unsafe { ShellExecuteW(std::ptr::null_mut(), verb.as_ptr(), exe.as_ptr(), arguments.as_ptr(), std::ptr::null(), 1) };
}

/// Sends the menu's commands to the service and keeps `shared` in step
/// with the service's status.
fn link(commands: mpsc::Receiver<Command>, shared: Arc<Mutex<Shared>>) {
    let update = |f: &dyn Fn(&mut Shared)| {
        if let Ok(mut s) = shared.lock() {
            f(&mut s);
        }
        tray::state_changed();
    };
    let ask = |request: Request| {
        let what = format!("{request:?}");
        match link::request(&request) {
            Ok(Response::Refused(why)) => {
                log::event("refused", &format!("{what}: {why}"));
                update(&|s| s.notice = Some(why.clone()));
            }
            Ok(_) => log::event("sent", &what),
            Err(e) => {
                log::event("failed", &format!("{what}: {e:#}"));
                update(&|s| s.notice = Some(format!("The service did not answer: {e:#}")));
            }
        }
    };
    // The number of the last message shown; None until the first status,
    // so a message from before the tray started is not shown again.
    let mut seen: Option<u64> = None;
    // Ask every second while something is changing or was just asked
    // for, and every five seconds otherwise. Each ask costs the service
    // a connection and two threads.
    let mut lively_until = std::time::Instant::now() + LIVELY_AFTER_REQUEST;
    let mut settled = false;
    loop {
        let wait = if settled && std::time::Instant::now() > lively_until { POLL_SETTLED } else { POLL_LIVELY };
        let command = commands.recv_timeout(wait);
        if !matches!(command, Err(mpsc::RecvTimeoutError::Timeout) | Ok(Command::Refresh | Command::Probe)) {
            lively_until = std::time::Instant::now() + LIVELY_AFTER_REQUEST;
        }
        match command {
            Ok(Command::Connect(target, label)) => {
                if target != net::Target::Fastest {
                    update(&|s| {
                        s.recent.retain(|(t, _)| *t != target);
                        s.recent.insert(0, (target.clone(), label.clone()));
                        s.recent.truncate(5);
                        save_recent(&s.recent);
                    });
                }
                ask(Request::Connect { target, label });
            }
            Ok(Command::Disconnect) => ask(Request::Disconnect),
            Ok(Command::Recover(on)) => ask(Request::Recover { on }),
            Ok(Command::KillSwitch(on)) => ask_elevated(on),
            Ok(Command::Refresh) => {}
            // Not logged: once a second while the menu is open.
            Ok(Command::Probe) => {
                let _ = link::request(&Request::Probe);
            }
            Ok(Command::Quit) | Err(mpsc::RecvTimeoutError::Disconnected) => {
                update(&|s| s.quit = true);
                return;
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
        }
        match link::request(&Request::Status) {
            Ok(Response::Status(status)) => {
                let number = status.notice.as_ref().map(|(n, _)| *n).unwrap_or(0);
                let fresh = seen.is_some_and(|s| number > s);
                seen = Some(number);
                settled = matches!(status.phase, Phase::Connected(_) | Phase::Disconnected);
                let same = shared.lock().is_ok_and(|s| {
                    s.phase == status.phase
                        && s.session == status.session
                        && s.at == status.at
                        && s.current == status.current
                        && s.kill_switch == status.kill_switch
                        && s.kill_switch_engaged == status.kill_switch_engaged
                        && s.recover == status.recover
                        && s.step == status.step
                        && s.stats == status.stats
                });
                if same && !fresh {
                    continue;
                }
                update(&|s| {
                    s.phase = status.phase.clone();
                    s.session = status.session;
                    s.at = status.at;
                    s.current = status.current.clone();
                    s.kill_switch = status.kill_switch;
                    s.kill_switch_engaged = status.kill_switch_engaged;
                    s.recover = status.recover;
                    s.step = status.step.clone();
                    s.stats = status.stats.clone();
                    if fresh {
                        s.notice = status.notice.as_ref().map(|(_, text)| text.clone());
                    }
                });
            }
            Ok(_) => {}
            Err(e) => {
                settled = false;
                let why = proto::tidy(&format!("{e:#}"), 120);
                let changed = shared.lock().map(|s| s.phase != Phase::NoService(why.clone())).unwrap_or(false);
                if changed {
                    update(&|s| {
                        s.phase = Phase::NoService(why.clone());
                        s.session = false;
                        s.at = None;
                        s.current = None;
                        s.kill_switch_engaged = false;
                    });
                }
            }
        }
    }
}

// The registry calls, declared here so the build needs no further
// Windows feature. The "Run" key of the signed-in user: Windows starts
// what it lists at sign-in. It is the user's own, so no elevation.
#[link(name = "advapi32")]
extern "system" {
    fn RegSetKeyValueW(key: isize, subkey: *const u16, value: *const u16, kind: u32, data: *const core::ffi::c_void, bytes: u32) -> i32;
    fn RegDeleteKeyValueW(key: isize, subkey: *const u16, value: *const u16) -> i32;
    fn RegGetValueW(key: isize, subkey: *const u16, value: *const u16, flags: u32, kind: *mut u32, data: *mut core::ffi::c_void, bytes: *mut u32) -> i32;
}
const CURRENT_USER: isize = 0x8000_0001u32 as i32 as isize;
const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const RUN_VALUE: &str = "smuga-tray";

/// Whether the user's "app mode" in Windows is dark.
pub(crate) fn apps_are_dark() -> bool {
    let (mut value, mut bytes) = (1u32, 4u32);
    let key = tray::wide(r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize");
    // SAFETY: NUL-terminated names; a four-byte buffer and its size.
    // 0x10 = accept only a 32-bit number.
    let found = unsafe {
        RegGetValueW(CURRENT_USER, key.as_ptr(), tray::wide("AppsUseLightTheme").as_ptr(), 0x10, std::ptr::null_mut(), (&mut value as *mut u32).cast(), &mut bytes)
    } == 0;
    found && value == 0
}

/// What the Run entry should say: this program, quoted.
fn run_command() -> Option<String> {
    Some(format!("\"{}\"", std::env::current_exe().ok()?.to_string_lossy()))
}

/// Whether Windows starts this very program at sign-in.
pub(crate) fn starts_at_sign_in() -> bool {
    let Some(wanted) = run_command() else { return false };
    let mut text = [0u16; 600];
    let mut bytes = (text.len() * 2) as u32;
    // SAFETY: NUL-terminated names; the buffer and its size in bytes are
    // passed together. 2 = accept only a string value.
    let found = unsafe {
        RegGetValueW(CURRENT_USER, tray::wide(RUN_KEY).as_ptr(), tray::wide(RUN_VALUE).as_ptr(), 2, std::ptr::null_mut(), text.as_mut_ptr().cast(), &mut bytes)
    } == 0;
    let length = text.iter().position(|c| *c == 0).unwrap_or(0);
    found && String::from_utf16_lossy(&text[..length]).eq_ignore_ascii_case(&wanted)
}

pub(crate) fn set_start_at_sign_in(on: bool) {
    let (key, value) = (tray::wide(RUN_KEY), tray::wide(RUN_VALUE));
    // SAFETY: NUL-terminated strings; the data length is in bytes and
    // includes the terminator. 1 = a string value.
    let status = unsafe {
        match (on, run_command()) {
            (true, Some(command)) => {
                let data = tray::wide(&command);
                RegSetKeyValueW(CURRENT_USER, key.as_ptr(), value.as_ptr(), 1, data.as_ptr().cast(), (data.len() * 2) as u32)
            }
            _ => RegDeleteKeyValueW(CURRENT_USER, key.as_ptr(), value.as_ptr()),
        }
    };
    log::event("setting", &format!("start at sign-in {}: {}", if on { "on" } else { "off" }, if status == 0 { "done".to_owned() } else { format!("error {status}") }));
}

fn already_running() -> bool {
    use windows_sys::Win32::{
        Foundation::{GetLastError, ERROR_ALREADY_EXISTS},
        System::Threading::CreateMutexW,
    };
    // "Local": one tray per signed-in session.
    let name = tray::wide("Local\\smuga-tray-poc-017");
    // SAFETY: NUL-terminated name; the handle is kept until the process ends.
    unsafe {
        let handle = CreateMutexW(std::ptr::null(), 0, name.as_ptr());
        handle.is_null() || GetLastError() == ERROR_ALREADY_EXISTS
    }
}

#[link(name = "user32")]
extern "system" {
    fn SetProcessDpiAwarenessContext(context: isize) -> i32;
}

fn main() {
    // Tell Windows we draw at the screen's real resolution (-4 is "per
    // monitor, version 2"), so the map is sharp instead of stretched.
    // SAFETY: a documented constant; failure leaves the default.
    unsafe { SetProcessDpiAwarenessContext(-4) };
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    if let [flag, value] = arguments.as_slice() {
        if flag == "--kill-switch" && (value == "on" || value == "off") {
            let ok = matches!(link::request(&Request::KillSwitch { on: value == "on" }), Ok(Response::Accepted));
            std::process::exit(if ok { 0 } else { 1 });
        }
    }
    // For the build: fetch Nord's list and write the copy that is
    // compiled in (`tray/src/countries.bin`).
    if let [flag, path] = arguments.as_slice() {
        if flag == "--write-countries" {
            let ok = net::fetch_countries().ok().and_then(|list| std::fs::write(path, net::pack(&list)).ok()).is_some();
            std::process::exit(if ok { 0 } else { 1 });
        }
    }
    // For tests: ask for the status exactly as the tray does, owner
    // check included, and say by exit code whether it was believed.
    if arguments.first().is_some_and(|a| a == "--check") {
        std::process::exit(match link::request(&Request::Status) {
            Ok(Response::Status(_)) => 0,
            Ok(_) => 2,
            Err(_) => 1,
        });
    }
    if already_running() {
        return;
    }
    // Shown at once, from the cache or the built-in copy; replaced when
    // Nord answers.
    let (stored_list, source) = net::stored();
    log::event("list", &format!("{} countries from the {source}", stored_list.len()));
    let shared = Arc::new(Mutex::new(Shared {
        phase: Phase::NoService("not asked yet".into()),
        session: false,
        at: None,
        current: None,
        kill_switch: true,
        kill_switch_engaged: false,
        recover: true,
        step: None,
        stats: None,
        countries: stored_list,
        recent: load_recent(),
        notice: None,
        quit: false,
    }));
    // The country list: public, fetched and parsed here. Tried again
    // until it arrives; with the kill switch holding and no tunnel, it
    // cannot.
    let for_list = shared.clone();
    std::thread::spawn(move || loop {
        if let Ok(list) = net::fetch_countries() {
            net::save_cache(&list);
            log::event("list", &format!("{} countries from Nord; cache updated", list.len()));
            if let Ok(mut s) = for_list.lock() {
                s.countries = list;
            }
            tray::state_changed();
            return;
        }
        std::thread::sleep(Duration::from_secs(30));
    });
    let (tx, rx) = mpsc::channel();
    let for_link = shared.clone();
    let worker = std::thread::spawn(move || link(rx, for_link));
    let _ = tray::run(tx, shared);
    let _ = worker.join();
}
