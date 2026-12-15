//! Experiment 017: the unprivileged half. The notification-area icon,
//! its menu and the map, running as the signed-in user with no
//! elevation. It reads Nord's public country list itself and asks the
//! service, over a named pipe, for everything else.
//!
//!   smuga-tray                       the icon
//!   smuga-tray --dns WORD            the same for a choice of DNS servers;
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


pub(crate) enum Command {
    /// Connect to Nord's recommendation for the target; the label is for display.
    Connect(net::Target, String),
    Disconnect,
    /// Needs an administrator: the tray starts an elevated copy of itself.
    KillSwitch(bool),
    /// Other DNS servers for the tunnel, by a word of
    /// `proto::DNS_CHOICES`. Needs an administrator, likewise.
    Dns(String),
    Recover(bool),
    /// The menu is open: have the service measure the round trip now.
    Probe,
    /// The map is open, or someone pressed F5 in it: show, or find by
    /// timing, which of Nord's cities answers soonest from here.
    Locate(proto::Seek),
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
    /// The search for the near city the service last made or showed,
    /// already checked (`Located::checked`).
    pub(crate) located: Option<proto::Located>,
    /// How names are looked up, as the service says.
    pub(crate) dns: Option<proto::DnsStatus>,
    pub(crate) countries: Vec<net::Country>,
    /// Most recent first, at most five. The user's own list, kept in the
    /// user's own folder.
    pub(crate) recent: Vec<(net::Target, String)>,
    /// A message to show once as a notification.
    pub(crate) notice: Option<String>,
    /// Whether the service has the account's key. Without one it
    /// cannot connect, and the menu says so and offers the way to
    /// give it. True until the service has said otherwise, so that
    /// nothing is claimed of a service not yet heard from.
    pub(crate) has_key: bool,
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

/// What is said once when the service has no key.
const NO_KEY_YET: &str = "smuga is installed and has no key yet, so it cannot connect. Right-click this icon and choose \"Give smuga your Nord key\". Until then nothing is blocked.";

/// Open a console in which `smuga key` asks for Nord's access token
/// and gives the key to the service (`cli/src/key.rs`): the tray
/// itself never sees the token. The window stays when the program
/// has ended, so that what it said can be read. Windows' own
/// command interpreter is named by its full path.
pub(crate) fn give_key() {
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    let Some(cli) = std::env::current_exe().ok().and_then(|exe| exe.parent().map(|folder| folder.join("smuga.exe"))) else { return };
    let Some(root) = std::env::var_os("SystemRoot") else { return };
    let shell = PathBuf::from(root).join("System32").join("cmd.exe");
    let (verb, shell) = (tray::wide("open"), tray::wide(&shell.to_string_lossy()));
    // The whole of what follows /k is one command; its outer quotes
    // are the interpreter's own.
    let arguments = tray::wide(&format!("/k \"\"{}\" key\"", cli.display()));
    log::event("key", "a console is opened for `smuga key`");
    // SAFETY: NUL-terminated strings that outlive the call.
    unsafe { ShellExecuteW(std::ptr::null_mut(), verb.as_ptr(), shell.as_ptr(), arguments.as_ptr(), std::ptr::null(), 1) };
}

/// Start an elevated copy of this program to make one request that
/// needs an administrator: `arguments` are its two words. Windows asks
/// the user; the service checks the caller for itself.
fn ask_elevated(arguments: &str) {
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    let Ok(exe) = std::env::current_exe() else { return };
    let (verb, exe) = (tray::wide("runas"), tray::wide(&exe.to_string_lossy()));
    let arguments = tray::wide(arguments);
    // SAFETY: NUL-terminated strings that outlive the call.
    unsafe { ShellExecuteW(std::ptr::null_mut(), verb.as_ptr(), exe.as_ptr(), arguments.as_ptr(), std::ptr::null(), 1) };
}

/// Sends the menu's commands to the service. Sleeps until there is one.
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
    loop {
        match commands.recv() {
            Ok(Command::Connect(target, label)) => {
                if target != net::Target::Fastest {
                    update(&|s| {
                        s.recent.retain(|(t, _)| *t != target);
                        s.recent.insert(0, (target.clone(), label.clone()));
                        s.recent.truncate(5);
                        save_recent(&s.recent);
                    });
                }
                ask(Request::Connect { target, label, fresh: false });
            }
            Ok(Command::Disconnect) => ask(Request::Disconnect),
            Ok(Command::Recover(on)) => ask(Request::Recover { on }),
            Ok(Command::KillSwitch(on)) => ask_elevated(if on { "--kill-switch on" } else { "--kill-switch off" }),
            // Only ever a word from our own list, so nothing in it
            // needs quoting for the command line.
            Ok(Command::Dns(word)) if proto::DNS_CHOICES.iter().any(|(known, _)| *known == word) => ask_elevated(&format!("--dns {word}")),
            Ok(Command::Dns(_)) => {}
            // Not logged: once a second while the menu is open.
            Ok(Command::Probe) => {
                let _ = link::request(&Request::Probe);
            }
            Ok(Command::Locate(how)) => ask(Request::Locate { how, list: false }),
            Ok(Command::Quit) | Err(_) => {
                update(&|s| s.quit = true);
                return;
            }
        }
    }
}

/// Keeps `shared` in step with the service. The service sends the status
/// when it changes (`link::watch`), so there is no asking by timer: with
/// nothing changing, this thread sleeps. Only while the service cannot
/// be reached does it wake, every five seconds, to try again.
fn follow(shared: Arc<Mutex<Shared>>) {
    // The number of the last message shown; None until the first status,
    // so a message from before the tray started is not shown again.
    let mut seen: Option<u64> = None;
    let mut take = |status: proto::Status| {
        let number = status.notice.as_ref().map(|(n, _)| *n).unwrap_or(0);
        let fresh = seen.is_some_and(|s| number > s);
        let first = seen.is_none();
        seen = Some(number);
        if let Ok(mut s) = shared.lock() {
            s.phase = status.phase;
            s.session = status.session;
            s.at = status.at;
            s.current = status.current;
            s.kill_switch = status.kill_switch;
            s.kill_switch_engaged = status.kill_switch_engaged;
            s.recover = status.recover;
            s.step = status.step;
            s.stats = status.stats;
            s.located = status.located.and_then(proto::Located::checked);
            s.dns = status.dns;
            s.has_key = status.has_key;
            if fresh {
                s.notice = status.notice.map(|(_, text)| text);
            } else if first && !status.has_key {
                // Once for each start of the tray: someone who has just
                // installed smuga is told what it waits for, and where.
                s.notice = Some(NO_KEY_YET.to_owned());
            }
        }
        tray::state_changed();
    };
    let mut said = String::new();
    let mut misses = 0u32;
    loop {
        let ended = link::watch(&mut take);
        if shared.lock().is_ok_and(|s| s.quit) {
            return;
        }
        let why = proto::tidy(&format!("{:#}", ended.err().unwrap_or_else(|| anyhow::anyhow!("the connection ended"))), 120);
        if why != said {
            log::event("service", &format!("not following: {why}"));
            said = why.clone();
        }
        // Refused a place among the watchers (two sign-in sessions have
        // them already), or between two services: ask the old way, once,
        // so the menu is right; and say "no service" only if that fails.
        match link::request(&Request::Status) {
            Ok(Response::Status(status)) => {
                misses = 0;
                take(status)
            }
            _ => {
                misses += 1;
                if let Ok(mut s) = shared.lock() {
                    s.phase = Phase::NoService(why);
                    s.session = false;
                    s.at = None;
                    s.current = None;
                    // `kill_switch_engaged` keeps its last value: the
                    // rules outlive the service, so what was blocked
                    // when it went is still blocked.
                }
                tray::state_changed();
            }
        }
        // A service that died is back within seconds: look every second
        // for the first half minute, then every five.
        std::thread::sleep(Duration::from_secs(if (1..=30).contains(&misses) { 1 } else { 5 }));
    }
}

// The "Run" key of the signed-in user: Windows starts what it lists at
// sign-in. It is the user's own, so no elevation.
use windows_sys::Win32::System::Registry::{RegDeleteKeyValueW, RegGetValueW, RegSetKeyValueW, HKEY_CURRENT_USER, REG_SZ, RRF_RT_REG_DWORD, RRF_RT_REG_SZ};
const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const RUN_VALUE: &str = "smuga-tray";

/// Whether the user's "app mode" in Windows is dark.
pub(crate) fn apps_are_dark() -> bool {
    let (mut value, mut bytes) = (1u32, 4u32);
    let key = tray::wide(r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize");
    // SAFETY: NUL-terminated names; a four-byte buffer and its size.
    // Accepts only a 32-bit number.
    let found = unsafe {
        RegGetValueW(HKEY_CURRENT_USER, key.as_ptr(), tray::wide("AppsUseLightTheme").as_ptr(), RRF_RT_REG_DWORD, std::ptr::null_mut(), (&mut value as *mut u32).cast(), &mut bytes)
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
    // passed together. Accepts only a string value.
    let found = unsafe {
        RegGetValueW(HKEY_CURRENT_USER, tray::wide(RUN_KEY).as_ptr(), tray::wide(RUN_VALUE).as_ptr(), RRF_RT_REG_SZ, std::ptr::null_mut(), text.as_mut_ptr().cast(), &mut bytes)
    } == 0;
    let length = text.iter().position(|c| *c == 0).unwrap_or(0);
    found && String::from_utf16_lossy(&text[..length]).eq_ignore_ascii_case(&wanted)
}

pub(crate) fn set_start_at_sign_in(on: bool) {
    let (key, value) = (tray::wide(RUN_KEY), tray::wide(RUN_VALUE));
    // SAFETY: NUL-terminated strings; the data length is in bytes and
    // includes the terminator.
    let status = unsafe {
        match (on, run_command()) {
            (true, Some(command)) => {
                let data = tray::wide(&command);
                RegSetKeyValueW(HKEY_CURRENT_USER, key.as_ptr(), value.as_ptr(), REG_SZ, data.as_ptr().cast(), (data.len() * 2) as u32)
            }
            _ => RegDeleteKeyValueW(HKEY_CURRENT_USER, key.as_ptr(), value.as_ptr()),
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

fn main() {
    // Tell Windows we draw at the screen's real resolution, so the map is
    // sharp instead of stretched.
    // SAFETY: a documented constant; failure leaves the default.
    unsafe { windows_sys::Win32::UI::HiDpi::SetProcessDpiAwarenessContext(windows_sys::Win32::UI::HiDpi::DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2) };
    // Libraries asked for by name while running come from System32 only.
    // SAFETY: a documented flag; failure leaves the default.
    unsafe {
        windows_sys::Win32::System::LibraryLoader::SetDefaultDllDirectories(windows_sys::Win32::System::LibraryLoader::LOAD_LIBRARY_SEARCH_SYSTEM32)
    };
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    if let [flag, value] = arguments.as_slice() {
        if flag == "--kill-switch" && (value == "on" || value == "off") {
            let ok = matches!(link::request(&Request::KillSwitch { on: value == "on" }), Ok(Response::Accepted));
            std::process::exit(if ok { 0 } else { 1 });
        }
        if flag == "--dns" && proto::DNS_CHOICES.iter().any(|(word, _)| word == value) {
            let ok = matches!(link::request(&Request::Dns { choice: value.clone() }), Ok(Response::Accepted));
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
    // For uninstall: take away what this program has left in the user's
    // own account, which the set-up program (an administrator, perhaps
    // another person) cannot reach: the start-at-sign-in entry, and the
    // folder with the tray's log, the places connected to, the country
    // list and, if it is still there from setting up, the user's copy of
    // the Nord key. Exit code 0 if nothing of it is left.
    if arguments.first().is_some_and(|a| a == "--forget") {
        set_start_at_sign_in(false);
        let folder = PathBuf::from(std::env::var_os("LOCALAPPDATA").unwrap_or_default()).join("smuga");
        let gone = folder.as_os_str().len() > "smuga".len() && (std::fs::remove_dir_all(&folder).is_ok() || !folder.exists());
        std::process::exit(if gone && !starts_at_sign_in() { 0 } else { 1 });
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
        kill_switch: false,
        kill_switch_engaged: false,
        recover: true,
        step: None,
        stats: None,
        located: None,
        dns: None,
        countries: stored_list,
        recent: load_recent(),
        notice: None,
        has_key: true,
        quit: false,
    }));
    // The country list: public, fetched and parsed here. Tried again
    // until it arrives; with the kill switch holding and no tunnel, it
    // cannot.
    let for_list = shared.clone();
    if source == "cache" && net::cache_is_fresh() {
        log::event("list", "the saved list is recent: Nord not asked");
    } else {
        std::thread::spawn(move || loop {
            if let Ok(list) = net::fetch_countries() {
                net::save_cache(&list);
                log::event("list", &format!("{} countries from Nord; cache updated", list.len()));
                if let Ok(mut s) = for_list.lock() {
                    s.countries = list;
                }
                tray::state_changed();
                tray::trim_soon();
                return;
            }
            std::thread::sleep(Duration::from_secs(30));
        });
    }
    let (tx, rx) = mpsc::channel();
    let for_link = shared.clone();
    let worker = std::thread::spawn(move || link(rx, for_link));
    let for_follow = shared.clone();
    std::thread::spawn(move || follow(for_follow));
    let _ = tray::run(tx, shared);
    let _ = worker.join();
}
