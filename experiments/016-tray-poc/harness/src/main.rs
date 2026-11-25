//! Experiment 016: a tray proof of concept. One elevated program, no
//! service: a notification-area icon whose menu connects to the server
//! Nord recommends (anywhere, or in a chosen country), disconnects, and
//! holds a kill switch while connected.
//!
//! Assembled from experiments 007 (tunnel), 008 and 011 (kill switch,
//! all traffic, DNS) and 009 (DLL loading). The NordLynx key is the one
//! experiment 007 cached; this program has no sign-in.
//!
//! Not the product's architecture: the product splits this into a service
//! and an unelevated tray. See the README.
#![windows_subsystem = "windows"]

#[allow(dead_code)]
mod helpers;
mod log;
mod net;
mod tray;
#[allow(dead_code)]
mod wfp;

use std::{
    net::{Ipv4Addr, SocketAddrV4},
    path::PathBuf,
    sync::{mpsc, Arc, Mutex},
    time::Duration,
};

use anyhow::{bail, Context, Result};

const TAILSCALE_ALIAS: &str = "Tailscale";
const TAILSCALE_DAEMON: &str = r"C:\Program Files\Tailscale\tailscaled.exe";
const TAILSCALE_RESOLVER: Ipv4Addr = Ipv4Addr::new(100, 100, 100, 100);

pub(crate) enum Command {
    /// Connect to the recommended server, in this country if given.
    Connect(Option<u64>),
    Disconnect,
    KillSwitch(bool),
    Quit,
}

#[derive(Clone)]
pub(crate) enum Phase {
    Disconnected,
    Connecting(String),
    Connected(String),
    /// The tunnel stopped answering; libtelio keeps trying.
    Reconnecting(String),
    Failed(String),
}

impl Phase {
    pub(crate) fn text(&self) -> String {
        match self {
            Phase::Disconnected => "Not connected".into(),
            Phase::Connecting(what) => format!("Connecting: {what}"),
            Phase::Connected(place) => format!("Connected: {place}"),
            Phase::Reconnecting(place) => format!("Reconnecting: {place}"),
            Phase::Failed(why) => format!("Failed: {why}"),
        }
    }
}

/// What the tray shows; written by the worker thread.
pub(crate) struct Shared {
    pub(crate) phase: Phase,
    /// The user's setting.
    pub(crate) kill_switch: bool,
    /// Whether filters are installed right now.
    pub(crate) kill_switch_engaged: bool,
    pub(crate) countries: Vec<net::Country>,
    /// A message to show once as a notification.
    pub(crate) notice: Option<String>,
    pub(crate) quit: bool,
}

/// A live connection. Field order is drop order: the tunnel goes first,
/// then the kill switch, as in experiment 011.
struct Session {
    tunnel: net::Tunnel,
    kill_switch: Option<wfp::KillSwitch>,
    station: Ipv4Addr,
    place: String,
}

fn engage(tunnel: &net::Tunnel, station: Ipv4Addr) -> Result<wfp::KillSwitch> {
    let mut policy = wfp::Policy { dhcp: true, ..Default::default() };
    policy.interfaces.push((net::ADAPTER_NAME.to_owned(), tunnel.luid));
    policy.udp_endpoints.push(SocketAddrV4::new(station, helpers::WIREGUARD_PORT));
    policy.dns_servers.extend(net::NORD_DNS.map(|s| (s, tunnel.luid)));
    if let Some(luid) = wfp::luid_by_alias(TAILSCALE_ALIAS) {
        policy.interfaces.push((TAILSCALE_ALIAS.to_owned(), luid));
        policy.dns_servers.push((TAILSCALE_RESOLVER, luid));
    }
    let daemon = PathBuf::from(TAILSCALE_DAEMON);
    if daemon.exists() {
        policy.apps.push(daemon);
    }
    let ks = wfp::KillSwitch::engage(&policy)?;
    log::event("kill-switch", &format!("engaged, {} filters", ks.filters));
    Ok(ks)
}

fn connect(pick: net::Pick, kill_switch: bool) -> Result<Session> {
    let key = helpers::load_cached_key()?.context("no cached NordLynx key; run experiment 007 once to create it")?;
    let mut tunnel = net::Tunnel::create(key)?;
    log::event("adapter", &format!("created '{}'", net::ADAPTER_NAME));
    tunnel.connect(pick.station, pick.key)?;
    log::event("tunnel", &format!("handshake with {}", pick.hostname));
    tunnel.take_all_traffic()?;
    log::event("route", "0.0.0.0/1 and 128.0.0.0/1 through the tunnel; Nord's resolvers set on it");
    let kill_switch = if kill_switch { Some(engage(&tunnel, pick.station)?) } else { None };
    Ok(Session { tunnel, kill_switch, station: pick.station, place: pick.place })
}

fn disconnect(session: Option<Session>) {
    if let Some(s) = session {
        let had = s.kill_switch.is_some();
        drop(s);
        log::event("tunnel", "down; adapter and routes removed");
        if had {
            log::event("kill-switch", "released");
        }
    }
}

/// Read an outside clock if the last reading is stale or from another boot.
fn refresh_time_reference() {
    let Some(why) = log::reference_due() else { return };
    match net::fetch_server(None) {
        Ok(pick) => match pick.clock_offset {
            Some(offset) => {
                log::event("time-ref", &format!("refreshing: {why}"));
                log::reference_taken("Nord API", offset);
            }
            None => log::event("time-ref", "the API sent no usable Date header"),
        },
        Err(e) => log::event("time-ref", &format!("refresh failed ({why}): {e:#}")),
    }
}

fn worker(commands: mpsc::Receiver<Command>, shared: Arc<Mutex<Shared>>) {
    let update = |f: &dyn Fn(&mut Shared)| {
        if let Ok(mut s) = shared.lock() {
            f(&mut s);
        }
        tray::state_changed();
    };
    match net::fetch_countries() {
        Ok(list) => {
            log::event("api", &format!("{} countries listed", list.len()));
            update(&|s| s.countries = list.clone());
        }
        Err(e) => log::event("api", &format!("country list failed: {e:#}")),
    }
    let mut session: Option<Session> = None;
    let mut last_reference_check = std::time::Instant::now() - Duration::from_secs(3600);
    loop {
        let command = match commands.recv_timeout(Duration::from_millis(500)) {
            Ok(c) => Some(c),
            Err(mpsc::RecvTimeoutError::Timeout) => None,
            Err(mpsc::RecvTimeoutError::Disconnected) => Some(Command::Quit),
        };
        match command {
            Some(Command::Connect(country)) => {
                let what = match country {
                    Some(id) => shared
                        .lock()
                        .ok()
                        .and_then(|s| s.countries.iter().find(|c| c.id == id).map(|c| c.name.clone()))
                        .unwrap_or_else(|| format!("country {id}")),
                    None => "fastest server".to_owned(),
                };
                log::event("user", &format!("connect: {what}"));
                update(&|s| s.phase = Phase::Connecting(what.clone()));
                // Choose the server first, through the old tunnel if there
                // is one, so the gap between tunnels is as short as we can make it.
                let wanted = shared.lock().map(|s| s.kill_switch).unwrap_or(true);
                let result = net::fetch_server(country).and_then(|pick| {
                    log::event("api", &format!("recommended {} ({}), load {}%", pick.hostname, pick.place, pick.load));
                    if let Some(offset) = pick.clock_offset {
                        log::reference_taken("Nord API", offset);
                    }
                    disconnect(session.take());
                    connect(pick, wanted)
                });
                match result {
                    Ok(s) => {
                        let (place, engaged) = (s.place.clone(), s.kill_switch.is_some());
                        session = Some(s);
                        update(&|s| {
                            s.phase = Phase::Connected(place.clone());
                            s.kill_switch_engaged = engaged;
                        });
                    }
                    Err(e) => {
                        // A failed attempt leaves nothing behind: no tunnel, no filters.
                        disconnect(session.take());
                        let why = format!("{e:#}");
                        log::event("error", &format!("connect failed: {why}"));
                        update(&|s| {
                            s.phase = Phase::Failed(why.clone());
                            s.kill_switch_engaged = false;
                            s.notice = Some(format!("Could not connect: {why}"));
                        });
                    }
                }
            }
            Some(Command::Disconnect) => {
                log::event("user", "disconnect");
                disconnect(session.take());
                update(&|s| {
                    s.phase = Phase::Disconnected;
                    s.kill_switch_engaged = false;
                });
            }
            Some(Command::KillSwitch(on)) => {
                log::event("user", &format!("kill switch {}", if on { "on" } else { "off" }));
                let mut problem = None;
                if let Some(s) = session.as_mut() {
                    if on && s.kill_switch.is_none() {
                        match engage(&s.tunnel, s.station) {
                            Ok(ks) => s.kill_switch = Some(ks),
                            Err(e) => problem = Some(format!("{e:#}")),
                        }
                    } else if !on && s.kill_switch.take().is_some() {
                        log::event("kill-switch", "released");
                    }
                }
                let engaged = session.as_ref().is_some_and(|s| s.kill_switch.is_some());
                if let Some(why) = &problem {
                    log::event("error", &format!("kill switch failed: {why}"));
                }
                update(&|s| {
                    s.kill_switch = on && problem.is_none();
                    s.kill_switch_engaged = engaged;
                    if let Some(why) = &problem {
                        s.notice = Some(format!("Kill switch could not be turned on: {why}"));
                    }
                });
            }
            Some(Command::Quit) => {
                log::event("user", "quit");
                disconnect(session.take());
                update(&|s| s.quit = true);
                return;
            }
            None => {}
        }
        // News from the tunnel since the last pass.
        if let Some(s) = &session {
            if let Some(up) = s.tunnel.poll() {
                let place = s.place.clone();
                let holding = s.kill_switch.is_some();
                log::event("tunnel", if up { "exit node connected" } else { "exit node not answering" });
                update(&|sh| {
                    sh.phase = if up { Phase::Connected(place.clone()) } else { Phase::Reconnecting(place.clone()) };
                    if !up {
                        sh.notice = Some(if holding {
                            "VPN connection lost. Internet is paused until it is back.".to_owned()
                        } else {
                            "VPN connection lost. Traffic is NOT protected: the kill switch is off.".to_owned()
                        });
                    }
                });
            }
        }
        if last_reference_check.elapsed() > Duration::from_secs(600) {
            last_reference_check = std::time::Instant::now();
            refresh_time_reference();
        }
    }
}

/// The two DLL defences from experiment 009: restrict the search path and
/// preload wireguard.dll from beside the exe by its full path.
fn dll_defences() -> Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::System::LibraryLoader::{
        LoadLibraryExW, SetDefaultDllDirectories, LOAD_LIBRARY_SEARCH_APPLICATION_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32,
    };
    let dll = std::env::current_exe()?.parent().context("exe has no folder")?.join("wireguard.dll");
    if !dll.exists() {
        bail!("wireguard.dll is not beside the program");
    }
    let wide: Vec<u16> = dll.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    // SAFETY: plain flags; NUL-terminated absolute path. The module handle
    // is kept for the life of the process on purpose.
    unsafe {
        if SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_APPLICATION_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32) == 0 {
            bail!("SetDefaultDllDirectories failed");
        }
        if LoadLibraryExW(wide.as_ptr(), std::ptr::null_mut(), 0).is_null() {
            bail!("preloading wireguard.dll by full path failed");
        }
    }
    Ok(())
}

/// Start this program again, asking Windows for administrator rights.
fn relaunch_elevated() -> Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    let exe: Vec<u16> = std::env::current_exe()?.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    let verb: Vec<u16> = "runas\0".encode_utf16().collect();
    // SAFETY: NUL-terminated strings; SW_SHOWNORMAL is 1.
    let r = unsafe { ShellExecuteW(std::ptr::null_mut(), verb.as_ptr(), exe.as_ptr(), std::ptr::null(), std::ptr::null(), 1) };
    if (r as usize) <= 32 {
        bail!("elevation was refused or failed");
    }
    Ok(())
}

/// True if another copy already holds our named mutex.
fn already_running() -> bool {
    use windows_sys::Win32::{
        Foundation::{GetLastError, ERROR_ALREADY_EXISTS},
        System::Threading::CreateMutexW,
    };
    let name: Vec<u16> = "Global\\smuga-tray-poc\0".encode_utf16().collect();
    // SAFETY: NUL-terminated name; the handle is kept until the process ends.
    unsafe {
        let handle = CreateMutexW(std::ptr::null(), 0, name.as_ptr());
        handle.is_null() || GetLastError() == ERROR_ALREADY_EXISTS
    }
}

fn run() -> Result<()> {
    if !helpers::is_elevated() {
        return relaunch_elevated();
    }
    if already_running() {
        bail!("another copy is already running");
    }
    log::event(
        "start",
        &format!("version {} pid {} boot {}", env!("CARGO_PKG_VERSION"), std::process::id(), log::boot_id()),
    );
    dll_defences()?;
    let shared = Arc::new(Mutex::new(Shared {
        phase: Phase::Disconnected,
        kill_switch: true,
        kill_switch_engaged: false,
        countries: Vec::new(),
        notice: None,
        quit: false,
    }));
    let (tx, rx) = mpsc::channel();
    let for_worker = shared.clone();
    let worker = std::thread::spawn(move || worker(rx, for_worker));
    tray::run(tx, shared)?;
    let _ = worker.join();
    log::event("stop", "clean exit");
    Ok(())
}

fn main() {
    let _ = log::init();
    std::panic::set_hook(Box::new(|info| log::event("panic", &info.to_string())));
    if let Err(e) = run() {
        log::event("error", &format!("{e:#}"));
        std::process::exit(1);
    }
}
