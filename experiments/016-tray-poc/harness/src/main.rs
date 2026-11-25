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
mod map;
mod net;
mod tray;
#[allow(dead_code)]
mod wfp;

use std::{
    net::{Ipv4Addr, SocketAddrV4},
    path::PathBuf,
    sync::{mpsc, Arc, Mutex},
    time::{Duration, Instant},
};

use anyhow::{bail, Context, Result};

const TAILSCALE_ALIAS: &str = "Tailscale";
const TAILSCALE_DAEMON: &str = r"C:\Program Files\Tailscale\tailscaled.exe";
const TAILSCALE_RESOLVER: Ipv4Addr = Ipv4Addr::new(100, 100, 100, 100);

pub(crate) enum Command {
    /// Connect to Nord's recommendation for the target; the label is for display.
    Connect(net::Target, String),
    Disconnect,
    KillSwitch(bool),
    /// Whether to move to a similar server when this one stops answering.
    Recover(bool),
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

#[derive(Clone, PartialEq)]
pub(crate) struct Current {
    pub(crate) country: u64,
    pub(crate) city: u64,
    pub(crate) group: Option<String>,
}

/// What the tray shows; written by the worker thread.
pub(crate) struct Shared {
    pub(crate) phase: Phase,
    /// A tunnel adapter exists (connected, reconnecting, or a failed switch).
    pub(crate) session: bool,
    /// Where the current server is: latitude, longitude.
    pub(crate) at: Option<(f64, f64)>,
    /// What the menu ticks: the server's country and city ids, and the
    /// specialty group when that is how it was chosen.
    pub(crate) current: Option<Current>,
    /// The user's setting.
    pub(crate) kill_switch: bool,
    /// The user's setting: move to a similar server when this one stops
    /// answering, instead of only retrying it.
    pub(crate) recover: bool,
    /// Whether filters are installed right now.
    pub(crate) kill_switch_engaged: bool,
    pub(crate) countries: Vec<net::Country>,
    /// Most recent first, at most five.
    pub(crate) recent: Vec<(net::Target, String)>,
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
    host: String,
    country_id: u64,
    city_id: u64,
    /// The specialty group, when that is how the server was chosen.
    group: Option<String>,
    since: Instant,
    /// When the server stopped answering, if it has.
    down_since: Option<Instant>,
    /// Similar servers from the last sample, best first; never this one.
    alternatives: Vec<net::Pick>,
    /// Servers recovery has already tried since the last good connection.
    tried: Vec<String>,
    gave_up: bool,
    sampled: Option<Instant>,
}

/// How long a server may stay silent before recovery moves on.
const RECOVER_AFTER: Duration = Duration::from_secs(30);
/// How long recovery waits for each candidate's handshake.
const RECOVER_HANDSHAKE: Duration = Duration::from_secs(10);
const SAMPLE_EVERY: Duration = Duration::from_secs(300);
const FIRST_SAMPLE_AFTER: Duration = Duration::from_secs(5);

impl Session {
    /// Record which server the tunnel is pointed at.
    fn adopt(&mut self, pick: &net::Pick) {
        self.station = pick.station;
        self.place = pick.place.clone();
        self.host = pick.hostname.clone();
        self.country_id = pick.country_id;
        self.city_id = pick.city_id;
        self.since = Instant::now();
        self.sampled = None;
    }

    /// Start afresh after a good connection.
    fn settled(&mut self) {
        self.down_since = None;
        self.tried.clear();
        self.gave_up = false;
    }
}

/// Servers like the current one, best first, the current one included
/// when Nord lists it: the same city, topped up from the same country,
/// and never another country. Asked through the tunnel.
fn similar(s: &Session) -> Result<Vec<net::Pick>> {
    let mut list = match (&s.group, s.city_id) {
        (Some(group), _) => net::fetch_servers(&net::Target::Group(group.clone()), 20)?,
        (None, 0) => net::fetch_servers(&net::Target::Country(s.country_id), 10)?,
        (None, city) => {
            let mut list = net::fetch_servers(&net::Target::City(city), 10)?;
            if list.len() < 4 {
                list.extend(net::fetch_servers(&net::Target::Country(s.country_id), 10)?);
            }
            list
        }
    };
    list.retain(|p| p.country_id == s.country_id);
    let mut seen = Vec::new();
    list.retain(|p| {
        let new = !seen.contains(&p.hostname);
        seen.push(p.hostname.clone());
        new
    });
    Ok(list)
}

/// Every few minutes while the server answers: its load as Nord reports
/// it, a round trip through the tunnel, and the similar servers recovery
/// would use. Logged only; nothing acts on the numbers yet.
fn sample(conn: u32, s: &mut Session) {
    s.sampled = Some(Instant::now());
    let round_trip = match net::tunnel_round_trip() {
        Some(d) => format!("{}", d.as_millis()),
        None => "none".to_owned(),
    };
    match similar(s) {
        Ok(mut list) => {
            let load = match list.iter().find(|p| p.hostname == s.host) {
                Some(p) => format!("{}%", p.load),
                None => "unlisted".to_owned(),
            };
            list.retain(|p| p.hostname != s.host);
            let lowest = match list.iter().min_by_key(|p| p.load) {
                Some(p) => format!("{} {}%", p.hostname, p.load),
                None => "none".to_owned(),
            };
            log::event(
                "sample",
                &format!(
                    "conn={conn} host={} up_s={} load={load} round_trip_ms={round_trip} similar={} lowest_load={lowest}",
                    s.host,
                    s.since.elapsed().as_secs(),
                    list.len()
                ),
            );
            s.alternatives = list;
        }
        Err(e) => log::event(
            "sample",
            &format!("conn={conn} host={} round_trip_ms={round_trip} server list failed: {e:#}", s.host),
        ),
    }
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

/// A first connection: new adapter, routes, then the kill switch.
fn connect(conn: u32, pick: &net::Pick, kill_switch: bool) -> Result<Session> {
    let key = helpers::load_cached_key()?.context("no cached NordLynx key; run experiment 007 once to create it")?;
    let mut tunnel = net::Tunnel::create(key)?;
    log::event("adapter", &format!("conn={conn} created '{}'", net::ADAPTER_NAME));
    tunnel.connect(pick.station, pick.key, net::HANDSHAKE_TIMEOUT)?;
    tunnel.take_all_traffic()?;
    log::event("route", &format!("conn={conn} 0.0.0.0/1 and 128.0.0.0/1 through the tunnel; Nord's resolvers set on it"));
    let kill_switch = if kill_switch { Some(engage(&tunnel, pick.station)?) } else { None };
    Ok(Session {
        tunnel,
        kill_switch,
        station: pick.station,
        place: pick.place.clone(),
        host: pick.hostname.clone(),
        country_id: pick.country_id,
        city_id: pick.city_id,
        group: None,
        since: Instant::now(),
        down_since: None,
        alternatives: Vec::new(),
        tried: Vec::new(),
        gave_up: false,
        sampled: None,
    })
}

/// Move a live session to another server. The adapter, its routes and the
/// kill switch stay in place, so nothing leaves outside the tunnel.
fn switch(session: &mut Session, pick: &net::Pick, limit: Duration) -> Result<()> {
    if let Some(ks) = session.kill_switch.as_mut() {
        ks.permit_endpoint(SocketAddrV4::new(pick.station, helpers::WIREGUARD_PORT))?;
    }
    // From here libtelio is pointed at the new server, whether or not it
    // answers, so the session says so.
    session.adopt(pick);
    session.tunnel.switch(pick.station, pick.key, limit)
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

/// Log an outside clock reading only when it tells us something: the last
/// one is stale or from another boot, or the clocks disagree.
fn note_clock(offset: Option<i64>) {
    let Some(offset) = offset else { return };
    if let Some(why) = log::reference_due() {
        log::event("time-ref", &format!("refreshing: {why}"));
        log::reference_taken("Nord API", offset);
    } else if offset.abs() > 2 {
        log::reference_taken("Nord API", offset);
    }
}

fn recent_path() -> PathBuf {
    log::path().with_extension("recent")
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
                "group" if value.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') => net::Target::Group(value.to_owned()),
                _ => return None,
            };
            Some((target, label.chars().take(80).collect()))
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
    let _ = std::fs::write(recent_path(), text);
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
            let cities: usize = list.iter().map(|c| c.cities.len()).sum();
            log::event("api", &format!("{} countries and {cities} cities listed", list.len()));
            update(&|s| s.countries = list.clone());
        }
        Err(e) => log::event("api", &format!("country list failed: {e:#}")),
    }
    let mut session: Option<Session> = None;
    let mut conn = 0u32;
    let mut last_reference_check = Instant::now() - Duration::from_secs(3600);
    loop {
        let command = match commands.recv_timeout(Duration::from_millis(500)) {
            Ok(c) => Some(c),
            Err(mpsc::RecvTimeoutError::Timeout) => None,
            Err(mpsc::RecvTimeoutError::Disconnected) => Some(Command::Quit),
        };
        match command {
            Some(Command::Connect(target, label)) => {
                conn += 1;
                let started = Instant::now();
                let switching = session.is_some();
                log::event("user", &format!("conn={conn} connect: {label}"));
                update(&|s| s.phase = Phase::Connecting(label.clone()));
                let wanted = shared.lock().map(|s| s.kill_switch).unwrap_or(true);
                // With a tunnel up, this request goes through it.
                let result = net::fetch_server(&target).and_then(|pick| {
                    note_clock(pick.clock_offset);
                    match session.as_mut() {
                        Some(s) => switch(s, &pick, net::HANDSHAKE_TIMEOUT)?,
                        None => session = Some(connect(conn, &pick, wanted)?),
                    }
                    Ok(pick)
                });
                match result {
                    Ok(pick) => {
                        if let Some(s) = session.as_mut() {
                            s.settled();
                            s.alternatives.clear();
                            s.group = match &target {
                                net::Target::Group(g) => Some(g.clone()),
                                _ => None,
                            };
                        }
                        let engaged = session.as_ref().is_some_and(|s| s.kill_switch.is_some());
                        log::event(
                            "connected",
                            &format!(
                                "conn={conn} host={} ip={} key={} place=\"{}\" load={}% took_ms={} {}",
                                pick.hostname,
                                pick.station,
                                pick.key,
                                pick.place,
                                pick.load,
                                started.elapsed().as_millis(),
                                match (switching, engaged) {
                                    (true, true) => "switched on the same adapter; kill switch held throughout",
                                    (true, false) => "switched on the same adapter; kill switch off",
                                    (false, true) => "kill switch engaged after the tunnel came up",
                                    (false, false) => "kill switch off",
                                }
                            ),
                        );
                        update(&|s| {
                            s.phase = Phase::Connected(pick.place.clone());
                            s.session = true;
                            s.at = pick.at;
                            s.current = Some(Current {
                                country: pick.country_id,
                                city: pick.city_id,
                                group: match &target {
                                    net::Target::Group(g) => Some(g.clone()),
                                    _ => None,
                                },
                            });
                            s.kill_switch_engaged = engaged;
                            if target != net::Target::Fastest {
                                s.recent.retain(|(t, _)| *t != target);
                                s.recent.insert(0, (target.clone(), label.clone()));
                                s.recent.truncate(5);
                                save_recent(&s.recent);
                            }
                        });
                    }
                    Err(e) => {
                        let why = format!("{e:#}");
                        // A failed switch keeps the adapter and the rules: with
                        // the kill switch on, the internet stays paused.
                        let holding = session.as_ref().is_some_and(|s| s.kill_switch.is_some());
                        let kept = session.is_some();
                        log::event("error", &format!("conn={conn} connect failed after {} ms: {why}", started.elapsed().as_millis()));
                        update(&|s| {
                            s.phase = Phase::Failed(why.clone());
                            s.session = kept;
                            s.at = None;
                            s.current = None;
                            s.kill_switch_engaged = holding;
                            s.notice = Some(if holding {
                                format!("Could not connect: {why}. Internet is paused; choose a server or Disconnect.")
                            } else {
                                format!("Could not connect: {why}")
                            });
                        });
                    }
                }
            }
            Some(Command::Disconnect) => {
                log::event("user", "disconnect");
                disconnect(session.take());
                update(&|s| {
                    s.phase = Phase::Disconnected;
                    s.session = false;
                    s.at = None;
                    s.current = None;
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
            Some(Command::Recover(on)) => {
                log::event("user", if on { "if the server stops: move to a similar one" } else { "if the server stops: keep trying it" });
                if let Some(s) = session.as_mut() {
                    s.gave_up = false;
                }
                update(&|s| s.recover = on);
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
        if let Some(s) = session.as_mut() {
            if let Some(up) = s.tunnel.poll() {
                if up {
                    s.settled();
                } else if s.down_since.is_none() {
                    s.down_since = Some(Instant::now());
                }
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
        // Recover: the server has been silent long enough, so try the next
        // similar one. One candidate per pass, so the menu stays usable.
        let recover = shared.lock().map(|s| s.recover).unwrap_or(false);
        if let Some(s) = session.as_mut() {
            let silent = s.down_since.map(|t| t.elapsed()).unwrap_or_default();
            if recover && !s.gave_up && silent >= RECOVER_AFTER {
                let next = s.alternatives.iter().find(|p| !s.tried.contains(&p.hostname)).cloned();
                match next {
                    None => {
                        s.gave_up = true;
                        log::event("recover", &format!("no similar server left to try; still retrying {}", s.host));
                        update(&|sh| {
                            sh.notice = Some("No similar server to move to. Still retrying; choose another server or Disconnect.".to_owned());
                        });
                    }
                    Some(pick) => {
                        conn += 1;
                        let started = Instant::now();
                        s.tried.push(pick.hostname.clone());
                        log::event(
                            "recover",
                            &format!("conn={conn} {} silent for {} s; trying {} ({})", s.host, silent.as_secs(), pick.hostname, pick.place),
                        );
                        update(&|sh| sh.phase = Phase::Connecting(format!("{} (similar server)", pick.place)));
                        let result = switch(s, &pick, RECOVER_HANDSHAKE);
                        let engaged = s.kill_switch.is_some();
                        match result {
                            Ok(()) => {
                                s.settled();
                                log::event(
                                    "connected",
                                    &format!(
                                        "conn={conn} host={} ip={} key={} place=\"{}\" load={}% took_ms={} moved by recovery on the same adapter; {}",
                                        pick.hostname,
                                        pick.station,
                                        pick.key,
                                        pick.place,
                                        pick.load,
                                        started.elapsed().as_millis(),
                                        if engaged { "kill switch held throughout" } else { "kill switch off" }
                                    ),
                                );
                                let group = s.group.clone();
                                update(&|sh| {
                                    sh.phase = Phase::Connected(pick.place.clone());
                                    sh.at = pick.at;
                                    sh.current = Some(Current { country: pick.country_id, city: pick.city_id, group: group.clone() });
                                    sh.notice = Some(format!("The server stopped answering. Moved to {} ({}).", pick.place, pick.hostname));
                                });
                            }
                            Err(e) => {
                                log::event("recover", &format!("conn={conn} {} did not answer: {e:#}", pick.hostname));
                                update(&|sh| sh.phase = Phase::Reconnecting(pick.place.clone()));
                            }
                        }
                    }
                }
            }
            // Sample only while the server answers: the request goes
            // through the tunnel.
            let due = match s.sampled {
                None => s.since.elapsed() >= FIRST_SAMPLE_AFTER,
                Some(t) => t.elapsed() >= SAMPLE_EVERY,
            };
            if due && s.down_since.is_none() {
                sample(conn, s);
            }
        }
        if last_reference_check.elapsed() > Duration::from_secs(600) {
            last_reference_check = Instant::now();
            if log::reference_due().is_some() {
                match net::fetch_server(&net::Target::Fastest) {
                    Ok(pick) => note_clock(pick.clock_offset),
                    Err(e) => log::event("time-ref", &format!("refresh failed: {e:#}")),
                }
            }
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

/// libtelio runs netsh.exe when it sets or clears the adapter's resolvers.
/// We have no console, so Windows would open a console window for each
/// run. Give this process a console with no window for them to inherit.
/// The call exists from Windows 11 24H2; older systems keep the flash.
fn hidden_console() -> bool {
    use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
    #[repr(C)]
    struct Options {
        mode: i32,
        use_show_window: i32,
        show_window: u16,
    }
    const NO_WINDOW: i32 = 2;
    type AllocConsoleWithOptions = unsafe extern "system" fn(*const Options, *mut i32) -> i32;
    let kernel32: Vec<u16> = "kernel32.dll\0".encode_utf16().collect();
    // SAFETY: kernel32 is always loaded; the name is NUL-terminated; the
    // signature is the documented one, and both pointers outlive the call.
    unsafe {
        let Some(entry) = GetProcAddress(GetModuleHandleW(kernel32.as_ptr()), c"AllocConsoleWithOptions".as_ptr().cast()) else {
            return false;
        };
        let call: AllocConsoleWithOptions = std::mem::transmute(entry);
        let options = Options { mode: NO_WINDOW, use_show_window: 0, show_window: 0 };
        let mut result = 0i32;
        call(&options, &mut result) >= 0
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
        &format!(
            "version {} commit {} pid {} boot {}",
            env!("CARGO_PKG_VERSION"),
            option_env!("SMUGA_COMMIT").unwrap_or("unknown"),
            std::process::id(),
            log::boot_id()
        ),
    );
    dll_defences()?;
    log::event("start", if hidden_console() { "hidden console for helper programs" } else { "no hidden console; helper programs may flash a window" });
    let shared = Arc::new(Mutex::new(Shared {
        phase: Phase::Disconnected,
        session: false,
        at: None,
        current: None,
        kill_switch: true,
        recover: true,
        kill_switch_engaged: false,
        countries: Vec::new(),
        recent: load_recent(),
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
