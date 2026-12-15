//! The privileged work: the tunnel, its routes, the firewall rules,
//! recovery and sampling. Experiment 016's worker, moved here unchanged
//! in substance. It takes commands from the pipe and publishes a status.

use std::{
    net::{Ipv4Addr, SocketAddrV4},
    sync::{mpsc, Arc, Mutex},
    time::{Duration, Instant},
};

use anyhow::{Context, Result};

use crate::{
    helpers, log, net,
    proto::{Current, Phase},
    wfp,
};

const TAILSCALE_ALIAS: &str = "Tailscale";
const TAILSCALE_DAEMON: &str = r"C:\Program Files\Tailscale\tailscaled.exe";
const TAILSCALE_RESOLVER: Ipv4Addr = Ipv4Addr::new(100, 100, 100, 100);

/// Set by a request that says to ask again: the next choice of server asks
/// Nord's API and passes over what is kept for the place.
pub(crate) static ASK_NORD_NEXT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub(crate) enum Command {
    /// Connect to Nord's recommendation for the target; the label is for display.
    Connect(net::Target, String),
    Disconnect,
    KillSwitch(bool),
    /// Whether to move to a similar server when this one stops answering.
    Recover(bool),
    /// Measure the tunnel's round trip now (someone has the menu open).
    Probe,
    /// Give the tunnel's adapter other DNS servers: a word of
    /// `proto::DNS_CHOICES`, from an administrator.
    Dns(String),
    /// Show, or find by timing, the city nearest this network; and
    /// whether Nord's list may first be fetched from our own address.
    Locate(crate::proto::Seek, bool),
    /// Have WireGuard's library remove its driver, from an
    /// administrator; whether it went is sent back (`shared_driver.rs`).
    /// Here, with the tunnel's owner, so that it cannot fall between a
    /// connection's steps.
    RemoveDriver(mpsc::Sender<Result<(), String>>),
    /// Nothing to do in itself: something happened that the worker
    /// should look at now (news from the tunnel, a change of network).
    Wake,
    /// The service is stopping.
    Quit,
}

impl Command {
    /// Whether this ends, opens or closes what the worker may be waiting
    /// for: a wait for a server's handshake is given up for it (`net.rs`).
    /// Turning the kill switch on is among them since 2026-12-14: asked
    /// for while a connection was being tried, it was not acted on until
    /// that try had run its time, up to 45 s, with the computer open
    /// meanwhile and the reply already saying it was on (experiment 042,
    /// run G).
    /// Whoever passes one on counts it; the worker takes it off the
    /// count when it reads it.
    pub(crate) fn stops_a_wait(&self) -> bool {
        matches!(self, Command::Disconnect | Command::Quit | Command::KillSwitch(_))
    }
}

/// What clients are told; written by the worker thread.
pub(crate) struct Shared {
    pub(crate) phase: Phase,
    pub(crate) session: bool,
    pub(crate) at: Option<(f64, f64)>,
    pub(crate) current: Option<Current>,
    pub(crate) kill_switch: bool,
    pub(crate) recover: bool,
    pub(crate) kill_switch_engaged: bool,
    /// Set by the worker; `update` moves it to `last_notice` with a number.
    pub(crate) notice: Option<String>,
    pub(crate) notices: u64,
    pub(crate) last_notice: Option<(u64, String)>,
    /// The last message about this computer or this program rather than
    /// a connection (the installation needs attention; Nord's API changed
    /// its authority). What is said of a connection ends with it:
    /// Disconnect puts this one back in `last_notice`, or nothing.
    pub(crate) lasting_notice: Option<(u64, String)>,
    pub(crate) step: Option<String>,
    pub(crate) stats: Option<crate::proto::Stats>,
    /// The search for the near city last made or shown.
    pub(crate) located: Option<crate::proto::Located>,
    /// How names are looked up, as clients are told.
    pub(crate) dns: crate::proto::DnsStatus,
    /// The word chosen from the menu, as kept in `data\settings`. Not
    /// always the choice in force: a line in `data\options` overrides.
    pub(crate) dns_saved: String,
    /// How many `Locate` requests have been dealt with.
    pub(crate) locates: u64,
    /// Goes up with every change; watchers wait on `CHANGED` for it.
    pub(crate) version: u64,
}

// ---- Waking the worker ----
//
// The worker sleeps until one of three things: a command, a `Wake` from
// whoever has news for it, or the moment its next timed job is due. It
// used to wake every half second and look. As a guard against a `Wake`
// that is never sent or a timed job left out of the reckoning, it also
// wakes every `BACKSTOP` while there is a tunnel or a request to connect,
// and says so in the log if it then finds something it was not told of.

static WAKER: std::sync::OnceLock<Mutex<mpsc::Sender<Command>>> = std::sync::OnceLock::new();

/// Give the worker's own queue to those who will wake it.
pub(crate) fn set_waker(commands: mpsc::Sender<Command>) {
    let _ = WAKER.set(Mutex::new(commands));
}

/// Have the worker look now. Any thread; never blocks.
pub(crate) fn wake() {
    if let Some(Ok(commands)) = WAKER.get().map(|m| m.lock()) {
        let _ = commands.send(Command::Wake);
    }
}

const BACKSTOP: Duration = Duration::from_secs(30);
/// Never loop faster than this, whatever the reckoning says: a job that
/// stays "due" without being done must not spin the processor.
const SHORTEST_SLEEP: Duration = Duration::from_millis(200);
/// Servers in a row, named by Nord and silent, before saying that the
/// network probably blocks WireGuard.
const BLOCKED_AFTER: usize = 3;
/// How long "connect again to go ahead" stands after the question about
/// another product's WireGuard tunnel (`shared_driver.rs`).
const DRIVER_QUESTION_STANDS: Duration = Duration::from_secs(120);
/// With nothing due, the worker waits for a command or a report from
/// Windows. This is only the longest it waits without either.
const IDLE_WAIT: Duration = Duration::from_secs(24 * 3600);
/// The backstop for the kill switch's rules: Windows reports a removal
/// as it happens, and this recount finds one that was not reported.
const RULES_CHECK_EVERY: Duration = Duration::from_secs(300);
/// How soon to try again after a repair failed.
const REPAIR_RETRY: Duration = Duration::from_secs(10);

/// Signalled, with `Shared` locked, whenever it changes.
pub(crate) static CHANGED: std::sync::Condvar = std::sync::Condvar::new();

/// "pt138.nordvpn.com" as "pt138".
fn short(host: &str) -> String {
    host.split('.').next().unwrap_or(host).to_owned()
}

fn settings_path() -> std::path::PathBuf {
    crate::data_dir().join("settings")
}

/// (kill switch, recover), as the saved settings have them.
pub(crate) fn load_settings() -> (bool, bool) {
    settings_from(&std::fs::read_to_string(settings_path()).unwrap_or_default())
}

/// The same, from the file's text. **The kill switch is off unless the
/// file says it was turned on** (decision 0017): it can leave a
/// computer without internet, so it is asked for, by someone who has
/// been told what it does. Until 2026-12-14 it was on unless turned
/// off, and a computer came back from a shutdown held closed with
/// nothing on the screen to say so. Moving to a similar server when one
/// is lost stays on unless turned off.
fn settings_from(text: &str) -> (bool, bool) {
    let says = |line: &str| text.lines().any(|l| l.trim() == line);
    (says("kill_switch=1"), !says("recover=0"))
}

fn save_settings(shared: &Arc<Mutex<Shared>>) {
    let Ok(s) = shared.lock() else { return };
    let text = format!("kill_switch={}\nrecover={}\ndns={}\n", s.kill_switch as u8, s.recover as u8, s.dns_saved);
    if let Err(e) = std::fs::write(settings_path(), text) {
        log::event("warning", &format!("settings not saved: {e}"));
    }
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
    /// When Nord was last asked for the servers like this one.
    listed: Option<Instant>,
    /// The server as we held it, when the connection was made from the
    /// kept list without asking Nord: to be confirmed with Nord through
    /// the tunnel.
    unconfirmed: Option<net::Pick>,
    /// The last echo through the tunnel, and Nord's load figure.
    ping: Option<u32>,
    load: Option<u32>,
    /// How long a connection to the DNS server last took to open.
    resolver_ms: Option<u32>,
    /// When an echo was last sent because a client asked.
    probed: Instant,
}

/// Where the request in force is written down, so a service that died
/// can pick it up again. In the folder only administrators and SYSTEM
/// can open: whoever writes this file chooses what we connect to.
fn intent_path() -> std::path::PathBuf {
    crate::data_dir().join("secret").join("intent")
}

fn save_intent(target: &net::Target, label: &str) {
    let saved = serde_json::to_string(&(target, label)).map_err(anyhow::Error::from).and_then(|t| Ok(std::fs::write(intent_path(), t)?));
    if let Err(e) = saved {
        log::event("warning", &format!("request not written down; it will not survive a crash: {e:#}"));
    }
}

pub(crate) fn forget_intent() {
    let _ = std::fs::remove_file(intent_path());
    survived_an_attempt();
}

// ---- Dying while connecting, again and again ----
//
// Windows restarts the service when it dies, and the service takes up
// the connection it was asked for. If what kills it is the connecting
// itself, that is a loop: seen on 2026-11-29 (a hardening switch under
// test made adapter creation fatal), about fifty times in six minutes
// with the internet held closed, until `unblock` was run.
//
// So the service counts, in a file, the times in a row it has started
// an attempt and not lived to see how it ended. At the third it stops
// taking the connection up by itself. The rules stay as they are (the
// kill switch does not open because the service is unwell), the status
// says what happened, and a person chooses: Connect to try again,
// Disconnect to release.

/// Deaths in a row, mid-attempt, after which a restart no longer
/// connects by itself.
const DIED_CONNECTING_LIMIT: u32 = 3;

fn died_connecting_path() -> std::path::PathBuf {
    crate::data_dir().join("secret").join("died-connecting")
}

/// How many attempts in a row have been started and not seen to end,
/// and what the last of them was doing when last heard from.
fn died_connecting() -> (u32, String) {
    let text = std::fs::read_to_string(died_connecting_path()).unwrap_or_default();
    let (count, step) = text.split_once(' ').unwrap_or((text.as_str(), ""));
    (count.trim().parse().unwrap_or(0), crate::proto::tidy(step.trim(), 60))
}

/// An attempt is about to start: count it until it is seen to end.
fn starting_an_attempt() {
    let _ = std::fs::write(died_connecting_path(), format!("{} starting", died_connecting().0 + 1));
}

/// What the attempt is about to do. Written before the step, because a
/// process that Windows ends gets no chance to say anything after it:
/// the fifty deaths of 2026-11-29 left not one line between them.
fn at_step(step: &str) {
    let count = died_connecting().0;
    if count > 0 {
        let _ = std::fs::write(died_connecting_path(), format!("{count} {step}"));
    }
}

/// An attempt ended, well or badly, with the service still alive.
fn survived_an_attempt() {
    let _ = std::fs::remove_file(died_connecting_path());
}

fn load_intent() -> Option<(net::Target, String)> {
    let (target, label): (net::Target, String) = serde_json::from_str(&std::fs::read_to_string(intent_path()).ok()?).ok()?;
    let allowed = match &target {
        net::Target::Group(name) => crate::proto::GROUPS.contains(&name.as_str()),
        _ => true,
    };
    allowed.then(|| (target, crate::proto::tidy(&label, 80)))
}

/// What the user asked for. It outlives a failed attempt: until
/// Disconnect, the service keeps trying and (with the kill switch on)
/// keeps the internet closed.
struct Intent {
    target: net::Target,
    label: String,
    /// No tunnel to it yet.
    pending: bool,
    attempts: u32,
    /// When to try next.
    next: Instant,
}

/// Seconds between attempts while there is plainly no network. A change
/// of address on any adapter brings the next attempt forward to at once;
/// this timer is only the fallback.
const NO_NETWORK_RETRY: u64 = 3;
/// Seconds to wait after the first, second, ... attempt that failed
/// with a network present (Nord or the server not answering).
const RETRY_AFTER: [u64; 5] = [3, 5, 10, 20, 30];
/// How long to wait for a remembered server's handshake.
const REMEMBERED_HANDSHAKE: Duration = Duration::from_secs(10);
/// How many kept servers are tried, one after another, before Nord is
/// asked (decided 2026-11-30; it was one).
const KEPT_TRIES: usize = 3;
/// The cities are timed on request at most this often, whoever asks.
const LOCATE_EVERY: Duration = Duration::from_secs(20);

/// How long a server may stay silent before recovery moves on.
const RECOVER_AFTER: Duration = Duration::from_secs(30);
/// How long recovery waits for each candidate's handshake.
const RECOVER_HANDSHAKE: Duration = Duration::from_secs(10);
const SAMPLE_EVERY: Duration = Duration::from_secs(300);
/// How often, while connected, Nord is asked (through the tunnel) for
/// the servers like the one in use. It was every sample, 288 requests a
/// day, for a list that changes slowly and was then thrown away (decided
/// 2026-11-29). Once just after connecting and then this often is
/// enough to know where to move to and to keep the kept list fresh.
const LIST_EVERY: Duration = Duration::from_secs(3600);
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
        self.listed = None;
        self.ping = None;
        self.load = Some(pick.load);
    }

    /// Start again from nothing after a good connection.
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
/// A router that takes longer than this to answer an echo means our own
/// link is struggling, and the tunnel figures say little about the server.
const GATEWAY_SLOW_MS: u32 = 30;

/// Returns (delay now, usual delay), both in ms, when the delay says
/// the computer is no longer where this network was (`position.rs`).
fn sample(conn: u32, s: &mut Session, target: Option<&net::Target>) -> Option<(u32, u32)> {
    use crate::history::{self, Kind};
    s.sampled = Some(Instant::now());
    history::server(&s.host);
    // Our own link first: the yardstick for everything after it.
    let gateway = helpers::default_gateway(s.tunnel.luid);
    let gateway_ms = gateway.and_then(|g| helpers::ping(g, 1000));
    // No answer is not evidence: many routers ignore echoes, and our own
    // rules may stop this one. Only a slow answer marks the link.
    let suspect = match gateway_ms {
        Some(ms) if ms > GATEWAY_SLOW_MS => history::LOCAL_LINK_SUSPECT,
        _ => 0,
    };
    if let Some(ms) = gateway_ms {
        history::note(Kind::GatewayPing, ms as u128, suspect);
    }
    let ping = net::tunnel_ping();
    s.ping = ping;
    if let Some(ms) = ping {
        history::note(Kind::TunnelPing, ms as u128, suspect);
    }
    // On a connection to the city Nord chose for this network, the delay
    // says whether the network is still where it was. Not while our own
    // link is slow: then it says nothing about distance.
    let mut moved = None;
    if let (Some(first), 0, Some(net::Target::Fastest)) = (ping, suspect, target) {
        let network = crate::position::network();
        if let Some(place) = crate::position::of(&network).filter(|p| p.city == s.city_id) {
            // One slow echo is not a move: the lowest of a few.
            let mut ms = first;
            if place.usual_ms.is_some_and(|usual| crate::position::far_above(usual, ms)) {
                for _ in 1..crate::position::ECHOES {
                    ms = ms.min(net::tunnel_ping().unwrap_or(ms));
                }
            }
            if let Some(crate::position::Delay::Moved(usual)) = crate::position::judge(&network, s.city_id, ms) {
                log::event("position", &format!("conn={conn} the delay to {} is {ms} ms, and {usual} ms is usual on this network: taken as a sign the computer has moved, so the next connection to the fastest server asks Nord where that is", s.host));
                crate::locate::forget(&network);
                crate::wan::forget(&network);
                moved = Some((ms, usual));
            }
        }
    }
    let resolver = net::tunnel_round_trip(s.tunnel.dns.reached_at());
    s.resolver_ms = resolver.map(|d| d.as_millis().min(u32::MAX as u128) as u32);
    if let Some(d) = resolver {
        history::note(Kind::ResolverConnect, d.as_millis(), suspect);
    }
    let show = |v: Option<u128>| v.map_or("none".to_owned(), |v| v.to_string());
    let round_trip = format!(
        "{} tunnel_ping_ms={} gateway_ms={}{}",
        show(resolver.map(|d| d.as_millis())),
        show(ping.map(u128::from)),
        show(gateway_ms.map(u128::from)),
        if suspect != 0 { " local_link=suspect" } else { "" }
    );
    if s.listed.is_some_and(|t| t.elapsed() < LIST_EVERY) {
        log::event("sample", &format!("conn={conn} host={} up_s={} round_trip_ms={round_trip}", s.host, s.since.elapsed().as_secs()));
        return moved;
    }
    match similar(s) {
        Ok(mut list) => {
            s.listed = Some(Instant::now());
            let load = match list.iter().find(|p| p.hostname == s.host) {
                Some(p) => {
                    s.load = Some(p.load);
                    history::note(Kind::Load, p.load as u128, 0);
                    format!("{}%", p.load)
                }
                None => "unlisted".to_owned(),
            };
            // What was asked for is what these are kept under, so that
            // the next connect to it need not ask Nord from our address.
            if let Some(target) = target {
                net::keep_servers(target, &s.host, &list);
            }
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
    moved
}

/// What is let out while a tunnel is up.
fn engage_policy(tunnel: &net::Tunnel, station: Ipv4Addr) -> wfp::Policy {
    let mut policy = wfp::Policy { dhcp: true, ..Default::default() };
    policy.interfaces.push((net::ADAPTER_NAME.to_owned(), tunnel.luid));
    policy.udp_endpoints.push(SocketAddrV4::new(station, helpers::WIREGUARD_PORT));
    // Port 53 is shut everywhere, and opened only to the servers the
    // adapter asks in the clear: none, when it asks over HTTPS.
    policy.block_dns = true;
    policy.strict_dns = true;
    policy.dns_servers.extend(tunnel.dns.plain().iter().map(|s| (*s, tunnel.luid)));
    if let Some(luid) = wfp::luid_by_alias(TAILSCALE_ALIAS) {
        policy.interfaces.push((TAILSCALE_ALIAS.to_owned(), luid));
        policy.dns_servers.push((TAILSCALE_RESOLVER, luid));
    }
    let daemon = std::path::PathBuf::from(TAILSCALE_DAEMON);
    if daemon.exists() {
        policy.apps.push(daemon);
    }
    policy
}

fn engage(tunnel: &net::Tunnel, station: Ipv4Addr) -> Result<wfp::KillSwitch> {
    let ks = wfp::KillSwitch::engage(&engage_policy(tunnel, station))?;
    log::event("kill-switch", &format!("engaged, {} filters", ks.filters));
    Ok(ks)
}

/// The rules put in place the moment the user asks to connect, before
/// any tunnel exists: everything blocked except DHCP, Tailscale, and this
/// program by TCP to port 443 at the addresses it reaches Nord's API by
/// (`net::api_reach`; more are let through if a lookup finds the API
/// elsewhere, `wfp::widen`). Until 2026-12-04 this program was let reach
/// anything; experiment 026 saw DoH and DoQ leave by that, in the virtual
/// machine. Port 53 is blocked too; the tunnel and its resolvers are
/// admitted later with `permit_tunnel`.
fn hold() -> Result<wfp::KillSwitch> {
    let ks = wfp::KillSwitch::engage(&hold_policy()?)?;
    log::event("kill-switch", &format!("holding from the request, before any tunnel: {} filters", ks.filters));
    Ok(ks)
}

fn hold_policy() -> Result<wfp::Policy> {
    let mut policy = wfp::Policy { dhcp: true, block_dns: true, strict_dns: true, ..Default::default() };
    policy.narrow_apps.push((std::env::current_exe().context("cannot find our own program")?, net::api_reach()));
    if let Some(luid) = wfp::luid_by_alias(TAILSCALE_ALIAS) {
        policy.interfaces.push((TAILSCALE_ALIAS.to_owned(), luid));
        policy.dns_servers.push((TAILSCALE_RESOLVER, luid));
    }
    let daemon = std::path::PathBuf::from(TAILSCALE_DAEMON);
    if daemon.exists() {
        policy.apps.push(daemon);
    }
    Ok(policy)
}

// Guarding what others can undo
//
// Three things of ours can be removed or changed by any program with
// administrator rights: the kill switch's rules, the tunnel's routes and
// the resolvers on its adapter. For each, Windows reports the change as
// it happens and we put ours back; a check every `RULES_CHECK_EVERY`
// finds what was not reported. If putting it back fails, the next try
// is `REPAIR_RETRY` later, not at the next slow check; the user is told
// at the first failure and not at each retry.

enum Mend {
    Fine,
    /// Log line and what to tell the user.
    Mended(String, String),
    Failed(String, String),
}

struct Guard {
    /// The log category.
    kind: &'static str,
    checked: Instant,
    failing: bool,
}

impl Guard {
    fn new(kind: &'static str) -> Self {
        Guard { kind, checked: Instant::now(), failing: false }
    }
    fn due(&self) -> Instant {
        self.checked + if self.failing { REPAIR_RETRY } else { RULES_CHECK_EVERY }
    }
    fn is_due(&self) -> bool {
        Instant::now() >= self.due()
    }
    /// Nothing of this kind is in place: nothing to check or retry.
    fn idle(&mut self) {
        self.failing = false;
    }
    /// Record a check. Returns what to tell the user, if anything.
    fn settle(&mut self, outcome: Mend) -> Option<String> {
        self.checked = Instant::now();
        match outcome {
            Mend::Fine => {
                self.failing = false;
                None
            }
            Mend::Mended(line, notice) => {
                log::event(self.kind, &line);
                self.failing = false;
                Some(notice)
            }
            Mend::Failed(line, notice) => {
                let first = !self.failing;
                self.failing = true;
                first.then(|| {
                    log::event("error", &format!("{line}; trying again every {} s", REPAIR_RETRY.as_secs()));
                    notice
                })
            }
        }
    }
}

fn how(told: bool) -> &'static str {
    if told { "Windows reported it" } else { "found by the slow check; no report of it came" }
}

/// Count our rules and, if any are gone, replace the whole set. `told`:
/// Windows reported a removal; otherwise this is the slow recount.
fn mend_rules(ks: &mut wfp::KillSwitch, policy: Result<wfp::Policy>, told: bool) -> Mend {
    let gone = match ks.missing() {
        Ok(0) => return Mend::Fine,
        Ok(n) => n,
        Err(e) => {
            log::event("warning", &format!("could not count the kill switch's rules: {e:#}"));
            return Mend::Fine;
        }
    };
    let (had, how) = (ks.filters, how(told));
    match policy.and_then(|p| ks.rebuild(&p)) {
        Ok(()) => Mend::Mended(
            format!("{gone} of {had} rules had been removed, not by us ({how}); set replaced: {} filters", ks.filters),
            format!("Kill switch: {gone} of {had} rules had been removed by another program. They are back in place."),
        ),
        Err(e) => Mend::Failed(
            format!("{gone} of {had} kill switch rules are gone ({how}) and the set could not be replaced: {e:#}"),
            format!("Kill switch: {gone} of {had} rules were removed by another program and could not be put back. Still trying."),
        ),
    }
}

/// The tunnel's two routes.
fn mend_routes(s: &Session, told: bool) -> Mend {
    let how = how(told);
    let meanwhile = if s.kill_switch.is_some() {
        "Traffic for those addresses was blocked meanwhile."
    } else {
        "Traffic for those addresses may have gone outside the tunnel meanwhile."
    };
    match s.tunnel.mend_routes() {
        Ok(0) => Mend::Fine,
        Ok(n) => Mend::Mended(
            format!("{n} of the tunnel's 2 routes had been removed, not by us ({how}); put back"),
            format!("A route through the tunnel had been removed by another program. It is back. {meanwhile}"),
        ),
        Err(e) => Mend::Failed(
            format!("a route through the tunnel is gone ({how}) and could not be put back: {e:#}"),
            format!("A route through the tunnel was removed by another program and could not be put back. Still trying. {meanwhile}"),
        ),
    }
}

/// The resolvers on the tunnel's adapter.
fn mend_dns(s: &Session, told: bool) -> Mend {
    let how = how(told);
    match s.tunnel.mend_dns() {
        Ok(None) => Mend::Fine,
        Ok(Some(found)) => {
            let found = if found.is_empty() { "none".to_owned() } else { found.join(", ") };
            Mend::Mended(
                format!("the adapter's resolvers had been changed, not by us, to {found} ({how}); {} set again", s.tunnel.dns.told()),
                format!("The tunnel's DNS servers had been changed by another program (to {found}). They are set back."),
            )
        }
        Err(e) => Mend::Failed(
            format!("the adapter's resolvers are not ours ({how}) and could not be set again: {e:#}"),
            "The tunnel's DNS servers were changed by another program and could not be set back. Still trying.".to_owned(),
        ),
    }
}

/// A first connection: new adapter and routes. With `held`, the rules
/// are already in place: the server is let through for the handshake and
/// the tunnel admitted once it is up; on failure `held` is left holding.
/// Without it, and with the kill switch wanted, the rules go in after
/// the tunnel as before.
fn connect(conn: u32, pick: &net::Pick, held: &mut Option<wfp::KillSwitch>, wanted: bool, limit: Duration) -> Result<Session> {
    let key = helpers::load_machine_key()?.context("the service has no key: `smuga key` gives it one")?;
    crate::history::server(&pick.hostname);
    at_step("making the adapter");
    // With the line after it, how long the adapter took by our own
    // clock: the library installs WireGuard's driver first if it is not
    // on the computer (experiment 042 reads the two).
    log::event("adapter", &format!("conn={conn} making '{}'", net::ADAPTER_NAME));
    let mut tunnel = net::Tunnel::create(key)?;
    at_step("waiting for the server's handshake");
    log::event("adapter", &format!("conn={conn} created '{}'", net::ADAPTER_NAME));
    let way_out = match held.as_mut() {
        Some(ks) => Some(ks.permit_endpoint(SocketAddrV4::new(pick.station, helpers::WIREGUARD_PORT))?),
        None => None,
    };
    let up = tunnel
        .connect(pick.station, pick.key, limit)
        .and_then(|()| tunnel.take_all_traffic());
    if let Err(e) = up {
        // Do not leave a way out to a server we are not connected to.
        if let (Some(ks), Some(id)) = (held.as_mut(), way_out) {
            ks.remove(id);
        }
        return Err(e);
    }
    log::event("route", &format!("conn={conn} 0.0.0.0/1 and 128.0.0.0/1 through the tunnel; {} set on it", tunnel.dns.told()));
    let kill_switch = match held.as_mut() {
        Some(ks) => {
            ks.permit_tunnel(net::ADAPTER_NAME, tunnel.luid, tunnel.dns.plain())?;
            log::event("kill-switch", &format!("tunnel admitted, {} filters", ks.filters));
            held.take()
        }
        None if wanted => Some(engage(&tunnel, pick.station)?),
        None => None,
    };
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
        listed: None,
        unconfirmed: None,
        ping: None,
        load: Some(pick.load),
        resolver_ms: None,
        probed: Instant::now(),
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
    crate::history::server(&pick.hostname);
    session.tunnel.switch(pick.station, pick.key, limit)
}

fn disconnect(session: Option<Session>) {
    crate::store::TUNNEL_UP.store(false, std::sync::atomic::Ordering::Relaxed);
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
///
/// Taken only from a reply Nord was being asked for anyway (a connect).
/// Until 2026-11-29 the service also asked Nord every six hours for
/// nothing but this, connected or not: four requests a day from a
/// computer that might not be using the VPN at all, to keep the log's
/// time reference fresh. The reference is for reading the log later; a
/// stale one changes nothing the service does.
fn note_clock(offset: Option<i64>) {
    let Some(offset) = offset else { return };
    if let Some(why) = log::reference_due() {
        log::event("time-ref", &format!("refreshing: {why}"));
        log::reference_taken("Nord API", offset);
    } else if offset.abs() > 2 {
        log::reference_taken("Nord API", offset);
    }
}

/// Apply a change to what clients see. A message for the user gets the
/// next number, so each client shows it once.
fn update(shared: &Mutex<Shared>, f: &dyn Fn(&mut Shared)) {
    if let Ok(mut s) = shared.lock() {
        f(&mut s);
        if let Some(text) = s.notice.take() {
            s.notices += 1;
            s.last_notice = Some((s.notices, text));
        }
        s.version += 1;
        CHANGED.notify_all();
    }
}

/// A message about this computer or this program, not a connection:
/// given like any other, and kept when Disconnect takes the rest away.
fn tell_lasting(shared: &Mutex<Shared>, text: &str) {
    update(shared, &|s| s.notice = Some(text.to_owned()));
    if let Ok(mut s) = shared.lock() {
        s.lasting_notice = s.last_notice.clone();
    }
}

/// Said when the cities were timed from the servers built into this
/// program for want of Nord's list; withdrawn when the list comes.
const NO_LIST_YET: &str = "Timed with the servers built into this program, one for each city Nord had machines in when it was made: there is no copy of Nord's own list yet. It comes through the VPN after a first connection; or `smuga locate --fetch-list`, from an administrator's prompt, fetches it now from this network, which shows this network the name of Nord's API.";

/// A message that is no longer true taken away, if it is the one shown;
/// the lasting one, if any, back in its place (as `disconnected` does).
/// Status kept "there is no copy of Nord's own list yet" after the list
/// had come through the tunnel (2026-12-05).
fn withdraw(s: &mut Shared, text: &str) {
    if s.last_notice.as_ref().is_some_and(|(_, said)| said == text) {
        s.last_notice = s.lasting_notice.clone();
    }
}

/// What clients see once the person has chosen Disconnect.
fn disconnected(s: &mut Shared) {
    s.phase = Phase::Disconnected;
    s.session = false;
    s.at = None;
    s.current = None;
    s.kill_switch_engaged = false;
    // What was said of the connection ends with it: status kept saying
    // "I keep trying" after a Disconnect (2026-12-05). The lasting
    // message keeps its older number, so no tray shows it again.
    s.last_notice = s.lasting_notice.clone();
}

/// News found on a pass that only the backstop caused is news nobody
/// told us of: say so.
fn untold(by_backstop: bool, what: &str) {
    if by_backstop {
        log::event("warning", &format!("the backstop found {what} that no wake announced"));
    }
}

/// What a command leaves for the rest of the pass.
enum After {
    /// Carry on with the pass.
    Carry,
    /// Nothing else this pass (a round-trip measurement for the menu).
    Skip,
    /// The service is stopping.
    Stop,
}

/// Everything the worker thread owns. One pass of `run` is: sleep until
/// there is something to do, repair what others undid, obey a command,
/// then the timed jobs in order.
struct Worker {
    shared: Arc<Mutex<Shared>>,
    session: Option<Session>,
    /// What the user asked for, kept until Disconnect.
    intent: Option<Intent>,
    /// The rules, while there is an intent but no tunnel yet.
    held: Option<wfp::KillSwitch>,
    /// Counts connection attempts, for the log.
    conn: u32,
    /// When the user was last told that connecting would interrupt
    /// another product's WireGuard tunnel, and whether they have since
    /// asked again (`shared_driver.rs`).
    driver_question: Option<Instant>,
    /// Servers Nord's API named that then did not answer a handshake,
    /// since the last connection that worked (`blocked`).
    silent: Vec<Ipv4Addr>,
    /// Kept servers tried, and not answering, since a person last asked
    /// or a connection last came up.
    kept_tried: Vec<Ipv4Addr>,
    /// When the cities were last timed because someone asked.
    located_at: Option<Instant>,
    driver_go_ahead: bool,
    rules: Guard,
    routes: Guard,
    resolvers: Guard,
}

pub(crate) fn run(commands: mpsc::Receiver<Command>, shared: Arc<Mutex<Shared>>) {
    if !net::watch_routes() {
        log::event("warning", "no reports of removed routes; the slow check still runs");
    }
    log::event("network", if net::watch_network() { "watching for address changes" } else { "could not watch for address changes; retries are by timer only" });
    let mut worker = Worker {
        shared,
        session: None,
        intent: None,
        held: None,
        conn: 0,
        driver_question: None,
        silent: Vec::new(),
        kept_tried: Vec::new(),
        located_at: None,
        driver_go_ahead: false,
        rules: Guard::new("kill-switch"),
        routes: Guard::new("route"),
        resolvers: Guard::new("dns"),
    };
    worker.resume();
    // A test: die at every start, after taking over any earlier rules, to
    // see what a service that cannot stay up does to the computer.
    if net::flag("crash_at_start") {
        panic!("crash_at_start is set in data\\options (a test)");
    }
    loop {
        worker.publish_figures();
        let next = worker.next_job();
        let mut sleep = next.saturating_duration_since(Instant::now()).max(SHORTEST_SLEEP);
        if worker.session.is_some() || worker.intent.is_some() {
            sleep = sleep.min(BACKSTOP);
        }
        let command = match commands.recv_timeout(sleep) {
            Ok(c) => {
                if c.stops_a_wait() {
                    net::stop_was_read();
                }
                Some(c)
            }
            Err(mpsc::RecvTimeoutError::Timeout) => None,
            Err(mpsc::RecvTimeoutError::Disconnected) => Some(Command::Quit),
        };
        // Woken by the backstop alone: no command and no job due.
        let by_backstop = command.is_none() && Instant::now() < next;
        // Not when on the way to changing them anyway.
        let changing = matches!(command, Some(Command::Disconnect | Command::Quit | Command::KillSwitch(_)));
        worker.mend(changing);
        match command.map_or(After::Carry, |c| worker.obey(c)) {
            After::Carry => {}
            After::Skip => continue,
            After::Stop => return,
        }
        worker.list_news();
        worker.network_moved(by_backstop);
        worker.attempt();
        worker.tunnel_news(by_backstop);
        worker.recover();
        worker.sample();
    }
}

impl Worker {
    /// Rules found at start were left by a run that ended without
    /// releasing them: it died, or the computer lost power. If we know
    /// what that run was asked for and the kill switch is still wanted,
    /// keep holding and connect again. Otherwise nothing would ever
    /// remove them, so remove them now.
    fn resume(&mut self) {
        // A run that died while an adapter was set to ask its DNS
        // server over HTTPS left that in Windows.
        match crate::dns_https::forget_noted(&crate::data_dir()) {
            Some(Ok(true)) => log::event("dns", "a DNS-over-HTTPS setting left in Windows by a run that did not end properly: removed"),
            Some(Err(e)) => log::event("warning", &format!("a DNS-over-HTTPS setting left in Windows by an earlier run was not removed: {e:#}")),
            _ => {}
        }
        let left = wfp::leftover().unwrap_or_else(|e| {
            log::event("warning", &format!("could not look for earlier rules: {e:#}"));
            0
        });
        let wanted_at_start = self.shared.lock().map(|s| s.kill_switch).unwrap_or_else(|poisoned| poisoned.into_inner().kill_switch);
        match load_intent() {
            Some((target, label)) => {
                log::event("resume", &format!("the last run ended while asked to connect to {label}; {left} of its rules are still in place"));
                let (died, step) = died_connecting();
                if died > 0 {
                    log::event("resume", &format!("that makes {died} in a row ended in the middle of connecting; the last was {step}"));
                }
                if left > 0 && wanted_at_start {
                    match hold() {
                        Ok(ks) => self.held = Some(ks),
                        Err(e) => log::event("warning", &format!("could not take over the earlier rules; they stay as they are: {e:#}")),
                    }
                } else if left > 0 {
                    log::event("resume", &format!("kill switch is off: removed {} earlier rules", wfp::purge(false).unwrap_or(0)));
                }
                let holding = left > 0 && wanted_at_start;
                if died >= DIED_CONNECTING_LIMIT {
                    log::event("error", &format!("the service has ended {died} times in a row in the middle of connecting (last: {step}); not taking the connection up again by itself"));
                    if holding {
                        // The kill switch is a boundary the person at the
                        // computer opens, not one that opens because we
                        // are unwell. So the rules stay, and the ways to
                        // open them are said: here, and in the notice.
                        log::event("error", "the rules stay in place. To open them: Disconnect from the tray; or, if the service does not answer, `smuga unblock`, which asks for an administrator");
                    }
                    let why = format!(
                        "The service stopped {died} times in a row while connecting to {label} (it was {step}), so it is not trying again by itself.{} The log has more: Open log.",
                        if holding { " Internet stays held closed until you decide: Connect to try again, Disconnect to open it; if that does not answer, an administrator can run smuga unblock." } else { " Choose Connect to try again, or Disconnect." }
                    );
                    update(&self.shared, &|s| {
                        s.phase = Phase::Failed(why.clone());
                        s.session = true;
                        s.kill_switch_engaged = holding;
                        s.notice = Some(why.clone());
                    });
                    self.intent = Some(Intent { target, label, pending: false, attempts: 0, next: Instant::now() });
                    return;
                }
                update(&self.shared, &|s| {
                    s.phase = Phase::Waiting(label.clone());
                    s.kill_switch_engaged = holding;
                    s.notice = Some(if holding {
                        format!("The service restarted. Internet stayed held; connecting to {label} again.")
                    } else {
                        format!("The service restarted. Connecting to {label} again.")
                    });
                });
                self.intent = Some(Intent { target, label, pending: true, attempts: 0, next: Instant::now() });
            }
            None if left > 0 => {
                log::event("resume", &format!("found {left} earlier rules and no request to go with them: removed {}", wfp::purge(false).unwrap_or(0)));
            }
            None => {}
        }
    }

    /// The figures clients see follow the session.
    fn publish_figures(&self) {
        let stats = self.session.as_ref().map(|s| crate::proto::Stats { host: short(&s.host), ping_ms: s.ping, load: s.load });
        if self.shared.lock().is_ok_and(|sh| sh.stats != stats) {
            update(&self.shared, &|sh| sh.stats = stats.clone());
        }
        // And how names are asked: what the adapter has, while there is one.
        let (asked, plain_to, resolver_ms) = match self.session.as_ref() {
            Some(s) => (Some(s.tunnel.dns.brief()), s.tunnel.dns.plain().len() as u8, s.resolver_ms),
            None => (None, 0, None),
        };
        if self.shared.lock().is_ok_and(|sh| (&sh.dns.asked, sh.dns.plain_to, sh.dns.resolver_ms) != (&asked, plain_to, resolver_ms)) {
            update(&self.shared, &|sh| {
                // What was found out about one way of asking says
                // nothing of another.
                if sh.dns.asked != asked {
                    (sh.dns.names_found, sh.dns.validates) = (None, None);
                }
                (sh.dns.asked, sh.dns.plain_to, sh.dns.resolver_ms) = (asked.clone(), plain_to, resolver_ms);
                sh.dns.choice = crate::dns::word_in_force(&sh.dns_saved);
            });
        }
    }

    /// Ask Windows for a name, as any program would, and then for one
    /// whose signature is wrong on purpose: are names found, and does
    /// the resolver refuse a forged answer? For the menu; and when the
    /// DNS server is one asked over HTTPS, where nothing falls back,
    /// the tray says so if names are not found. On a thread of its
    /// own, since finding out can take Windows a while.
    fn check_names(&self, conn: u32) {
        let Some(dns) = self.session.as_ref().map(|s| s.tunnel.dns.clone()) else { return };
        let (shared, asked) = (self.shared.clone(), dns.brief());
        std::thread::spawn(move || {
            let found = crate::dns::names_are_found();
            // Only a resolver that answers can be seen to refuse.
            let validates = found.is_ok().then(crate::dns::forged_answers_refused);
            match &found {
                Ok(()) => log::event("dns", &format!("conn={conn} Windows finds names by {}; a name signed wrongly on purpose was {}", dns.told(), if validates == Some(true) { "refused: the resolver checks DNSSEC" } else { "answered: the resolver does not check DNSSEC" })),
                Err(e) => log::event("warning", &format!("conn={conn} Windows does not find names by {}: {e:#}", dns.told())),
            }
            update(&shared, &|s| {
                // Unless the adapter has been given something else meanwhile.
                if s.dns.asked.as_deref() == Some(asked.as_str()) {
                    (s.dns.names_found, s.dns.validates) = (Some(found.is_ok()), validates);
                    if found.is_err() && dns.over_https() {
                        s.notice = Some(format!("Names are not being found: {} does not answer through this server. Choose another under DNS in the menu.", dns.as_text().join(" and ")));
                    }
                }
            });
        });
    }

    /// An administrator chose other DNS servers. Kept for every
    /// connection from now on; and if a tunnel is up, its adapter is
    /// given them at once and the kill switch's rules are replaced to
    /// match (port 53 opened to them, or to nobody), in one step.
    fn change_dns(&mut self, word: &str) {
        if crate::net::setting("dns_over_https").is_some() {
            log::event("user", &format!("DNS choice '{word}' not taken: data\\options has a dns_over_https line, which overrides the menu"));
            update(&self.shared, &|s| s.notice = Some("DNS is set by a dns_over_https line in data\\options, which an administrator wrote. Remove that line to choose here.".to_owned()));
            return;
        }
        let Some(choice) = crate::dns::named(word) else { return };
        log::event("user", &format!("DNS: {} ({word})", choice.told()));
        let word = word.to_owned();
        update(&self.shared, &|s| {
            s.dns_saved = word.clone();
            s.dns.choice = word.clone();
        });
        save_settings(&self.shared);
        let Some(s) = self.session.as_mut() else { return };
        let changed = s.tunnel.give_dns(choice).and_then(|()| match s.kill_switch.as_mut() {
            Some(ks) => ks.rebuild(&engage_policy(&s.tunnel, s.station)).map(|()| ks.filters),
            None => Ok(0),
        });
        s.resolver_ms = None;
        match changed {
            Ok(filters) => log::event("dns", &format!("{} set on the tunnel's adapter{}", s.tunnel.dns.told(), if filters > 0 { format!("; kill switch replaced to match, {filters} filters") } else { String::new() })),
            Err(e) => {
                log::event("warning", &format!("the tunnel's DNS servers could not be changed: {e:#}"));
                update(&self.shared, &|s| s.notice = Some("The DNS servers could not be changed on this connection. The choice is kept: Disconnect and connect again to use it.".to_owned()));
            }
        }
        self.publish_figures();
        self.check_names(self.conn);
    }

    /// When the next timed job is due. Each entry here has its twin in a
    /// method below, where the job is done: a check of what others can
    /// undo, a retry, moving to a similar server, a sample.
    fn next_job(&mut self) -> Instant {
        let recovering = self.shared.lock().map(|s| s.recover).unwrap_or(false);
        let mut due = Vec::new();
        if self.engaged() {
            due.push(self.rules.due());
        } else {
            self.rules.idle();
        }
        if self.session.is_some() {
            due.extend([self.routes.due(), self.resolvers.due()]);
        } else {
            self.routes.idle();
            self.resolvers.idle();
        }
        if let Some(i) = self.intent.as_ref().filter(|i| i.pending) {
            due.push(i.next);
        }
        if let Some(s) = self.session.as_ref() {
            match s.down_since {
                Some(since) if recovering && !s.gave_up => due.push(since + RECOVER_AFTER),
                Some(_) => {}
                None => due.push(match s.sampled {
                    None => s.since + FIRST_SAMPLE_AFTER,
                    Some(at) => at + SAMPLE_EVERY,
                }),
            }
        }
        // Nothing due: with no tunnel, nothing held and nothing asked for,
        // the service does nothing at all until it is told something.
        due.into_iter().min().unwrap_or_else(|| Instant::now() + IDLE_WAIT)
    }

    /// What others can undo: told of a change, or the slow check (or the
    /// retry of a failed repair) is due. The reports are taken even when
    /// nothing is done about them, so a stale one does not linger.
    fn mend(&mut self, changing: bool) {
        let (told_rules, told_routes, told_dns) = (wfp::disturbed(), net::route_removed(), net::dns_touched());
        if changing {
            return;
        }
        let mut said = Vec::new();
        if told_rules || self.rules.is_due() {
            let outcome = match (self.session.as_mut(), self.held.as_mut()) {
                (Some(s), _) => {
                    let policy = engage_policy(&s.tunnel, s.station);
                    s.kill_switch.as_mut().map(|ks| mend_rules(ks, Ok(policy), told_rules))
                }
                (None, Some(ks)) => Some(mend_rules(ks, hold_policy(), told_rules)),
                (None, None) => None,
            };
            said.extend(outcome.and_then(|o| self.rules.settle(o)));
        }
        if let Some(s) = self.session.as_ref() {
            if told_routes || self.routes.is_due() {
                said.extend(self.routes.settle(mend_routes(s, told_routes)));
            }
            if told_dns || self.resolvers.is_due() {
                said.extend(self.resolvers.settle(mend_dns(s, told_dns)));
            }
        }
        if !said.is_empty() {
            let text = said.join(" ");
            update(&self.shared, &|s| s.notice = Some(text.clone()));
        }
    }

    fn obey(&mut self, command: Command) -> After {
        match command {
            Command::Connect(target, label) => {
                // Whoever asks is refused before this while there is no
                // key (`main.rs`). Held to here as well, where the
                // request is taken up: by no way in is the computer
                // closed for a tunnel that cannot come.
                if !crate::keys::key_present() {
                    log::event("user", &format!("connect: {label}: not begun, the service has no key; nothing is held"));
                    update(&self.shared, &|s| s.notice = Some(crate::NO_KEY.to_owned()));
                    return After::Skip;
                }
                log::event("user", &format!("connect: {label}"));
                // A person asking is a fresh start for the count of
                // attempts not lived through.
                survived_an_attempt();
                self.kept_tried.clear();
                // Asked again soon after being told that connecting would
                // interrupt another product's tunnel: that is the answer.
                if self.driver_question.take().is_some_and(|asked| asked.elapsed() < DRIVER_QUESTION_STANDS) {
                    log::event("driver", "asked again: going ahead although another WireGuard tunnel will be interrupted");
                    self.driver_go_ahead = true;
                }
                save_intent(&target, &label);
                self.intent = Some(Intent { target, label, pending: true, attempts: 0, next: Instant::now() });
            }
            Command::Disconnect => {
                log::event("user", "disconnect");
                self.intent = None;
                forget_intent();
                disconnect(self.session.take());
                if self.held.take().is_some() {
                    log::event("kill-switch", "released");
                }
                net::lookups_work(true);
                update(&self.shared, &disconnected);
            }
            Command::KillSwitch(on) => self.set_kill_switch(on),
            Command::Recover(on) => {
                log::event("user", if on { "if the server stops: move to a similar one" } else { "if the server stops: keep trying it" });
                if let Some(s) = self.session.as_mut() {
                    s.gave_up = false;
                }
                update(&self.shared, &|s| s.recover = on);
                save_settings(&self.shared);
            }
            Command::Probe => {
                // One echo, at most every two seconds, and not written to
                // the history: it is for the eye, not for judging servers.
                if let Some(s) = self.session.as_mut().filter(|s| s.down_since.is_none() && s.probed.elapsed() >= Duration::from_secs(2)) {
                    s.probed = Instant::now();
                    s.ping = net::tunnel_ping_within(1000);
                }
                return After::Skip;
            }
            Command::Dns(word) => self.change_dns(&word),
            Command::RemoveDriver(reply) => {
                // Not while a tunnel of ours is up, being made or asked
                // for: the library would be making its adapter.
                let outcome = if self.session.is_some() || self.intent.is_some() {
                    Err("smuga is connected or connecting: disconnect first".to_owned())
                } else {
                    crate::shared_driver::remove()
                };
                log::event("driver", &match &outcome {
                    Ok(()) => "WireGuard's driver taken out of Windows' driver store, at an administrator's word; its library installs it again at the next connection".to_owned(),
                    Err(why) => format!("asked by an administrator to remove WireGuard's driver; left: {why}"),
                });
                let _ = reply.send(outcome);
                return After::Skip;
            }
            Command::Locate(how, list) => {
                self.locate(how, list);
                update(&self.shared, &|s| s.locates += 1);
            }
            Command::Wake => {}
            Command::Quit => {
                // An orderly stop (upgrade, shutdown, uninstall) releases:
                // only a run that dies leaves its rules behind.
                log::event("user", "quit");
                forget_intent();
                disconnect(self.session.take());
                if self.held.take().is_some() {
                    log::event("kill-switch", "released");
                }
                return After::Stop;
            }
        }
        After::Carry
    }

    fn set_kill_switch(&mut self, on: bool) {
        log::event("user", &format!("kill switch {}", if on { "on" } else { "off" }));
        let mut problem = None;
        if let Some(s) = self.session.as_mut() {
            if on && s.kill_switch.is_none() {
                match engage(&s.tunnel, s.station) {
                    Ok(ks) => s.kill_switch = Some(ks),
                    Err(e) => problem = Some(format!("{e:#}")),
                }
            } else if !on && s.kill_switch.take().is_some() {
                log::event("kill-switch", "released");
            }
        }
        // Waiting for a tunnel: hold, or stop holding.
        if self.session.is_none() && self.intent.as_ref().is_some_and(|i| i.pending) {
            if on && self.held.is_none() {
                match hold() {
                    Ok(ks) => self.held = Some(ks),
                    Err(e) => problem = Some(format!("{e:#}")),
                }
            } else if !on && self.held.take().is_some() {
                log::event("kill-switch", "released");
            }
            net::lookups_work(self.held.is_none());
        }
        let engaged = self.engaged();
        if let Some(why) = &problem {
            log::event("error", &format!("kill switch failed: {why}"));
        }
        update(&self.shared, &|s| {
            s.kill_switch = on && problem.is_none();
            s.kill_switch_engaged = engaged;
            if let Some(why) = &problem {
                s.notice = Some(format!("Kill switch could not be turned on: {why}"));
            }
        });
        save_settings(&self.shared);
    }

    /// What to tell the user when it looks as if this network lets us
    /// reach Nord's API and not its servers: said once, at the third
    /// server in a row that Nord named and that never answered.
    ///
    /// WireGuard is easy to recognise and to block (one UDP port, a first
    /// packet of fixed size), and some networks do. We have nothing else
    /// to offer: Nord's other protocols are not in this program. So the
    /// honest thing is to say what it looks like, and keep trying, since
    /// the next network may be different.
    fn blocked(&mut self) -> Option<String> {
        if self.silent.len() != BLOCKED_AFTER {
            return None;
        }
        // Counted on, so that it is said once.
        self.silent.push(Ipv4Addr::UNSPECIFIED);
        log::event("blocked?", &format!("Nord's API answers and {BLOCKED_AFTER} servers it named in a row did not answer on UDP {}: this network probably blocks WireGuard", helpers::WIREGUARD_PORT));
        Some(format!(
            "Nord's API answers, but {BLOCKED_AFTER} of its servers in a row did not reply. This network probably blocks WireGuard, which is the only way smuga connects. Nord's own app can use other protocols here. Still trying."
        ))
    }

    /// The kill switch's rules are installed, of either kind: held
    /// while there is no tunnel, or belonging to the session.
    fn engaged(&self) -> bool {
        self.held.is_some() || self.guards_tunnel()
    }

    /// There is a tunnel and the kill switch belongs to it.
    fn guards_tunnel(&self) -> bool {
        self.session.as_ref().is_some_and(|s| s.kill_switch.is_some())
    }

    /// The network changed. While we wait to connect: do not sit out the
    /// timer, try now (in a second, to let the adapter settle). With a
    /// tunnel up, and `link_on_network_change=1` in `data\options`: have
    /// link detection check that the server still answers. A test switch,
    /// off unless asked for, until it has been run against a disabled
    /// adapter and against an idle tunnel that is in order (README).
    fn network_moved(&mut self, by_backstop: bool) {
        if !net::network_changed() {
            return;
        }
        untold(by_backstop, "a change of network");
        if let Some(session) = &self.session {
            if net::flag("link_on_network_change") && session.tunnel.network_changed() {
                log::event("network", "an adapter's address changed; link detection will check that the server answers");
            }
        }
        if self.session.is_none() {
            if let Some(i) = self.intent.as_mut().filter(|i| i.pending) {
                let soon = Instant::now() + Duration::from_secs(1);
                if i.next > soon {
                    i.next = soon;
                    log::event("network", "an adapter's address changed; trying again now");
                }
            }
        }
    }

    /// Act on the intent: the first attempt, or a retry that is due.
    fn attempt(&mut self) {
        // Not begun while a request to disconnect, to stop or to turn
        // the kill switch off is waiting: that is read first. Whatever
        // was asked before it is read one a turn, and each turn would
        // otherwise begin an attempt only to give it up at its first
        // look (four of them, an adapter made and removed each time, in
        // experiment 040 on 2026-12-07).
        if net::stop_waits() {
            return;
        }
        let (target, label, attempt) = match self.intent.as_mut().filter(|i| i.pending && Instant::now() >= i.next) {
            Some(i) => {
                i.attempts += 1;
                (i.target.clone(), i.label.clone(), i.attempts)
            }
            None => return,
        };
        self.conn += 1;
        let conn = self.conn;
        // Post-quantum on the first attempt and every other one after:
        // a server that does not offer it must not keep us offline.
        let quantum = net::option("post_quantum") && attempt % 2 == 1;
        net::post_quantum(quantum);
        let started = Instant::now();
        let switching = self.session.is_some();
        log::event("attempt", &format!("conn={conn} {label}, attempt {attempt}"));
        // Before anything is held or made: would our adapter replace a
        // driver that somebody else's tunnel is running on?
        if !switching && !std::mem::take(&mut self.driver_go_ahead) {
            if let Some(others) = crate::shared_driver::would_interrupt(net::ADAPTER_NAME) {
                let others = others.join(", ");
                log::event("driver", &format!("conn={conn} not started: another WireGuard device is present ({others}) on an older driver, which making ours would replace"));
                self.driver_question = Some(Instant::now());
                if let Some(i) = self.intent.as_mut() {
                    i.pending = false;
                }
                let held = self.held.is_some();
                let why = format!("Another WireGuard VPN is connected ({others}). Connecting will update the WireGuard driver they share, and that one will stop working until it reconnects. Disconnect it first, or choose Connect again within two minutes to go ahead.");
                update(&self.shared, &|s| {
                    s.phase = Phase::Failed(why.clone());
                    s.session = false;
                    s.kill_switch_engaged = held;
                    s.notice = Some(why.clone());
                });
                return;
            }
        }
        update(&self.shared, &|s| {
            s.phase = Phase::Connecting(label.clone());
            s.session = true;
        });
        let wanted = self.shared.lock().map(|s| s.kill_switch).unwrap_or_else(|poisoned| poisoned.into_inner().kill_switch);
        // The kill switch means: from the moment you ask, nothing
        // leaves except through the tunnel. So the rules go in now,
        // before the first request to Nord, not after the handshake.
        if !switching && wanted && self.held.is_none() {
            match hold() {
                Ok(ks) => self.held = Some(ks),
                Err(e) => log::event("error", &format!("could not hold before connecting: {e:#}")),
            }
        }
        let held_first = self.held.is_some();
        if held_first {
            // Say so now: the menu reads this while we connect.
            update(&self.shared, &|s| s.kill_switch_engaged = true);
        }
        net::lookups_work(switching || self.held.is_none());
        at_step("asking Nord which server");
        update(&self.shared, &|s| s.step = Some("asking Nord".into()));
        starting_an_attempt();
        // A server Nord's API has just named for us, if that is what is tried.
        let mut named_by_nord = None;
        let chosen = self.choose(conn, &target, switching);
        // Asked meanwhile to disconnect, to stop or to turn the kill
        // switch off: no adapter is made and no server tried. (Whatever
        // `choose` came back with: it falls back on a kept server when
        // Nord cannot be asked, and being told to stop looks like that.)
        if net::stop_waits() {
            survived_an_attempt();
            log::event("attempt", &format!("conn={conn} attempt {attempt} given up after {} ms, before a server was tried: a request to disconnect, to stop, or to change the kill switch is waiting", started.elapsed().as_millis()));
            return;
        }
        let from_kept = chosen.as_ref().ok().filter(|(_, limit)| *limit == REMEMBERED_HANDSHAKE).map(|(pick, _)| pick.station);
        let result = chosen.and_then(|(pick, limit)| {
            if limit == net::HANDSHAKE_TIMEOUT {
                named_by_nord = Some(pick.station);
            }
            update(&self.shared, &|s| s.step = Some(format!("handshake, {}", short(&pick.hostname))));
            note_clock(pick.clock_offset);
            match self.session.as_mut() {
                Some(s) => switch(s, &pick, limit)?,
                None => self.session = Some(connect(conn, &pick, &mut self.held, wanted, limit)?),
            }
            Ok(pick)
        });
        // Changes during the attempt were ours: the adapter coming
        // and going. Only later ones mean the network moved.
        net::network_changed();
        if net::authority_changed() {
            tell_lasting(&self.shared, "Nord's API now uses a certificate authority this version of smuga does not know. It still works, but please update smuga.");
        }
        // Lived to see it end, whichever way.
        survived_an_attempt();
        // Given up because a request to disconnect, to stop or to turn
        // the kill switch off is waiting: not the server's doing. Nothing
        // is concluded about the server and nothing is put off; the
        // request is the next thing read.
        if let Err(e) = &result {
            if net::cut_short(e) {
                log::event("attempt", &format!("conn={conn} attempt {attempt} given up after {} ms: a request to disconnect, to stop, or to change the kill switch is waiting", started.elapsed().as_millis()));
                return;
            }
        }
        // For `blocked`: servers that Nord named and that then said nothing.
        if let (Ok(pick), Some(_), Some(s)) = (&result, from_kept, self.session.as_mut()) {
            s.unconfirmed = Some(pick.clone());
        }
        if let (Err(_), Some(station)) = (&result, from_kept) {
            self.kept_tried.push(station);
            net::demote_server(&target, station);
        }
        // A kept server that said nothing is no reason to wait: the
        // next one, or Nord, is tried at once.
        let at_once = result.is_err() && from_kept.is_some();
        match (&result, named_by_nord) {
            (Ok(_), _) => {
                self.silent.clear();
                self.kept_tried.clear();
            }
            (Err(e), Some(station)) if format!("{e:#}").contains("no handshake") && !self.silent.contains(&station) => self.silent.push(station),
            _ => {}
        }
        match result {
            Ok(pick) => self.connected(conn, &target, &pick, attempt, started, switching, quantum, held_first),
            Err(e) => self.not_connected(conn, &label, attempt, started, at_once, &crate::proto::tidy(&format!("{e:#}"), 300)),
        }
    }

    /// The server to try, and how long to wait for its handshake.
    ///
    /// First, a server kept for this place (decided 2026-11-29): one
    /// that Nord listed or that worked within the last week. Nord's API
    /// is then not asked from our own address at all; the list is
    /// brought up to date through the tunnel once it is up. A kept
    /// server gets a short wait; a few are tried, one after another,
    /// and then Nord is asked as before.
    ///
    /// For "fastest" that holds only on a network Nord has been asked
    /// from (`position.rs`): where the computer is decides which city
    /// is fastest, and a kept server says nothing about that.
    ///
    /// With a tunnel up, the request to Nord goes through it. If Nord
    /// cannot be asked but the network is there (a route to the server
    /// exists), fall back on a kept server of any age, then on one kept
    /// for "fastest" on another network.
    fn choose(&self, conn: u32, target: &net::Target, switching: bool) -> Result<(net::Pick, Duration)> {
        // Which network this is: looked at when a connection starts
        // and kept while it lasts.
        let network = if switching { crate::position::network() } else { crate::position::note_network() };
        let home = crate::position::of(&network);
        let search = crate::locate::kept(&network);
        if !switching {
            // What the map shows is this network's.
            update(&self.shared, &|s| s.located = search.clone());
        }
        let fastest = matches!(target, net::Target::Fastest);
        // Is this network seen from where it was when its city was
        // learnt (`wan.rs`)? Asked only where something kept depends
        // on it, and not at all with `wan_check=0`.
        let sight = (!switching && fastest && home.is_some() && net::option("wan_check")).then(|| crate::wan::seen(&network));
        let moved = matches!(sight, Some((crate::wan::Seen::Changed, _)));
        if let Some((crate::wan::Seen::Changed, by)) = sight {
            log::event("position", &format!("conn={conn} {}: taken as a sign the computer may have moved with its router, so what is kept for the city is checked first", by.changed()));
        }
        let placed = !fastest || (home.is_some() && !moved);
        // Where the near city is found by timing, it is a search's
        // finding, and a search grows old (`locate.rs`): with none, or
        // an old one, the city is found again before anything kept for
        // it is used.
        let timing = fastest && !switching && net::setting("find_city").as_deref() == Some("timing");
        let search_old = timing && (moved || search.as_ref().is_none_or(|kept| kept.stale));
        if search_old && home.is_some() {
            log::event("attempt", &format!("conn={conn} the search that found this network's city is {}: its cities are timed again", if moved { "in doubt" } else if search.is_some() { "older than a search is kept good for" } else { "not kept" }));
        }
        let kept: Vec<(net::Pick, i64)> = match switching {
            true => Vec::new(),
            false => net::kept_servers(target).into_iter().filter(|(p, _)| !self.kept_tried.contains(&p.station) && helpers::best_route(p.station).is_ok()).collect(),
        };
        let again = ASK_NORD_NEXT.swap(false, std::sync::atomic::Ordering::Relaxed);
        if again {
            log::event("attempt", &format!("conn={conn} asked to ask Nord again: what is kept for this place is passed over"));
        }
        if fastest && !switching && !placed && !again {
            log::event("attempt", &format!("conn={conn} Nord has not been asked for the fastest server from this network{}, or the delay has since said the computer moved: asking now", if network.is_empty() { " (one with no router to tell it by)" } else { "" }));
        }
        if let Some((pick, age)) = kept.first().filter(|(_, age)| !again && placed && !search_old && self.kept_tried.len() < KEPT_TRIES && *age <= net::KEPT_FRESH_S && !net::flag("ask_nord_first")) {
            log::event("attempt", &format!("conn={conn} {}, kept for this place {} h ago: trying it without asking Nord's API{}", pick.hostname, age / 3600, if self.kept_tried.is_empty() { "" } else { " (the one before it did not answer)" }));
            return Ok((pick.clone(), REMEMBERED_HANDSHAKE));
        }
        if timing && self.kept_tried.len() < KEPT_TRIES {
            if let Some(pick) = self.by_timing(conn, &network, home.filter(|_| !again && !search_old).map(|p| p.city), again) {
                return Ok((pick, REMEMBERED_HANDSHAKE));
            }
        }
        // Nord picks "fastest" by the address the question comes
        // from. Through a tunnel that is the exit, not us, so it
        // offers the place we are already connected to. Ask instead
        // for the city it chose when asked from our own address on the
        // network this connection was started on.
        let asked = match (target, switching, home) {
            (net::Target::Fastest, true, Some(place)) => {
                log::event("attempt", &format!("conn={conn} connected already, so asking for the city Nord chose from our own address on this network (id {})", place.city));
                net::Target::City(place.city)
            }
            _ => target.clone(),
        };
        let from_nord = net::fetch_server(&asked);
        // Nord's answer to "fastest", asked from our own address, is
        // where this network is. Only that: not a server fallen back on.
        if let (true, false, Ok(pick)) = (fastest, switching, &from_nord) {
            crate::position::set(&network, pick.city_id);
        }
        let elsewhere = |tried: &[Ipv4Addr]| match fastest {
            true => net::kept_elsewhere().into_iter().map(|(pick, _)| pick).find(|p| !tried.contains(&p.station) && helpers::best_route(p.station).is_ok()),
            false => None,
        };
        from_nord.map(|pick| (pick, net::HANDSHAKE_TIMEOUT)).or_else(|e| match kept.into_iter().next() {
            Some((pick, _)) => {
                log::event("api", &format!("conn={conn} Nord's API did not answer; trying a server kept for this place, {}", pick.hostname));
                Ok((pick, REMEMBERED_HANDSHAKE))
            }
            // Never used this place, and Nord cannot be asked. For
            // "fastest" on a new network, a server that was the fastest
            // somewhere else: it works from anywhere. Then the copy of
            // Nord's whole list, if there is one.
            None if !switching => {
                let anywhere = || crate::store::whole()?.1.into_iter().find(|p| !p.virtual_location && p.kinds == 0 && !self.kept_tried.contains(&p.station) && helpers::best_route(p.station).is_ok());
                let listed = || {
                    let (age, listed) = crate::store::for_target(target, home.map(|p| p.city))?;
                    Some((age, listed.into_iter().find(|p| !self.kept_tried.contains(&p.station) && helpers::best_route(p.station).is_ok())?))
                };
                if let Some(pick) = elsewhere(&self.kept_tried) {
                    log::event("api", &format!("conn={conn} Nord's API did not answer and no server is kept for the fastest on this network; trying {}, kept on another network", pick.hostname));
                    Ok((pick, REMEMBERED_HANDSHAKE))
                } else if let Some((age, pick)) = listed() {
                    log::event("api", &format!("conn={conn} Nord's API did not answer and no server is kept for this place; trying {} from {} made {} days ago", pick.hostname, crate::store::source(), age / 86_400));
                    Ok((pick, REMEMBERED_HANDSHAKE))
                } else if let Some(pick) = anywhere().filter(|_| fastest) {
                    // Nothing says which city is near, and Nord cannot be
                    // asked. Any server carries traffic, and the request
                    // for Nord's list with it.
                    log::event("api", &format!("conn={conn} Nord's API did not answer and nothing says which city is near; trying {} ({}), from {}", pick.hostname, pick.place, crate::store::source()));
                    Ok((pick, REMEMBERED_HANDSHAKE))
                } else {
                    Err(e)
                }
            }
            None => Err(e),
        })
    }

    /// "Fastest" with `find_city=timing`: a server in the city that
    /// answers soonest from here, without asking Nord's API from our
    /// own address (`locate.rs`). The city is the network's, if it has
    /// one; else it is found now and becomes the network's. The server
    /// is from the copy of Nord's list: the least loaded there when the
    /// copy was made. None, and Nord is asked as ever, if there is no
    /// copy yet, nothing answered, or its servers there were all tried.
    fn by_timing(&self, conn: u32, network: &str, city: Option<u64>, anew: bool) -> Option<net::Pick> {
        let Some((age, servers)) = crate::store::whole() else {
            log::event("locate", &format!("conn={conn} find_city=timing, but there is no list of Nord's servers: asking Nord"));
            return None;
        };
        // A city found among the few built in is a rough answer. Once
        // Nord's own list is here, with four times the cities, it is
        // looked for again.
        let kept = crate::locate::kept(network);
        let rough = kept.as_ref().is_some_and(|kept| usize::from(kept.of) * 2 < crate::locate::cities(&servers).len());
        let city = city.filter(|_| !rough).or_else(|| {
            // An earlier search, grown old or in doubt, is checked before
            // every city is timed again; unless asked to start afresh.
            let found = self.find_city(conn, network, &servers, kept.as_ref().filter(|_| !rough && !anew));
            if found.is_none() {
                log::event("locate", &format!("conn={conn} no city could be timed: asking Nord"));
            }
            found
        })?;
        let pick = crate::store::choose(servers, &net::Target::City(city), None).into_iter().find(|p| !p.virtual_location && !self.kept_tried.contains(&p.station) && helpers::best_route(p.station).is_ok());
        match &pick {
            Some(pick) => log::event("attempt", &format!("conn={conn} {}, in the city found by timing, from {} made {} days ago: trying it without asking Nord's API", pick.hostname, crate::store::source(), age / 86_400)),
            None => log::event("locate", &format!("conn={conn} {} has no untried server in the city found by timing (id {city}): asking Nord", crate::store::source())),
        }
        pick
    }

    /// Find the network's city by timing, now: by checking `earlier`,
    /// a search made before, if there is one and it still holds; else
    /// by timing Nord's cities as if there had been none. What is
    /// found becomes the network's city, is kept (`locate.rs`), and is
    /// what the status shows. Nord's number for the city, or None.
    fn find_city(&self, conn: u32, network: &str, servers: &[net::Pick], earlier: Option<&crate::proto::Located>) -> Option<u64> {
        let mut say = |line: String| log::event("locate", &format!("conn={conn} {line}"));
        let found = match earlier.and_then(|earlier| crate::locate::check(servers, earlier, &mut say)) {
            Some(still) => still,
            None => {
                // The earlier search did not hold (or there was none):
                // what this network was known by is of where it was.
                if earlier.is_some() {
                    crate::wan::forget(network);
                }
                crate::locate::find(servers, &crate::position::cities_known(), &mut say)?
            }
        };
        crate::position::found(network, found.city, found.ms.ceil() as u32);
        crate::locate::keep(network, &found.record);
        update(&self.shared, &|s| s.located = Some(found.record.clone()));
        Some(found.city)
    }

    /// Someone asked which city is near (the map, on opening; `smuga
    /// locate`). What is kept for this network is shown; the cities are
    /// timed only as far as `how` allows, and never through a tunnel:
    /// from inside one, every city is timed from Nord's server and not
    /// from here.
    fn locate(&mut self, how: crate::proto::Seek, list: bool) {
        use crate::proto::Seek;
        let tunnel = self.session.is_some();
        // A connection keeps the network it was started on.
        let network = if tunnel { crate::position::network() } else { crate::position::note_network() };
        let kept = crate::locate::kept(&network);
        update(&self.shared, &|s| s.located = kept.clone());
        // An old search is as good as none to whoever would act on it;
        // it is still shown, marked old, to whoever only looks.
        let good = kept.as_ref().is_some_and(|kept| !kept.stale);
        let wanted = match how {
            Seek::Kept => !good && net::setting("find_city").as_deref() == Some("timing"),
            Seek::IfNone => !good,
            Seek::Anew => true,
        };
        // Only the one who asked outright is told why not.
        let decline = |why: &str| {
            if how != Seek::Kept {
                let why = why.to_owned();
                update(&self.shared, &|s| s.notice = Some(why.clone()));
            }
        };
        if !wanted {
            return;
        }
        if tunnel {
            return decline("The cities can be timed from here only while disconnected: through the VPN they would be timed from Nord's server.");
        }
        if self.located_at.is_some_and(|at| at.elapsed() < LOCATE_EVERY) {
            return decline("The cities were timed a moment ago; what was found is shown.");
        }
        // Not a connection: no number of its own.
        let conn = 0;
        // An administrator's say-so, given for this once, to ask Nord's API
        // from our own address: nothing else here ever does.
        if list && !crate::store::have_nords() {
            log::event("locate", &format!("conn={conn} asked to fetch Nord's list from this computer's own address first: there is no copy of it"));
            match crate::store::fetch_from_here() {
                Ok(servers) => log::event("list", &format!("Nord's list of servers fetched from our own address, as asked: {servers} servers")),
                Err(e) => {
                    log::event("list", &format!("Nord's list of servers not fetched: {e:#}"));
                    decline(&format!("Nord's list could not be fetched from this network ({}); timing the cities built into this program.", crate::proto::tidy(&format!("{e:#}"), 160)));
                }
            }
        }
        let Some((_, servers)) = crate::store::whole() else {
            return decline("There is no list of Nord's servers to time cities from.");
        };
        self.located_at = Some(Instant::now());
        log::event("locate", &format!("conn={conn} asked to time Nord's cities from this network ({how:?}), from {}", crate::store::source()));
        // Asked outright to time them all: all of them. Otherwise what
        // is kept, old as it is, is checked first.
        if self.find_city(conn, &network, &servers, kept.as_ref().filter(|_| how != Seek::Anew)).is_none() {
            return decline("Timing found no city from this network: either nothing answered, or something on the network answered in the servers' place. The log has the detail.");
        }
        if !crate::store::have_nords() {
            decline(NO_LIST_YET);
        }
    }

    /// Nord's list has come (`store::RENEWED`): the message that it had
    /// not is no longer true.
    fn list_news(&mut self) {
        if crate::store::RENEWED.swap(false, std::sync::atomic::Ordering::SeqCst) {
            update(&self.shared, &|s| withdraw(s, NO_LIST_YET));
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn connected(&mut self, conn: u32, target: &net::Target, pick: &net::Pick, attempt: u32, started: Instant, switching: bool, quantum: bool, held_first: bool) {
        let group = match target {
            net::Target::Group(g) => Some(g.clone()),
            _ => None,
        };
        net::lookups_work(true);
        net::remember_server(target, pick);
        // What the adapter was given, then whether names are found by it.
        self.publish_figures();
        if !switching {
            self.check_names(conn);
        }
        if let Some(i) = self.intent.as_mut() {
            i.pending = false;
        }
        if let Some(s) = self.session.as_mut() {
            s.settled();
            s.alternatives.clear();
            s.group = group.clone();
        }
        let engaged = self.guards_tunnel();
        crate::history::note(
            if switching { crate::history::Kind::Switch } else { crate::history::Kind::Connect },
            started.elapsed().as_millis(),
            0,
        );
        log::event(
            "connected",
            &format!(
                "conn={conn} host={} ip={} key={} place=\"{}\" load={}% took_ms={} attempt={attempt} post_quantum={} {}",
                pick.hostname,
                pick.station,
                pick.key,
                pick.place,
                pick.load,
                started.elapsed().as_millis(),
                if quantum { "yes" } else { "no" },
                match (switching, engaged, held_first) {
                    (true, true, _) => "switched on the same adapter; kill switch held throughout",
                    (true, false, _) => "switched on the same adapter; kill switch off",
                    (false, true, true) => "kill switch held from the request",
                    (false, true, false) => "kill switch engaged after the tunnel came up",
                    (false, false, _) => "kill switch off",
                }
            ),
        );
        update(&self.shared, &|s| {
            s.phase = Phase::Connected(pick.place.clone());
            s.session = true;
            s.at = pick.at;
            s.current = Some(Current { country: pick.country_id, city: pick.city_id, group: group.clone() });
            s.kill_switch_engaged = engaged;
        });
    }

    fn not_connected(&mut self, conn: u32, label: &str, attempt: u32, started: Instant, at_once: bool, why: &str) {
        log::event("error", &format!("conn={conn} attempt {attempt} failed after {} ms: {why}", started.elapsed().as_millis()));
        if self.session.is_some() {
            // A failed switch keeps the adapter and the rules: with the
            // kill switch on, the internet stays paused. It is not
            // retried; the user chooses.
            if let Some(i) = self.intent.as_mut() {
                i.pending = false;
            }
            let holding = self.guards_tunnel();
            update(&self.shared, &|s| {
                s.phase = Phase::Failed(why.to_owned());
                s.session = true;
                s.at = None;
                s.current = None;
                s.kill_switch_engaged = holding;
                s.notice = Some(if holding {
                    format!("Could not connect: {why}. Internet is paused; choose a server or Disconnect.")
                } else {
                    format!("Could not connect: {why}")
                });
            });
            return;
        }
        // No tunnel yet: keep the rules, try again soon. A failure within
        // half a second means there is no network to try on. Asking again
        // costs nothing, so ask often and be quick when the network
        // returns.
        let wait = if at_once {
            0
        } else if started.elapsed() < Duration::from_millis(500) {
            NO_NETWORK_RETRY
        } else {
            RETRY_AFTER[(attempt as usize - 1).min(RETRY_AFTER.len() - 1)]
        };
        if let Some(i) = self.intent.as_mut() {
            i.next = Instant::now() + Duration::from_secs(wait);
        }
        let holding = self.held.is_some();
        let blocked = self.blocked();
        log::event("waiting", &format!("next attempt in {wait} s; {}", if holding { "internet held closed" } else { "kill switch off, traffic not protected" }));
        update(&self.shared, &|s| {
            s.phase = Phase::Waiting(label.to_owned());
            s.session = true;
            s.at = None;
            s.current = None;
            s.kill_switch_engaged = holding;
            if let Some(text) = &blocked {
                s.notice = Some(text.clone());
            }
            // Said once, not at every retry.
            if attempt == 1 {
                s.notice = Some(if holding {
                    format!("Not connected yet ({why}). Internet is paused and I keep trying; Disconnect to stop.")
                } else {
                    format!("Not connected yet ({why}). Still trying. Traffic is NOT protected: the kill switch is off.")
                });
            }
        });
    }

    /// News from the tunnel since the last pass.
    fn tunnel_news(&mut self, by_backstop: bool) {
        let Some(s) = self.session.as_mut() else { return };
        let Some(up) = s.tunnel.poll() else { return };
        untold(by_backstop, "news from the tunnel");
        if up {
            s.settled();
        } else if s.down_since.is_none() {
            s.down_since = Some(Instant::now());
        }
        let place = s.place.clone();
        let holding = s.kill_switch.is_some();
        log::event("tunnel", if up { "exit node connected" } else { "exit node not answering" });
        update(&self.shared, &|sh| {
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

    /// The server has been silent long enough, so try the next similar
    /// one. One candidate per pass, so the menu stays usable.
    fn recover(&mut self) {
        let wanted = self.shared.lock().map(|s| s.recover).unwrap_or(false);
        let Some(s) = self.session.as_mut() else { return };
        let silent = s.down_since.map(|t| t.elapsed()).unwrap_or_default();
        if !wanted || s.gave_up || silent < RECOVER_AFTER {
            return;
        }
        let Some(pick) = s.alternatives.iter().find(|p| !s.tried.contains(&p.hostname)).cloned() else {
            s.gave_up = true;
            log::event("recover", &format!("no similar server left to try; still retrying {}", s.host));
            update(&self.shared, &|sh| {
                sh.notice = Some("No similar server to move to. Still retrying; choose another server or Disconnect.".to_owned());
            });
            return;
        };
        self.conn += 1;
        let conn = self.conn;
        let started = Instant::now();
        s.tried.push(pick.hostname.clone());
        log::event("recover", &format!("conn={conn} {} silent for {} s; trying {} ({})", s.host, silent.as_secs(), pick.hostname, pick.place));
        update(&self.shared, &|sh| sh.phase = Phase::Connecting(format!("{} (similar server)", pick.place)));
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
                update(&self.shared, &|sh| {
                    sh.phase = Phase::Connected(pick.place.clone());
                    sh.at = pick.at;
                    sh.current = Some(Current { country: pick.country_id, city: pick.city_id, group: group.clone() });
                    sh.notice = Some(format!("The server stopped answering. Moved to {} ({}).", pick.place, pick.hostname));
                });
            }
            Err(e) if net::cut_short(&e) => {
                log::event("recover", &format!("conn={conn} no longer waiting for {}: a request to disconnect, to stop, or to change the kill switch is waiting", pick.hostname));
            }
            Err(e) => {
                log::event("recover", &format!("conn={conn} {} did not answer: {e:#}", pick.hostname));
                update(&self.shared, &|sh| sh.phase = Phase::Reconnecting(pick.place.clone()));
            }
        }
    }

    /// Sample only while the server answers: the request goes through
    /// the tunnel.
    fn sample(&mut self) {
        let conn = self.conn;
        let target = self.intent.as_ref().map(|i| i.target.clone());
        let Some(s) = self.session.as_mut() else { return };
        let due = match s.sampled {
            None => s.since.elapsed() >= FIRST_SAMPLE_AFTER,
            Some(t) => t.elapsed() >= SAMPLE_EVERY,
        };
        if due && s.down_since.is_none() {
            if let Some((ms, usual)) = sample(conn, s, target.as_ref()) {
                let place = s.place.clone();
                // The search that found this city is refuted with it.
                update(&self.shared, &|sh| {
                    sh.located = None;
                    sh.notice = Some(format!("The delay to {place} is {ms} ms; {usual} ms is usual on this network. If this computer has moved, Disconnect and then Quick connect to find a nearer server."));
                });
            }
            let Some(s) = self.session.as_mut() else { return };
            // Nord's whole list, when it has grown old, on a thread of
            // its own; only while this tunnel answers.
            let answering = s.listed.is_some() && s.down_since.is_none();
            crate::store::TUNNEL_UP.store(answering, std::sync::atomic::Ordering::Relaxed);
            if answering {
                crate::store::refresh_if_due();
            }
            // With the sample and no oftener: a request to Nord each.
            self.confirm_kept();
        }
    }

    /// A connection made from the kept list rests on a key we held, not
    /// one Nord has just given. Once the tunnel carries a request, ask
    /// Nord (pinned, as always) whether that server still has that key
    /// and address. If Nord says otherwise, the entry is dropped and a
    /// server is asked for again: a key Nord has withdrawn is the one
    /// case in which someone else could be answering for the server.
    fn confirm_kept(&mut self) {
        let Some(s) = self.session.as_mut() else { return };
        // Only once the listing has shown that Nord can be asked.
        if s.listed.is_none() || s.down_since.is_some() {
            return;
        }
        let Some(pick) = s.unconfirmed.take() else { return };
        if pick.id == 0 {
            log::event("kept", &format!("{} was kept before servers' numbers were; it cannot be asked about by number", pick.hostname));
            return;
        }
        match net::confirm(&pick) {
            Ok(net::Confirmed::Same) => log::event("kept", &format!("{}: Nord gives the same key and address as were kept", pick.hostname)),
            Ok(net::Confirmed::NotListed) => {
                log::event("kept", &format!("{}: Nord no longer lists it as online; it answers, so the connection stays, and it will be tried last from now on", pick.hostname));
                if let Some(i) = self.intent.as_ref() {
                    net::demote_server(&i.target, pick.station);
                }
            }
            Ok(net::Confirmed::Differs(what)) => {
                log::event("error", &format!("{}: connected with the key and address kept for it, but {what}; dropping it and asking Nord for a server", pick.hostname));
                if let Some(i) = self.intent.as_mut() {
                    net::forget_server(&i.target, pick.station);
                    i.pending = true;
                    i.attempts = 0;
                    i.next = Instant::now();
                }
                update(&self.shared, &|sh| sh.notice = Some(format!("Nord no longer gives the details smuga had kept for {}. Moving to a server Nord names now.", short(&pick.hostname))));
            }
            Err(e) => {
                log::event("kept", &format!("{}: could not be confirmed with Nord yet ({e:#}); will ask again", pick.hostname));
                if let Some(s) = self.session.as_mut() {
                    s.unconfirmed = Some(pick);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// **The kill switch is off until someone turns it on**: with no
    /// settings saved, and with anything but its own line for "on". A
    /// new installation, asked to connect, closes nothing.
    #[test]
    fn the_kill_switch_is_off_unless_turned_on() {
        assert_eq!(settings_from(""), (false, true), "as it comes: off; moving to a similar server on");
        assert_eq!(settings_from("kill_switch=1\nrecover=1\ndns=nord\n"), (true, true));
        assert_eq!(settings_from("kill_switch=0\nrecover=0\n"), (false, false));
        assert_eq!(settings_from("  kill_switch=1  \r\n"), (true, true));
        for not_on in ["kill_switch=", "kill_switch=true", "kill_switch=on", "kill_switch = 1", "KILL_SWITCH=1", "kill_switch=11", "#kill_switch=1", "recover=1"] {
            assert!(!settings_from(not_on).0, "{not_on:?}");
        }
    }

    /// **A change to the kill switch is not left waiting behind a
    /// connection being tried**, on or off: with a server that does not
    /// answer, that try runs for most of a minute. Nor are a disconnect
    /// and a stop. What only asks or adds to the work does wait.
    #[test]
    fn a_change_to_the_kill_switch_ends_a_wait_whichever_way() {
        for command in [Command::KillSwitch(true), Command::KillSwitch(false), Command::Disconnect, Command::Quit] {
            assert!(command.stops_a_wait());
        }
        for command in [Command::Probe, Command::Wake, Command::Recover(true), Command::Dns("nord".to_owned()), Command::Connect(net::Target::Fastest, "a place".to_owned())] {
            assert!(!command.stops_a_wait());
        }
    }

    fn fresh() -> Mutex<Shared> {
        Mutex::new(Shared {
            phase: Phase::Disconnected,
            session: false,
            at: None,
            current: None,
            kill_switch: false,
            recover: false,
            kill_switch_engaged: false,
            notice: None,
            notices: 1000,
            last_notice: None,
            lasting_notice: None,
            step: None,
            stats: None,
            located: None,
            dns: Default::default(),
            dns_saved: String::new(),
            locates: 0,
            version: 1,
        })
    }

    fn said(shared: &Mutex<Shared>) -> Option<(u64, String)> {
        shared.lock().unwrap().last_notice.clone()
    }

    #[test]
    fn disconnect_takes_away_what_was_said_of_the_connection_only() {
        // As on the development computer: a connection that never came up.
        let shared = fresh();
        update(&shared, &|s| s.notice = Some("Not connected yet (x). Internet is paused and I keep trying; Disconnect to stop.".into()));
        assert_eq!(said(&shared), Some((1001, "Not connected yet (x). Internet is paused and I keep trying; Disconnect to stop.".into())));
        update(&shared, &disconnected);
        assert_eq!(said(&shared), None, "status still says what was said of the connection");
        assert_eq!(shared.lock().unwrap().phase, Phase::Disconnected);

        // A message about the program, then one about a connection.
        let shared = fresh();
        tell_lasting(&shared, "please update smuga");
        update(&shared, &|s| s.notice = Some("VPN connection lost.".into()));
        assert_eq!(said(&shared), Some((1002, "VPN connection lost.".into())));
        update(&shared, &disconnected);
        // The program's message back, under its own older number: a tray
        // shows a message only when the number goes up.
        assert_eq!(said(&shared), Some((1001, "please update smuga".into())));
        // The next message still counts as new.
        update(&shared, &|s| s.notice = Some("Kill switch could not be turned on: y".into()));
        assert_eq!(said(&shared).map(|(n, _)| n), Some(1003));

        // A later Disconnect with nothing more said keeps it too.
        update(&shared, &disconnected);
        assert_eq!(said(&shared), Some((1001, "please update smuga".into())));
    }

    #[test]
    fn the_list_coming_withdraws_the_message_that_it_had_not() {
        // As on the development computer: cities timed with no list, then the
        // list renewed through the tunnel.
        let shared = fresh();
        update(&shared, &|s| s.notice = Some(NO_LIST_YET.into()));
        update(&shared, &|s| withdraw(s, NO_LIST_YET));
        assert_eq!(said(&shared), None, "status still says there is no list");

        // A lasting message under it comes back, under its own number.
        let shared = fresh();
        tell_lasting(&shared, "please update smuga");
        update(&shared, &|s| s.notice = Some(NO_LIST_YET.into()));
        update(&shared, &|s| withdraw(s, NO_LIST_YET));
        assert_eq!(said(&shared), Some((1001, "please update smuga".into())));

        // Anything said since is left alone: only that message goes.
        let shared = fresh();
        update(&shared, &|s| s.notice = Some(NO_LIST_YET.into()));
        update(&shared, &|s| s.notice = Some("VPN connection lost.".into()));
        update(&shared, &|s| withdraw(s, NO_LIST_YET));
        assert_eq!(said(&shared), Some((1002, "VPN connection lost.".into())));
    }
}
