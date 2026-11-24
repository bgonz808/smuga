//! Experiment 011: does the tunnel carry ALL traffic, and does DNS stay in it?
//!
//! Sequence, with probes after each step:
//!   1. baseline
//!   2. tunnel up, carrying everything (two half-default routes), with
//!      Nord's resolvers set on the tunnel adapter
//!   3. kill switch on, with DNS rules   <- other programs keep working,
//!                                          through the tunnel
//!   4. tunnel dropped, kill switch on   <- nothing may leave
//!   5. kill switch off
//!
//! Options:
//!   --hold SECS          stay in step 3 for SECS, probing every 15 s
//!   --peer IP:PORT       also probe a tailnet device at every step
//!   --endpoint-route     add a host route for the VPN server through the
//!                        normal gateway (in case the driver does not keep
//!                        its own packets out of the tunnel)
//!   --no-dll-defences    skip the restricted DLL search and preload
//!
//! Unlike 008, the rest of the machine is NOT cut off in step 3: its
//! traffic moves into the tunnel. Open connections are reset at steps 2
//! to 5, and step 4 blocks everything for a few seconds.

mod helpers;
mod wfp;

use std::{
    cell::RefCell,
    fmt::Write as _,
    net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream, ToSocketAddrs, UdpSocket},
    path::PathBuf,
    sync::{mpsc, Arc},
    time::{Duration, Instant},
};

use anyhow::{anyhow, bail, Context, Result};
use telio_core::{
    connection_config::VpnConnectionConfigBuilder,
    defaults_builder::FeaturesDefaultsBuilder,
    device::{Device, DeviceConfig},
    telio_model::{constants::LOCAL_TUNNEL_IPV4, event::Event, mesh::NodeState},
    telio_wg::AdapterType,
};

use helpers::*;

const ADAPTER_NAME: &str = "smuga011";
const TAILSCALE_ALIAS: &str = "Tailscale";
const TAILSCALE_DAEMON: &str = r"C:\Program Files\Tailscale\tailscaled.exe";
const TAILSCALE_RESOLVER: Ipv4Addr = Ipv4Addr::new(100, 100, 100, 100);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(45);
/// Nord's resolvers, as hard-coded in nordvpnlite's `config.rs`.
const NORD_DNS: [Ipv4Addr; 2] = [Ipv4Addr::new(103, 86, 96, 100), Ipv4Addr::new(103, 86, 99, 100)];
/// A well-known address, for "does ordinary traffic get out?".
const OUTSIDE: &str = "1.1.1.1:443";
/// A public resolver that is NOT one of the permitted ones.
const OTHER_DNS: Ipv4Addr = Ipv4Addr::new(9, 9, 9, 9);

/// What one round of probes saw.
#[derive(Debug, Clone, PartialEq)]
struct Probes {
    /// Nord's verdict on our traffic: Some(protected), or None if unreachable.
    nord: Option<bool>,
    /// TCP connect to an ordinary outside address.
    outside: bool,
    /// The system resolver resolves a name it cannot have cached.
    dns_system: bool,
    /// A direct query to Nord's resolver is answered.
    dns_tunnel: bool,
    /// A direct query to another public resolver is answered.
    dns_other: bool,
    /// A direct query to the local network's gateway is answered.
    dns_lan: bool,
    /// A direct query to Tailscale's resolver is answered.
    dns_tailscale: bool,
    /// TCP reach of a tailnet device; None when no `--peer` was given.
    peer: Option<bool>,
    /// TCP connect to a listener on 127.0.0.1.
    loopback: bool,
}

/// One DNS query for an A record. True if any response came back.
fn dns_answers(server: Ipv4Addr) -> bool {
    let query: &[u8] = &[
        0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3,
        b'c', b'o', b'm', 0, 0, 1, 0, 1,
    ];
    let Ok(sock) = UdpSocket::bind("0.0.0.0:0") else { return false };
    let _ = sock.set_read_timeout(Some(Duration::from_secs(2)));
    let mut buf = [0u8; 512];
    sock.send_to(query, (server, 53)).is_ok() && sock.recv(&mut buf).is_ok()
}

/// Resolve a fresh name through Windows' own resolver. nip.io answers any
/// name of this shape, so the label makes each lookup uncacheable.
fn system_dns() -> bool {
    use std::sync::atomic::{AtomicU32, Ordering};
    static N: AtomicU32 = AtomicU32::new(0);
    let n = N.fetch_add(1, Ordering::Relaxed);
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let name = format!("smuga{t}x{n}.10.0.0.1.nip.io:443");
    name.to_socket_addrs().map(|mut a| a.next().is_some()).unwrap_or(false)
}

fn peer_reachable(addr: &SocketAddr) -> bool {
    match TcpStream::connect_timeout(addr, Duration::from_secs(4)) {
        Ok(_) => true,
        Err(e) => e.kind() == std::io::ErrorKind::ConnectionRefused,
    }
}

struct Targets {
    probe_ip: Ipv4Addr,
    loopback: SocketAddr,
    gateway: Ipv4Addr,
    peer: Option<SocketAddr>,
}

fn probe(t: &Targets) -> Probes {
    let outside = OUTSIDE
        .parse::<SocketAddr>()
        .ok()
        .and_then(|a| TcpStream::connect_timeout(&a, Duration::from_secs(3)).ok())
        .is_some();
    Probes {
        nord: insights(t.probe_ip).ok().map(|i| i.protected),
        outside,
        dns_system: system_dns(),
        dns_tunnel: dns_answers(NORD_DNS[0]),
        dns_other: dns_answers(OTHER_DNS),
        dns_lan: dns_answers(t.gateway),
        dns_tailscale: dns_answers(TAILSCALE_RESOLVER),
        peer: t.peer.as_ref().map(peer_reachable),
        loopback: TcpStream::connect_timeout(&t.loopback, Duration::from_secs(2)).is_ok(),
    }
}

fn show(p: &Probes) -> String {
    format!(
        "nord={:?} outside={} dns[system={} nord={} other={} lan={} tailscale={}] peer={:?} loopback={}",
        p.nord, p.outside, p.dns_system, p.dns_tunnel, p.dns_other, p.dns_lan, p.dns_tailscale, p.peer, p.loopback
    )
}

/// The two DLL defences from experiment 009, applied to the real pair.
fn dll_defences() -> Result<String> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::System::LibraryLoader::{
        LoadLibraryExW, SetDefaultDllDirectories, LOAD_LIBRARY_SEARCH_APPLICATION_DIR,
        LOAD_LIBRARY_SEARCH_SYSTEM32,
    };
    let dll = std::env::current_exe()?
        .parent()
        .context("exe has no folder")?
        .join("wireguard.dll");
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
    Ok("restricted search and preload by full path".to_owned())
}

struct Tunnel {
    device: Device,
    borrowed: Option<Borrowed>,
    luid: u64,
    events: mpsc::Receiver<Box<Event>>,
    /// Host route for the VPN server, if we added one: (adapter, server, gateway).
    endpoint_route: Option<(u64, Ipv4Addr, Ipv4Addr)>,
}

impl Tunnel {
    fn create(key: telio_core::crypto::SecretKey) -> Result<Self> {
        let (tx, rx) = mpsc::channel::<Box<Event>>();
        let features = Arc::new(FeaturesDefaultsBuilder::new()).build();
        let mut device = Device::new(
            features,
            move |event: Box<Event>| {
                let _ = tx.send(event);
            },
            None,
        )
        .map_err(|e| anyhow!("Device::new failed: {e:?}"))?;
        device
            .start(DeviceConfig {
                private_key: key,
                name: Some(ADAPTER_NAME.to_owned()),
                adapter: AdapterType::WindowsNativeWg,
                ..Default::default()
            })
            .map_err(|e| anyhow!("device start failed (is wireguard.dll beside the exe?): {e:?}"))?;

        let luid = device.get_adapter_luid();
        let mut tunnel = Tunnel { device, borrowed: None, luid, events: rx, endpoint_route: None };
        if luid == 0 {
            bail!("could not get the adapter's LUID");
        }
        tunnel.borrowed = free_address(luid, LOCAL_TUNNEL_IPV4)?;
        retry(|| add_address(luid, LOCAL_TUNNEL_IPV4, 16))?;
        Ok(tunnel)
    }

    fn connect(&mut self, station: IpAddr, server_key: telio_core::crypto::PublicKey) -> Result<()> {
        let config = Arc::new(VpnConnectionConfigBuilder::new(
            server_key,
            SocketAddr::new(station, WIREGUARD_PORT),
        ))
        .build();
        let started = Instant::now();
        self.device
            .connect_exit_node(config)
            .map_err(|e| anyhow!("connect failed: {e:?}"))?;
        loop {
            let left = HANDSHAKE_TIMEOUT
                .checked_sub(started.elapsed())
                .context("no handshake within the timeout")?;
            match self.events.recv_timeout(left) {
                Ok(event) => {
                    if let Event::Node { body } = *event {
                        if body.is_exit && body.state == NodeState::Connected {
                            return Ok(());
                        }
                    }
                }
                Err(_) => bail!("no handshake within {} s", HANDSHAKE_TIMEOUT.as_secs()),
            }
        }
    }

    /// Send everything through the tunnel: two half-default routes, which
    /// outrank the normal default route without replacing it.
    fn take_all_traffic(&mut self, endpoint: Option<(u64, Ipv4Addr, Ipv4Addr)>) -> Result<()> {
        if let Some((luid, server, gateway)) = endpoint {
            add_route_via(luid, server, 32, gateway)?;
            self.endpoint_route = endpoint;
        }
        let luid = self.luid;
        retry(|| add_route(luid, Ipv4Addr::new(0, 0, 0, 0), 1))?;
        retry(|| add_route(luid, Ipv4Addr::new(128, 0, 0, 0), 1))?;
        set_dns(luid, &NORD_DNS)
    }
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        let _ = self.device.disconnect_exit_nodes();
        self.device.stop();
        if let Some((luid, server, gateway)) = self.endpoint_route.take() {
            delete_route_via(luid, server, 32, gateway);
        }
        if let Some(b) = self.borrowed.take() {
            if let Err(e) = retry(|| add_address(b.luid, LOCAL_TUNNEL_IPV4, b.prefix)) {
                eprintln!("WARNING: tunnel address not returned to the idle adapter: {e:#}");
            }
        }
    }
}

fn main() {
    if let Err(e) = run() {
        eprintln!("FAILED: {e:#}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let mut hold = 0u64;
    let mut peer: Option<SocketAddr> = None;
    let mut endpoint_route = false;
    let mut defences = true;
    let mut out: Option<String> = None;
    let mut log: Option<String> = None;
    let mut it = std::env::args().skip(1);
    while let Some(a) = it.next() {
        match a.as_str() {
            "--hold" => hold = it.next().context("--hold needs seconds")?.parse()?,
            "--peer" => peer = Some(it.next().context("--peer needs IP:PORT")?.parse()?),
            "--endpoint-route" => endpoint_route = true,
            "--no-dll-defences" => defences = false,
            "--out" => out = Some(it.next().context("--out needs a path")?),
            "--log" => log = Some(it.next().context("--log needs a path")?),
            other => bail!("unknown argument {other}; see the top of main.rs"),
        }
    }
    if !is_elevated() {
        bail!("run from an elevated (administrator) shell: firewall rules need it");
    }
    if let Some(path) = &log {
        let file = std::fs::File::create(path).with_context(|| format!("cannot create {path}"))?;
        tracing_subscriber::fmt()
            .with_writer(std::sync::Mutex::new(file))
            .with_ansi(false)
            .with_max_level(tracing::Level::INFO)
            .init();
    }

    let report = RefCell::new(String::new());
    let failures: RefCell<Vec<String>> = Default::default();
    let say = |line: String| {
        println!("{line}");
        let _ = writeln!(report.borrow_mut(), "{line}");
    };
    let check = |step: &str, got: &Probes, want: &Probes| {
        let ok = got == want;
        say(format!("{step}: {} -> {}", show(got), if ok { "as expected" } else { "UNEXPECTED" }));
        if !ok {
            say(format!("    expected: {}", show(want)));
            failures.borrow_mut().push(step.to_owned());
        }
    };

    let result = (|| -> Result<()> {
        say(format!("DLL defences: {}", if defences { dll_defences()? } else { "off".to_owned() }));
        say(format!(
            "VPN server route: {}",
            if endpoint_route { "explicit host route through the normal gateway" } else { "none (left to the driver)" }
        ));

        let listener = TcpListener::bind("127.0.0.1:0")?;
        let probe_ip = (API_HOST, 443)
            .to_socket_addrs()?
            .find_map(|a| match a.ip() {
                IpAddr::V4(v4) => Some(v4),
                IpAddr::V6(_) => None,
            })
            .context("no IPv4 address for the API host")?;
        // The normal network's adapter and gateway, read before we change routes.
        let (physical, gateway) = best_route(Ipv4Addr::new(1, 1, 1, 1))?;
        let targets = Targets { probe_ip, loopback: listener.local_addr()?, gateway, peer };

        let key = load_cached_key()?
            .context("no cached NordLynx key; run experiment 007 once to create it")?;
        let mut found = fetch_server();
        for _ in 0..3 {
            if found.is_ok() {
                break;
            }
            std::thread::sleep(Duration::from_secs(3));
            found = fetch_server();
        }
        let (hostname, station, server_key) = found?;
        let IpAddr::V4(station_v4) = station else { bail!("server has no IPv4 address") };
        say(format!("server: {hostname}"));

        // 1. Baseline. DNS and Tailscale probes must return to these values.
        let base = probe(&targets);
        check("1 baseline", &base, &Probes { nord: Some(false), outside: true, loopback: true, ..base.clone() });
        if !base.dns_system {
            say("    note: the system resolver probe fails at baseline, so it proves nothing in this run".to_owned());
        }
        // The first packets can lag the connected event.
        let settle = || {
            let mut got = probe(&targets);
            for _ in 0..4 {
                if got.nord == Some(true) {
                    break;
                }
                std::thread::sleep(Duration::from_secs(2));
                got = probe(&targets);
            }
            got
        };

        // 2. Tunnel up, carrying everything.
        let mut tunnel = Tunnel::create(key)?;
        tunnel.connect(station, server_key)?;
        tunnel.take_all_traffic(endpoint_route.then_some((physical, station_v4, gateway)))?;
        // Everything now goes through the tunnel, including other
        // resolvers. The gateway is still on the local network.
        let through = Probes {
            nord: Some(true),
            outside: true,
            dns_system: base.dns_system,
            dns_tunnel: true,
            dns_other: true,
            ..base.clone()
        };
        let got = settle();
        check("2 tunnel up, all traffic", &got, &through);
        if got.nord != Some(true) {
            // Do not hold the machine on a tunnel that carries nothing.
            bail!("the tunnel carries no traffic with all routes through it; stopping");
        }

        // 3. Kill switch on, with DNS rules.
        let mut policy = wfp::Policy { dhcp: true, ..Default::default() };
        policy.interfaces.push((ADAPTER_NAME.to_owned(), tunnel.luid));
        policy.udp_endpoints.push(SocketAddrV4::new(station_v4, WIREGUARD_PORT));
        policy.dns_servers.extend(NORD_DNS.map(|s| (s, tunnel.luid)));
        if let Some(luid) = wfp::luid_by_alias(TAILSCALE_ALIAS) {
            policy.interfaces.push((TAILSCALE_ALIAS.to_owned(), luid));
            policy.dns_servers.push((TAILSCALE_RESOLVER, luid));
        }
        let daemon = PathBuf::from(TAILSCALE_DAEMON);
        if daemon.exists() {
            policy.apps.push(daemon);
        }
        let engaged_at = Instant::now();
        let ks = wfp::KillSwitch::engage(&policy)?;
        say(format!("kill switch engaged: {} filters", ks.filters));
        // Other resolvers and the local gateway's resolver are now refused.
        let locked = Probes { dns_other: false, dns_lan: false, ..through.clone() };
        check("3 kill switch on", &settle(), &locked);
        let hold_start = Instant::now();
        let mut next = 15;
        while next <= hold {
            if let Some(wait) = Duration::from_secs(next).checked_sub(hold_start.elapsed()) {
                std::thread::sleep(wait);
            }
            check(&format!("3 hold +{next} s"), &probe(&targets), &locked);
            next += 15;
        }

        // 4. Tunnel dropped with the kill switch on: nothing may leave.
        drop(tunnel);
        let dark = Probes {
            nord: None,
            outside: false,
            dns_system: false,
            dns_tunnel: false,
            dns_other: false,
            dns_lan: false,
            ..base.clone()
        };
        check("4 kill switch on, tunnel dropped", &probe(&targets), &dark);

        // 5. Kill switch off.
        drop(ks);
        say(format!("kill switch released after {:.1} s", engaged_at.elapsed().as_secs_f64()));
        let mut got = probe(&targets);
        for _ in 0..4 {
            if got == base {
                break;
            }
            std::thread::sleep(Duration::from_secs(2));
            got = probe(&targets);
        }
        check("5 kill switch off", &got, &base);
        Ok(())
    })();

    if let Err(e) = &result {
        say(format!("error: {e:#}"));
    }
    let failures = failures.into_inner();
    let pass = result.is_ok() && failures.is_empty();
    if !failures.is_empty() {
        say(format!("unexpected at: {}", failures.join("; ")));
    }
    say(format!("result: {}", if pass { "PASS" } else { "FAIL" }));
    if let Some(path) = &out {
        std::fs::write(path, report.borrow().as_str()).with_context(|| format!("cannot write {path}"))?;
    }
    result?;
    if !pass {
        bail!("one or more steps did not behave as expected");
    }
    Ok(())
}
