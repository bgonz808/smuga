//! Experiment 008: does a WFP kill switch hold when the tunnel drops?
//!
//! Sequence, with probes after each step:
//!   1. baseline            no tunnel, no kill switch
//!   2. tunnel up           one probe address routed through it (as in 007)
//!   3. kill switch on      tunnel still up
//!   4. tunnel dropped      kill switch still on  <- the case that matters
//!   5. kill switch off     back to baseline
//!
//! `--no-tunnel` skips 2 and 3 and needs no Nord key.
//!
//! Variants for the follow-up runs:
//!   --hold SECS                 stay in step 3 for SECS, probing every 15 s
//!   --peer IP:PORT              also probe a tailnet device at every step
//!   --engage-first              kill switch on BEFORE the tunnel connects
//!   --no-endpoint-permit        leave out the permit for the VPN server
//!   --no-tailscale-app-permit   leave out the permit for tailscaled.exe
//!   --renew-dhcp                force a DHCP renewal halfway through the hold
//!   --outbound-only             filter outbound connections only (first version)
//!
//! The kill switch blocks ALL other outbound connections on the machine
//! while it is engaged (steps 3 and 4, a few seconds each). Its rules are
//! in a dynamic WFP session and vanish if this process exits for any reason.

mod helpers;
mod wfp;

use std::{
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

const ADAPTER_NAME: &str = "smuga008";
const TAILSCALE_ALIAS: &str = "Tailscale";
const TAILSCALE_DAEMON: &str = r"C:\Program Files\Tailscale\tailscaled.exe";
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(45);
/// A well-known address that is NOT routed through the tunnel.
const OUTSIDE: &str = "1.1.1.1:443";
/// The same over IPv6, to see whether IPv6 survives the kill switch.
const OUTSIDE6: &str = "[2606:4700:4700::1111]:443";

/// What one round of probes saw.
#[derive(Debug, Clone, PartialEq)]
struct Probes {
    /// Nord's verdict on the probe address: Some(protected) or None if unreachable.
    nord: Option<bool>,
    /// TCP connect to an address outside the tunnel.
    outside: bool,
    /// The same over IPv6.
    outside6: bool,
    /// TCP connect to a listener on 127.0.0.1.
    loopback: bool,
    /// DNS answer from Tailscale's resolver.
    tailscale_dns: bool,
    /// TCP reach of a tailnet device; None when no `--peer` was given.
    peer: Option<bool>,
}

/// True if the device answered at all: a refused connection still proves
/// the packet crossed the tailnet and came back.
fn peer_reachable(addr: &SocketAddr) -> bool {
    match TcpStream::connect_timeout(addr, Duration::from_secs(4)) {
        Ok(_) => true,
        Err(e) => e.kind() == std::io::ErrorKind::ConnectionRefused,
    }
}

fn probe(probe_ip: Ipv4Addr, loopback: SocketAddr, peer: Option<SocketAddr>) -> Probes {
    let outside = OUTSIDE
        .parse::<SocketAddr>()
        .ok()
        .and_then(|a| TcpStream::connect_timeout(&a, Duration::from_secs(3)).ok())
        .is_some();
    let outside6 = OUTSIDE6
        .parse::<SocketAddr>()
        .ok()
        .and_then(|a| TcpStream::connect_timeout(&a, Duration::from_secs(3)).ok())
        .is_some();
    let loopback = TcpStream::connect_timeout(&loopback, Duration::from_secs(2)).is_ok();
    Probes {
        nord: insights(probe_ip).ok().map(|i| i.protected),
        outside,
        outside6,
        loopback,
        tailscale_dns: tailscale_dns(),
        peer: peer.as_ref().map(peer_reachable),
    }
}

/// One DNS query for example.com to Tailscale's resolver, 100.100.100.100.
fn tailscale_dns() -> bool {
    let query: &[u8] = &[
        0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3,
        b'c', b'o', b'm', 0, 0, 1, 0, 1,
    ];
    let Ok(sock) = UdpSocket::bind("0.0.0.0:0") else { return false };
    let _ = sock.set_read_timeout(Some(Duration::from_secs(2)));
    let mut buf = [0u8; 512];
    sock.send_to(query, "100.100.100.100:53").is_ok() && sock.recv(&mut buf).is_ok()
}

struct Tunnel {
    device: Device,
    borrowed: Option<Borrowed>,
    luid: u64,
    events: mpsc::Receiver<Box<Event>>,
}

impl Tunnel {
    /// Create the adapter, give it its address and route. No peer yet.
    fn create(key: telio_core::crypto::SecretKey, route: Ipv4Addr) -> Result<Self> {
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
        let mut tunnel = Tunnel { device, borrowed: None, luid, events: rx };
        // On any error below, dropping `tunnel` stops the device and
        // returns a borrowed address.
        if luid == 0 {
            bail!("could not get the adapter's LUID");
        }
        tunnel.borrowed = free_address(luid, LOCAL_TUNNEL_IPV4)?;
        retry(|| add_address(luid, LOCAL_TUNNEL_IPV4, 16))?;
        retry(|| add_route(luid, route, 32))?;
        Ok(tunnel)
    }

    /// Connect to the server and wait for the handshake.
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
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        let _ = self.device.disconnect_exit_nodes();
        self.device.stop();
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
    let mut no_tunnel = false;
    let mut hold = 0u64;
    let mut peer: Option<SocketAddr> = None;
    let mut engage_first = false;
    let mut endpoint_permit = true;
    let mut tailscale_app_permit = true;
    let mut outbound_only = false;
    let mut renew_dhcp = false;
    let mut out: Option<String> = None;
    let mut log: Option<String> = None;
    let mut it = std::env::args().skip(1);
    while let Some(a) = it.next() {
        match a.as_str() {
            "--no-tunnel" => no_tunnel = true,
            "--hold" => hold = it.next().context("--hold needs seconds")?.parse()?,
            "--peer" => peer = Some(it.next().context("--peer needs IP:PORT")?.parse()?),
            "--engage-first" => engage_first = true,
            "--no-endpoint-permit" => endpoint_permit = false,
            "--no-tailscale-app-permit" => tailscale_app_permit = false,
            "--outbound-only" => outbound_only = true,
            "--renew-dhcp" => renew_dhcp = true,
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

    let mut report = String::new();
    let failures: std::cell::RefCell<Vec<String>> = Default::default();
    macro_rules! say {
        ($($t:tt)*) => {{
            let line = format!($($t)*);
            println!("{line}");
            let _ = writeln!(report, "{line}");
        }};
    }

    let result = (|| -> Result<()> {
        say!("mode: {}", if no_tunnel { "kill switch only" } else { "tunnel and kill switch" });
        say!("order: {}", if engage_first { "kill switch first, then connect" } else { "connect first, then kill switch" });
        say!("permits left out: {}", match (endpoint_permit, tailscale_app_permit) {
            (true, true) => "none",
            (false, true) => "VPN server endpoint",
            (true, false) => "tailscaled.exe",
            (false, false) => "VPN server endpoint, tailscaled.exe",
        });
        say!("layers: {}", if outbound_only { "outbound only" } else { "outbound and inbound" });
        say!("hold: {hold} s; tailnet device probe: {}", if peer.is_some() { "yes" } else { "no" });

        let listener = TcpListener::bind("127.0.0.1:0")?;
        let loopback = listener.local_addr()?;
        let probe_ip = (API_HOST, 443)
            .to_socket_addrs()?
            .find_map(|a| match a.ip() {
                IpAddr::V4(v4) => Some(v4),
                IpAddr::V6(_) => None,
            })
            .context("no IPv4 address for the API host")?;

        // Everything that needs name resolution happens before the kill
        // switch, which blocks DNS along with everything else.
        let tunnel_inputs = if no_tunnel {
            None
        } else {
            let key = load_cached_key()?
                .context("no cached NordLynx key; run experiment 007 once to create it")?;
            // The lookup can time out on a poor link; nothing is blocked yet.
            let mut found = fetch_server();
            for _ in 0..3 {
                if found.is_ok() {
                    break;
                }
                std::thread::sleep(Duration::from_secs(3));
                found = fetch_server();
            }
            let (hostname, station, server_key) = found?;
            say!("server: {hostname}");
            Some((station, server_key, key))
        };

        let check = |step: &str, got: &Probes, want: &Probes, report: &mut String| {
            let ok = got == want;
            let line = format!(
                "{step}: nord={:?} outside={} outside6={} loopback={} tailscale_dns={} peer={:?} -> {}",
                got.nord, got.outside, got.outside6, got.loopback, got.tailscale_dns, got.peer,
                if ok { "as expected" } else { "UNEXPECTED" }
            );
            println!("{line}");
            let _ = writeln!(report, "{line}");
            if !ok {
                let line = format!("    expected: nord={:?} outside={} outside6={} loopback={} tailscale_dns={} peer={:?}",
                    want.nord, want.outside, want.outside6, want.loopback, want.tailscale_dns, want.peer);
                println!("{line}");
                let _ = writeln!(report, "{line}");
                failures.borrow_mut().push(step.to_owned());
            }
        };

        // 1. Baseline. Whatever Tailscale does now is what it must keep doing.
        let base = probe(probe_ip, loopback, peer);
        let tailscale = base.tailscale_dns;
        let peer_base = base.peer;
        say!("tailscale resolver answering at baseline: {tailscale}{}",
            if tailscale { "" } else { " (Tailscale coexistence is NOT tested by this run)" });
        if peer_base == Some(false) {
            say!("tailnet device NOT reachable at baseline (its probe proves nothing in this run)");
        }
        let ipv6_base = base.outside6;
        say!("IPv6 reachable at baseline: {ipv6_base}");
        // IPv6 outside the tunnel is reachable exactly when IPv4 is, if
        // the network has IPv6 at all.
        let want = |nord: Option<bool>, outside: bool| Probes {
            nord, outside, outside6: outside && ipv6_base, loopback: true, tailscale_dns: tailscale, peer: peer_base,
        };
        check("1 baseline", &base, &want(Some(false), true), &mut report);

        let mut policy = wfp::Policy { dhcp: true, outbound_only, ..Default::default() };
        if let Some(luid) = wfp::luid_by_alias(TAILSCALE_ALIAS) {
            policy.interfaces.push((TAILSCALE_ALIAS.to_owned(), luid));
        }
        let daemon = PathBuf::from(TAILSCALE_DAEMON);
        if tailscale_app_permit && daemon.exists() {
            policy.apps.push(daemon);
        }

        // The first packets can lag the connected event.
        let settle = || {
            let mut got = probe(probe_ip, loopback, peer);
            for _ in 0..4 {
                if got.nord == Some(true) {
                    break;
                }
                std::thread::sleep(Duration::from_secs(2));
                got = probe(probe_ip, loopback, peer);
            }
            got
        };

        // 2 and 3. Tunnel up and kill switch on, in either order. While the
        // kill switch is on, the rest of the machine has no outbound
        // connectivity.
        let mut tunnel = None;
        let mut connected = false;
        let engaged_at;
        let ks;
        if let Some((station, server_key, key)) = tunnel_inputs {
            let mut t = Tunnel::create(key, probe_ip)?;
            policy.interfaces.push((ADAPTER_NAME.to_owned(), t.luid));
            if let (true, IpAddr::V4(v4)) = (endpoint_permit, station) {
                policy.udp_endpoints.push(SocketAddrV4::new(v4, WIREGUARD_PORT));
            }
            if engage_first {
                engaged_at = Instant::now();
                ks = wfp::KillSwitch::engage(&policy)?;
                say!("kill switch engaged: {} filters", ks.filters);
                match t.connect(station, server_key) {
                    Ok(()) => connected = true,
                    Err(e) => {
                        say!("2 connect under kill switch: FAILED ({e:#})");
                        failures.borrow_mut().push("2 connect under kill switch".to_owned());
                    }
                }
            } else {
                t.connect(station, server_key)?;
                connected = true;
                check("2 tunnel up", &settle(), &want(Some(true), true), &mut report);
                engaged_at = Instant::now();
                ks = wfp::KillSwitch::engage(&policy)?;
                say!("kill switch engaged: {} filters", ks.filters);
            }
            tunnel = Some(t);
        } else {
            engaged_at = Instant::now();
            ks = wfp::KillSwitch::engage(&policy)?;
            say!("kill switch engaged: {} filters", ks.filters);
        }

        if connected {
            check("3 kill switch on, tunnel up", &settle(), &want(Some(true), false), &mut report);
            // Hold: long enough to cross WireGuard rekeys (every 120 s).
            let hold_start = Instant::now();
            let mut next = 15;
            let mut renewed = !renew_dhcp;
            while next <= hold {
                if !renewed && next * 2 > hold {
                    renewed = true;
                    // Output is not kept: it contains addresses.
                    let ok = std::process::Command::new("ipconfig")
                        .arg("/renew")
                        .output()
                        .map(|o| o.status.success())
                        .unwrap_or(false);
                    say!("3 forced DHCP renewal under the kill switch: {}", if ok { "succeeded" } else { "FAILED" });
                    if !ok {
                        failures.borrow_mut().push("3 DHCP renewal".to_owned());
                    }
                }
                let due = Duration::from_secs(next);
                if let Some(wait) = due.checked_sub(hold_start.elapsed()) {
                    std::thread::sleep(wait);
                }
                check(&format!("3 hold +{next} s"), &probe(probe_ip, loopback, peer),
                    &want(Some(true), false), &mut report);
                next += 15;
            }
        }

        // 4. Drop the tunnel with the kill switch still on. The probe
        // address now routes over the normal network again, and must be
        // blocked rather than answer "protected: false".
        drop(tunnel.take());
        check("4 kill switch on, tunnel dropped", &probe(probe_ip, loopback, peer),
            &want(None, false), &mut report);

        // 5. Kill switch off.
        drop(ks);
        say!("kill switch released after {:.1} s", engaged_at.elapsed().as_secs_f64());
        check("5 kill switch off", &probe(probe_ip, loopback, peer),
            &want(Some(false), true), &mut report);
        Ok(())
    })();

    if let Err(e) = &result {
        let _ = writeln!(report, "error: {e:#}");
    }
    let failures = failures.into_inner();
    let pass = result.is_ok() && failures.is_empty();
    if !failures.is_empty() {
        let _ = writeln!(report, "unexpected at: {}", failures.join("; "));
    }
    let verdict = format!("result: {}", if pass { "PASS" } else { "FAIL" });
    println!("{verdict}");
    let _ = writeln!(report, "{verdict}");
    if let Some(path) = &out {
        std::fs::write(path, &report).with_context(|| format!("cannot write {path}"))?;
    }
    result?;
    if !pass {
        bail!("one or more steps did not behave as expected");
    }
    Ok(())
}
