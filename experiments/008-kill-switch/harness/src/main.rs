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

/// What one round of probes saw.
#[derive(Debug, Clone, PartialEq)]
struct Probes {
    /// Nord's verdict on the probe address: Some(protected) or None if unreachable.
    nord: Option<bool>,
    /// TCP connect to an address outside the tunnel.
    outside: bool,
    /// TCP connect to a listener on 127.0.0.1.
    loopback: bool,
    /// DNS answer from Tailscale's resolver.
    tailscale_dns: bool,
}

fn probe(probe_ip: Ipv4Addr, loopback: SocketAddr) -> Probes {
    let outside = OUTSIDE
        .parse::<SocketAddr>()
        .ok()
        .and_then(|a| TcpStream::connect_timeout(&a, Duration::from_secs(3)).ok())
        .is_some();
    let loopback = TcpStream::connect_timeout(&loopback, Duration::from_secs(2)).is_ok();
    Probes {
        nord: insights(probe_ip).ok().map(|i| i.protected),
        outside,
        loopback,
        tailscale_dns: tailscale_dns(),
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
}

impl Tunnel {
    fn up(station: IpAddr, server_key: telio_core::crypto::PublicKey, key: telio_core::crypto::SecretKey, route: Ipv4Addr) -> Result<Self> {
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
        let mut tunnel = Tunnel { device, borrowed: None, luid };
        // On any error below, dropping `tunnel` stops the device and
        // returns a borrowed address.
        if luid == 0 {
            bail!("could not get the adapter's LUID");
        }
        tunnel.borrowed = free_address(luid, LOCAL_TUNNEL_IPV4)?;
        retry(|| add_address(luid, LOCAL_TUNNEL_IPV4, 16))?;
        retry(|| add_route(luid, route, 32))?;

        let config = Arc::new(VpnConnectionConfigBuilder::new(
            server_key,
            SocketAddr::new(station, WIREGUARD_PORT),
        ))
        .build();
        let started = Instant::now();
        tunnel
            .device
            .connect_exit_node(config)
            .map_err(|e| anyhow!("connect failed: {e:?}"))?;
        loop {
            let left = HANDSHAKE_TIMEOUT
                .checked_sub(started.elapsed())
                .context("no handshake within the timeout")?;
            match rx.recv_timeout(left) {
                Ok(event) => {
                    if let Event::Node { body } = *event {
                        if body.is_exit && body.state == NodeState::Connected {
                            return Ok(tunnel);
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
    let mut out: Option<String> = None;
    let mut log: Option<String> = None;
    let mut it = std::env::args().skip(1);
    while let Some(a) = it.next() {
        match a.as_str() {
            "--no-tunnel" => no_tunnel = true,
            "--out" => out = Some(it.next().context("--out needs a path")?),
            "--log" => log = Some(it.next().context("--log needs a path")?),
            other => bail!("unknown argument {other}; use [--no-tunnel] [--out FILE] [--log FILE]"),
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
    let mut failures: Vec<String> = Vec::new();
    macro_rules! say {
        ($($t:tt)*) => {{
            let line = format!($($t)*);
            println!("{line}");
            let _ = writeln!(report, "{line}");
        }};
    }

    let result = (|| -> Result<()> {
        say!("mode: {}", if no_tunnel { "kill switch only" } else { "tunnel and kill switch" });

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
            let (hostname, station, server_key) = fetch_server()?;
            say!("server: {hostname}");
            Some((station, server_key, key))
        };

        let mut check = |step: &str, got: &Probes, want: &Probes, report: &mut String| {
            let ok = got == want;
            let line = format!(
                "{step}: nord={:?} outside={} loopback={} tailscale_dns={} -> {}",
                got.nord, got.outside, got.loopback, got.tailscale_dns,
                if ok { "as expected" } else { "UNEXPECTED" }
            );
            println!("{line}");
            let _ = writeln!(report, "{line}");
            if !ok {
                let line = format!("    expected: nord={:?} outside={} loopback={} tailscale_dns={}",
                    want.nord, want.outside, want.loopback, want.tailscale_dns);
                println!("{line}");
                let _ = writeln!(report, "{line}");
                failures.push(step.to_owned());
            }
        };

        // 1. Baseline. Whatever Tailscale does now is what it must keep doing.
        let base = probe(probe_ip, loopback);
        let tailscale = base.tailscale_dns;
        say!("tailscale resolver answering at baseline: {tailscale}{}",
            if tailscale { "" } else { " (Tailscale coexistence is NOT tested by this run)" });
        check("1 baseline", &base,
            &Probes { nord: Some(false), outside: true, loopback: true, tailscale_dns: tailscale }, &mut report);

        let mut policy = wfp::Policy { dhcp: true, ..Default::default() };
        if let Some(luid) = wfp::luid_by_alias(TAILSCALE_ALIAS) {
            policy.interfaces.push((TAILSCALE_ALIAS.to_owned(), luid));
        }
        let daemon = PathBuf::from(TAILSCALE_DAEMON);
        if daemon.exists() {
            policy.apps.push(daemon);
        }

        // 2. Tunnel up.
        let mut tunnel = None;
        if let Some((station, server_key, key)) = tunnel_inputs {
            let t = Tunnel::up(station, server_key, key, probe_ip)?;
            policy.interfaces.push((ADAPTER_NAME.to_owned(), t.luid));
            if let IpAddr::V4(v4) = station {
                policy.udp_endpoints.push(SocketAddrV4::new(v4, WIREGUARD_PORT));
            }
            // The first packets can lag the connected event.
            let mut got = probe(probe_ip, loopback);
            for _ in 0..4 {
                if got.nord == Some(true) {
                    break;
                }
                std::thread::sleep(Duration::from_secs(2));
                got = probe(probe_ip, loopback);
            }
            check("2 tunnel up", &got,
                &Probes { nord: Some(true), outside: true, loopback: true, tailscale_dns: tailscale }, &mut report);
            tunnel = Some(t);
        }

        // 3. Kill switch on. From here until step 5 the rest of the machine
        // has no outbound connectivity.
        let engaged_at = Instant::now();
        let ks = wfp::KillSwitch::engage(&policy)?;
        let line = format!("kill switch engaged: {} filters", ks.filters);
        println!("{line}");
        let _ = writeln!(report, "{line}");

        if tunnel.is_some() {
            check("3 kill switch on, tunnel up", &probe(probe_ip, loopback),
                &Probes { nord: Some(true), outside: false, loopback: true, tailscale_dns: tailscale }, &mut report);
        }

        // 4. Drop the tunnel with the kill switch still on. The probe
        // address now routes over the normal network again, and must be
        // blocked rather than answer "protected: false".
        drop(tunnel.take());
        check("4 kill switch on, tunnel dropped", &probe(probe_ip, loopback),
            &Probes { nord: None, outside: false, loopback: true, tailscale_dns: tailscale }, &mut report);

        // 5. Kill switch off.
        drop(ks);
        let line = format!("kill switch released after {:.1} s", engaged_at.elapsed().as_secs_f64());
        println!("{line}");
        let _ = writeln!(report, "{line}");
        check("5 kill switch off", &probe(probe_ip, loopback),
            &Probes { nord: Some(false), outside: true, loopback: true, tailscale_dns: tailscale }, &mut report);
        Ok(())
    })();

    if let Err(e) = &result {
        let _ = writeln!(report, "error: {e:#}");
    }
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
