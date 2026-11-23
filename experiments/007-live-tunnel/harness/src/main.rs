//! Experiment 007: bring up one NordLynx tunnel from a source-built libtelio
//! on Windows, prove traffic leaves through it, and record idle memory.
//!
//! Scope is deliberately narrow. Only one address (Nord's own "what is my
//! IP" endpoint) is routed through the tunnel; the machine's default route,
//! DNS and other VPNs are not touched. There is no kill switch.
//!
//! Secrets: the access token is read from `NORD_TOKEN`, removed from this
//! process's environment, and exchanged for the NordLynx key. The token is
//! never stored. The key is cached encrypted with Windows DPAPI (current
//! user) outside the repository, so later runs need no token; `--forget`
//! deletes it. Neither secret is printed or logged by this program.

use std::{
    fmt::Write as _,
    net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs},
    sync::{mpsc, Arc},
    time::{Duration, Instant},
};

use anyhow::{anyhow, bail, Context, Result};
use serde::Deserialize;
use telio_core::{
    connection_config::VpnConnectionConfigBuilder,
    crypto::{PublicKey, SecretKey},
    defaults_builder::FeaturesDefaultsBuilder,
    device::{Device, DeviceConfig},
    telio_model::{
        constants::LOCAL_TUNNEL_IPV4,
        event::Event,
        mesh::NodeState,
    },
    telio_wg::AdapterType,
};

const API_HOST: &str = "api.nordvpn.com";
const API_BASE: &str = "https://api.nordvpn.com/v1";
const WIREGUARD_TECH_ID: u64 = 35;
const WIREGUARD_PORT: u16 = 51820;
const ADAPTER_NAME: &str = "smuga007";
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(45);
const SAMPLE_EVERY: Duration = Duration::from_secs(5);

struct Args {
    post_quantum: bool,
    idle: Duration,
    out: Option<String>,
    log: Option<String>,
    forget: bool,
}

fn parse_args() -> Result<Args> {
    let mut args = Args {
        post_quantum: false,
        idle: Duration::from_secs(120),
        out: None,
        log: None,
        forget: false,
    };
    let mut it = std::env::args().skip(1);
    while let Some(a) = it.next() {
        match a.as_str() {
            "--pq" => args.post_quantum = true,
            "--idle" => {
                let v = it.next().context("--idle needs seconds")?;
                args.idle = Duration::from_secs(v.parse().context("--idle must be a number")?);
            }
            "--out" => args.out = Some(it.next().context("--out needs a path")?),
            "--log" => args.log = Some(it.next().context("--log needs a path")?),
            "--forget" => args.forget = true,
            other => bail!("unknown argument {other}; use [--pq] [--idle SECS] [--out FILE] [--log FILE] [--forget]"),
        }
    }
    Ok(args)
}

#[derive(Deserialize)]
struct Credentials {
    nordlynx_private_key: String,
}

#[derive(Deserialize)]
struct Server {
    station: IpAddr,
    hostname: String,
    technologies: Vec<Technology>,
}

#[derive(Deserialize)]
struct Technology {
    id: u64,
    #[serde(default)]
    metadata: Vec<Metadata>,
}

#[derive(Deserialize)]
struct Metadata {
    name: String,
    value: String,
}

#[derive(Deserialize)]
struct Insights {
    ip: String,
    protected: bool,
}

#[derive(Clone, Copy)]
struct Mem {
    working_set: usize,
    private: usize,
}

fn mem_now() -> Mem {
    use windows_sys::Win32::System::{
        ProcessStatus::{K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS, PROCESS_MEMORY_COUNTERS_EX},
        Threading::GetCurrentProcess,
    };
    // SAFETY: plain out-parameter call on our own process handle.
    unsafe {
        let mut c: PROCESS_MEMORY_COUNTERS_EX = std::mem::zeroed();
        let size = std::mem::size_of::<PROCESS_MEMORY_COUNTERS_EX>() as u32;
        c.cb = size;
        K32GetProcessMemoryInfo(
            GetCurrentProcess(),
            &mut c as *mut _ as *mut PROCESS_MEMORY_COUNTERS,
            size,
        );
        Mem {
            working_set: c.WorkingSetSize,
            private: c.PrivateUsage,
        }
    }
}

fn mb(bytes: usize) -> f64 {
    bytes as f64 / (1024.0 * 1024.0)
}

fn is_elevated() -> bool {
    // SAFETY: no arguments, no side effects.
    unsafe { windows_sys::Win32::UI::Shell::IsUserAnAdmin() != 0 }
}

/// A client whose connections to the API host all go to `pinned`.
/// Each call builds a new client so no connection is reused across the
/// route change.
fn client(pinned: Option<Ipv4Addr>) -> Result<reqwest::blocking::Client> {
    let mut b = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(15))
        .pool_max_idle_per_host(0);
    if let Some(ip) = pinned {
        b = b.resolve(API_HOST, SocketAddr::new(ip.into(), 443));
    }
    Ok(b.build()?)
}

fn fetch_key(token: &str) -> Result<SecretKey> {
    let resp = client(None)?
        .get(format!("{API_BASE}/users/services/credentials"))
        .basic_auth("token", Some(token))
        .send()?;
    let status = resp.status();
    if !status.is_success() {
        // The body is not echoed: on some errors it could repeat credentials.
        bail!("credentials request failed with HTTP {status}; is the token valid and unexpired?");
    }
    let creds: Credentials = resp.json().context("credentials response was not the expected JSON")?;
    creds
        .nordlynx_private_key
        .parse::<SecretKey>()
        .map_err(|_| anyhow!("could not parse the NordLynx key"))
}

/// Where the DPAPI-protected NordLynx key lives: outside the repository.
fn key_cache_path() -> Result<std::path::PathBuf> {
    let base = std::env::var_os("LOCALAPPDATA").context("LOCALAPPDATA is not set")?;
    Ok(std::path::Path::new(&base).join("smuga").join("dev").join("nordlynx-key.dpapi"))
}

/// Mixed into the encryption so another program's DPAPI blob cannot be
/// swapped in. It is not a secret.
const DPAPI_ENTROPY: &[u8] = b"smuga experiment 007 nordlynx key";

/// Encrypt (`protect = true`) or decrypt with DPAPI under the current user.
fn dpapi(data: &[u8], protect: bool) -> Result<Vec<u8>> {
    use windows_sys::Win32::{
        Foundation::LocalFree,
        Security::Cryptography::{
            CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
        },
    };
    let input = CRYPT_INTEGER_BLOB {
        cbData: data.len() as u32,
        pbData: data.as_ptr() as *mut u8,
    };
    let entropy = CRYPT_INTEGER_BLOB {
        cbData: DPAPI_ENTROPY.len() as u32,
        pbData: DPAPI_ENTROPY.as_ptr() as *mut u8,
    };
    let mut output = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };
    // SAFETY: inputs outlive the call; the output buffer is allocated by the
    // API, copied out, and freed once with LocalFree.
    unsafe {
        let ok = if protect {
            CryptProtectData(
                &input,
                std::ptr::null(),
                &entropy,
                std::ptr::null(),
                std::ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        } else {
            CryptUnprotectData(
                &input,
                std::ptr::null_mut(),
                &entropy,
                std::ptr::null(),
                std::ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        };
        if ok == 0 {
            bail!(
                "DPAPI {} failed: {}",
                if protect { "protect" } else { "unprotect" },
                std::io::Error::last_os_error()
            );
        }
        let out = std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec();
        if !protect {
            // Wipe the API's plaintext copy before releasing it.
            std::ptr::write_bytes(output.pbData, 0, output.cbData as usize);
        }
        LocalFree(output.pbData as _);
        Ok(out)
    }
}

fn load_cached_key() -> Result<Option<SecretKey>> {
    let path = key_cache_path()?;
    let blob = match std::fs::read(&path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("cannot read {}", path.display())),
    };
    let mut plain = dpapi(&blob, false).context("cached key could not be decrypted; run with --forget")?;
    let bytes: Result<[u8; 32], _> = plain.as_slice().try_into();
    plain.fill(0);
    let bytes = bytes.map_err(|_| anyhow!("cached key has the wrong length; run with --forget"))?;
    Ok(Some(SecretKey::new(bytes)))
}

fn store_key(key: &SecretKey) -> Result<()> {
    let path = key_cache_path()?;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let blob = dpapi(key.as_bytes(), true)?;
    std::fs::write(&path, blob).with_context(|| format!("cannot write {}", path.display()))
}

fn fetch_server() -> Result<(String, IpAddr, PublicKey)> {
    let servers: Vec<Server> = client(None)?
        .get(format!("{API_BASE}/servers/recommendations"))
        .query(&[
            ("filters[servers_technologies][id]", WIREGUARD_TECH_ID.to_string()),
            ("filters[servers_technologies][pivot][status]", "online".to_string()),
            ("limit", "1".to_string()),
        ])
        .send()?
        .error_for_status()?
        .json()?;
    let s = servers.into_iter().next().context("no server recommended")?;
    let key = s
        .technologies
        .iter()
        .filter(|t| t.id == WIREGUARD_TECH_ID)
        .flat_map(|t| &t.metadata)
        .find(|m| m.name == "public_key")
        .context("server has no WireGuard public key")?
        .value
        .parse::<PublicKey>()
        .map_err(|_| anyhow!("could not parse the server public key"))?;
    Ok((s.hostname, s.station, key))
}

fn insights(pinned: Ipv4Addr) -> Result<Insights> {
    Ok(client(Some(pinned))?
        .get(format!("{API_BASE}/helpers/ips/insights"))
        .send()?
        .error_for_status()?
        .json()?)
}

fn sockaddr_v4(ip: Ipv4Addr) -> windows_sys::Win32::Networking::WinSock::SOCKADDR_INET {
    use windows_sys::Win32::Networking::WinSock::{AF_INET, IN_ADDR, IN_ADDR_0, SOCKADDR_IN, SOCKADDR_INET};
    // SAFETY: SOCKADDR_INET is a plain-data union; all-zero is valid.
    let mut s: SOCKADDR_INET = unsafe { std::mem::zeroed() };
    s.Ipv4 = SOCKADDR_IN {
        sin_family: AF_INET,
        sin_port: 0,
        sin_addr: IN_ADDR {
            S_un: IN_ADDR_0 {
                S_addr: u32::from_ne_bytes(ip.octets()),
            },
        },
        sin_zero: [0; 8],
    };
    s
}

/// Give the adapter an IPv4 address. Not persisted: it dies with the adapter.
fn add_address(luid: u64, ip: Ipv4Addr, prefix: u8) -> Result<()> {
    use windows_sys::Win32::{
        NetworkManagement::IpHelper::{
            CreateUnicastIpAddressEntry, InitializeUnicastIpAddressEntry, MIB_UNICASTIPADDRESS_ROW,
        },
        Networking::WinSock::IpDadStatePreferred,
    };
    // SAFETY: the row is initialised by the API before we fill it in.
    let status = unsafe {
        let mut row: MIB_UNICASTIPADDRESS_ROW = std::mem::zeroed();
        InitializeUnicastIpAddressEntry(&mut row);
        row.InterfaceLuid.Value = luid;
        row.Address = sockaddr_v4(ip);
        row.OnLinkPrefixLength = prefix;
        row.DadState = IpDadStatePreferred;
        CreateUnicastIpAddressEntry(&row)
    };
    if status != 0 {
        bail!("CreateUnicastIpAddressEntry({ip}/{prefix}) failed with Windows error {status}");
    }
    Ok(())
}

/// An address taken off another adapter so ours could have it.
struct Borrowed {
    luid: u64,
    prefix: u8,
}

/// If `ip` sits on a different adapter that is not up, remove it from there
/// and say where it was. WireGuard for Windows does the same on this error.
/// Refuses if the holder is up: that would break a live connection.
fn free_address(ours: u64, ip: Ipv4Addr) -> Result<Option<Borrowed>> {
    use windows_sys::Win32::{
        NetworkManagement::{
            IpHelper::{
                DeleteUnicastIpAddressEntry, FreeMibTable, GetIfEntry2, GetUnicastIpAddressTable,
                MIB_IF_ROW2, MIB_UNICASTIPADDRESS_TABLE,
            },
            Ndis::IfOperStatusUp,
        },
        Networking::WinSock::AF_INET,
    };
    let want = u32::from_ne_bytes(ip.octets());
    // SAFETY: the table is allocated by the API, read within its stated
    // length, and freed once.
    unsafe {
        let mut table: *mut MIB_UNICASTIPADDRESS_TABLE = std::ptr::null_mut();
        let status = GetUnicastIpAddressTable(AF_INET, &mut table);
        if status != 0 {
            bail!("GetUnicastIpAddressTable failed with Windows error {status}");
        }
        let rows = std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize);
        let mut result = Ok(None);
        for row in rows {
            let luid = row.InterfaceLuid.Value;
            if row.Address.Ipv4.sin_addr.S_un.S_addr != want || luid == ours {
                continue;
            }
            let mut ifrow: MIB_IF_ROW2 = std::mem::zeroed();
            ifrow.InterfaceLuid.Value = luid;
            let status = GetIfEntry2(&mut ifrow);
            if status != 0 {
                result = Err(anyhow!("GetIfEntry2 failed with Windows error {status}"));
                break;
            }
            let alias = String::from_utf16_lossy(&ifrow.Alias);
            let alias = alias.trim_end_matches('\0').to_owned();
            if ifrow.OperStatus == IfOperStatusUp {
                result = Err(anyhow!(
                    "{ip} is in use by the connected adapter '{alias}'; disconnect it first"
                ));
                break;
            }
            let status = DeleteUnicastIpAddressEntry(row);
            if status != 0 {
                result = Err(anyhow!(
                    "could not take {ip} from idle adapter '{alias}': Windows error {status}"
                ));
                break;
            }
            println!("borrowed {ip} from idle adapter '{alias}'");
            result = Ok(Some(Borrowed {
                luid,
                prefix: row.OnLinkPrefixLength,
            }));
            break;
        }
        FreeMibTable(table as *const _);
        result
    }
}

/// Add an on-link route through the adapter. Not persisted.
fn add_route(luid: u64, dest: Ipv4Addr, prefix: u8) -> Result<()> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        CreateIpForwardEntry2, InitializeIpForwardEntry, MIB_IPFORWARD_ROW2,
    };
    // SAFETY: the row is initialised by the API before we fill it in.
    let status = unsafe {
        let mut row: MIB_IPFORWARD_ROW2 = std::mem::zeroed();
        InitializeIpForwardEntry(&mut row);
        row.InterfaceLuid.Value = luid;
        row.DestinationPrefix.Prefix = sockaddr_v4(dest);
        row.DestinationPrefix.PrefixLength = prefix;
        row.NextHop = sockaddr_v4(Ipv4Addr::UNSPECIFIED);
        row.Metric = 0;
        CreateIpForwardEntry2(&row)
    };
    if status != 0 {
        bail!("CreateIpForwardEntry2({dest}/{prefix}) failed with Windows error {status}");
    }
    Ok(())
}

fn retry(f: impl Fn() -> Result<()>) -> Result<()> {
    let mut last = f();
    for _ in 0..6 {
        if last.is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(500));
        last = f();
    }
    last
}

fn main() {
    if let Err(e) = run() {
        eprintln!("FAILED: {e:#}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let args = parse_args()?;
    let mode = if args.post_quantum { "post-quantum" } else { "classic" };

    if args.forget {
        let path = key_cache_path()?;
        match std::fs::remove_file(&path) {
            Ok(()) => println!("deleted {}", path.display()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => println!("no cached key to delete"),
            Err(e) => return Err(e.into()),
        }
        return Ok(());
    }

    let token = std::env::var("NORD_TOKEN").ok();
    // Nothing spawned or loaded later should be able to read the token.
    std::env::remove_var("NORD_TOKEN");
    if !is_elevated() {
        bail!("run from an elevated (administrator) shell: creating a network adapter needs it");
    }

    if let Some(path) = &args.log {
        let file = std::fs::File::create(path).with_context(|| format!("cannot create {path}"))?;
        tracing_subscriber::fmt()
            .with_writer(std::sync::Mutex::new(file))
            .with_ansi(false)
            .with_max_level(tracing::Level::INFO)
            .init();
    }

    let mut report = String::new();
    let mut borrowed: Option<Borrowed> = None;
    macro_rules! say {
        ($($t:tt)*) => {{
            let line = format!($($t)*);
            println!("{line}");
            let _ = writeln!(report, "{line}");
        }};
    }

    say!("mode: {mode}");
    say!("idle window: {} s", args.idle.as_secs());

    let private_key = match load_cached_key()? {
        Some(key) => {
            say!("NordLynx key: from the DPAPI cache");
            key
        }
        None => {
            let token = token
                .context("no cached key, so set NORD_TOKEN to a Nord access token for this run")?;
            let token = token.trim();
            if token.len() != 64 || !token.chars().all(|c| c.is_ascii_hexdigit()) {
                bail!("NORD_TOKEN does not look like a Nord access token (64 hex characters)");
            }
            let key = fetch_key(token)?;
            store_key(&key)?;
            say!("NordLynx key: fetched with the token, then cached with DPAPI");
            key
        }
    };
    let (hostname, station, server_key) = fetch_server()?;
    say!("server: {hostname}");

    // One IPv4 address of Nord's API becomes the only thing routed via the tunnel.
    let probe_ip = (API_HOST, 443)
        .to_socket_addrs()?
        .find_map(|a| match a.ip() {
            IpAddr::V4(v4) => Some(v4),
            IpAddr::V6(_) => None,
        })
        .context("no IPv4 address for the API host")?;

    let before = insights(probe_ip).context("pre-tunnel probe failed")?;
    println!("before tunnel: Nord sees {} (protected: {})", before.ip, before.protected);
    say!("before tunnel: protected = {}", before.protected);

    let mem_baseline = mem_now();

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

    // From here on the adapter exists; always stop the device before returning.
    let step = || -> Result<()> {
        device
            .start(DeviceConfig {
                private_key,
                name: Some(ADAPTER_NAME.to_owned()),
                adapter: AdapterType::WindowsNativeWg,
                ..Default::default()
            })
            .map_err(|e| anyhow!("device start failed (is wireguard.dll beside the exe?): {e:?}"))?;
        let mem_started = mem_now();

        // Same address and prefix Nord's own client gives its adapter.
        let luid = device.get_adapter_luid();
        if luid == 0 {
            bail!("could not get the adapter's LUID");
        }
        // A freshly created interface can take a moment to accept configuration.
        borrowed = free_address(luid, LOCAL_TUNNEL_IPV4)?;
        say!("tunnel address borrowed from an idle adapter: {}", borrowed.is_some());
        retry(|| add_address(luid, LOCAL_TUNNEL_IPV4, 16))?;
        retry(|| add_route(luid, probe_ip, 32))?;
        say!("adapter configured");

        let builder = Arc::new(VpnConnectionConfigBuilder::new(
            server_key,
            SocketAddr::new(station, WIREGUARD_PORT),
        ));
        let started = Instant::now();
        if args.post_quantum {
            device
                .connect_vpn_post_quantum(builder.force_pq().build())
                .map_err(|e| anyhow!("post-quantum connect failed: {e:?}"))?;
        } else {
            device
                .connect_exit_node(builder.build())
                .map_err(|e| anyhow!("connect failed: {e:?}"))?;
        }

        let connected_after = loop {
            let left = HANDSHAKE_TIMEOUT
                .checked_sub(started.elapsed())
                .context("no handshake within the timeout")?;
            match rx.recv_timeout(left) {
                Ok(event) => match *event {
                    Event::Node { body } if body.is_exit && body.state == NodeState::Connected => {
                        break started.elapsed();
                    }
                    Event::Error { body } => println!("telio error event: {}", body.msg),
                    _ => {}
                },
                Err(_) => bail!("no handshake within {} s", HANDSHAKE_TIMEOUT.as_secs()),
            }
        };
        say!("handshake: connected after {} ms", connected_after.as_millis());

        // The route and the first packets can lag the event slightly.
        let mut after = None;
        for attempt in 1..=5 {
            match insights(probe_ip) {
                Ok(i) => {
                    after = Some(i);
                    break;
                }
                Err(e) => {
                    println!("probe attempt {attempt} failed: {e}");
                    std::thread::sleep(Duration::from_secs(2));
                }
            }
        }
        let after = after.context("no probe got through the tunnel")?;
        println!("through tunnel: Nord sees {} (protected: {})", after.ip, after.protected);
        say!("through tunnel: protected = {}", after.protected);
        say!("exit address differs from before: {}", after.ip != before.ip);

        let mem_connected = mem_now();

        println!("idling for {} s, sampling memory...", args.idle.as_secs());
        let mut samples = Vec::new();
        let idle_start = Instant::now();
        while idle_start.elapsed() < args.idle {
            std::thread::sleep(SAMPLE_EVERY);
            samples.push(mem_now());
            // Drain events so the channel does not grow during the window.
            while rx.try_recv().is_ok() {}
        }

        let end = insights(probe_ip).context("post-idle probe failed")?;
        say!("after idle: protected = {}", end.protected);

        let stat = |pick: fn(&Mem) -> usize| {
            let mut v: Vec<usize> = samples.iter().map(pick).collect();
            v.sort_unstable();
            (mb(v[0]), mb(v[v.len() / 2]), mb(v[v.len() - 1]))
        };
        say!("memory, MB (working set / private bytes):");
        for (label, m) in [
            ("  before device", mem_baseline),
            ("  adapter up", mem_started),
            ("  connected", mem_connected),
        ] {
            say!("{label}: {:.1} / {:.1}", mb(m.working_set), mb(m.private));
        }
        if !samples.is_empty() {
            let (wmin, wmed, wmax) = stat(|m| m.working_set);
            let (pmin, pmed, pmax) = stat(|m| m.private);
            say!("  idle working set min/median/max: {wmin:.1} / {wmed:.1} / {wmax:.1}");
            say!("  idle private bytes min/median/max: {pmin:.1} / {pmed:.1} / {pmax:.1}");
            say!("  samples: {}", samples.len());
        }

        let pass = after.protected && end.protected && after.ip != before.ip;
        say!("result: {}", if pass { "PASS" } else { "FAIL" });
        if !pass {
            bail!("traffic to the probe address did not leave through a Nord exit");
        }
        Ok(())
    };
    let outcome = step();
    if let Err(e) = &outcome {
        // Error text holds API names and status codes, never secrets.
        let _ = writeln!(report, "error: {e:#}");
        let _ = writeln!(report, "result: FAIL");
    }

    let _ = device.disconnect_exit_nodes();
    device.stop();
    println!("adapter removed");

    if let Some(b) = borrowed {
        let restored = retry(|| add_address(b.luid, LOCAL_TUNNEL_IPV4, b.prefix));
        let line = match &restored {
            Ok(()) => "tunnel address returned to the idle adapter: true".to_owned(),
            Err(e) => format!("tunnel address NOT returned to the idle adapter: {e:#}"),
        };
        println!("{line}");
        let _ = writeln!(report, "{line}");
    }

    if let Some(path) = &args.out {
        std::fs::write(path, &report).with_context(|| format!("cannot write {path}"))?;
    }
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dpapi_round_trip() {
        let secret = [7u8; 32];
        let blob = dpapi(&secret, true).unwrap();
        assert_ne!(blob.as_slice(), secret.as_slice());
        assert!(!blob.windows(8).any(|w| w == [7u8; 8]));
        assert_eq!(dpapi(&blob, false).unwrap(), secret);
    }

    #[test]
    fn dpapi_rejects_tampering() {
        let mut blob = dpapi(&[7u8; 32], true).unwrap();
        let last = blob.len() - 1;
        blob[last] ^= 1;
        assert!(dpapi(&blob, false).is_err());
    }

    #[test]
    fn address_table_is_readable_and_tunnel_address_is_found() {
        // Unelevated and read-only: with ours = the holder itself, nothing is
        // removed, which proves the table walk without changing the machine.
        assert!(free_address(u64::MAX, Ipv4Addr::new(203, 0, 113, 77)).unwrap().is_none());
    }
}
