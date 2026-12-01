//! Signs of which network this is that ask nobody outside it: what
//! the router says its outer address is (NAT-PMP, UPnP), and which
//! routers the first few steps toward the internet pass through.
//!
//! NO ADDRESS IS WRITTEN. Each is shown as its kind (private, a
//! carrier's shared range, public) and a mark that means something
//! only within one run: two things with the same mark are the same
//! address.
//!
//! Nothing here changes the router: NAT-PMP's question for the outer
//! address and UPnP's `GetExternalIPAddress` only read. (PCP, NAT-PMP's
//! successor, has no question that only reads: its way to learn the
//! address is to ask for a port to be opened. Not sent.)

use std::hash::{BuildHasher, RandomState};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream, UdpSocket};
use std::time::{Duration, Instant};

use anyhow::{bail, Result};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetBestRoute2, IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho, ICMP_ECHO_REPLY, IP_OPTION_INFORMATION, MIB_IPFORWARD_ROW2,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, SOCKADDR_INET};

/// Where the steps are counted toward: only the first few routers on
/// the way are of interest, and the packets die there.
const TOWARD: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 1);
const STEPS: u8 = 5;
const IP_SUCCESS: u32 = 0;
const IP_TTL_EXPIRED_TRANSIT: u32 = 11013;

pub(crate) fn kind_of(a: Ipv4Addr) -> &'static str {
    let o = a.octets();
    if a.is_private() {
        "private"
    } else if o[0] == 100 && (o[1] & 0xC0) == 64 {
        "a carrier's shared range"
    } else if a.is_link_local() || a.is_loopback() || a.is_unspecified() {
        "not an address to be reached by"
    } else {
        "public"
    }
}

struct Marks(RandomState);

impl Marks {
    fn of(&self, a: Ipv4Addr) -> String {
        format!("{} {:06x}", kind_of(a), self.0.hash_one(a) & 0xFF_FFFF)
    }
}

/// The router traffic for the internet goes to first, and the address
/// of ours it leaves from.
fn way_out() -> Result<(Ipv4Addr, Ipv4Addr)> {
    unsafe {
        let mut to: SOCKADDR_INET = std::mem::zeroed();
        to.Ipv4.sin_family = AF_INET;
        to.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(TOWARD.octets());
        let mut route: MIB_IPFORWARD_ROW2 = std::mem::zeroed();
        let mut from: SOCKADDR_INET = std::mem::zeroed();
        let status = GetBestRoute2(std::ptr::null(), 0, std::ptr::null(), &to, 0, &mut route, &mut from);
        if status != 0 {
            bail!("no way out found (error {status})");
        }
        let v4 = |a: &SOCKADDR_INET| Ipv4Addr::from(a.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes());
        Ok((v4(&route.NextHop), v4(&from)))
    }
}

/// NAT-PMP (RFC 6886, 3.2): two bytes to the router's port 5351, and it
/// answers with its outer address. `Err` says what came instead.
fn nat_pmp(router: Ipv4Addr, from: Ipv4Addr) -> Result<(Ipv4Addr, u64), String> {
    let socket = UdpSocket::bind((from, 0)).map_err(|e| e.to_string())?;
    let started = Instant::now();
    // Asked three times, a quarter second apart doubling, as the RFC's
    // own schedule begins.
    for wait in [250u64, 500, 1000] {
        let _ = socket.set_read_timeout(Some(Duration::from_millis(wait)));
        if socket.send_to(&[0, 0], (router, 5351)).is_err() {
            return Err("could not be sent".into());
        }
        let mut reply = [0u8; 64];
        match socket.recv_from(&mut reply) {
            Ok((n, who)) if who.ip() == IpAddr::V4(router) && n >= 4 => {
                let code = u16::from_be_bytes([reply[2], reply[3]]);
                return match (reply[0], reply[1], code, n) {
                    (0, 128, 0, 12..) => Ok((Ipv4Addr::new(reply[8], reply[9], reply[10], reply[11]), started.elapsed().as_nanos() as u64)),
                    (_, _, 1, _) => Err("the router speaks only the newer PCP, which cannot be asked without opening a port".into()),
                    (_, _, 3, _) => Err("the router answered that it has no outer address yet".into()),
                    _ => Err(format!("the router answered with code {code}")),
                };
            }
            Ok(_) => {}
            // Windows reports the router's "nothing listens there" as
            // an error on the next receive.
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => return Err("the router refused it (nothing listens on that port)".into()),
            Err(_) => {}
        }
    }
    Err("no answer in 1.75 s".into())
}

fn between<'a>(text: &'a str, open: &str, close: &str) -> Option<&'a str> {
    let start = text.find(open)? + open.len();
    Some(&text[start..start + text[start..].find(close)?])
}

/// One HTTP exchange with a device on the local network, in the clear
/// (UPnP has no other way). At most 256 KB is read.
fn http_local(to: SocketAddrV4, request: &str) -> Option<String> {
    let mut stream = TcpStream::connect_timeout(&SocketAddr::V4(to), Duration::from_millis(1000)).ok()?;
    stream.set_read_timeout(Some(Duration::from_millis(1500))).ok()?;
    stream.set_write_timeout(Some(Duration::from_millis(1500))).ok()?;
    stream.write_all(request.as_bytes()).ok()?;
    let mut reply = Vec::new();
    let _ = stream.take(256 * 1024).read_to_end(&mut reply);
    Some(String::from_utf8_lossy(&reply).into_owned())
}

/// UPnP: ask the local network who is an internet gateway (one
/// multicast packet, which every device on the network sees), read the
/// description the answerer points to, and ask its connection service
/// for the outer address. Only a description on the answerer's own
/// address is fetched: the answer names a URL, and following it
/// anywhere else would let a device on the network send us where it
/// likes.
fn upnp(from: Ipv4Addr) -> Result<(Ipv4Addr, usize), String> {
    let socket = UdpSocket::bind((from, 0)).map_err(|e| e.to_string())?;
    let search = "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n";
    socket.send_to(search.as_bytes(), (Ipv4Addr::new(239, 255, 255, 250), 1900)).map_err(|_| "the search could not be sent".to_string())?;
    let until = Instant::now() + Duration::from_millis(1800);
    let mut found: Vec<(SocketAddrV4, String)> = Vec::new();
    let mut answerers = 0;
    while let Some(left) = until.checked_duration_since(Instant::now()) {
        let _ = socket.set_read_timeout(Some(left.max(Duration::from_millis(1))));
        let mut reply = [0u8; 2048];
        let Ok((n, SocketAddr::V4(who))) = socket.recv_from(&mut reply) else { continue };
        answerers += 1;
        let text = String::from_utf8_lossy(&reply[..n]).into_owned();
        let Some(location) = text.lines().find_map(|l| l.split_once(':').filter(|(name, _)| name.trim().eq_ignore_ascii_case("location")).map(|(_, v)| v.trim().to_string())) else { continue };
        let Some(rest) = location.strip_prefix("http://") else { continue };
        let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
        let Ok(at) = host.parse::<SocketAddrV4>() else { continue };
        if at.ip() == who.ip() && !found.iter().any(|(a, _)| *a == at) {
            found.push((at, format!("/{path}")));
        }
    }
    if found.is_empty() {
        return Err(if answerers == 0 { "nothing answered the search in 1.8 s".into() } else { format!("{answerers} answered the search, none with a description at its own address") });
    }
    for (at, path) in &found {
        let Some(description) = http_local(*at, &format!("GET {path} HTTP/1.1\r\nHost: {at}\r\nConnection: close\r\n\r\n")) else { continue };
        for service in description.split("<service>").skip(1) {
            let Some(kind) = between(service, "<serviceType>", "</serviceType>") else { continue };
            if !(kind.contains(":WANIPConnection:") || kind.contains(":WANPPPConnection:")) {
                continue;
            }
            let Some(control) = between(service, "<controlURL>", "</controlURL>") else { continue };
            // A whole URL is taken only if it is this same device's.
            let control = match control.strip_prefix("http://") {
                Some(rest) => match rest.split_once('/') {
                    Some((host, path)) if host == at.to_string() => format!("/{path}"),
                    _ => continue,
                },
                None if control.starts_with('/') => control.to_string(),
                None => format!("/{control}"),
            };
            let body = format!(
                "<?xml version=\"1.0\"?><s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body><u:GetExternalIPAddress xmlns:u=\"{kind}\"></u:GetExternalIPAddress></s:Body></s:Envelope>"
            );
            let request = format!(
                "POST {control} HTTP/1.1\r\nHost: {at}\r\nContent-Type: text/xml; charset=\"utf-8\"\r\nSOAPAction: \"{kind}#GetExternalIPAddress\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let Some(reply) = http_local(*at, &request) else { continue };
            if let Some(address) = between(&reply, "<NewExternalIPAddress>", "</NewExternalIPAddress>").and_then(|a| a.trim().parse().ok()) {
                return Ok((address, answerers));
            }
        }
    }
    Err(format!("{answerers} answered the search; none gave an outer address"))
}

/// The routers at the first steps toward the internet: a ping made to
/// die after 1, 2, 3... routers, each of which says so from its own
/// address (as `tracert` does it, by the same call).
fn steps() -> Vec<Option<(Ipv4Addr, u64)>> {
    let mut out = Vec::new();
    unsafe {
        let handle = IcmpCreateFile();
        if handle as isize == -1 || handle.is_null() {
            return out;
        }
        for ttl in 1..=STEPS {
            let options = IP_OPTION_INFORMATION { Ttl: ttl, Tos: 0, Flags: 0, OptionsSize: 0, OptionsData: std::ptr::null_mut() };
            let data = [0u8; 8];
            let mut reply = [0u8; std::mem::size_of::<ICMP_ECHO_REPLY>() + 8 + 64];
            // Timed here, by `Instant`: Windows' own figure in the reply is
            // in whole milliseconds.
            let sent = Instant::now();
            let got = IcmpSendEcho(handle, u32::from_ne_bytes(TOWARD.octets()), data.as_ptr().cast(), 8, &options, reply.as_mut_ptr().cast(), reply.len() as u32, 800);
            let r = std::ptr::read_unaligned(reply.as_ptr().cast::<ICMP_ECHO_REPLY>());
            if got > 0 && (r.Status == IP_TTL_EXPIRED_TRANSIT || r.Status == IP_SUCCESS) {
                out.push(Some((Ipv4Addr::from(r.Address.to_ne_bytes()), sent.elapsed().as_nanos() as u64)));
                if r.Status == IP_SUCCESS {
                    break;
                }
            } else {
                out.push(None);
            }
        }
        IcmpCloseHandle(handle);
    }
    out
}

/// Nanoseconds by `Instant`, shown as milliseconds to the microsecond.
fn ms(ns: u64) -> String {
    format!("{}.{:03} ms", ns / 1_000_000, ns / 1000 % 1000)
}

/// Everything, as lines. `rounds`: how many times the steps are
/// walked, to see whether they come out the same.
pub(crate) fn report(rounds: usize) -> Vec<String> {
    let marks = Marks(RandomState::new());
    let mut lines = Vec::new();
    let (router, from) = match way_out() {
        Ok(found) => found,
        Err(e) => return vec![format!("way out: {e}")],
    };
    lines.push(format!("our address on this network: {}", marks.of(from)));
    lines.push(format!("the router: {}", marks.of(router)));
    let asked = Instant::now();
    let pmp = nat_pmp(router, from);
    lines.push(match &pmp {
        Ok((address, ns)) => format!("NAT-PMP: answered in {}: the outer address is {}", ms(*ns), marks.of(*address)),
        Err(why) => format!("NAT-PMP: {why} ({})", ms(asked.elapsed().as_nanos() as u64)),
    });
    let asked = Instant::now();
    let igd = upnp(from);
    lines.push(match &igd {
        Ok((address, answerers)) => format!("UPnP: {answerers} answered the search; the outer address is {} ({} in all)", marks.of(*address), ms(asked.elapsed().as_nanos() as u64)),
        Err(why) => format!("UPnP: {why} ({})", ms(asked.elapsed().as_nanos() as u64)),
    });
    if let (Ok((a, _)), Ok((b, _))) = (&pmp, &igd) {
        lines.push(format!("NAT-PMP and UPnP name {}", if a == b { "the same address" } else { "DIFFERENT addresses" }));
    }
    let mut walks = Vec::new();
    for round in 0..rounds.max(1) {
        let asked = Instant::now();
        let walk = steps();
        let shown: Vec<String> = walk
            .iter()
            .enumerate()
            .map(|(i, step)| match step {
                Some((address, ns)) => format!("{}: {} ({})", i + 1, marks.of(*address), ms(*ns)),
                None => format!("{}: silent", i + 1),
            })
            .collect();
        lines.push(format!("steps out, walk {}: {} [{} in all]", round + 1, shown.join(" | "), ms(asked.elapsed().as_nanos() as u64)));
        walks.push(walk.iter().map(|s| s.map(|(a, _)| a)).collect::<Vec<_>>());
    }
    if walks.len() > 1 {
        lines.push(format!("every walk the same routers: {}", if walks.iter().all(|w| *w == walks[0]) { "yes" } else { "NO" }));
    }
    if let Some(first_public) = walks[0].iter().flatten().position(|a| kind_of(*a) == "public") {
        lines.push(format!("the first router with a public address: number {} of those that answered", first_public + 1));
    }
    if let Some(address) = pmp.as_ref().ok().map(|(a, _)| *a).or(igd.as_ref().ok().map(|(a, _)| *a)) {
        let among = walks[0].iter().flatten().any(|a| *a == address);
        lines.push(format!("the router's outer address is {} the steps out", if among { "among" } else { "not among" }));
    }
    lines
}
