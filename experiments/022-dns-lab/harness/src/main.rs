//! Experiment 022: two questions about a resolver of our own, answered
//! in the test virtual machine. Not part of smuga.
//!
//!   dnslab listen <address> <seconds> [wfp] [wfpin] [pid]
//!
//! A toy resolver on UDP port 53 of a loopback address. To every
//! question for an IPv4 address it answers 192.0.2.53, and it prints who
//! asked: the process that owns the port the question came from.
//!
//!   wfp    for as long as it runs, Windows Filtering Platform rules let
//!          only the DNS Client service send to that address and port
//!   wfpin  a rule that refuses everything arriving at it (to see
//!          whether arrivals from this computer are judged at all)
//!   pid    it answers only when the asking port is the DNS Client's
//!
//!   dnslab doh <adapter's name> <address> <template> <flags>
//!
//! Sets one adapter's DNS server, to be asked over HTTPS, by the call
//! Windows documents for it (`SetInterfaceDnsSettings`, version 3), and
//! reads the setting back. Flags: 2 on, 4 may fall back to plain DNS.
//!
//!   dnslab address <file> <source>...
//!
//! Asks each source in turn for the address this computer is seen by,
//! and writes to the file (not to the screen: it is meant to be run
//! with no shell around it) whether each answered, how fast, and
//! whether they agree. THE ADDRESS IS NEVER WRITTEN. A source is
//! `https:1.1.1.1` (Cloudflare's page, by experiment 021's own HTTPS
//! code) or `stun:162.159.207.0:3478` (one STUN question). For seeing
//! what Windows' own guard makes of a program that does this.
//!
//! The rules belong to a dynamic session: Windows removes them when
//! this program ends, however it ends.

#[path = "../../../021-own-glue/harness/shared/http.rs"]
#[allow(dead_code)]
mod http;

use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, HANDLE};
use windows_sys::Win32::NetworkManagement::IpHelper::*;
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::*;
use windows_sys::Win32::Security::Authorization::{ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW};
use windows_sys::Win32::Security::{LookupAccountNameW, PSECURITY_DESCRIPTOR};
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatusEx, SC_MANAGER_CONNECT, SC_STATUS_PROCESS_INFO, SERVICE_QUERY_STATUS,
    SERVICE_STATUS_PROCESS,
};
use windows_sys::Win32::System::Threading::{OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION};

/// What every question for an address is answered with: an address set
/// aside for documentation, which is nobody's.
const ANSWER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 53);
/// Ours alone: not smuga's, so that nothing of smuga's takes these
/// rules for its own.
const SUBLAYER: GUID = GUID::from_u128(0x7d0c3a52_91b4_4e0e_a3a8_5d1f6b2c0022);

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.first().map(String::as_str) {
        Some("listen") if args.len() >= 3 => listen(&args[1], &args[2], &args[3..]),
        Some("doh") if args.len() == 5 => doh(&args[1], &args[2], &args[3], &args[4]),
        Some("address") if args.len() >= 3 => address(&args[1], &args[2..]),
        _ => Err(anyhow::anyhow!("usage: dnslab listen <address> <seconds> [wfp] [wfpin] [pid] | dnslab doh <adapter> <address> <template> <flags>")),
    };
    if let Err(e) = result {
        println!("FAILED: {e:#}");
        std::process::exit(1);
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn check(what: &str, status: u32) -> Result<()> {
    if status != 0 {
        bail!("{what} failed with error 0x{status:08X}");
    }
    Ok(())
}

// ---- Who asked ----

/// The process the DNS Client service runs in.
fn dns_client_pid() -> Result<u32> {
    // SAFETY: handles are checked and closed; the structure is ours.
    unsafe {
        let manager = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
        if manager.is_null() {
            bail!("the service manager could not be opened");
        }
        let service = OpenServiceW(manager, wide("Dnscache").as_ptr(), SERVICE_QUERY_STATUS);
        let mut status: SERVICE_STATUS_PROCESS = std::mem::zeroed();
        let mut needed = 0u32;
        let ok = !service.is_null()
            && QueryServiceStatusEx(service, SC_STATUS_PROCESS_INFO, (&mut status as *mut SERVICE_STATUS_PROCESS).cast(), std::mem::size_of::<SERVICE_STATUS_PROCESS>() as u32, &mut needed) != 0;
        if !service.is_null() {
            CloseServiceHandle(service);
        }
        CloseServiceHandle(manager);
        if !ok || status.dwProcessId == 0 {
            bail!("the DNS Client service's process could not be read");
        }
        Ok(status.dwProcessId)
    }
}

/// The processes that hold a UDP port of this number open, on any
/// address. A snapshot: true of the moment it is taken.
fn owners_of(port: u16) -> Vec<u32> {
    const AF_INET: u32 = 2;
    let mut size = 0u32;
    // SAFETY: the first call asks for the size; the buffer is that size,
    // aligned for the table, and read within the count it reports.
    unsafe {
        GetExtendedUdpTable(std::ptr::null_mut(), &mut size, 0, AF_INET, UDP_TABLE_OWNER_PID, 0);
        let mut buffer = vec![0u32; size as usize / 4 + 64];
        size = (buffer.len() * 4) as u32;
        if GetExtendedUdpTable(buffer.as_mut_ptr().cast(), &mut size, 0, AF_INET, UDP_TABLE_OWNER_PID, 0) != 0 {
            return Vec::new();
        }
        let table = buffer.as_ptr().cast::<MIB_UDPTABLE_OWNER_PID>();
        let rows = std::slice::from_raw_parts(std::ptr::addr_of!((*table).table).cast::<MIB_UDPROW_OWNER_PID>(), (*table).dwNumEntries as usize);
        // The port is in the low sixteen bits, most significant byte first.
        rows.iter().filter(|r| u16::from_be(r.dwLocalPort as u16) == port).map(|r| r.dwOwningPid).collect()
    }
}

/// A process's program, by its file name; "?" if Windows will not say.
fn program_of(pid: u32) -> String {
    // SAFETY: the handle is checked and closed; the buffer's size is given.
    unsafe {
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if process.is_null() {
            return "?".into();
        }
        let mut text = [0u16; 512];
        let mut length = text.len() as u32;
        let ok = QueryFullProcessImageNameW(process, 0, text.as_mut_ptr(), &mut length) != 0;
        CloseHandle(process);
        if !ok {
            return "?".into();
        }
        let path = String::from_utf16_lossy(&text[..length as usize]);
        path.rsplit('\\').next().unwrap_or("?").to_owned()
    }
}

// ---- The toy resolver ----

/// The name and kind asked for, and where the question ends.
fn asked(question: &[u8]) -> Option<(String, u16, usize)> {
    let (mut at, mut name) = (12usize, String::new());
    loop {
        let length = *question.get(at)? as usize;
        at += 1;
        if length == 0 {
            break;
        }
        if length > 63 {
            return None;
        }
        name.push_str(&String::from_utf8_lossy(question.get(at..at + length)?));
        name.push('.');
        at += length;
    }
    let kind = u16::from_be_bytes([*question.get(at)?, *question.get(at + 1)?]);
    question.get(at + 3)?;
    Some((name, kind, at + 4))
}

/// "No error", and for an IPv4 question one address that nobody keeps
/// (time to live 0: asked again every time).
fn answer(question: &[u8], kind: u16, end: usize) -> Vec<u8> {
    let mut out = question[..end].to_vec();
    out[2] = 0x80 | (question[2] & 0x01);
    out[3] = 0x80;
    let answers = (kind == 1) as u8;
    out[4..12].copy_from_slice(&[0, 1, 0, answers, 0, 0, 0, 0]);
    if kind == 1 {
        out.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4]);
        out.extend_from_slice(&ANSWER.octets());
    }
    out
}

fn listen(address: &str, seconds: &str, modes: &[String]) -> Result<()> {
    let address: Ipv4Addr = address.parse().context("the address")?;
    let seconds: u64 = seconds.parse().context("the seconds")?;
    let has = |word: &str| modes.iter().any(|m| m == word);
    let client = dns_client_pid()?;
    println!("the DNS Client service is process {client} ({})", program_of(client));
    let socket = UdpSocket::bind((address, 53)).with_context(|| format!("taking {address}:53"))?;
    socket.set_read_timeout(Some(Duration::from_millis(250)))?;
    // Held to the end: the rules go when it does.
    let _rules = if has("wfp") || has("wfpin") { Some(Rules::add(address, has("wfp"), has("wfpin"))?) } else { None };
    println!("listening on {address}:53 for {seconds} s; modes: {}", if modes.is_empty() { "none".into() } else { modes.join(" ") });
    let until = Instant::now() + Duration::from_secs(seconds);
    let mut packet = [0u8; 1500];
    while Instant::now() < until {
        let Ok((length, from)) = socket.recv_from(&mut packet) else { continue };
        let SocketAddr::V4(from) = from else { continue };
        let question = &packet[..length];
        let Some((name, kind, end)) = asked(question) else {
            println!("from port {}: not a question", from.port());
            continue;
        };
        let owners = owners_of(from.port());
        let who: Vec<String> = owners.iter().map(|pid| format!("{pid} {}", program_of(*pid))).collect();
        let is_client = owners.contains(&client);
        let refused = has("pid") && !is_client;
        println!(
            "question {name} kind {kind} from {}:{}, port owned by [{}]{}: {}",
            from.ip(),
            from.port(),
            who.join(", "),
            if is_client { " = the DNS Client" } else { "" },
            if refused { "NOT answered" } else { "answered" }
        );
        if !refused {
            let _ = socket.send_to(&answer(question, kind, end), from);
        }
    }
    println!("done");
    Ok(())
}

// ---- The rules ----

/// The engine's handle; closing it removes everything added through it.
struct Rules(HANDLE);

impl Drop for Rules {
    fn drop(&mut self) {
        // SAFETY: the handle is valid and closed once.
        unsafe { FwpmEngineClose0(self.0) };
    }
}

impl Rules {
    fn add(address: Ipv4Addr, out: bool, arriving: bool) -> Result<Self> {
        let mut name = wide("smuga dns lab");
        // SAFETY: plain-data structs, zero before they are filled in;
        // every pointer outlives the call it is given to.
        unsafe {
            let mut session: FWPM_SESSION0 = std::mem::zeroed();
            session.displayData.name = name.as_mut_ptr();
            session.flags = FWPM_SESSION_FLAG_DYNAMIC;
            let mut engine: HANDLE = std::ptr::null_mut();
            check("FwpmEngineOpen0", FwpmEngineOpen0(std::ptr::null(), 0xFFFF_FFFF, std::ptr::null(), &session, &mut engine))?;
            let rules = Rules(engine);
            let mut sublayer: FWPM_SUBLAYER0 = std::mem::zeroed();
            sublayer.subLayerKey = SUBLAYER;
            sublayer.displayData.name = name.as_mut_ptr();
            sublayer.weight = 0xF100;
            check("FwpmSubLayerAdd0", FwpmSubLayerAdd0(engine, &sublayer, std::ptr::null_mut()))?;

            if out {
                // Leaving for the resolver: refused, unless the sender
                // is the DNS Client. That is said the way Windows' own
                // firewall says "this service only": the program, and an
                // access check that only the service's identity passes.
                let to_resolver = || [cond_u32(FWPM_CONDITION_IP_REMOTE_ADDRESS, u32::from(address)), cond_u16(FWPM_CONDITION_IP_REMOTE_PORT, 53)];
                rules.filter("refuse the resolver to everyone", FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWP_ACTION_BLOCK, 1, &mut to_resolver())?;

                let svchost = format!("{}\\System32\\svchost.exe", std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into()));
                let mut program: *mut FWP_BYTE_BLOB = std::ptr::null_mut();
                check("FwpmGetAppIdFromFileName0", FwpmGetAppIdFromFileName0(wide(&svchost).as_ptr(), &mut program))?;
                let mut is_program: FWPM_FILTER_CONDITION0 = std::mem::zeroed();
                is_program.fieldKey = FWPM_CONDITION_ALE_APP_ID;
                is_program.matchType = FWP_MATCH_EQUAL;
                is_program.conditionValue.r#type = FWP_BYTE_BLOB_TYPE;
                is_program.conditionValue.Anonymous.byteBlob = program;

                let sid = service_sid("Dnscache")?;
                // "Whoever holds this identity may match this rule."
                let sddl = format!("O:SYG:SYD:(A;;CCRC;;;{sid})");
                println!("the DNS Client's identity: {sid}; the access check: {sddl}");
                let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
                let mut size = 0u32;
                if ConvertStringSecurityDescriptorToSecurityDescriptorW(wide(&sddl).as_ptr(), 1, &mut descriptor, &mut size) == 0 {
                    bail!("the access check could not be built");
                }
                let mut blob = FWP_BYTE_BLOB { size, data: descriptor.cast() };
                let mut is_service: FWPM_FILTER_CONDITION0 = std::mem::zeroed();
                is_service.fieldKey = FWPM_CONDITION_ALE_USER_ID;
                is_service.matchType = FWP_MATCH_EQUAL;
                is_service.conditionValue.r#type = FWP_SECURITY_DESCRIPTOR_TYPE;
                is_service.conditionValue.Anonymous.sd = &mut blob;

                let [to, port] = to_resolver();
                let added = rules.filter("let the DNS Client reach the resolver", FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWP_ACTION_PERMIT, 2, &mut [to, port, is_program, is_service]);
                FwpmFreeMemory0(&mut program as *mut _ as *mut *mut core::ffi::c_void);
                LocalFree(descriptor.cast());
                added?;
            }
            if arriving {
                let mut at_resolver = [cond_u32(FWPM_CONDITION_IP_LOCAL_ADDRESS, u32::from(address)), cond_u16(FWPM_CONDITION_IP_LOCAL_PORT, 53)];
                rules.filter("refuse whatever arrives at the resolver", FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, FWP_ACTION_BLOCK, 1, &mut at_resolver)?;
            }
            Ok(rules)
        }
    }

    fn filter(&self, name: &str, layer: GUID, action: FWP_ACTION_TYPE, weight: u8, conditions: &mut [FWPM_FILTER_CONDITION0]) -> Result<()> {
        let mut wname = wide(&format!("smuga dns lab: {name}"));
        // SAFETY: as in `add`.
        unsafe {
            let mut f: FWPM_FILTER0 = std::mem::zeroed();
            f.displayData.name = wname.as_mut_ptr();
            f.layerKey = layer;
            f.subLayerKey = SUBLAYER;
            f.weight.r#type = FWP_UINT8;
            f.weight.Anonymous.uint8 = weight;
            f.numFilterConditions = conditions.len() as u32;
            f.filterCondition = conditions.as_mut_ptr();
            f.action.r#type = action;
            let mut id = 0u64;
            check(&format!("FwpmFilterAdd0({name})"), FwpmFilterAdd0(self.0, &f, std::ptr::null_mut(), &mut id))?;
            println!("rule {id}: {name}");
        }
        Ok(())
    }
}

fn cond_u16(field: GUID, v: u16) -> FWPM_FILTER_CONDITION0 {
    // SAFETY: plain-data struct; all-zero is valid before it is filled in.
    let mut c: FWPM_FILTER_CONDITION0 = unsafe { std::mem::zeroed() };
    c.fieldKey = field;
    c.matchType = FWP_MATCH_EQUAL;
    c.conditionValue.r#type = FWP_UINT16;
    c.conditionValue.Anonymous.uint16 = v;
    c
}

fn cond_u32(field: GUID, v: u32) -> FWPM_FILTER_CONDITION0 {
    // SAFETY: as above.
    let mut c: FWPM_FILTER_CONDITION0 = unsafe { std::mem::zeroed() };
    c.fieldKey = field;
    c.matchType = FWP_MATCH_EQUAL;
    c.conditionValue.r#type = FWP_UINT32;
    c.conditionValue.Anonymous.uint32 = v;
    c
}

/// A service's own identity ("NT SERVICE\name"), as text.
fn service_sid(service: &str) -> Result<String> {
    let account = wide(&format!("NT SERVICE\\{service}"));
    let (mut sid, mut domain) = ([0u8; 128], [0u16; 256]);
    let (mut sid_size, mut domain_size, mut kind) = (sid.len() as u32, domain.len() as u32, 0i32);
    // SAFETY: the buffers' sizes are given; the text Windows allocates is
    // read to its NUL and freed once.
    unsafe {
        if LookupAccountNameW(std::ptr::null(), account.as_ptr(), sid.as_mut_ptr().cast(), &mut sid_size, domain.as_mut_ptr(), &mut domain_size, &mut kind) == 0 {
            bail!("no identity found for the service {service}");
        }
        let mut text: *mut u16 = std::ptr::null_mut();
        if ConvertSidToStringSidW(sid.as_mut_ptr().cast(), &mut text) == 0 {
            bail!("the service's identity could not be written out");
        }
        let length = (0..).take_while(|i| *text.add(*i) != 0).count();
        let out = String::from_utf16_lossy(std::slice::from_raw_parts(text, length));
        LocalFree(text.cast());
        Ok(out)
    }
}

// ---- The address this computer is seen by ----

/// One STUN question: the address the server says the packet came from.
fn stun(server: SocketAddr) -> Option<Ipv4Addr> {
    const COOKIE: [u8; 4] = [0x21, 0x12, 0xA4, 0x42];
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.set_read_timeout(Some(Duration::from_millis(1500))).ok()?;
    // "Tell me where this came from", and twelve bytes to know the
    // answer by: the clock's, which need not be secret here.
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).ok()?.as_nanos().to_le_bytes();
    let mut asked = vec![0, 1, 0, 0];
    asked.extend_from_slice(&COOKIE);
    asked.extend_from_slice(&now[..12]);
    socket.send_to(&asked, server).ok()?;
    let mut reply = [0u8; 600];
    let (length, _) = socket.recv_from(&mut reply).ok()?;
    let reply = &reply[..length];
    if reply.len() < 20 || reply[..2] != [1, 1] || reply[4..20] != asked[4..20] {
        return None;
    }
    let mut at = 20;
    while let Some(head) = reply.get(at..at + 4) {
        let (kind, size) = (u16::from_be_bytes([head[0], head[1]]), u16::from_be_bytes([head[2], head[3]]) as usize);
        let value = reply.get(at + 4..at + 4 + size)?;
        // The address, IPv4, hidden under the cookie (0x0020) or plain (0x0001).
        if (kind == 0x0020 || kind == 0x0001) && size >= 8 && value[1] == 1 {
            let mut a = [value[4], value[5], value[6], value[7]];
            if kind == 0x0020 {
                a.iter_mut().zip(COOKIE).for_each(|(byte, mask)| *byte ^= mask);
            }
            return Some(Ipv4Addr::from(a));
        }
        at += 4 + size + (4 - size % 4) % 4;
    }
    None
}

/// Cloudflare's page that says who is asking, at one of its addresses.
fn page(server: &str) -> Option<Ipv4Addr> {
    let reply = http::get(&http::Ask { host: server, path: "/cdn-cgi/trace", address: None, timeout_ms: 3000, user_proxy: false, authorities: &[], accept: None, body: None }).ok()?;
    String::from_utf8_lossy(&reply.body).lines().find_map(|line| line.strip_prefix("ip=")?.trim().parse().ok())
}

fn address(out: &str, sources: &[String]) -> Result<()> {
    let mut lines = Vec::new();
    let mut said: Vec<Ipv4Addr> = Vec::new();
    for source in sources {
        let started = Instant::now();
        let found = match source.split_once(':') {
            Some(("https", server)) => page(server),
            Some(("stun", server)) => server.parse().ok().and_then(stun),
            _ => bail!("a source is https:<address> or stun:<address>:<port>, not {source}"),
        };
        lines.push(match found {
            Some(_) => format!("{source}: an address in {} ms", started.elapsed().as_millis()),
            None => format!("{source}: no answer in {} ms", started.elapsed().as_millis()),
        });
        said.extend(found);
    }
    lines.push(match said.as_slice() {
        [] => "nothing learnt".to_owned(),
        [first, rest @ ..] => format!("{} answered; all say the same address: {}", said.len(), rest.iter().all(|a| a == first)),
    });
    std::fs::write(out, lines.join("
") + "
").with_context(|| format!("writing {out}"))
}

// ---- DNS over HTTPS on one adapter ----

fn doh(adapter: &str, address: &str, template: &str, flags: &str) -> Result<()> {
    let _: Ipv4Addr = address.parse().context("the address")?;
    let flags: u64 = flags.parse().context("the flags")?;
    let (mut server, mut template_w) = (wide(address), wide(template));
    // SAFETY: plain-data structs; everything pointed at outlives the
    // calls; what Windows allocates for the read-back is freed once.
    unsafe {
        let mut luid: NET_LUID_LH = std::mem::zeroed();
        check("ConvertInterfaceAliasToLuid", ConvertInterfaceAliasToLuid(wide(adapter).as_ptr(), &mut luid))?;
        let mut guid = std::mem::zeroed();
        check("ConvertInterfaceLuidToGuid", ConvertInterfaceLuidToGuid(&luid, &mut guid))?;

        let mut over_https = DNS_DOH_SERVER_SETTINGS { Template: template_w.as_mut_ptr(), Flags: flags };
        let mut property: DNS_SERVER_PROPERTY = std::mem::zeroed();
        property.Version = DNS_SERVER_PROPERTY_VERSION1;
        property.ServerIndex = 0;
        property.Type = DnsServerDohProperty;
        property.Property.DohSettings = &mut over_https;
        let mut settings: DNS_INTERFACE_SETTINGS3 = std::mem::zeroed();
        settings.Version = DNS_INTERFACE_SETTINGS_VERSION3;
        settings.Flags = (DNS_SETTING_NAMESERVER | DNS_SETTING_DOH) as u64;
        settings.NameServer = server.as_mut_ptr();
        settings.cServerProperties = 1;
        settings.ServerProperties = &mut property;
        check("SetInterfaceDnsSettings", SetInterfaceDnsSettings(guid, (&settings as *const DNS_INTERFACE_SETTINGS3).cast()))?;
        println!("set on {adapter}: server {address}, over HTTPS by {template}, flags {flags}");

        let mut back: DNS_INTERFACE_SETTINGS3 = std::mem::zeroed();
        back.Version = DNS_INTERFACE_SETTINGS_VERSION3;
        back.Flags = (DNS_SETTING_NAMESERVER | DNS_SETTING_DOH) as u64;
        check("GetInterfaceDnsSettings", GetInterfaceDnsSettings(guid, (&mut back as *mut DNS_INTERFACE_SETTINGS3).cast()))?;
        let text = |p: *const u16| {
            if p.is_null() {
                return "(none)".to_owned();
            }
            let length = (0..).take_while(|i| *p.add(*i) != 0).count();
            String::from_utf16_lossy(std::slice::from_raw_parts(p, length))
        };
        println!("read back: server {}, {} server propert(ies)", text(back.NameServer), back.cServerProperties);
        for i in 0..back.cServerProperties as usize {
            let p = &*back.ServerProperties.add(i);
            if p.Type == DnsServerDohProperty && !p.Property.DohSettings.is_null() {
                let d = &*p.Property.DohSettings;
                println!("  server {}: over HTTPS by {}, flags {}", p.ServerIndex, text(d.Template), d.Flags);
            }
        }
        FreeInterfaceDnsSettings((&mut back as *mut DNS_INTERFACE_SETTINGS3).cast());
    }
    Ok(())
}
