//! Helpers lifted unchanged in behaviour from experiment 007: Nord API
//! calls, the DPAPI key cache, and adapter address and route setup.

use std::{
    net::Ipv4Addr,
    time::Duration,
};

use anyhow::{anyhow, bail, Result};
use serde::Deserialize;
use telio_crypto::SecretKey;

pub(crate) const API_HOST: &str = "api.nordvpn.com";
#[cfg(feature = "own-tls")]
pub(crate) const API_BASE: &str = "https://api.nordvpn.com/v1";
pub(crate) const WIREGUARD_TECH_ID: u64 = 35;
pub(crate) const WIREGUARD_PORT: u16 = 51820;

#[derive(Deserialize)]
pub(crate) struct Technology {
    pub(crate) id: u64,
    #[serde(default)]
    pub(crate) metadata: Vec<Metadata>,
}

#[derive(Deserialize)]
pub(crate) struct Metadata {
    pub(crate) name: String,
    pub(crate) value: String,
}

/// The key as the service reads it (`shared/keys.rs`), as libtelio's type.
pub(crate) fn load_machine_key() -> Result<Option<SecretKey>> {
    Ok(crate::keys::load_service_key()?.map(|mut bytes| {
        let key = SecretKey::new(bytes);
        bytes.fill(0);
        key
    }))
}

/// A client whose connections to the API host all go to `pinned`: no
/// name is looked up, and TLS still checks the name. Each call builds a
/// new client so no connection is reused across a change of routes.
#[cfg(feature = "own-tls")]
pub(crate) fn client_with(pinned: Ipv4Addr, timeout: Duration) -> Result<reqwest::blocking::Client> {
    Ok(reqwest::blocking::Client::builder()
        .timeout(timeout)
        .pool_max_idle_per_host(0)
        .resolve(API_HOST, std::net::SocketAddr::new(pinned.into(), 443))
        .build()?)
}

pub(crate) fn sockaddr_v4(ip: Ipv4Addr) -> windows_sys::Win32::Networking::WinSock::SOCKADDR_INET {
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
pub(crate) fn add_address(luid: u64, ip: Ipv4Addr, prefix: u8) -> Result<()> {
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
pub(crate) struct Borrowed {
    pub(crate) luid: u64,
    pub(crate) prefix: u8,
}

/// If `ip` sits on a different adapter that is not up, remove it from there
/// and say where it was. WireGuard for Windows does the same on this error.
/// Refuses if the holder is up: that would break a live connection.
pub(crate) fn free_address(ours: u64, ip: Ipv4Addr) -> Result<Option<Borrowed>> {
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
        let rows = std::slice::from_raw_parts(std::ptr::addr_of!((*table).Table).cast::<windows_sys::Win32::NetworkManagement::IpHelper::MIB_UNICASTIPADDRESS_ROW>(), (*table).NumEntries as usize);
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
pub(crate) fn add_route(luid: u64, dest: Ipv4Addr, prefix: u8) -> Result<()> {
    add_route_via(luid, dest, prefix, Ipv4Addr::UNSPECIFIED)
}

/// Add a route through the adapter with the given next hop. Not persisted.
pub(crate) fn add_route_via(luid: u64, dest: Ipv4Addr, prefix: u8, next_hop: Ipv4Addr) -> Result<()> {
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
        row.NextHop = sockaddr_v4(next_hop);
        row.Metric = 0;
        CreateIpForwardEntry2(&row)
    };
    if status != 0 {
        bail!("CreateIpForwardEntry2({dest}/{prefix}) failed with Windows error {status}");
    }
    Ok(())
}

/// Whether the on-link route through the adapter is in the routing table.
pub(crate) fn route_present(luid: u64, dest: Ipv4Addr, prefix: u8) -> bool {
    use windows_sys::Win32::NetworkManagement::IpHelper::{GetIpForwardEntry2, InitializeIpForwardEntry, MIB_IPFORWARD_ROW2};
    // SAFETY: as in add_route_via; the call fills in the row it finds.
    unsafe {
        let mut row: MIB_IPFORWARD_ROW2 = std::mem::zeroed();
        InitializeIpForwardEntry(&mut row);
        row.InterfaceLuid.Value = luid;
        row.DestinationPrefix.Prefix = sockaddr_v4(dest);
        row.DestinationPrefix.PrefixLength = prefix;
        row.NextHop = sockaddr_v4(Ipv4Addr::UNSPECIFIED);
        GetIpForwardEntry2(&mut row) == 0
    }
}

/// Remove a route added with `add_route_via`.
#[cfg(feature = "tamper-test")]
pub(crate) fn delete_route_via(luid: u64, dest: Ipv4Addr, prefix: u8, next_hop: Ipv4Addr) {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        DeleteIpForwardEntry2, InitializeIpForwardEntry, MIB_IPFORWARD_ROW2,
    };
    // SAFETY: as in add_route_via. Failure is ignored: best effort.
    unsafe {
        let mut row: MIB_IPFORWARD_ROW2 = std::mem::zeroed();
        InitializeIpForwardEntry(&mut row);
        row.InterfaceLuid.Value = luid;
        row.DestinationPrefix.Prefix = sockaddr_v4(dest);
        row.DestinationPrefix.PrefixLength = prefix;
        row.NextHop = sockaddr_v4(next_hop);
        DeleteIpForwardEntry2(&row);
    }
}

/// The route Windows would use to reach `dest` now: (adapter LUID, next hop).
/// One echo request ("ping"): the round trip in milliseconds, or None if
/// nothing came back in time.
pub(crate) fn ping(dest: Ipv4Addr, timeout_ms: u32) -> Option<u32> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho, ICMP_ECHO_REPLY};
    let payload = [0u8; 8];
    let mut reply = [0u8; std::mem::size_of::<ICMP_ECHO_REPLY>() + 8 + 8];
    // SAFETY: the buffers outlive the call and their sizes are given.
    unsafe {
        let handle = IcmpCreateFile();
        if handle.is_null() || handle as isize == -1 {
            return None;
        }
        let answers = IcmpSendEcho(
            handle,
            u32::from_ne_bytes(dest.octets()),
            payload.as_ptr().cast(),
            payload.len() as u16,
            std::ptr::null(),
            reply.as_mut_ptr().cast(),
            reply.len() as u32,
            timeout_ms,
        );
        IcmpCloseHandle(handle);
        // Copied out, not referred to in place: a byte array need not sit
        // at an address the structure's fields may be read from.
        let first = std::ptr::read_unaligned(reply.as_ptr().cast::<ICMP_ECHO_REPLY>());
        (answers > 0 && first.Status == 0).then_some(first.RoundTripTime)
    }
}

/// Our own router: the next hop of the default route that is not through
/// the tunnel. None if there is no such route.
pub(crate) fn default_gateway(not_luid: u64) -> Option<Ipv4Addr> {
    default_route(not_luid).map(|(_, hop)| hop)
}

/// A neighbour's hardware address as Windows already holds it, or, if
/// it holds none, as the neighbour answers now. None for a neighbour
/// that has none (a mobile modem's far end) or does not answer.
pub(crate) fn hardware_address(luid: u64, neighbour: Ipv4Addr) -> Option<Vec<u8>> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{GetIpNetEntry2, ResolveIpNetEntry2, MIB_IPNET_ROW2};
    // SAFETY: the row is ours, filled in as both calls ask; the second
    // may wait for the neighbour, a few seconds at most.
    unsafe {
        let mut row: MIB_IPNET_ROW2 = std::mem::zeroed();
        row.InterfaceLuid.Value = luid;
        row.Address = sockaddr_v4(neighbour);
        let known = |row: &MIB_IPNET_ROW2| {
            let length = (row.PhysicalAddressLength as usize).min(row.PhysicalAddress.len());
            let address = &row.PhysicalAddress[..length];
            address.iter().any(|b| *b != 0).then(|| address.to_vec())
        };
        if GetIpNetEntry2(&mut row) == 0 {
            if let Some(address) = known(&row) {
                return Some(address);
            }
        }
        row = std::mem::zeroed();
        row.InterfaceLuid.Value = luid;
        row.Address = sockaddr_v4(neighbour);
        (ResolveIpNetEntry2(&mut row, std::ptr::null()) == 0).then(|| known(&row)).flatten()
    }
}

/// The default route that is not through the tunnel: (adapter, next hop).
pub(crate) fn default_route(not_luid: u64) -> Option<(u64, Ipv4Addr)> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{FreeMibTable, GetIpForwardTable2, MIB_IPFORWARD_TABLE2};
    const AF_INET: u16 = 2;
    // SAFETY: the table is allocated by the call and freed below; rows are
    // read within the count it reports.
    unsafe {
        let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
        if GetIpForwardTable2(AF_INET, &mut table) != 0 || table.is_null() {
            return None;
        }
        let rows = std::slice::from_raw_parts(std::ptr::addr_of!((*table).Table).cast::<windows_sys::Win32::NetworkManagement::IpHelper::MIB_IPFORWARD_ROW2>(), (*table).NumEntries as usize);
        let found = rows
            .iter()
            .filter(|r| r.DestinationPrefix.PrefixLength == 0 && r.InterfaceLuid.Value != not_luid)
            .map(|r| (r.Metric, r.InterfaceLuid.Value, Ipv4Addr::from(r.NextHop.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes())))
            .filter(|(_, _, hop)| !hop.is_unspecified())
            .min_by_key(|(metric, _, _)| *metric)
            .map(|(_, luid, hop)| (luid, hop));
        FreeMibTable(table.cast());
        found
    }
}

pub(crate) fn best_route(dest: Ipv4Addr) -> Result<(u64, Ipv4Addr)> {
    use windows_sys::Win32::{
        NetworkManagement::IpHelper::{GetBestRoute2, MIB_IPFORWARD_ROW2},
        Networking::WinSock::SOCKADDR_INET,
    };
    // SAFETY: plain in- and out-parameters, all initialised here.
    unsafe {
        let mut row: MIB_IPFORWARD_ROW2 = std::mem::zeroed();
        let mut source: SOCKADDR_INET = std::mem::zeroed();
        let destination = sockaddr_v4(dest);
        let status = GetBestRoute2(
            std::ptr::null(),
            0,
            std::ptr::null(),
            &destination,
            0,
            &mut row,
            &mut source,
        );
        if status != 0 {
            bail!("GetBestRoute2({dest}) failed with Windows error {status}");
        }
        let hop = Ipv4Addr::from(row.NextHop.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes());
        Ok((row.InterfaceLuid.Value, hop))
    }
}

/// Set the adapter's DNS servers. The setting goes when the adapter does.
pub(crate) fn set_dns(luid: u64, servers: &[Ipv4Addr]) -> Result<()> {
    use windows_sys::Win32::NetworkManagement::{
        IpHelper::{
            ConvertInterfaceLuidToGuid, SetInterfaceDnsSettings, DNS_INTERFACE_SETTINGS,
            DNS_INTERFACE_SETTINGS_VERSION1, DNS_SETTING_NAMESERVER,
        },
        Ndis::NET_LUID_LH,
    };
    let list = servers.iter().map(|s| s.to_string()).collect::<Vec<_>>().join(",");
    let mut wide: Vec<u16> = list.encode_utf16().chain(std::iter::once(0)).collect();
    // SAFETY: plain-data structs; the string outlives the call.
    unsafe {
        let mut l: NET_LUID_LH = std::mem::zeroed();
        l.Value = luid;
        let mut guid = std::mem::zeroed();
        let status = ConvertInterfaceLuidToGuid(&l, &mut guid);
        if status != 0 {
            bail!("ConvertInterfaceLuidToGuid failed with Windows error {status}");
        }
        let mut settings: DNS_INTERFACE_SETTINGS = std::mem::zeroed();
        settings.Version = DNS_INTERFACE_SETTINGS_VERSION1;
        settings.Flags = DNS_SETTING_NAMESERVER as u64;
        settings.NameServer = wide.as_mut_ptr();
        let status = SetInterfaceDnsSettings(guid, &settings);
        if status != 0 {
            bail!("SetInterfaceDnsSettings failed with Windows error {status}");
        }
    }
    Ok(())
}

/// The adapter's identity, which Windows files its settings under.
pub(crate) fn adapter_guid(luid: u64) -> Result<windows_sys::core::GUID> {
    use windows_sys::Win32::NetworkManagement::{IpHelper::ConvertInterfaceLuidToGuid, Ndis::NET_LUID_LH};
    // SAFETY: plain-data structs.
    unsafe {
        let mut l: NET_LUID_LH = std::mem::zeroed();
        l.Value = luid;
        let mut guid = std::mem::zeroed();
        let status = ConvertInterfaceLuidToGuid(&l, &mut guid);
        if status != 0 {
            bail!("ConvertInterfaceLuidToGuid failed with Windows error {status}");
        }
        Ok(guid)
    }
}

/// Set the adapter's DNS servers, each to be asked over HTTPS at its
/// own template (one for each server, in order) and never in the clear
/// (experiments 014 and 022). Windows keeps this after the adapter is
/// gone: see `shared/dns_https.rs`.
pub(crate) fn set_dns_https(luid: u64, servers: &[Ipv4Addr], templates: &[String]) -> Result<()> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        DnsServerDohProperty, SetInterfaceDnsSettings, DNS_DOH_SERVER_SETTINGS, DNS_DOH_SERVER_SETTINGS_ENABLE, DNS_INTERFACE_SETTINGS3,
        DNS_INTERFACE_SETTINGS_VERSION3, DNS_SERVER_PROPERTY, DNS_SERVER_PROPERTY_VERSION1, DNS_SETTING_DOH, DNS_SETTING_NAMESERVER,
    };
    let guid = adapter_guid(luid)?;
    let list = servers.iter().map(|s| s.to_string()).collect::<Vec<_>>().join(",");
    let mut list: Vec<u16> = list.encode_utf16().chain(std::iter::once(0)).collect();
    if templates.len() != servers.len() {
        bail!("{} DNS servers and {} addresses to ask them at", servers.len(), templates.len());
    }
    let mut templates: Vec<Vec<u16>> = templates.iter().map(|t| t.encode_utf16().chain(std::iter::once(0)).collect()).collect();
    // On, and nothing else: not "may fall back to plain DNS".
    let mut over_https: Vec<DNS_DOH_SERVER_SETTINGS> = templates.iter_mut().map(|t| DNS_DOH_SERVER_SETTINGS { Template: t.as_mut_ptr(), Flags: DNS_DOH_SERVER_SETTINGS_ENABLE as u64 }).collect();
    // SAFETY: plain-data structs; the strings, the settings each
    // property points at and the properties outlive the call.
    unsafe {
        let mut properties: Vec<DNS_SERVER_PROPERTY> = over_https
            .iter_mut()
            .enumerate()
            .map(|(index, settings)| {
                let mut property: DNS_SERVER_PROPERTY = std::mem::zeroed();
                property.Version = DNS_SERVER_PROPERTY_VERSION1;
                property.ServerIndex = index as u32;
                property.Type = DnsServerDohProperty;
                property.Property.DohSettings = settings;
                property
            })
            .collect();
        let mut settings: DNS_INTERFACE_SETTINGS3 = std::mem::zeroed();
        settings.Version = DNS_INTERFACE_SETTINGS_VERSION3;
        settings.Flags = (DNS_SETTING_NAMESERVER | DNS_SETTING_DOH) as u64;
        settings.NameServer = list.as_mut_ptr();
        settings.cServerProperties = properties.len() as u32;
        settings.ServerProperties = properties.as_mut_ptr();
        let mut status = SetInterfaceDnsSettings(guid, (&settings as *const DNS_INTERFACE_SETTINGS3).cast());
        // The adapter's key volatile, as waking from sleep left it on the
        // development computer (experiment 028): made lasting, then once more.
        if status == crate::dns_https::PARENT_VOLATILE {
            crate::dns_https::make_parent_lasting(&crate::dns_https::key_of(&guid))?;
            crate::log::event("dns", "Windows held the adapter's DNS settings key as a volatile one (error 1021); made it a lasting one");
            status = SetInterfaceDnsSettings(guid, (&settings as *const DNS_INTERFACE_SETTINGS3).cast());
        }
        if status != 0 {
            bail!("SetInterfaceDnsSettings (DNS over HTTPS) failed with Windows error {status}");
        }
    }
    Ok(())
}

/// The DNS servers set on the adapter, as Windows gives them: the
/// entries of its comma-separated list, as text, so that anything set
/// there shows, not only what parses as an IPv4 address.
pub(crate) fn get_dns(luid: u64) -> Result<Vec<String>> {
    use windows_sys::Win32::NetworkManagement::{
        IpHelper::{
            ConvertInterfaceLuidToGuid, FreeInterfaceDnsSettings, GetInterfaceDnsSettings, DNS_INTERFACE_SETTINGS,
            DNS_INTERFACE_SETTINGS_VERSION1, DNS_SETTING_NAMESERVER,
        },
        Ndis::NET_LUID_LH,
    };
    // SAFETY: plain-data structs; the string Windows returns is read
    // before it is freed, and freed once.
    unsafe {
        let mut l: NET_LUID_LH = std::mem::zeroed();
        l.Value = luid;
        let mut guid = std::mem::zeroed();
        let status = ConvertInterfaceLuidToGuid(&l, &mut guid);
        if status != 0 {
            bail!("ConvertInterfaceLuidToGuid failed with Windows error {status}");
        }
        let mut settings: DNS_INTERFACE_SETTINGS = std::mem::zeroed();
        settings.Version = DNS_INTERFACE_SETTINGS_VERSION1;
        settings.Flags = DNS_SETTING_NAMESERVER as u64;
        let status = GetInterfaceDnsSettings(guid, &mut settings);
        if status != 0 {
            bail!("GetInterfaceDnsSettings failed with Windows error {status}");
        }
        let mut text = String::new();
        if !settings.NameServer.is_null() {
            let mut len = 0;
            while *settings.NameServer.add(len) != 0 {
                len += 1;
            }
            text = String::from_utf16_lossy(std::slice::from_raw_parts(settings.NameServer, len));
        }
        FreeInterfaceDnsSettings(&mut settings);
        Ok(text.split([',', ' ']).filter(|s| !s.is_empty()).map(str::to_owned).collect())
    }
}

pub(crate) fn retry(f: impl Fn() -> Result<()>) -> Result<()> {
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
