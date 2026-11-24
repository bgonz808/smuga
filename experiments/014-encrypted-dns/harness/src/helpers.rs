//! Helpers lifted unchanged in behaviour from experiment 007: Nord API
//! calls, the DPAPI key cache, and adapter address and route setup.
#![allow(dead_code)]

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    time::Duration,
};

use anyhow::{anyhow, bail, Context, Result};
use serde::Deserialize;
use telio_core::crypto::{PublicKey, SecretKey};

pub(crate) const API_HOST: &str = "api.nordvpn.com";
pub(crate) const API_BASE: &str = "https://api.nordvpn.com/v1";
pub(crate) const WIREGUARD_TECH_ID: u64 = 35;
pub(crate) const WIREGUARD_PORT: u16 = 51820;

#[derive(Deserialize)]
pub(crate) struct Credentials {
    pub(crate) nordlynx_private_key: String,
}

#[derive(Deserialize)]
pub(crate) struct Server {
    pub(crate) station: IpAddr,
    pub(crate) hostname: String,
    pub(crate) technologies: Vec<Technology>,
}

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

#[derive(Deserialize)]
pub(crate) struct Insights {
    pub(crate) ip: String,
    pub(crate) protected: bool,
}

#[derive(Clone, Copy)]
pub(crate) struct Mem {
    pub(crate) working_set: usize,
    pub(crate) private: usize,
}

pub(crate) fn mem_now() -> Mem {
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

pub(crate) fn mb(bytes: usize) -> f64 {
    bytes as f64 / (1024.0 * 1024.0)
}

pub(crate) fn is_elevated() -> bool {
    // SAFETY: no arguments, no side effects.
    unsafe { windows_sys::Win32::UI::Shell::IsUserAnAdmin() != 0 }
}

/// A client whose connections to the API host all go to `pinned`.
/// Each call builds a new client so no connection is reused across the
/// route change.
pub(crate) fn client(pinned: Option<Ipv4Addr>) -> Result<reqwest::blocking::Client> {
    client_with(pinned, Duration::from_secs(15))
}

pub(crate) fn client_with(pinned: Option<Ipv4Addr>, timeout: Duration) -> Result<reqwest::blocking::Client> {
    let mut b = reqwest::blocking::Client::builder()
        .timeout(timeout)
        .pool_max_idle_per_host(0);
    if let Some(ip) = pinned {
        b = b.resolve(API_HOST, SocketAddr::new(ip.into(), 443));
    }
    Ok(b.build()?)
}

pub(crate) fn fetch_key(token: &str) -> Result<SecretKey> {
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
pub(crate) fn key_cache_path() -> Result<std::path::PathBuf> {
    let base = std::env::var_os("LOCALAPPDATA").context("LOCALAPPDATA is not set")?;
    Ok(std::path::Path::new(&base).join("smuga").join("dev").join("nordlynx-key.dpapi"))
}

/// Mixed into the encryption so another program's DPAPI blob cannot be
/// swapped in. It is not a secret.
pub(crate) const DPAPI_ENTROPY: &[u8] = b"smuga experiment 007 nordlynx key";

/// Encrypt (`protect = true`) or decrypt with DPAPI under the current user.
pub(crate) fn dpapi(data: &[u8], protect: bool) -> Result<Vec<u8>> {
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

pub(crate) fn load_cached_key() -> Result<Option<SecretKey>> {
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

pub(crate) fn store_key(key: &SecretKey) -> Result<()> {
    let path = key_cache_path()?;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let blob = dpapi(key.as_bytes(), true)?;
    std::fs::write(&path, blob).with_context(|| format!("cannot write {}", path.display()))
}

pub(crate) fn fetch_server() -> Result<(String, IpAddr, PublicKey)> {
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

pub(crate) fn insights(pinned: Ipv4Addr) -> Result<Insights> {
    Ok(client_with(Some(pinned), Duration::from_secs(6))?
        .get(format!("{API_BASE}/helpers/ips/insights"))
        .send()?
        .error_for_status()?
        .json()?)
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

/// Remove a route added with `add_route_via`.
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

/// Set one DNS server on the adapter and tell Windows to reach it over
/// DNS over HTTPS only (no fallback to plain DNS), using the given template.
pub(crate) fn set_dns_doh(luid: u64, server: Ipv4Addr, template: &str) -> Result<()> {
    use windows_sys::Win32::NetworkManagement::{
        IpHelper::{
            ConvertInterfaceLuidToGuid, DnsServerDohProperty, SetInterfaceDnsSettings,
            DNS_DOH_SERVER_SETTINGS, DNS_DOH_SERVER_SETTINGS_ENABLE, DNS_INTERFACE_SETTINGS,
            DNS_INTERFACE_SETTINGS3, DNS_INTERFACE_SETTINGS_VERSION3, DNS_SERVER_PROPERTY,
            DNS_SERVER_PROPERTY_VERSION1, DNS_SETTING_DOH, DNS_SETTING_NAMESERVER,
        },
        Ndis::NET_LUID_LH,
    };
    let mut name: Vec<u16> = server.to_string().encode_utf16().chain(std::iter::once(0)).collect();
    let mut tmpl: Vec<u16> = template.encode_utf16().chain(std::iter::once(0)).collect();
    // SAFETY: plain-data structs; every pointer outlives the call.
    unsafe {
        let mut l: NET_LUID_LH = std::mem::zeroed();
        l.Value = luid;
        let mut guid = std::mem::zeroed();
        let status = ConvertInterfaceLuidToGuid(&l, &mut guid);
        if status != 0 {
            bail!("ConvertInterfaceLuidToGuid failed with Windows error {status}");
        }
        let mut doh: DNS_DOH_SERVER_SETTINGS = std::mem::zeroed();
        doh.Template = tmpl.as_mut_ptr();
        doh.Flags = DNS_DOH_SERVER_SETTINGS_ENABLE as u64;
        let mut prop: DNS_SERVER_PROPERTY = std::mem::zeroed();
        prop.Version = DNS_SERVER_PROPERTY_VERSION1;
        prop.ServerIndex = 0;
        prop.Type = DnsServerDohProperty;
        prop.Property.DohSettings = &mut doh;
        let mut settings: DNS_INTERFACE_SETTINGS3 = std::mem::zeroed();
        settings.Version = DNS_INTERFACE_SETTINGS_VERSION3;
        settings.Flags = (DNS_SETTING_NAMESERVER | DNS_SETTING_DOH) as u64;
        settings.NameServer = name.as_mut_ptr();
        settings.cServerProperties = 1;
        settings.ServerProperties = &mut prop;
        let status = SetInterfaceDnsSettings(guid, &settings as *const _ as *const DNS_INTERFACE_SETTINGS);
        if status != 0 {
            bail!("SetInterfaceDnsSettings (DoH) failed with Windows error {status}");
        }
    }
    Ok(())
}

/// Registry key where Windows keeps per-adapter encrypted-DNS settings.
/// It outlives the adapter: the first run of this experiment left its DoH
/// entry behind, and the next adapter with the same GUID inherited it.
pub(crate) fn dns_settings_key(luid: u64) -> Result<String> {
    use windows_sys::Win32::NetworkManagement::{IpHelper::ConvertInterfaceLuidToGuid, Ndis::NET_LUID_LH};
    // SAFETY: plain-data structs.
    let guid = unsafe {
        let mut l: NET_LUID_LH = std::mem::zeroed();
        l.Value = luid;
        let mut guid: windows_sys::core::GUID = std::mem::zeroed();
        let status = ConvertInterfaceLuidToGuid(&l, &mut guid);
        if status != 0 {
            bail!("ConvertInterfaceLuidToGuid failed with Windows error {status}");
        }
        guid
    };
    let d4 = guid.data4;
    Ok(format!(
        r"HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\InterfaceSpecificParameters\{{{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}}}",
        guid.data1, guid.data2, guid.data3, d4[0], d4[1], d4[2], d4[3], d4[4], d4[5], d4[6], d4[7]
    ).replace(r"\\", r"\"))
}

/// Delete that key. True if it existed and was removed.
pub(crate) fn clear_dns_settings(key: &str) -> bool {
    std::process::Command::new("reg")
        .args(["delete", key, "/f"])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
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
