//! Helpers lifted unchanged in behaviour from experiment 007: Nord API
//! calls, the DPAPI key cache, and adapter address and route setup.
#![allow(dead_code)]

use std::{
    net::{IpAddr, Ipv4Addr},
    time::Duration,
};

use anyhow::{anyhow, bail, Context, Result};
use serde::Deserialize;
use telio_crypto::SecretKey;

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
    dpapi_scope(data, protect, false)
}

/// Where the service keeps the key: a folder only SYSTEM and
/// administrators can open.
pub(crate) fn machine_key_path() -> std::path::PathBuf {
    crate::data_dir().join("secret").join("nordlynx-key.dpapi")
}

/// The key as the service reads it. It is encrypted to the machine, not
/// to a user, so SYSTEM can decrypt it; any program on this computer
/// could too if it could read the file, so the folder's permissions are
/// what protects it.
pub(crate) fn load_machine_key() -> Result<Option<SecretKey>> {
    let path = machine_key_path();
    let blob = match std::fs::read(&path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("cannot read {}", path.display())),
    };
    let mut plain = dpapi_scope(&blob, false, true).context("installed key could not be decrypted")?;
    let bytes: Result<[u8; 32], _> = plain.as_slice().try_into();
    plain.fill(0);
    Ok(Some(SecretKey::new(bytes.map_err(|_| anyhow!("installed key has the wrong length"))?)))
}

pub(crate) fn store_machine_key(key: &SecretKey) -> Result<()> {
    let path = machine_key_path();
    let blob = dpapi_scope(key.as_bytes(), true, true)?;
    std::fs::write(&path, blob).with_context(|| format!("cannot write {}", path.display()))
}

/// DPAPI under the current user, or (`machine`) under this computer.
pub(crate) fn dpapi_scope(data: &[u8], protect: bool, machine: bool) -> Result<Vec<u8>> {
    const CRYPTPROTECT_LOCAL_MACHINE: u32 = 0x4;
    let scope = if machine { CRYPTPROTECT_LOCAL_MACHINE } else { 0 };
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
                CRYPTPROTECT_UI_FORBIDDEN | scope,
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
        if output.pbData.is_null() {
            bail!("DPAPI returned nothing");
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

pub(crate) fn store_key(key: &SecretKey) -> Result<()> {
    let path = key_cache_path()?;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let blob = dpapi(key.as_bytes(), true)?;
    std::fs::write(&path, blob).with_context(|| format!("cannot write {}", path.display()))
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
            .map(|r| (r.Metric, Ipv4Addr::from(r.NextHop.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes())))
            .filter(|(_, hop)| !hop.is_unspecified())
            .min_by_key(|(metric, _)| *metric)
            .map(|(_, hop)| hop);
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
