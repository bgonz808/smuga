//! Experiment 028, in the virtual machine only: the product's DNS-over-HTTPS
//! call (`helpers::set_dns_https`, copied: `SetInterfaceDnsSettings` with
//! `DNS_SETTING_DOH`) on a WireGuard-NT adapter made as libtelio makes the
//! product's, with the product's own `wireguard.dll`.
//!
//! On the owner's computer the call failed with Windows error 1021 ("Cannot
//! create a stable subkey under a volatile parent key"), and the adapter's
//! key under `Dnscache\InterfaceSpecificParameters` was found volatile. A
//! first run here, with the adapter made but never brought up, did not fail:
//! the key did not exist. So the steps are given one by one, to find which
//! one makes the key, and to try ways round it:
//!
//!   dohlab <wireguard.dll> <variant 1-9> <step>...
//!
//!   create     make the adapter (the identity: one per variant)
//!   up         set its state to up (WireGuardSetAdapterState)
//!   address    give it 10.5.0.2/32, as Nord's tunnels have
//!   report     whether the adapter's key exists, and if volatile
//!   precreate  if the key is there and volatile, delete it; then make it
//!              a lasting one (the fix proposed for before connecting)
//!   recreate   delete the key and make it again a lasting one, whatever
//!              it was (the fix proposed for after the adapter is up)
//!   call       the product's call, for Quad9; then what was stored
//!   wait       three seconds
//!   tree       the adapter's key and all under it, each with its kind
//!   nicrestart restart the guest's own network card(s), then 8 s: a
//!              network change, as waking from sleep made on the owner's
//!              computer (all ten volatile keys there were last written in
//!              the second the laptop left Modern Standby)
//!   dnschange  set the guest's card's DNS servers to 9.9.9.9 and back, 5 s
//!   makevolatile  the adapter's key made a volatile one (deleted first
//!              if there): the state found on the owner's computer, made
//!              here by hand since a network change in the guest did not
//!   productcall   the product's own remedy, its code compiled from
//!              `shared/dns_https.rs`: the call; on error 1021 the key made
//!              lasting by `make_parent_lasting`, and the call once more
//!   close      remove the adapter
//!
//! The adapter is removed and the key deleted at the end, whatever happened.

use std::ffi::c_void;

/// The product's module, unchanged.
#[allow(dead_code)]
#[path = "../../021-own-glue/harness/shared/dns_https.rs"]
mod dns_https;

use windows_sys::Win32::Foundation::ERROR_SUCCESS;
use windows_sys::Win32::NetworkManagement::IpHelper::{
    CreateUnicastIpAddressEntry, DnsServerDohProperty, InitializeUnicastIpAddressEntry, SetInterfaceDnsSettings, DNS_DOH_SERVER_SETTINGS,
    DNS_DOH_SERVER_SETTINGS_ENABLE, DNS_INTERFACE_SETTINGS3, DNS_INTERFACE_SETTINGS_VERSION3, DNS_SERVER_PROPERTY,
    DNS_SERVER_PROPERTY_VERSION1, DNS_SETTING_DOH, DNS_SETTING_NAMESERVER, MIB_UNICASTIPADDRESS_ROW,
};
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::Networking::WinSock::{AF_INET, IpDadStatePreferred};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress, LoadLibraryExW, LOAD_WITH_ALTERED_SEARCH_PATH};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteTreeW, RegEnumKeyExW, RegOpenKeyExW, HKEY, HKEY_LOCAL_MACHINE, KEY_ALL_ACCESS, KEY_READ,
    REG_OPTION_NON_VOLATILE, REG_OPTION_VOLATILE,
};
use windows_sys::core::GUID;

type CreateAdapter = unsafe extern "system" fn(*const u16, *const u16, *const GUID) -> *mut c_void;
type CloseAdapter = unsafe extern "system" fn(*mut c_void);
type GetLuid = unsafe extern "system" fn(*mut c_void, *mut NET_LUID_LH);
type SetState = unsafe extern "system" fn(*mut c_void, i32) -> i32;
type NtQueryKey = unsafe extern "system" fn(HKEY, i32, *mut u8, u32, *mut u32) -> i32;

const UNDER: &str = "SYSTEM\\CurrentControlSet\\Services\\Dnscache\\InterfaceSpecificParameters\\";

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn braced(g: &GUID) -> String {
    let d = g.data4;
    format!("{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}", g.data1, g.data2, g.data3, d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7])
}

/// None if the key is absent; else whether it is volatile, by
/// `NtQueryKey(KeyFlagsInformation)` (KeyFlags bit 1). Checked on the host
/// against `HKCU\Volatile Environment` (volatile) and `HKCU\Environment`.
fn volatile(path: &str) -> Option<Result<bool, String>> {
    unsafe {
        let mut key: HKEY = std::ptr::null_mut();
        if RegOpenKeyExW(HKEY_LOCAL_MACHINE, wide(path).as_ptr(), 0, KEY_READ, &mut key) != ERROR_SUCCESS {
            return None;
        }
        let ntdll = GetModuleHandleW(wide("ntdll.dll").as_ptr());
        let query: NtQueryKey = std::mem::transmute(GetProcAddress(ntdll, c"NtQueryKey".as_ptr().cast()).expect("NtQueryKey"));
        let mut buf = [0u8; 12];
        let mut got = 0u32;
        let status = query(key, 5, buf.as_mut_ptr(), 12, &mut got);
        RegCloseKey(key);
        Some(if status == 0 { Ok(u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]) & 1 != 0) } else { Err(format!("NtQueryKey 0x{status:08X}")) })
    }
}

fn describe(path: &str) -> String {
    match volatile(path) {
        None => "absent".into(),
        Some(Ok(true)) => "VOLATILE".into(),
        Some(Ok(false)) => "lasting".into(),
        Some(Err(e)) => e,
    }
}

/// The key and everything under it, each with its kind.
fn tree(path: &str, depth: usize, out: &mut Vec<String>) {
    out.push(format!("{}{} : {}", "  ".repeat(depth), path.rsplit('\\').next().unwrap_or(path), describe(path)));
    unsafe {
        let mut key: HKEY = std::ptr::null_mut();
        if RegOpenKeyExW(HKEY_LOCAL_MACHINE, wide(path).as_ptr(), 0, KEY_READ, &mut key) != ERROR_SUCCESS {
            return;
        }
        let mut names = Vec::new();
        for i in 0.. {
            let mut name = [0u16; 256];
            let mut len = name.len() as u32;
            if RegEnumKeyExW(key, i, name.as_mut_ptr(), &mut len, std::ptr::null(), std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut()) != ERROR_SUCCESS {
                break;
            }
            names.push(String::from_utf16_lossy(&name[..len as usize]));
        }
        RegCloseKey(key);
        for n in names {
            tree(&format!("{path}\\{n}"), depth + 1, out);
        }
    }
}

fn make_lasting(path: &str) -> u32 {
    unsafe {
        let mut key: HKEY = std::ptr::null_mut();
        let made = RegCreateKeyExW(HKEY_LOCAL_MACHINE, wide(path).as_ptr(), 0, std::ptr::null(), REG_OPTION_NON_VOLATILE, KEY_ALL_ACCESS, std::ptr::null(), &mut key, std::ptr::null_mut());
        if made == ERROR_SUCCESS {
            RegCloseKey(key);
        }
        made
    }
}

fn delete(path: &str) -> u32 {
    unsafe { RegDeleteTreeW(HKEY_LOCAL_MACHINE, wide(path).as_ptr()) }
}

/// The product's call (`helpers::set_dns_https`), for one server.
fn set_dns_https(guid: GUID, server: &str, template: &str) -> u32 {
    let mut list = wide(server);
    let mut template = wide(template);
    unsafe {
        let mut doh = DNS_DOH_SERVER_SETTINGS { Template: template.as_mut_ptr(), Flags: DNS_DOH_SERVER_SETTINGS_ENABLE as u64 };
        let mut property: DNS_SERVER_PROPERTY = std::mem::zeroed();
        property.Version = DNS_SERVER_PROPERTY_VERSION1;
        property.ServerIndex = 0;
        property.Type = DnsServerDohProperty;
        property.Property.DohSettings = &mut doh;
        let mut settings: DNS_INTERFACE_SETTINGS3 = std::mem::zeroed();
        settings.Version = DNS_INTERFACE_SETTINGS_VERSION3;
        settings.Flags = (DNS_SETTING_NAMESERVER | DNS_SETTING_DOH) as u64;
        settings.NameServer = list.as_mut_ptr();
        settings.cServerProperties = 1;
        settings.ServerProperties = &mut property;
        SetInterfaceDnsSettings(guid, (&settings as *const DNS_INTERFACE_SETTINGS3).cast())
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let (Some(dll), Some(variant)) = (args.get(1), args.get(2).and_then(|v| v.parse::<u16>().ok())) else {
        eprintln!("dohlab <wireguard.dll> <variant 1-9> <step>...");
        std::process::exit(2);
    };
    // An identity of our own per variant, so that one run's key is not the next one's.
    let guid = GUID { data1: 0x5A0E_D028, data2: 0x0028, data3: variant, data4: [0x73, 0x6D, 0x75, 0x67, 0x61, 0x2D, 0x6C, 0x62] };
    let key = format!("{UNDER}{}", braced(&guid));
    println!("identity {}", braced(&guid));
    unsafe {
        let lib = LoadLibraryExW(wide(dll).as_ptr(), std::ptr::null_mut(), LOAD_WITH_ALTERED_SEARCH_PATH);
        if lib.is_null() {
            eprintln!("wireguard.dll not loaded");
            std::process::exit(1);
        }
        let find = |name: &std::ffi::CStr| GetProcAddress(lib, name.as_ptr().cast()).unwrap_or_else(|| panic!("{name:?} not in wireguard.dll"));
        let create: CreateAdapter = std::mem::transmute(find(c"WireGuardCreateAdapter"));
        let close: CloseAdapter = std::mem::transmute(find(c"WireGuardCloseAdapter"));
        let get_luid: GetLuid = std::mem::transmute(find(c"WireGuardGetAdapterLUID"));
        let set_state: SetState = std::mem::transmute(find(c"WireGuardSetAdapterState"));
        let mut adapter: *mut c_void = std::ptr::null_mut();
        let mut luid: NET_LUID_LH = std::mem::zeroed();
        for step in &args[3..] {
            match step.as_str() {
                "create" => {
                    adapter = create(wide("smuga-dohlab").as_ptr(), wide("smuga-dohlab").as_ptr(), &guid);
                    if adapter.is_null() {
                        println!("create: FAILED");
                        break;
                    }
                    get_luid(adapter, &mut luid);
                    println!("create: done");
                }
                "up" => println!("up: {}", if set_state(adapter, 1) != 0 { "done" } else { "FAILED" }),
                "address" => {
                    let mut row: MIB_UNICASTIPADDRESS_ROW = std::mem::zeroed();
                    InitializeUnicastIpAddressEntry(&mut row);
                    row.InterfaceLuid = luid;
                    row.Address.Ipv4.sin_family = AF_INET;
                    row.Address.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes([10, 5, 0, 2]);
                    row.OnLinkPrefixLength = 32;
                    row.DadState = IpDadStatePreferred;
                    println!("address 10.5.0.2/32: Windows says {}", CreateUnicastIpAddressEntry(&row));
                }
                "wait" => std::thread::sleep(std::time::Duration::from_secs(3)),
                "report" => println!("report: the adapter's key is {}", describe(&key)),
                "precreate" => {
                    let was = describe(&key);
                    let deleted = if was == "VOLATILE" { format!("deleted (error {}); ", delete(&key)) } else { String::new() };
                    println!("precreate: was {was}; {deleted}made lasting (error {}); now {}", make_lasting(&key), describe(&key));
                }
                "recreate" => {
                    let was = describe(&key);
                    println!("recreate: was {was}; deleted (error {}); made lasting (error {}); now {}", delete(&key), make_lasting(&key), describe(&key));
                }
                "call" => {
                    let status = set_dns_https(guid, "9.9.9.9", "https://dns.quad9.net/dns-query");
                    println!("call: SetInterfaceDnsSettings (DNS over HTTPS): {}", if status == 0 { "done".to_owned() } else { format!("FAILED, Windows error {status}") });
                    let mut out = Vec::new();
                    tree(&key, 1, &mut out);
                    out.iter().for_each(|l| println!("  stored: {l}"));
                }
                "tree" => {
                    let mut out = Vec::new();
                    tree(&key, 1, &mut out);
                    out.iter().for_each(|l| println!("  tree: {l}"));
                }
                "nicrestart" | "dnschange" => {
                    let script = if step == "nicrestart" {
                        "Get-NetAdapter -Physical | Restart-NetAdapter -Confirm:$false; Start-Sleep -Seconds 8"
                    } else {
                        "$a = Get-NetAdapter -Physical | Select-Object -First 1; Set-DnsClientServerAddress -InterfaceIndex $a.ifIndex -ServerAddresses 9.9.9.9; Start-Sleep -Seconds 2; Set-DnsClientServerAddress -InterfaceIndex $a.ifIndex -ResetServerAddresses; Start-Sleep -Seconds 3"
                    };
                    let done = std::process::Command::new("powershell").args(["-NoProfile", "-Command", script]).status();
                    println!("{step}: {}", match done { Ok(s) if s.success() => "done".to_owned(), Ok(s) => format!("FAILED ({s})"), Err(e) => format!("FAILED ({e})") });
                }
                "makevolatile" => {
                    delete(&key);
                    let mut made: HKEY = std::ptr::null_mut();
                    let status = RegCreateKeyExW(HKEY_LOCAL_MACHINE, wide(&key).as_ptr(), 0, std::ptr::null(), REG_OPTION_VOLATILE, KEY_ALL_ACCESS, std::ptr::null(), &mut made, std::ptr::null_mut());
                    if status == ERROR_SUCCESS {
                        RegCloseKey(made);
                    }
                    println!("makevolatile: error {status}; the key is now {}", describe(&key));
                }
                "productcall" => {
                    let mut status = set_dns_https(guid, "9.9.9.9", "https://dns.quad9.net/dns-query");
                    println!("productcall: first call: {}", if status == 0 { "done".to_owned() } else { format!("Windows error {status}") });
                    if status == dns_https::PARENT_VOLATILE {
                        match dns_https::make_parent_lasting(&dns_https::key_of(&guid)) {
                            Ok(()) => println!("productcall: make_parent_lasting: done; the key is now {}", describe(&key)),
                            Err(e) => println!("productcall: make_parent_lasting: FAILED, {e:#}"),
                        }
                        status = set_dns_https(guid, "9.9.9.9", "https://dns.quad9.net/dns-query");
                        println!("productcall: second call: {}", if status == 0 { "done".to_owned() } else { format!("FAILED, Windows error {status}") });
                    }
                    let mut out = Vec::new();
                    tree(&key, 1, &mut out);
                    out.iter().for_each(|l| println!("  stored: {l}"));
                }
                "close" => {
                    if !adapter.is_null() {
                        close(adapter);
                        adapter = std::ptr::null_mut();
                    }
                    println!("close: the adapter removed");
                }
                other => println!("{other}: no such step"),
            }
        }
        if !adapter.is_null() {
            close(adapter);
        }
        println!("end: adapter removed; the key deleted (error {})", delete(&key));
    }
}
