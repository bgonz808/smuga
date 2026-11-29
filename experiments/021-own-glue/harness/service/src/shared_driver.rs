//! WireGuard's kernel driver is shared by every program on the computer
//! that uses WireGuard-NT. Before we make an adapter: would that take
//! somebody else's tunnel down?
//!
//! What `wireguard.dll` does (read from its source, and run in the test
//! machine on 2026-11-29: README, "WireGuard-NT 1.1 beside 0.10.1"): if
//! the driver it carries is newer than the one installed, creating an
//! adapter replaces the driver for everyone. The library disables every
//! WireGuard adapter there is, swaps the driver, and enables them again.
//! In the test an adapter that was up through this came back "up" with
//! its peer and without the peer's allowed address: a tunnel that looks
//! connected and carries nothing.
//!
//! We cannot change the library. We can choose the moment. So before the
//! first adapter of a connection:
//!
//!   - no driver running, or one as new as ours: nothing will be
//!     replaced. Go on.
//!   - an older driver running, and no WireGuard device but our own:
//!     nobody to interrupt. Go on (this is when the driver is replaced).
//!   - an older driver running and somebody else's WireGuard device
//!     present: stop and say so. The user disconnects the other one, or
//!     asks again to go ahead (`worker.rs`).
//!
//! Whether the other device's tunnel is busy is not looked at. A tunnel
//! is never silent (keepalives, new handshakes), and one that is idle is
//! still what protects the user's next connection.
//!
//! It happens once per computer: after it the driver is ours or newer.
//! A device that appears between this look and our adapter being made is
//! not caught; the gap is milliseconds.

use std::{
    ffi::c_void,
    sync::atomic::{AtomicPtr, Ordering},
};

use windows_sys::Win32::{
    Devices::DeviceAndDriverInstallation::{
        SetupDiDestroyDeviceInfoList, SetupDiEnumDeviceInfo, SetupDiGetClassDevsExW, SetupDiGetDeviceInstanceIdW, SetupDiGetDeviceRegistryPropertyW,
        DIGCF_PRESENT, GUID_DEVCLASS_NET, SPDRP_FRIENDLYNAME, SP_DEVINFO_DATA,
    },
    Security::Cryptography::{BCryptHash, BCRYPT_SHA256_ALG_HANDLE},
    System::LibraryLoader::GetProcAddress,
};

/// The driver our `wireguard.dll` carries, as the library reports
/// versions: major in the high half, minor in the low. Goes with the
/// hash in `verify.rs`.
#[cfg(not(feature = "wireguard-nt-0-10-1"))]
pub(crate) const OUR_DRIVER: u32 = (1 << 16) | 1;
#[cfg(feature = "wireguard-nt-0-10-1")]
pub(crate) const OUR_DRIVER: u32 = 10;

/// libtelio tries this many identifiers for an adapter of one name
/// (`ADAPTER_GUID_POOL_SIZE` in its `windows_native_wg.rs`).
const IDENTIFIERS_PER_NAME: u64 = 8;

/// `wireguard.dll` as loaded at start (`main.rs`, `dll_defences`).
static LIBRARY: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());

pub(crate) fn loaded(module: *mut c_void) {
    LIBRARY.store(module, Ordering::Relaxed);
}

/// The version of the WireGuard driver that is running, or None if none
/// is (no adapter of anyone's exists) or it cannot be asked.
fn running_driver() -> Option<u32> {
    let library = LIBRARY.load(Ordering::Relaxed);
    if library.is_null() {
        return None;
    }
    // SAFETY: a module we loaded and never unload; a NUL-terminated name.
    // The function's form is the one in wireguard.h, the same in 0.10.1
    // and 1.1: `DWORD WINAPI WireGuardGetRunningDriverVersion(VOID)`,
    // zero on error. Asked for by name here because nothing of ours is
    // otherwise linked against this library; libtelio's wrapper is.
    let version = unsafe {
        let found = GetProcAddress(library, c"WireGuardGetRunningDriverVersion".as_ptr().cast())?;
        let ask: unsafe extern "system" fn() -> u32 = std::mem::transmute(found);
        ask()
    };
    (version != 0).then_some(version)
}

/// How Windows writes the identifier libtelio gives the adapter named
/// `name` on its nth try: the first 16 bytes of SHA-256 of the name
/// (followed, after the first try, by the try's number as 8 bytes), read
/// as a GUID. The device's instance id is `SWD\WIREGUARD\` and this.
fn identifier(name: &str, attempt: u64) -> Option<String> {
    let mut input = name.as_bytes().to_vec();
    if attempt > 0 {
        input.extend_from_slice(&attempt.to_le_bytes());
    }
    let mut d = [0u8; 32];
    // SAFETY: no key; buffers of the sizes given.
    if unsafe { BCryptHash(BCRYPT_SHA256_ALG_HANDLE, std::ptr::null(), 0, input.as_ptr(), input.len() as u32, d.as_mut_ptr(), 32) } != 0 {
        return None;
    }
    Some(format!(
        "{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
        u32::from_le_bytes([d[0], d[1], d[2], d[3]]),
        u16::from_le_bytes([d[4], d[5]]),
        u16::from_le_bytes([d[6], d[7]]),
        d[8], d[9], d[10], d[11], d[12], d[13], d[14], d[15]
    ))
}

/// WireGuard devices present on the computer that are not ours, each by
/// the name Windows shows for it (or its identifier if it has none).
fn other_devices(our_name: &str) -> Vec<String> {
    let ours: Vec<String> = (0..IDENTIFIERS_PER_NAME).filter_map(|n| identifier(our_name, n)).map(|id| format!(r"SWD\WIREGUARD\{id}")).collect();
    if ours.len() as u64 != IDENTIFIERS_PER_NAME {
        // Without our own identifiers every device would look foreign.
        return Vec::new();
    }
    let enumerator = crate::wide(r"SWD\WireGuard");
    let mut found = Vec::new();
    // SAFETY: NUL-terminated strings; the list is destroyed once; each
    // buffer is passed with its length in the unit the function wants
    // (characters for the id, bytes for the property).
    unsafe {
        let list = SetupDiGetClassDevsExW(&GUID_DEVCLASS_NET, enumerator.as_ptr(), std::ptr::null_mut(), DIGCF_PRESENT, 0, std::ptr::null(), std::ptr::null());
        // -1: there is no such enumerator, so no WireGuard device at all.
        if list == -1 {
            return found;
        }
        let mut device: SP_DEVINFO_DATA = std::mem::zeroed();
        device.cbSize = std::mem::size_of::<SP_DEVINFO_DATA>() as u32;
        let mut index = 0;
        while SetupDiEnumDeviceInfo(list, index, &mut device) != 0 {
            index += 1;
            let mut id = [0u16; 200];
            if SetupDiGetDeviceInstanceIdW(list, &device, id.as_mut_ptr(), id.len() as u32, std::ptr::null_mut()) == 0 {
                // Cannot be told apart from ours: counted as somebody's.
                found.push("(a WireGuard device whose identifier could not be read)".to_owned());
                continue;
            }
            let id = String::from_utf16_lossy(&id[..id.iter().position(|c| *c == 0).unwrap_or(0)]).to_uppercase();
            if ours.contains(&id) {
                continue;
            }
            let mut name = [0u16; 260];
            let named = SetupDiGetDeviceRegistryPropertyW(list, &device, SPDRP_FRIENDLYNAME, std::ptr::null_mut(), name.as_mut_ptr().cast(), (name.len() * 2) as u32, std::ptr::null_mut()) != 0;
            let name = String::from_utf16_lossy(&name[..name.iter().position(|c| *c == 0).unwrap_or(0)]);
            found.push(crate::proto::tidy(if named && !name.trim().is_empty() { name.trim() } else { &id }, 60));
        }
        SetupDiDestroyDeviceInfoList(list);
    }
    found
}

/// The other products' WireGuard devices that making our adapter now
/// would interrupt, or None if it would interrupt nobody.
pub(crate) fn would_interrupt(our_name: &str) -> Option<Vec<String>> {
    // No driver running: no adapter of anyone's is up. As new as ours:
    // the library uses it as it is.
    if running_driver()? >= OUR_DRIVER {
        return None;
    }
    let others = other_devices(our_name);
    (!others.is_empty()).then_some(others)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Against what Windows itself recorded for our adapter on the
    /// development computer (`setupapi.dev.log`, 42 times: README,
    /// "libtelio's device clean-up kept to our own").
    #[test]
    fn our_identifier_is_the_one_windows_recorded() {
        assert_eq!(identifier("smuga", 0).unwrap(), "{0260FD2C-752B-E792-71F2-A8760F26B62E}");
        assert_eq!(identifier("smuga", 1).unwrap(), "{E30BC57D-44A0-7410-8402-29C3E51D35AB}");
        assert_ne!(identifier("smuga", 2), identifier("smuga", 1));
    }

    /// On a computer with no WireGuard tunnel up there is no driver
    /// running and so nobody to interrupt. (The library is not loaded in
    /// a test, which reads the same.)
    #[test]
    fn with_no_driver_running_nobody_is_interrupted() {
        assert_eq!(would_interrupt("smuga"), None);
    }

    /// The listing runs and does not count our own name's devices.
    #[test]
    fn listing_other_devices_runs() {
        let others = other_devices("smuga");
        println!("WireGuard devices present that are not ours: {others:?}");
        assert!(others.iter().all(|name| !name.is_empty()));
    }
}
