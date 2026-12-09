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
    Foundation::GetLastError,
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
    devices(&ours)
}

/// WireGuard devices present on the computer, but for those whose
/// instance identifiers are in `but`: each by the name Windows shows
/// for it (or its identifier if it has none).
fn devices(but: &[String]) -> Vec<String> {
    let ours = but;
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

/// Why the driver is not to be asked away, given the WireGuard devices
/// present; None if there are none.
fn in_use(present: &[String]) -> Option<String> {
    (!present.is_empty()).then(|| format!("in use by {}: {}", if present.len() == 1 { "a WireGuard adapter".to_owned() } else { format!("{} WireGuard adapters", present.len()) }, present.join(", ")))
}

/// Have WireGuard's library remove its driver from the computer. At an
/// administrator's word, and only while smuga itself has no tunnel
/// (`worker.rs`).
///
/// Whether the driver may go is not ours to decide and is not decided
/// here. The library asks Windows to remove the driver's package
/// without forcing it (`SetupUninstallOEMInfW` with no flags, in its
/// `WireGuardDeleteDriver`: read from its source 2026-12-08), and
/// Windows leaves a package in place while any device is installed
/// from it, whoever made the device. Nor need it be known who else
/// uses WireGuard: each program carries the driver in its own
/// `wireguard.dll`, which installs it when it next makes an adapter
/// (as ours does: experiments 013 and 033).
///
/// The look at the devices first is for the reply, which can then say
/// what is using it; and because the library, before it removes
/// anything, clears away adapters that Windows marks as faulty without
/// asking whose they are. With none present there is nothing for that
/// to touch. An adapter made between this look and the call is not
/// caught by the look; Windows' own refusal still holds for it.
pub(crate) fn remove() -> Result<(), String> {
    if let Some(why) = in_use(&devices(&[])) {
        return Err(why);
    }
    let library = LIBRARY.load(Ordering::Relaxed);
    if library.is_null() {
        return Err("WireGuard's library is not loaded".to_owned());
    }
    // SAFETY: a module we loaded and never unload; a NUL-terminated
    // name. The function's form is the one in wireguard.h, the same in
    // 0.10.1 and 1.1: `BOOL WINAPI WireGuardDeleteDriver(VOID)`, zero
    // on failure with the reason in the thread's last error, read at
    // once after it.
    let (gone, code) = unsafe {
        let Some(found) = GetProcAddress(library, c"WireGuardDeleteDriver".as_ptr().cast()) else {
            return Err("this wireguard.dll has no way to remove its driver".to_owned());
        };
        let ask: unsafe extern "system" fn() -> i32 = std::mem::transmute(found);
        let gone = ask() != 0;
        (gone, GetLastError())
    };
    if gone {
        Ok(())
    } else {
        Err(format!("WireGuard's library did not remove it (Windows error {code})"))
    }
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
        // With nothing left out there are at least as many.
        assert!(devices(&[]).len() >= others.len());
    }

    /// The driver is asked away only when no WireGuard device is
    /// present, ours or anyone's; and the reply names what is.
    #[test]
    fn with_any_adapter_present_the_driver_is_not_asked_away() {
        assert_eq!(in_use(&[]), None);
        let one = in_use(&["WireGuard Tunnel".to_owned()]).unwrap();
        assert!(one.contains("a WireGuard adapter") && one.contains("WireGuard Tunnel"), "{one}");
        let two = in_use(&["one".to_owned(), "two".to_owned()]).unwrap();
        assert!(two.contains("2 WireGuard adapters") && two.contains("one, two"), "{two}");
    }

    /// In a test the library is not loaded: nothing is asked of it, and
    /// that is what is said (or, where a WireGuard adapter is up on the
    /// computer the test runs on, that it is in use).
    #[test]
    fn without_the_library_nothing_is_removed() {
        let why = remove().unwrap_err();
        assert!(why.contains("not loaded") || why.contains("in use"), "{why}");
    }
}
