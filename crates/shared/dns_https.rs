//! What Windows keeps when an adapter is told to ask its DNS server
//! over HTTPS, and taking it away again.
//!
//! The setting is made by the service (`service/src/helpers.rs`,
//! `set_dns_https`). Windows writes it into the registry under the
//! adapter's identity, and leaves it there when the adapter is gone
//! (experiment 014). Our adapter has the same identity every time, so
//! what one connection leaves, the next would inherit: a later choice
//! of plain DNS to the same address would quietly stay encrypted, and
//! an uninstall would leave it behind.
//!
//! So whoever sets it writes the key's name into the data folder
//! first (`NOTE`), and it is removed: when the connection ends; when
//! the service starts, if a run died before it could; at uninstall. In
//! a file of its own because the set-up program does the last.
//!
//! The setting is a lasting key, and Windows will not make one under a
//! volatile key (error 1021, `PARENT_VOLATILE`). On the development computer
//! the adapter's own key, the setting's parent, was volatile: made so,
//! with those of nine other adapters present or not, in the second the
//! laptop woke from sleep (experiment 028), and kept until a restart.
//! Every connection then failed. `make_parent_lasting` replaces it.

use std::path::Path;

use anyhow::{bail, Result};
use windows_sys::Win32::System::Registry::{RegCloseKey, RegCreateKeyExW, RegDeleteTreeW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ, REG_OPTION_NON_VOLATILE};

/// What `SetInterfaceDnsSettings` returns when the adapter's key is
/// volatile: ERROR_CHILD_MUST_BE_VOLATILE, "Cannot create a stable
/// subkey under a volatile parent key".
#[allow(dead_code)]
pub(crate) const PARENT_VOLATILE: u32 = 1021;

/// In the data folder while the setting may exist: the key to remove.
pub(crate) const NOTE: &str = "dns-https";
const UNDER: &str = "SYSTEM\\CurrentControlSet\\Services\\Dnscache\\InterfaceSpecificParameters\\";
const LEAF: &str = "\\DohInterfaceSettings";

/// Where Windows keeps the setting for the adapter of this identity.
#[allow(dead_code)]
pub(crate) fn key_of(guid: &windows_sys::core::GUID) -> String {
    let d = guid.data4;
    format!(
        "{UNDER}{{{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}}}{LEAF}",
        guid.data1, guid.data2, guid.data3, d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]
    )
}

/// Whether a key's name is one `key_of` could have made. What is
/// deleted is named by a file; this is what stops a wrong or
/// meddled-with file from naming anything else.
fn is_such_a_key(key: &str) -> bool {
    let Some(identity) = key.strip_prefix(UNDER).and_then(|rest| rest.strip_suffix(LEAF)) else { return false };
    let shape = "{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}";
    identity.len() == shape.len() && identity.bytes().zip(shape.bytes()).all(|(b, s)| if s == b'x' { b.is_ascii_hexdigit() } else { b == s })
}

/// Remove the setting. False if there was none.
pub(crate) fn delete(key: &str) -> Result<bool> {
    if !is_such_a_key(key) {
        bail!("not the name of an adapter's DNS-over-HTTPS settings: {key}");
    }
    let wide: Vec<u16> = key.encode_utf16().chain(std::iter::once(0)).collect();
    // SAFETY: the name is NUL-terminated and outlives the call.
    match unsafe { RegDeleteTreeW(HKEY_LOCAL_MACHINE, wide.as_ptr()) } {
        0 => Ok(true),
        // No such key, or no such path.
        2 | 3 => Ok(false),
        status => bail!("Windows error {status} removing {key}"),
    }
}

/// The adapter's own key, the setting's parent, made a lasting one:
/// for when Windows refused the setting because it was volatile
/// (`PARENT_VOLATILE`). It is removed, with anything under it (Windows
/// lets a volatile key hold only volatile ones), and made again. Only
/// the parent of a name `key_of` could have made.
#[allow(dead_code)]
pub(crate) fn make_parent_lasting(key: &str) -> Result<()> {
    if !is_such_a_key(key) {
        bail!("not the name of an adapter's DNS-over-HTTPS settings: {key}");
    }
    let parent = &key[..key.len() - LEAF.len()];
    let wide: Vec<u16> = parent.encode_utf16().chain(std::iter::once(0)).collect();
    // SAFETY: the name is NUL-terminated and outlives both calls; the
    // handle made is closed once.
    unsafe {
        match RegDeleteTreeW(HKEY_LOCAL_MACHINE, wide.as_ptr()) {
            0 | 2 | 3 => {}
            status => bail!("Windows error {status} removing the adapter's key {parent}"),
        }
        let mut made: HKEY = std::ptr::null_mut();
        let status = RegCreateKeyExW(HKEY_LOCAL_MACHINE, wide.as_ptr(), 0, std::ptr::null(), REG_OPTION_NON_VOLATILE, KEY_READ, std::ptr::null(), &mut made, std::ptr::null_mut());
        if status != 0 {
            bail!("Windows error {status} making the adapter's key {parent} again");
        }
        RegCloseKey(made);
    }
    Ok(())
}

/// Before the setting is made: write down what will have to go.
#[allow(dead_code)]
pub(crate) fn note(data: &Path, key: &str) -> Result<()> {
    std::fs::write(data.join(NOTE), key)?;
    Ok(())
}

/// Remove the setting written down, if any, and the note with it.
/// None if nothing was written down; else whether there was a setting.
pub(crate) fn forget_noted(data: &Path) -> Option<Result<bool>> {
    let key = std::fs::read_to_string(data.join(NOTE)).ok()?;
    let gone = delete(key.trim());
    // A note that names nothing deletable is no use kept either.
    if gone.is_ok() || !is_such_a_key(key.trim()) {
        let _ = std::fs::remove_file(data.join(NOTE));
    }
    Some(gone)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_an_adapters_own_settings_can_be_named_for_removal() {
        let guid = windows_sys::core::GUID::from_u128(0x0123abcd_4567_89ef_0011_223344556677);
        let key = key_of(&guid);
        assert_eq!(key, "SYSTEM\\CurrentControlSet\\Services\\Dnscache\\InterfaceSpecificParameters\\{0123abcd-4567-89ef-0011-223344556677}\\DohInterfaceSettings");
        assert!(is_such_a_key(&key));
        for wrong in [
            "",
            "SYSTEM",
            "SYSTEM\\CurrentControlSet\\Services\\Dnscache",
            "SYSTEM\\CurrentControlSet\\Services\\Dnscache\\InterfaceSpecificParameters\\",
            // The adapter's whole key, another adapter's subkey by a way round, another service.
            "SYSTEM\\CurrentControlSet\\Services\\Dnscache\\InterfaceSpecificParameters\\{0123abcd-4567-89ef-0011-223344556677}",
            "SYSTEM\\CurrentControlSet\\Services\\Dnscache\\InterfaceSpecificParameters\\..\\..\\Tcpip\\Parameters\\..\\..\\Dns\\DohInterfaceSettings",
            "SYSTEM\\CurrentControlSet\\Services\\Dnscache\\InterfaceSpecificParameters\\{0123abcd-4567-89ef-0011-22334455667g}\\DohInterfaceSettings",
            "SYSTEM\\CurrentControlSet\\Services\\Tcpip\\InterfaceSpecificParameters\\{0123abcd-4567-89ef-0011-223344556677}\\DohInterfaceSettings",
        ] {
            assert!(!is_such_a_key(wrong) && delete(wrong).is_err() && make_parent_lasting(wrong).is_err(), "{wrong}");
        }
        // Nothing written down: nothing done.
        assert!(forget_noted(Path::new("no such folder anywhere")).is_none());
    }
}
