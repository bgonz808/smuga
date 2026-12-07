//! Is the disk Windows is on protected by encryption?
//!
//! Asked once, at install, to tell whoever installs. Everything this product
//! does about who may open its files holds only while Windows is
//! running. Someone with the disk in their hands, and no encryption in
//! the way, reads the key and rewrites the programs whatever the
//! permissions say; nothing a program does for itself changes that.
//!
//! Windows has no plain function for the question. The answer is a
//! property of the drive in the shell's property system (the same one
//! Explorer's padlock comes from), so this is the one place in the
//! product that speaks to a COM object, by hand: one call for the
//! property store and two through its table of functions. It is here
//! and not in the service because this program runs for a moment and
//! ends.
//!
//! Seen on the development computer, 2026-11-29: 7 while the disk was
//! encrypted with the key lying unprotected on it ("Protection Off"),
//! and 1 once a TPM protector was added and protection switched on.
//! Only 1 is taken to mean protected.

use std::ffi::c_void;

use windows_sys::{
    core::GUID,
    Win32::{
        Foundation::PROPERTYKEY,
        System::Com::{CoInitializeEx, COINIT_APARTMENTTHREADED},
        UI::Shell::PropertiesSystem::{SHGetPropertyStoreFromParsingName, GPS_DEFAULT},
    },
};

/// System.Volume.BitLockerProtection, as Windows itself resolves the
/// name (`PSGetPropertyKeyFromName`, asked on Windows 11 build 26300).
const BITLOCKER_PROTECTION: PROPERTYKEY = PROPERTYKEY { fmtid: GUID::from_u128(0x2d15a9a1_a556_4189_91ad_027458f11a07), pid: 1717 };
/// IPropertyStore.
const PROPERTY_STORE: GUID = GUID::from_u128(0x886d8eeb_8cf2_4446_8d02_cdba1dbdcf99);
/// A 32-bit integer, signed or not, in a PROPVARIANT.
const VT_I4: u16 = 3;
const VT_UI4: u16 = 19;

/// The first six entries of IPropertyStore's table: IUnknown's three,
/// then GetCount, GetAt, GetValue.
#[repr(C)]
struct StoreTable {
    query_interface: usize,
    add_ref: usize,
    release: unsafe extern "system" fn(*mut c_void) -> u32,
    get_count: usize,
    get_at: usize,
    get_value: unsafe extern "system" fn(*mut c_void, *const PROPERTYKEY, *mut [u64; 3]) -> i32,
}

/// What Windows says of the drive it is installed on.
pub(crate) enum Disk {
    Protected,
    /// Not protected; the number is Windows' own status, for the log.
    NotProtected(u32),
    Unknown(String),
}

pub(crate) fn system_disk() -> Disk {
    let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_owned()) + "\\";
    let mut store: *mut c_void = std::ptr::null_mut();
    // 24 bytes, as a PROPVARIANT is on 64-bit Windows: the kind in the
    // first two, an integer's value from the ninth.
    let mut value = [0u64; 3];
    // SAFETY: NUL-terminated path; `store` is filled only on success and
    // released once; the table's layout is IPropertyStore's; `value` is
    // the size of a PROPVARIANT and is only read as an integer, which
    // owns nothing to free.
    unsafe {
        // Already initialised on this thread is fine; so is failure,
        // which the next call then reports.
        CoInitializeEx(std::ptr::null(), COINIT_APARTMENTTHREADED as u32);
        let status = SHGetPropertyStoreFromParsingName(crate::wide(&drive).as_ptr(), std::ptr::null_mut(), GPS_DEFAULT, &PROPERTY_STORE, &mut store);
        if status < 0 || store.is_null() {
            return Disk::Unknown(format!("Windows would not describe {drive} (error {status:#x})"));
        }
        let table = *(store as *const *const StoreTable);
        let status = ((*table).get_value)(store, &BITLOCKER_PROTECTION, &mut value);
        ((*table).release)(store);
        if status < 0 {
            return Disk::Unknown(format!("Windows would not say (error {status:#x})"));
        }
    }
    let kind = value[0] as u16;
    match (kind, value[1] as u32) {
        (VT_I4 | VT_UI4, 1) => Disk::Protected,
        (VT_I4 | VT_UI4, other) => Disk::NotProtected(other),
        _ => Disk::Unknown(format!("Windows gave no answer for {drive}")),
    }
}

#[cfg(test)]
mod tests {
    /// Against this computer's own disk: whatever the answer, the call
    /// through the table returns and does not bring the program down.
    #[test]
    fn the_system_disk_can_be_asked_about() {
        println!(
            "this computer's Windows disk: {}",
            match super::system_disk() {
                super::Disk::Protected => "protected".to_owned(),
                super::Disk::NotProtected(status) => format!("not protected (status {status})"),
                super::Disk::Unknown(why) => format!("unknown: {why}"),
            }
        );
    }
}
