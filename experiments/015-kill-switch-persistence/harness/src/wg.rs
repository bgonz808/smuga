//! Can the WireGuard driver be used right now? Loads upstream
//! `wireguard.dll`, creates an adapter, brings it up and removes it,
//! reporting each step. No keys and no peer: this tests the driver and
//! the adapter, not a tunnel. Used in Safe Mode by the boot probe.

use std::ffi::c_void;

use windows_sys::{
    core::GUID,
    Win32::{
        Foundation::GetLastError,
        System::LibraryLoader::{GetProcAddress, LoadLibraryW},
    },
};

type Create = unsafe extern "system" fn(*const u16, *const u16, *const GUID) -> *mut c_void;
type Version = unsafe extern "system" fn() -> u32;
type SetState = unsafe extern "system" fn(*mut c_void, i32) -> i32;
type Close = unsafe extern "system" fn(*mut c_void);

const STATE_UP: i32 = 1;

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// One line per step: `wg <step>=<ok|value|error-CODE>`.
pub(crate) fn test(dll: &str) -> Vec<String> {
    let mut lines = Vec::new();
    // SAFETY: the DLL path is NUL-terminated; each symbol is looked up by
    // its documented name and called with the signature in wireguard.h
    // (wireguard-nt 0.10.1); the adapter handle is closed before return.
    unsafe {
        let module = LoadLibraryW(wide(dll).as_ptr());
        if module.is_null() {
            lines.push(format!("wg dll=error-{}", GetLastError()));
            return lines;
        }
        lines.push("wg dll=loaded".into());
        macro_rules! symbol {
            ($name:literal, $ty:ty) => {
                match GetProcAddress(module, concat!($name, "\0").as_ptr()) {
                    Some(f) => std::mem::transmute::<_, $ty>(f),
                    None => {
                        lines.push(format!("wg symbol {} missing", $name));
                        return lines;
                    }
                }
            };
        }
        let version = symbol!("WireGuardGetRunningDriverVersion", Version);
        let create = symbol!("WireGuardCreateAdapter", Create);
        let set_state = symbol!("WireGuardSetAdapterState", SetState);
        let close = symbol!("WireGuardCloseAdapter", Close);

        let driver = |lines: &mut Vec<String>, when: &str| match version() {
            0 => lines.push(format!("wg driver_{when}=not-loaded (error-{})", GetLastError())),
            v => lines.push(format!("wg driver_{when}=0x{v:08x}")),
        };
        driver(&mut lines, "before");
        let adapter = create(wide("smuga-wgtest").as_ptr(), wide("smuga").as_ptr(), std::ptr::null());
        if adapter.is_null() {
            lines.push(format!("wg create=error-{}", GetLastError()));
        } else {
            lines.push("wg create=ok".into());
            if set_state(adapter, STATE_UP) == 0 {
                lines.push(format!("wg up=error-{}", GetLastError()));
            } else {
                lines.push("wg up=ok".into());
            }
        }
        driver(&mut lines, "after");
        if !adapter.is_null() {
            close(adapter);
        }
    }
    lines
}
