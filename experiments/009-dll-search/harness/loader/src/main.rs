//! Experiment 009: where does a bare-name DLL load come from?
//!
//! The last step is always the load libtelio performs for `wireguard.dll`:
//! `LoadLibraryExW("probe.dll", NULL, 0)` (libloading 0.9 `Library::new`).
//! Optional steps before it are the two candidate defences:
//!   --restrict        SetDefaultDllDirectories(application dir + System32)
//!   --preload PATH    load the genuine copy by full path first
//!
//! Prints one line: `genuine`, `PLANTED` or `not loaded (error N)`, and the
//! path Windows reports for the loaded module.

use std::{ffi::OsString, os::windows::ffi::{OsStrExt, OsStringExt}};

use windows_sys::Win32::{
    Foundation::{GetLastError, HMODULE},
    System::LibraryLoader::{
        GetModuleFileNameW, GetProcAddress, LoadLibraryExW, SetDefaultDllDirectories,
        LOAD_LIBRARY_SEARCH_APPLICATION_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32,
    },
};

fn wide(s: &str) -> Vec<u16> {
    std::ffi::OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

fn module_path(module: HMODULE) -> String {
    let mut buf = [0u16; 1024];
    // SAFETY: valid module handle and a buffer of the stated length.
    let n = unsafe { GetModuleFileNameW(module, buf.as_mut_ptr(), buf.len() as u32) } as usize;
    OsString::from_wide(&buf[..n]).to_string_lossy().into_owned()
}

fn main() {
    let mut restrict = false;
    let mut preload: Option<String> = None;
    let mut it = std::env::args().skip(1);
    while let Some(a) = it.next() {
        match a.as_str() {
            "--restrict" => restrict = true,
            "--preload" => preload = it.next(),
            other => {
                eprintln!("unknown argument {other}");
                std::process::exit(2);
            }
        }
    }

    if restrict {
        // SAFETY: plain flags.
        let ok = unsafe {
            SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_APPLICATION_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32)
        };
        if ok == 0 {
            // SAFETY: no preconditions.
            println!("SetDefaultDllDirectories failed (error {})", unsafe { GetLastError() });
            std::process::exit(1);
        }
    }

    if let Some(path) = &preload {
        // SAFETY: NUL-terminated absolute path. The handle is kept for the
        // life of the process on purpose.
        let m = unsafe { LoadLibraryExW(wide(path).as_ptr(), std::ptr::null_mut(), 0) };
        if m.is_null() {
            // SAFETY: no preconditions.
            println!("preload failed (error {})", unsafe { GetLastError() });
            std::process::exit(1);
        }
    }

    // The load under test: exactly what libtelio does.
    // SAFETY: NUL-terminated name.
    let module = unsafe { LoadLibraryExW(wide("probe.dll").as_ptr(), std::ptr::null_mut(), 0) };
    if module.is_null() {
        // SAFETY: no preconditions.
        println!("not loaded (error {})", unsafe { GetLastError() });
        return;
    }
    // SAFETY: valid module; the symbol has this signature in probe/src/lib.rs.
    let id = unsafe {
        GetProcAddress(module, b"smuga_probe_id\0".as_ptr()).map(|f| {
            let f: extern "C" fn() -> u32 = std::mem::transmute(f);
            f()
        })
    };
    let verdict = match id {
        Some(1) => "genuine",
        Some(2) => "PLANTED",
        _ => "unknown module",
    };
    println!("{verdict} | {}", module_path(module));
}
