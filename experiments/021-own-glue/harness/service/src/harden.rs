//! Limits the running service places on itself.
//!
//! The service runs as SYSTEM and talks to the network and to every
//! signed-in user. If a flaw in it, or in a library it uses, let someone
//! steer it, these limits are what that someone could still not do. Each
//! is a Windows "process mitigation policy": once set it cannot be taken
//! off again for the life of the process, by us or by anyone inside it.
//!
//! Installing and removing are another program's work (`setup/`), which
//! sets none of this: it has to raise the elevation prompt and start the
//! tray.
//!
//! Each was first tried in a throwaway process (2026-11-27): all six
//! could be set by a process on itself, and with the first in place
//! starting a program failed with Windows error 367.
//!
//! Left out, and why:
//!
//! - "Microsoft-signed libraries only": wireguard.dll is signed by
//!   WireGuard, not Microsoft.
//! - "No window-system calls" (the process gives up win32k, the part of
//!   Windows that draws and takes input). Tried on 2026-11-29, once the
//!   installer had left this program and user32 was out of its import
//!   table: the limit can be set, and the process then dies, with no
//!   message, each time an adapter is made. WireGuard's library and
//!   Windows' device set-up load user32 at that point, and with win32k
//!   refused that is fatal. Windows restarted the service, it resumed
//!   the connection, and died again: about fifty times in six minutes,
//!   with the internet held closed, until the owner ran `unblock`. So
//!   this limit cannot be had while the adapter is made in this
//!   process, and there is no switch for it any more.
//! - "Strict handle checks": turns any use of a stale handle into a
//!   crash, with no audit mode to find such uses first. With the kill
//!   switch holding, a crash is an outage.
//!
//! One known consequence: on Windows for ARM, an x64 wireguard.dll
//! installs its driver through a helper program (rundll32). This build
//! is x64 for x64 Windows, where it does not; an ARM build would have to
//! be native.

use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetProcessMitigationPolicy, ProcessChildProcessPolicy, ProcessDynamicCodePolicy,
    ProcessExtensionPointDisablePolicy, ProcessFontDisablePolicy, ProcessImageLoadPolicy, ProcessRedirectionTrustPolicy,
    SetProcessMitigationPolicy, PROCESS_MITIGATION_POLICY,
};

/// What each limit is called in the log, its policy, and the bits to set.
const LIMITS: [(&str, PROCESS_MITIGATION_POLICY, u32); 6] = [
    // Bit 0: no child processes.
    ("cannot start programs", ProcessChildProcessPolicy, 0x1),
    // Bit 0: memory cannot be made executable, nor executable memory
    // written to. Rust has no use for either.
    ("cannot run code made at run time", ProcessDynamicCodePolicy, 0x1),
    // Bit 0: no libraries from network shares; bit 1: none that a
    // low-integrity program could have written; bit 2: System32 first.
    ("loads no libraries from shares or low-integrity files", ProcessImageLoadPolicy, 0x1 | 0x2 | 0x4),
    // Bit 0: other software cannot have its libraries loaded into us
    // through Windows' extension points (AppInit, hooks, Winsock
    // providers, input methods).
    ("accepts no injected extension libraries", ProcessExtensionPointDisablePolicy, 0x1),
    // Bit 0: does not follow folder links made by a program without
    // administrator rights: the usual way of tricking a SYSTEM service
    // into writing somewhere else.
    ("follows no links made by non-administrators", ProcessRedirectionTrustPolicy, 0x1),
    // Bit 0: only fonts Windows installed. We draw nothing.
    ("loads no outside fonts", ProcessFontDisablePolicy, 0x1),
];

/// Set every limit and say in the log which are in place. A limit that
/// cannot be set is reported and the service carries on without it.
pub(crate) fn apply() {
    // The way back, for an administrator: `hardening=0` in data\options.
    if !crate::net::option("hardening") {
        crate::log::event("warning", "self-imposed limits are off: hardening=0 is set in data\\options");
        return;
    }
    let (mut set, mut failed) = (Vec::new(), Vec::new());
    for (name, policy, bits) in LIMITS {
        let mut now = 0u32;
        // SAFETY: each of these policies is one 32-bit set of flags; the
        // buffers are that size and outlive the calls.
        let ok = unsafe {
            SetProcessMitigationPolicy(policy, (&bits as *const u32).cast(), 4) != 0
                && GetProcessMitigationPolicy(GetCurrentProcess(), policy, (&mut now as *mut u32).cast(), 4) != 0
                && now & bits == bits
        };
        if ok {
            set.push(name);
        } else {
            failed.push(format!("{name} ({}; reads back {now:#x})", std::io::Error::last_os_error()));
        }
    }
    crate::log::event("harden", &format!("for the life of this process, it {}", set.join("; ")));
    if !failed.is_empty() {
        crate::log::event("warning", &format!("limits that could not be set: {}", failed.join("; ")));
    }
}
