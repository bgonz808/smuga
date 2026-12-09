//! Puts smuga on the computer and takes it off.
//!
//!   smuga-setup install     copy to Program Files, store the key, register and start the service
//!   smuga-setup uninstall   stop, unregister, remove the rules and the files
//!   smuga-setup unblock     the way out when the service cannot run: remove every
//!                           rule of ours and the saved request
//!
//! Each needs an administrator and asks for elevation itself.
//!
//! A program of its own (it was part of the service's until 2026-11-28)
//! so that the service, which runs all day as SYSTEM, carries none of
//! this: not the code, and not the Windows libraries it needs (the shell,
//! the window system). This one runs for a second or two, when a person
//! asks, and ends.

#[path = "../../shared/dns_https.rs"]
mod dns_https;
mod encryption;
mod install;
#[path = "../../shared/keys.rs"]
#[allow(dead_code)]
mod keys;
#[path = "../../service/src/log.rs"]
#[allow(dead_code)]
mod log;
#[path = "../../shared/place.rs"]
mod place;
// Shared with the service and the command-line program.
#[path = "../../shared/settings.rs"]
mod settings;
#[path = "../../service/src/verify.rs"]
mod verify;
#[path = "../../shared/wfp_engine.rs"]
#[allow(dead_code)]
mod wfp;

pub(crate) use place::{data_dir, install_dir, wide, DATA_DIR, DISPLAY_NAME, SECRET_SDDL, SERVICE_NAME};

fn is_elevated() -> bool {
    // SAFETY: no arguments, no side effects.
    unsafe { windows_sys::Win32::UI::Shell::IsUserAnAdmin() != 0 }
}

fn main() {
    let argument = std::env::args().nth(1).unwrap_or_default();
    let result = match argument.as_str() {
        // Refused here, before anyone is asked to approve elevation
        // for nothing (seen 2026-11-29: an unknown name got that far).
        "option" if !install::is_setting(&std::env::args().nth(2).unwrap_or_default()) => install::option(),
        "install" | "uninstall" | "unblock" | "option" if !is_elevated() => install::elevate(&argument),
        "option" => install::option(),
        "install" => install::install(),
        "uninstall" => install::uninstall(),
        "unblock" => install::unblock(),
        _ => Err(anyhow::anyhow!("usage: smuga-setup install | uninstall | unblock | option name=value")),
    };
    if let Err(e) = result {
        log::event("error", &format!("{argument}: {e:#}"));
        eprintln!("{e:#}");
        std::process::exit(1);
    }
}
