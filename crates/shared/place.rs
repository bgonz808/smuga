//! Where the product lives on the computer and what it is called there.
//! One file, because the service and the set-up program must agree.

use std::{path::PathBuf, sync::OnceLock};

use anyhow::{Context, Result};

pub(crate) const SERVICE_NAME: &str = "smuga-poc";
pub(crate) const DISPLAY_NAME: &str = "smuga (proof of concept)";
pub(crate) const INSTALL_FOLDER: &str = "smuga-poc";
// ---- Who may open the installation ----
//
// As left by the set-up program ("sealed"), SYSTEM alone may write
// anything, administrators included among those who may not (owner,
// 2026-11-29). Windows gives an administrator no wall here: the files'
// owner is the administrators group, and an owner may always change
// permissions. What it gives is that nothing writes to the installation
// by ordinary means, however elevated, and that whoever does must first
// change the permissions, which the service sees at its next start
// (`intact.rs`). The set-up program does exactly that, openly: it opens
// the folders, does its work, and seals them again.

/// The key and what else the service keeps for itself: SYSTEM only, and
/// nothing inherited from above.
pub(crate) const SECRET_SDDL: &str = "D:P(A;OICI;FA;;;SY)";
/// The same while the set-up program works in it.
#[allow(dead_code)]
pub(crate) const SECRET_OPEN_SDDL: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
/// The programs, the log and the options: SYSTEM writes; users read and
/// run (0x1200a9 is "read and execute").
#[allow(dead_code)]
pub(crate) const INSTALL_SDDL: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;0x1200a9;;;BU)";
/// The same while the set-up program works in it.
#[allow(dead_code)]
pub(crate) const INSTALL_OPEN_SDDL: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)";
/// The service's log: where and when the VPN was used. Administrators
/// may read it and nobody else (owner, 2026-11-29; until then every
/// user of the computer could). SYSTEM writes.
#[allow(dead_code)]
pub(crate) const LOG_SDDL: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;0x1200a9;;;BA)";
/// With `log_readers=users` in the options: as it was.
#[allow(dead_code)]
pub(crate) const LOG_USERS_SDDL: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;0x1200a9;;;BA)(A;OICI;0x1200a9;;;BU)";
/// While the set-up program works, which writes to the log itself.
#[allow(dead_code)]
pub(crate) const LOG_OPEN_SDDL: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

/// Beside the key: the SHA-256 of each installed file, as the set-up
/// program copied it. One line each, "hash  name".
#[allow(dead_code)]
pub(crate) const INSTALLED_FILES: [&str; 5] = ["smuga-service.exe", "wireguard.dll", "smuga-setup.exe", "smuga-tray.exe", "smuga.exe"];

pub(crate) static DATA_DIR: OnceLock<PathBuf> = OnceLock::new();

/// Where the log, settings and key live: `data` beside the program. The
/// program is installed under Program Files, which only administrators
/// can change.
pub(crate) fn data_dir() -> PathBuf {
    DATA_DIR
        .get_or_init(|| {
            std::env::current_exe().ok().and_then(|p| p.parent().map(|d| d.join("data"))).unwrap_or_else(|| "data".into())
        })
        .clone()
}

pub(crate) fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub(crate) fn install_dir() -> Result<PathBuf> {
    Ok(PathBuf::from(std::env::var_os("ProgramFiles").context("ProgramFiles is not set")?).join(INSTALL_FOLDER))
}
