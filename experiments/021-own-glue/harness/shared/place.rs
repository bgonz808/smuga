//! Where the product lives on the computer and what it is called there.
//! One file, because the service and the set-up program must agree.

use std::{path::PathBuf, sync::OnceLock};

use anyhow::{Context, Result};

pub(crate) const SERVICE_NAME: &str = "smuga-poc";
pub(crate) const DISPLAY_NAME: &str = "smuga (proof of concept)";
pub(crate) const INSTALL_FOLDER: &str = "smuga-poc";
/// Only SYSTEM and administrators, and nothing inherited from above.
pub(crate) const SECRET_SDDL: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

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
