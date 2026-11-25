//! The tray keeps no log of its own: what happened is in the service's.

use std::path::PathBuf;

/// The service's log, which any user of this computer may read.
pub(crate) fn path() -> PathBuf {
    crate::link::install_dir().join("data").join("service.log")
}

pub(crate) fn event(_kind: &str, _detail: &str) {}
