//! What happened to the connection is in the service's log. The tray
//! keeps only a short note of what it asked for, in the user's folder,
//! so a click that never reached the service can be told from one the
//! service refused.

use std::{io::Write, path::PathBuf};

/// The service's log. Administrators may read it; other users only if
/// the computer's owner has set `log_readers=users`.
pub(crate) fn path() -> PathBuf {
    crate::link::install_dir().join("data").join("log").join("service.log")
}

fn own_path() -> PathBuf {
    PathBuf::from(std::env::var_os("LOCALAPPDATA").unwrap_or_else(|| ".".into())).join("smuga").join("tray.log")
}

/// One line: seconds since 1970, kind, detail. Started again from nothing once the
/// file passes 256 KB.
pub(crate) fn event(kind: &str, detail: &str) {
    let path = own_path();
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let big = std::fs::metadata(&path).map(|m| m.len() > 256 * 1024).unwrap_or(false);
    let file = std::fs::OpenOptions::new().create(true).append(!big).write(true).truncate(big).open(&path);
    if let Ok(mut file) = file {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        let _ = writeln!(file, "t={now} {kind}: {detail}");
    }
}
