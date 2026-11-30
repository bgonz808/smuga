//! The event log: one line per thing we did or saw.
//!
//! Each line carries three clocks, because the computer's own clock can be
//! wrong or be changed:
//!   seq   a counter, so order survives a clock change
//!   utc   the computer's clock
//!   tick  milliseconds since Windows started (GetTickCount64), which the
//!         user cannot set
//! Where we talk to Nord's API over TLS anyway, the server's `Date` header
//! is logged as an offset from our clock: one outside reference, to the
//! second. It is not a trusted time source; see the README.

use std::{
    fs::{File, OpenOptions},
    io::Write,
    path::PathBuf,
    sync::{Mutex, OnceLock},
    time::{SystemTime, UNIX_EPOCH},
};

use windows_sys::Win32::System::SystemInformation::GetTickCount64;

static LOG: OnceLock<Mutex<(File, u64)>> = OnceLock::new();

pub(crate) fn path() -> PathBuf {
    crate::data_dir().join("log").join("service.log")
}

const MAX_LOG_BYTES: u64 = 2 * 1024 * 1024;

pub(crate) fn init() -> std::io::Result<()> {
    let path = path();
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    // Bounded: past 2 MB the log becomes `service.log.1`, replacing the
    // one before, so the two together never exceed about 4 MB.
    if std::fs::metadata(&path).is_ok_and(|m| m.len() > MAX_LOG_BYTES) {
        let _ = std::fs::rename(&path, path.with_extension("log.1"));
    }
    let file = OpenOptions::new().create(true).append(true).open(path)?;
    let _ = LOG.set(Mutex::new((file, 0)));
    Ok(())
}

/// Days since 1970-01-01 for a civil date (Howard Hinnant's algorithm).
pub(crate) fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

pub(crate) fn unix_now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

fn utc_now() -> String {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    let secs = now.as_secs() as i64;
    let (y, m, d) = civil_from_days(secs.div_euclid(86_400));
    let s = secs.rem_euclid(86_400);
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{:03}Z", s / 3600, s % 3600 / 60, s % 60, now.subsec_millis())
}

/// `kind` is a short fixed word; `detail` is free text. Never pass a key,
/// a token or an address of the user's own network.
pub(crate) fn event(kind: &str, detail: &str) {
    let Some(log) = LOG.get() else { return };
    let Ok(mut guard) = log.lock() else { return };
    guard.1 += 1;
    let seq = guard.1;
    // SAFETY: no arguments.
    let tick = unsafe { GetTickCount64() };
    let _ = writeln!(guard.0, "seq={seq} utc={} tick_ms={tick} {kind}: {detail}", utc_now());
    let _ = guard.0.flush();
}

/// Windows' boot counter, or 0 if it cannot be read. Whether it advances
/// on every kind of start (fast startup, resume from hibernation) has not
/// been checked.
pub(crate) fn boot_id() -> u32 {
    // Read from the registry directly. It used to run `reg query`: a
    // SYSTEM service starting a program by its bare name.
    use windows_sys::Win32::System::Registry::{RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD};
    let wide = |s: &str| s.encode_utf16().chain(std::iter::once(0)).collect::<Vec<u16>>();
    let key = wide(r"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters");
    let (mut value, mut size) = (0u32, 4u32);
    // SAFETY: NUL-terminated names; a four-byte buffer for a number the
    // flag restricts to four bytes.
    let status = unsafe {
        RegGetValueW(HKEY_LOCAL_MACHINE, key.as_ptr(), wide("BootId").as_ptr(), RRF_RT_REG_DWORD, std::ptr::null_mut(), (&mut value as *mut u32).cast(), &mut size)
    };
    if status == 0 {
        value
    } else {
        0
    }
}

/// A path for the log without the name of the user's folder: every user
/// of the computer can read the log.
pub(crate) fn discreet(path: &std::path::Path) -> String {
    let text = path.display().to_string();
    let marker = r"\users\";
    match text.to_ascii_lowercase().find(marker) {
        Some(at) => {
            let name = at + marker.len();
            let end = text[name..].find('\\').map_or(text.len(), |i| name + i);
            format!("{}(user){}", &text[..name], &text[end..])
        }
        None => text,
    }
}

/// How long an outside time reference is good for.
const REFERENCE_MAX_AGE_MS: u64 = 6 * 60 * 60 * 1000;

fn state_path() -> PathBuf {
    path().with_extension("state")
}

/// (boot id, tick) of the last outside time reference, if any.
fn last_reference() -> Option<(u32, u64)> {
    let text = std::fs::read_to_string(state_path()).ok()?;
    let mut parts = text.split_whitespace();
    Some((parts.next()?.parse().ok()?, parts.next()?.parse().ok()?))
}

/// Why a new outside time reference is needed now, or None if the last
/// one still stands: taken in this boot, less than six hours ago.
pub(crate) fn reference_due() -> Option<&'static str> {
    // SAFETY: no arguments.
    let tick = unsafe { GetTickCount64() };
    match last_reference() {
        None => Some("none taken yet"),
        Some((boot, _)) if boot != boot_id() => Some("Windows has restarted since the last one"),
        // A tick that went backwards also means a restart.
        Some((_, at)) if tick < at => Some("Windows has restarted since the last one"),
        Some((_, at)) if tick - at > REFERENCE_MAX_AGE_MS => Some("the last one is more than six hours old"),
        Some(_) => None,
    }
}

/// Record that an outside clock was read just now, and what it said.
pub(crate) fn reference_taken(source: &str, offset_secs: i64) {
    // SAFETY: no arguments.
    let tick = unsafe { GetTickCount64() };
    let _ = std::fs::write(state_path(), format!("{} {tick}\n", boot_id()));
    event("time-ref", &format!("{source} clock minus ours: {offset_secs} s (to the second; one source over TLS)"));
}
