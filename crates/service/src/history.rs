//! What we measured, kept small and bounded.
//!
//! One fixed-size record per measurement: when, which server, what kind
//! of measurement, and the value. Kinds are never mixed: a ping is one
//! round trip, an API request is several plus the server's own work, a
//! connect is mostly local work. Averaging across kinds means nothing.
//!
//! Compact: 12 bytes a record, with no table of names beside it. A
//! server is two letters and a number ("us13447"), which packs into five
//! bytes; kind and flags share one. See `pack_name`.
//!
//! Bounds: `CAPACITY` records in memory (the oldest drops off), and the
//! file is rewritten from memory whenever it has grown to twice that, so
//! it never exceeds `2 * CAPACITY * RECORD` bytes. The file is in the
//! folder only administrators and SYSTEM can open: it lists the servers
//! this computer used and when.

use std::{
    collections::VecDeque,
    io::Write,
    sync::Mutex,
    time::{SystemTime, UNIX_EPOCH},
};

/// Bytes per record: time 4, kind and flags 1, value 2, server 5.
const RECORD: usize = 12;
/// First bytes of the file. A file without them (the first, 20-byte
/// format) is started again from nothing.
const MAGIC: &[u8; 4] = b"SMH2";

/// A server's name in five bytes: its two letters, then its number in
/// three. Anything else ("api", a specialty server's longer name) is a
/// zero byte and a 32-bit hash of the name: enough to tell entries apart,
/// not to read them back.
fn pack_name(name: &str) -> [u8; 5] {
    let short = name.split('.').next().unwrap_or(name).as_bytes();
    if short.len() > 2 && short[..2].iter().all(u8::is_ascii_lowercase) {
        if let Some(number) = std::str::from_utf8(&short[2..]).ok().and_then(|d| d.parse::<u32>().ok()).filter(|n| *n < 1 << 24) {
            let n = number.to_le_bytes();
            return [short[0], short[1], n[0], n[1], n[2]];
        }
    }
    // FNV-1a.
    let hash = short.iter().fold(0x811c_9dc5u32, |h, b| (h ^ u32::from(*b)).wrapping_mul(0x0100_0193)).to_le_bytes();
    [0, hash[0], hash[1], hash[2], hash[3]]
}
/// Records kept. At one sample every five minutes with four records a
/// sample, about three and a half days of being connected.
const CAPACITY: usize = 4096;

#[derive(Clone, Copy, PartialEq, Debug)]
#[repr(u8)]
pub(crate) enum Kind {
    /// Nord's own figure for the server, percent. Not affected by our link.
    Load = 1,
    /// Echo to the server's address inside the tunnel, ms: one round trip
    /// over our link, our provider and the path to the server.
    TunnelPing = 2,
    /// Opening a TCP connection to Nord's resolver through the tunnel, ms:
    /// one round trip, answered at the server (checked against the ping).
    ResolverConnect = 3,
    /// Echo to our own router, ms: our link alone. The yardstick for
    /// whether a bad tunnel figure is ours or the server's.
    GatewayPing = 4,
    /// From asking libtelio to connect until it reports connected, ms.
    /// libtelio looks about once a second, so this is coarse.
    Handshake = 5,
    /// One request to Nord's API, ms: several round trips (TCP, TLS, HTTP)
    /// outside the tunnel or through it, plus Nord's time to answer.
    ApiRequest = 6,
    /// A whole first connection as the user sees it, ms.
    Connect = 7,
    /// A whole move to another server on the same adapter, ms.
    Switch = 8,
}

/// Set on a sample taken while our own link looked unreliable (the
/// router did not answer, or answered slowly). Such a sample says little
/// about the server.
pub(crate) const LOCAL_LINK_SUSPECT: u8 = 1;

struct Store {
    records: VecDeque<[u8; RECORD]>,
    /// Records in the file, counting those no longer in memory.
    on_disk: usize,
    /// The server measurements are about, unless told otherwise.
    server: String,
}

static STORE: Mutex<Option<Store>> = Mutex::new(None);

fn path() -> std::path::PathBuf {
    crate::data_dir().join("secret").join("history")
}

fn load() -> Store {
    let bytes = std::fs::read(path()).unwrap_or_default();
    let bytes = match bytes.strip_prefix(MAGIC) {
        Some(rest) => rest,
        None => {
            // Absent, or the earlier format: start a new file.
            let _ = std::fs::write(path(), MAGIC);
            &[]
        }
    };
    let whole = bytes.len() / RECORD;
    let mut records = VecDeque::with_capacity(CAPACITY);
    for chunk in bytes.chunks_exact(RECORD).skip(whole.saturating_sub(CAPACITY)) {
        let mut record = [0u8; RECORD];
        record.copy_from_slice(chunk);
        records.push_back(record);
    }
    Store { records, on_disk: whole, server: String::new() }
}

/// Name the server the measurements that follow are about.
pub(crate) fn server(hostname: &str) {
    if let Ok(mut guard) = STORE.lock() {
        guard.get_or_insert_with(load).server = hostname.to_owned();
    }
}

/// Record one measurement about the current server.
pub(crate) fn note(kind: Kind, value: u128, flags: u8) {
    let Ok(mut guard) = STORE.lock() else { return };
    let store = guard.get_or_insert_with(load);
    let name = store.server.clone();
    note_in(store, kind, &name, value, flags);
}

/// Record one measurement about a named thing ("api", our router).
pub(crate) fn note_about(kind: Kind, about: &str, value: u128, flags: u8) {
    let Ok(mut guard) = STORE.lock() else { return };
    note_in(guard.get_or_insert_with(load), kind, about, value, flags);
}

fn note_in(store: &mut Store, kind: Kind, about: &str, value: u128, flags: u8) {
    let mut record = [0u8; RECORD];
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as u32).unwrap_or(0);
    record[0..4].copy_from_slice(&now.to_le_bytes());
    // Kind in the low four bits, flags in the high four.
    record[4] = (kind as u8 & 0x0f) | (flags << 4);
    record[5..7].copy_from_slice(&(value.min(u16::MAX as u128) as u16).to_le_bytes());
    record[7..12].copy_from_slice(&pack_name(about));

    if store.records.len() == CAPACITY {
        store.records.pop_front();
    }
    store.records.push_back(record);

    // Append; once the file holds twice what memory does, write it out whole.
    let written = if store.on_disk + 1 > 2 * CAPACITY {
        let all: Vec<u8> = MAGIC.iter().chain(store.records.iter().flatten()).copied().collect();
        std::fs::write(path(), all).map(|()| store.records.len())
    } else {
        std::fs::OpenOptions::new().create(true).append(true).open(path()).and_then(|mut f| f.write_all(&record)).map(|()| store.on_disk + 1)
    };
    match written {
        Ok(count) => store.on_disk = count,
        Err(e) => crate::log::event("warning", &format!("history not written: {e}")),
    }
}

/// How many records are held, and the bounds, for the log.
pub(crate) fn summary() -> String {
    let held = STORE.lock().ok().map(|mut g| g.get_or_insert_with(load).records.len()).unwrap_or(0);
    format!(
        "{held} of at most {CAPACITY} records in memory ({} KB); file at most {} KB",
        CAPACITY * RECORD / 1024,
        2 * CAPACITY * RECORD / 1024
    )
}
