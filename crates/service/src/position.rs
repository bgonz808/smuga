//! Where this computer is, as far as choosing a server goes.
//!
//! "Fastest" is two questions. Which city is near us changes only when
//! the computer moves, and only Nord, asked from our own address, can
//! answer it. Which server in that city to use changes by the hour and
//! can be asked through the tunnel. Servers kept from before answer the
//! second; this file is what makes them safe to use for the first.
//!
//! Each network the computer has asked Nord from gets a line: the city
//! Nord chose there, and the usual delay to that city from there. A
//! kept server is tried for "fastest" without asking Nord only on a
//! network that has a line. A network never seen has none, so Nord is
//! asked (decided 2026-11-30: a laptop that had moved went on using the
//! city it had left, for as long as it connected once a week).
//!
//! A network is told by its router's hardware address. One that travels
//! (a phone sharing its connection) keeps that address wherever it is,
//! so there is a second sign: the delay to the city, far above what is
//! usual for the network, drops the network's line.
//!
//! The file, `data\secret\home`, a line a network, the most lately used
//! first, tab-separated:
//!
//!   network's name, Nord's number for the city, when (seconds since
//!   1970), usual delay in ms (0: not yet known)
//!
//! The name is not the router's address but a hash of it with a salt
//! made on this computer (`data\secret\network-salt`): a router's
//! address can be looked up to a street, and nothing here needs it. A
//! network that cannot be told (no router, as on a mobile modem) has
//! the empty name, and all such share a line.

use std::sync::Mutex;

/// Networks remembered.
const NETWORKS: usize = 12;
/// Echoes sent before a delay is believed; the lowest counts.
pub(crate) const ECHOES: u32 = 3;

/// A network's line.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct Place {
    pub(crate) city: u64,
    /// The lowest delay seen to that city from this network.
    pub(crate) usual_ms: Option<u32>,
}

fn path() -> std::path::PathBuf {
    crate::data_dir().join("secret").join("home")
}

fn salt_path() -> std::path::PathBuf {
    crate::data_dir().join("secret").join("network-salt")
}

/// The network the connection under way was started on. Kept for the
/// whole connection: the tunnel follows the computer onto another
/// network, but its server was chosen for this one.
static NETWORK: Mutex<String> = Mutex::new(String::new());

/// Look at which network we are on now, and keep it.
pub(crate) fn note_network() -> String {
    let name = name_now().unwrap_or_default();
    if let Ok(mut kept) = NETWORK.lock() {
        *kept = name.clone();
    }
    name
}

/// The network last noted.
pub(crate) fn network() -> String {
    NETWORK.lock().map(|n| n.clone()).unwrap_or_default()
}

/// Our name for the network we are on: the router is the next hop of
/// the default route that is not our tunnel's.
fn name_now() -> Option<String> {
    let ours = crate::wfp::luid_by_alias(crate::net::ADAPTER_NAME).unwrap_or(0);
    let (luid, router) = crate::helpers::default_route(ours)?;
    let hardware = crate::helpers::hardware_address(luid, router)?;
    Some(name_of(&salt()?, &hardware))
}

/// Sixteen random bytes, made once.
fn salt() -> Option<Vec<u8>> {
    use windows_sys::Win32::Security::Cryptography::{BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG};
    if let Some(salt) = std::fs::read(salt_path()).ok().filter(|s| s.len() == 16) {
        return Some(salt);
    }
    let mut salt = [0u8; 16];
    // SAFETY: the buffer is the size given.
    if unsafe { BCryptGenRandom(std::ptr::null_mut(), salt.as_mut_ptr(), 16, BCRYPT_USE_SYSTEM_PREFERRED_RNG) } != 0 {
        return None;
    }
    std::fs::write(salt_path(), salt).ok()?;
    Some(salt.to_vec())
}

/// A mark of some bytes that means nothing off this computer: salted,
/// as a network's name is. None if the salt cannot be had.
pub(crate) fn salted(bytes: &[u8]) -> Option<String> {
    Some(name_of(&salt()?, bytes))
}

fn name_of(salt: &[u8], hardware: &[u8]) -> String {
    let digest = crate::verify::sha256_of(&[salt, hardware].concat()).unwrap_or_default();
    digest[..8].iter().map(|b| format!("{b:02x}")).collect()
}

/// A line's fields: (network, city, usual delay).
fn fields(line: &str) -> Option<(&str, u64, u32)> {
    let f: Vec<&str> = line.split('\t').collect();
    let [network, city, _when, usual] = f[..] else { return None };
    Some((network, city.parse().ok().filter(|c| *c != 0)?, usual.parse().ok()?))
}

fn place_in(text: &str, network: &str) -> Option<Place> {
    let (_, city, usual) = text.lines().filter_map(fields).find(|(n, _, _)| *n == network)?;
    Some(Place { city, usual_ms: (usual != 0).then_some(usual) })
}

/// The file's text without the network's line (and without anything
/// that does not read as a line).
fn without(text: &str, network: &str) -> String {
    text.lines().filter(|l| fields(l).is_some_and(|(n, _, _)| n != network)).map(|l| format!("{l}\n")).collect()
}

/// The file's text with the network's line first, saying this.
fn with(text: &str, network: &str, place: Place, now: i64) -> String {
    let rest = without(text, network);
    let mut lines = vec![format!("{network}\t{}\t{now}\t{}", place.city, place.usual_ms.unwrap_or(0))];
    lines.extend(rest.lines().take(NETWORKS - 1).map(str::to_owned));
    lines.join("\n") + "\n"
}

/// What is known of this network, if Nord has been asked from it.
pub(crate) fn of(network: &str) -> Option<Place> {
    place_in(&std::fs::read_to_string(path()).unwrap_or_default(), network)
}

/// The cities of every network remembered, the most lately used first:
/// where this computer has been, for a search by timing to start from.
pub(crate) fn cities_known() -> Vec<u64> {
    let text = std::fs::read_to_string(path()).unwrap_or_default();
    let mut cities = Vec::new();
    for (_, city, _) in text.lines().filter_map(fields) {
        if !cities.contains(&city) {
            cities.push(city);
        }
    }
    cities
}

/// Nord, asked from our own address on this network, chose this city;
/// or timing found it (`locate.rs`). The usual delay is kept only if
/// the city is the one it was for.
pub(crate) fn set(network: &str, city: u64) {
    if city == 0 {
        return;
    }
    let text = std::fs::read_to_string(path()).unwrap_or_default();
    let usual_ms = place_in(&text, network).filter(|p| p.city == city).and_then(|p| p.usual_ms);
    let _ = std::fs::write(path(), with(&text, network, Place { city, usual_ms }, crate::log::unix_now()));
}

/// Whether a delay says we are no longer where the usual one was
/// measured: more than twice it and 40 ms besides. The 40 is for short
/// delays, where twice is nothing (5 ms usual, 12 ms on a busy evening).
pub(crate) fn far_above(usual: u32, now: u32) -> bool {
    now > usual.saturating_mul(2).saturating_add(40)
}

/// Timing found this city for the network, answering in `floor_ms`
/// (`locate.rs`). That becomes the network's usual delay, and so the
/// first delay measured through the tunnel is held against it: the
/// tunnel cannot be lied to as a bare connection can, and a delay
/// through it far above what timing claimed drops the line again
/// (`judge`), as a move would.
pub(crate) fn found(network: &str, city: u64, floor_ms: u32) {
    if city == 0 {
        return;
    }
    let text = std::fs::read_to_string(path()).unwrap_or_default();
    let _ = std::fs::write(path(), with(&text, network, Place { city, usual_ms: Some(floor_ms.max(1)) }, crate::log::unix_now()));
}

/// What a delay to the network's own city led to.
#[derive(Debug, PartialEq)]
pub(crate) enum Delay {
    /// The first, or a lower one than before: it is now the usual one.
    Kept,
    /// Nothing to change.
    Usual,
    /// Far above the usual (which is given): the network's line is gone,
    /// and Nord will be asked the next time.
    Moved(u32),
}

/// What `judge` would do, and the file's text after it.
fn judged(text: &str, network: &str, city: u64, ms: u32, now: i64) -> (Option<Delay>, String) {
    let Some(place) = place_in(text, network).filter(|p| p.city == city) else { return (None, text.to_owned()) };
    match place.usual_ms {
        Some(usual) if far_above(usual, ms) => (Some(Delay::Moved(usual)), without(text, network)),
        Some(usual) if ms >= usual => (Some(Delay::Usual), text.to_owned()),
        _ => (Some(Delay::Kept), with(text, network, Place { city, usual_ms: Some(ms.max(1)) }, now)),
    }
}

/// A delay just measured through the tunnel to a server in `city`, on
/// a connection started on `network`. None if that is not the city
/// Nord chose for the network: then the delay says nothing about it.
pub(crate) fn judge(network: &str, city: u64, ms: u32) -> Option<Delay> {
    let text = std::fs::read_to_string(path()).unwrap_or_default();
    let (verdict, after) = judged(&text, network, city, ms, crate::log::unix_now());
    if after != text {
        let _ = std::fs::write(path(), after);
    }
    verdict
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_network_has_a_line_once_nord_was_asked_from_it() {
        let text = with("", "aaaa", Place { city: 7, usual_ms: None }, 100);
        assert_eq!(text, "aaaa\t7\t100\t0\n");
        assert_eq!(place_in(&text, "aaaa"), Some(Place { city: 7, usual_ms: None }));
        assert_eq!(place_in(&text, "bbbb"), None);
        // The network that cannot be told has the empty name.
        let text = with(&text, "", Place { city: 9, usual_ms: Some(30) }, 200);
        assert_eq!(place_in(&text, ""), Some(Place { city: 9, usual_ms: Some(30) }));
        assert_eq!(place_in(&text, "aaaa").map(|p| p.city), Some(7));
    }

    #[test]
    fn the_file_from_before_networks_were_told_apart_is_read_as_empty() {
        // It held one number: the city.
        assert_eq!(place_in("8787782", ""), None);
        assert_eq!(with("8787782\n", "aaaa", Place { city: 7, usual_ms: None }, 1), "aaaa\t7\t1\t0\n");
        assert_eq!(place_in("aaaa\t0\t1\t0\nbbbb\tx\t1\t0\n\u{0}\n", "aaaa"), None);
    }

    #[test]
    fn the_most_lately_used_networks_are_the_ones_kept() {
        let mut text = String::new();
        for n in 0..20 {
            text = with(&text, &format!("net{n}"), Place { city: 1 + n, usual_ms: None }, n as i64);
        }
        assert_eq!(text.lines().count(), NETWORKS);
        assert!(text.starts_with("net19\t"));
        assert_eq!(place_in(&text, "net8").map(|p| p.city), Some(9));
        assert_eq!(place_in(&text, "net7"), None);
        // Used again: first, and not twice.
        let text = with(&text, "net8", Place { city: 9, usual_ms: Some(4) }, 99);
        assert!(text.starts_with("net8\t9\t99\t4\n"));
        assert_eq!(text.lines().count(), NETWORKS);
    }

    #[test]
    fn a_delay_far_above_the_usual_drops_the_networks_line() {
        let text = with("", "hot", Place { city: 7, usual_ms: None }, 1);
        // The first delay is the usual one; a lower one replaces it.
        let (verdict, text) = judged(&text, "hot", 7, 24, 2);
        assert_eq!((verdict, place_in(&text, "hot").and_then(|p| p.usual_ms)), (Some(Delay::Kept), Some(24)));
        let (verdict, text) = judged(&text, "hot", 7, 18, 3);
        assert_eq!((verdict, place_in(&text, "hot").and_then(|p| p.usual_ms)), (Some(Delay::Kept), Some(18)));
        // A busy evening is not a move.
        let (verdict, text) = judged(&text, "hot", 7, 70, 4);
        assert_eq!(verdict, Some(Delay::Usual));
        // Another city's server says nothing about this network.
        assert_eq!(judged(&text, "hot", 8, 400, 5).0, None);
        assert_eq!(judged(&text, "cold", 7, 400, 5).0, None);
        // The phone has been carried across an ocean.
        let (verdict, text) = judged(&text, "hot", 7, 160, 6);
        assert_eq!(verdict, Some(Delay::Moved(18)));
        assert_eq!(place_in(&text, "hot"), None);
    }

    #[test]
    fn how_far_above_is_far() {
        assert!(!far_above(5, 12) && !far_above(5, 50) && far_above(5, 51));
        assert!(!far_above(20, 80) && far_above(20, 81));
        assert!(!far_above(150, 340) && far_above(150, 341));
        assert!(!far_above(u32::MAX, u32::MAX));
    }

    #[test]
    fn a_networks_name_is_not_its_routers_address() {
        let router = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
        let name = name_of(&[1; 16], &router);
        assert_eq!(name.len(), 16);
        assert!(name.bytes().all(|b| b.is_ascii_hexdigit()));
        // The same router under another salt, and another router under the same.
        assert_ne!(name, name_of(&[2; 16], &router));
        assert_ne!(name, name_of(&[1; 16], &[0x00, 0x11, 0x22, 0x33, 0x44, 0x56]));
        assert_eq!(name, name_of(&[1; 16], &router));
    }
}
