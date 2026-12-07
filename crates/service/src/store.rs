//! Nord's whole list of WireGuard servers, kept in a form of our own.
//!
//! What it is for: connecting to a place never used before when Nord's
//! API cannot be reached (a network that blocks it), and knowing which
//! countries Nord serves only from elsewhere. It is not how a server is
//! ordinarily chosen: that is Nord's recommendation, or a server kept
//! from before (`net.rs`).
//!
//! Where it comes from: Nord's API, by the same pinned requests as
//! everything else, through the tunnel, at most once a week
//! (`server_list_days`; 0 is never). Nord's own form is 25 MB, or 4.5 MB
//! asked for field by field; it is fetched 700 servers at a time so that
//! each reply fits the limit every reply is held to, and nothing here
//! reads a long reply.
//!
//! The file, `data\secret\servers.bin`, little-endian, about 55 bytes a
//! server (two thirds of it the public key, which nothing shortens):
//!
//!   "smugaSL1", u32 time (seconds since 1970), u16 places, u32 servers
//!   per place:  u16 country, u32 city, i16 latitude x100,
//!               i16 longitude x100, u8 length, name
//!   per server: 4 address, 32 key, u32 Nord's number, u16 place,
//!               u8 load, u8 kinds, u8 length, host name (without
//!               ".nordvpn.com" when `SHORT_NAME` is among the kinds)
//!
//! Only SYSTEM can write it. It is read as carefully as a reply from
//! Nord all the same: lengths are checked, and an address that is not
//! on the internet is passed over.

use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::net::{Pick, Target, VIRTUAL};

const MAGIC: &[u8; 8] = b"smugaSL1";
const SUFFIX: &str = ".nordvpn.com";
/// Kinds of server, as bits. The first three are Nord's groups.
pub(crate) const DEDICATED: u8 = 1;
pub(crate) const DOUBLE: u8 = 2;
pub(crate) const ONION: u8 = 4;
const IS_VIRTUAL: u8 = 8;
const SHORT_NAME: u8 = 16;
/// A page of Nord's list, and the most pages asked for.
const PAGE: u32 = 700;
const PAGES: u32 = 30;
/// Fewer than this is not Nord's list (it has thousands): not kept.
const FEWEST: usize = 1000;
const DEFAULT_DAYS: u64 = 7;

fn path() -> std::path::PathBuf {
    crate::data_dir().join("secret").join("servers.bin")
}

/// For the tray and the command line, which cannot read the list: the
/// countries Nord serves virtually. One line each, "country id, all or
/// some". Readable by every user; it says nothing that Nord's public
/// API does not.
fn virtual_path() -> std::path::PathBuf {
    crate::data_dir().join("virtual-countries")
}

pub(crate) fn pack(servers: &[Pick], now: i64) -> Vec<u8> {
    let mut places: Vec<&Pick> = Vec::new();
    let mut body = Vec::new();
    let mut count = 0u32;
    for s in servers {
        let place = match places.iter().position(|p| p.country_id == s.country_id && p.city_id == s.city_id && p.place == s.place) {
            Some(at) => at,
            None if places.len() < u16::MAX as usize => {
                places.push(s);
                places.len() - 1
            }
            None => continue,
        };
        let (name, short) = match s.hostname.strip_suffix(SUFFIX) {
            Some(short) => (short, SHORT_NAME),
            None => (s.hostname.as_str(), 0),
        };
        let (Ok(length), Ok(id)) = (u8::try_from(name.len()), u32::try_from(s.id)) else { continue };
        body.extend_from_slice(&s.station.octets());
        body.extend_from_slice(&s.key.0);
        body.extend_from_slice(&id.to_le_bytes());
        body.extend_from_slice(&(place as u16).to_le_bytes());
        body.push(s.load.min(100) as u8);
        body.push((s.kinds & (DEDICATED | DOUBLE | ONION)) | if s.virtual_location { IS_VIRTUAL } else { 0 } | short);
        body.push(length);
        body.extend_from_slice(name.as_bytes());
        count += 1;
    }
    let mut out = MAGIC.to_vec();
    out.extend_from_slice(&(now.clamp(0, u32::MAX as i64) as u32).to_le_bytes());
    out.extend_from_slice(&(places.len() as u16).to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    for p in places {
        let name = p.place.strip_suffix(VIRTUAL).unwrap_or(&p.place);
        let name = &name.as_bytes()[..name.len().min(255)];
        let (lat, lon) = p.at.unwrap_or((0.0, 0.0));
        out.extend_from_slice(&(p.country_id.min(u16::MAX as u64) as u16).to_le_bytes());
        out.extend_from_slice(&(p.city_id.min(u32::MAX as u64) as u32).to_le_bytes());
        out.extend_from_slice(&((lat * 100.0) as i16).to_le_bytes());
        out.extend_from_slice(&((lon * 100.0) as i16).to_le_bytes());
        out.push(name.len() as u8);
        out.extend_from_slice(name);
    }
    out.extend_from_slice(&body);
    out
}

/// When the list was made, and its servers. `None` for anything that is
/// not such a file, whole.
pub(crate) fn unpack(bytes: &[u8]) -> Option<(i64, Vec<Pick>)> {
    let mut at = 0usize;
    let mut take = |n: usize| -> Option<&[u8]> {
        let part = bytes.get(at..at.checked_add(n)?)?;
        at += n;
        Some(part)
    };
    if take(8)? != MAGIC {
        return None;
    }
    let made = u32::from_le_bytes(take(4)?.try_into().ok()?) as i64;
    let places = u16::from_le_bytes(take(2)?.try_into().ok()?) as usize;
    let servers = u32::from_le_bytes(take(4)?.try_into().ok()?) as usize;
    // No more of either than the bytes there could hold.
    if places * 11 > bytes.len() || servers * 45 > bytes.len() {
        return None;
    }
    let mut where_ = Vec::with_capacity(places);
    for _ in 0..places {
        let f = take(11)?;
        let (country, city) = (u16::from_le_bytes([f[0], f[1]]) as u64, u32::from_le_bytes([f[2], f[3], f[4], f[5]]) as u64);
        let (lat, lon) = (i16::from_le_bytes([f[6], f[7]]) as f64 / 100.0, i16::from_le_bytes([f[8], f[9]]) as f64 / 100.0);
        let length = f[10] as usize;
        let name = crate::proto::tidy(std::str::from_utf8(take(length)?).ok()?, 80);
        let on_globe = (-90.0..=90.0).contains(&lat) && (-180.0..=180.0).contains(&lon) && (lat, lon) != (0.0, 0.0);
        where_.push((country, city, on_globe.then_some((lat, lon)), name));
    }
    let mut out = Vec::with_capacity(servers);
    for _ in 0..servers {
        let f = take(45)?;
        let station = Ipv4Addr::new(f[0], f[1], f[2], f[3]);
        let key: [u8; 32] = f[4..36].try_into().ok()?;
        let id = u32::from_le_bytes([f[36], f[37], f[38], f[39]]) as u64;
        let (country_id, city_id, at, place) = where_.get(u16::from_le_bytes([f[40], f[41]]) as usize)?;
        let (load, kinds, length) = (f[42] as u32, f[43], f[44] as usize);
        let name = crate::proto::tidy(std::str::from_utf8(take(length)?).ok()?, 64);
        // As for a reply from Nord: never a local address, never no name.
        if !crate::net::public_address(station) || name.is_empty() {
            continue;
        }
        let virtual_location = kinds & IS_VIRTUAL != 0;
        out.push(Pick {
            hostname: if kinds & SHORT_NAME != 0 { name + SUFFIX } else { name },
            station,
            key: crate::net::PublicKey(key),
            place: place.clone() + if virtual_location { VIRTUAL } else { "" },
            country_id: *country_id,
            city_id: *city_id,
            load: load.min(100),
            at: *at,
            clock_offset: None,
            id,
            virtual_location,
            kinds: kinds & (DEDICATED | DOUBLE | ONION),
        });
    }
    (at == bytes.len()).then_some((made, out))
}

/// From a list, the servers for a place, in the order to try them: one
/// really there before one only registered there, then the least
/// loaded when the list was made. Servers for holders of a dedicated
/// address are left out; a specialty group gives only its own.
/// "Fastest" can only be answered by the city Nord last chose from our
/// own address, if it is known.
pub(crate) fn choose(servers: Vec<Pick>, target: &Target, home_city: Option<u64>) -> Vec<Pick> {
    let wanted = |p: &Pick| match target {
        Target::Fastest => home_city.is_some_and(|city| p.city_id == city) && p.kinds == 0,
        Target::Country(id) => p.country_id == *id && p.kinds == 0,
        Target::City(id) => p.city_id == *id && p.kinds == 0,
        Target::Group(group) => match group.as_str() {
            "legacy_double_vpn" => p.kinds & DOUBLE != 0,
            "legacy_onion_over_vpn" => p.kinds & ONION != 0,
            _ => false,
        },
    };
    let mut found: Vec<Pick> = servers.into_iter().filter(wanted).collect();
    found.sort_by_key(|p| (p.virtual_location, p.load));
    found
}

/// Some of Nord's servers, built into the program: one in every city
/// where Nord has machines, and a second in two dozen cities far from
/// one another, in the same form as the list on disk (`scripts/make_bootstrap.py`, which says how they are chosen;
/// `bootstrap.txt` beside this names them).
///
/// For a service that has never connected (decided 2026-11-30). It has
/// no copy of Nord's list, since that comes through a tunnel, and so
/// had to ask Nord's API from its own address for its first server.
/// With these it need not: any of them will carry the request for the
/// list. Each is here with its public key, and the tunnel comes up only
/// with the holder of that key: a server built in is vouched for by the
/// program itself, which is worth as much as the program's own
/// integrity. They go stale (about one in forty a week, 2026-11); one
/// that is gone costs a wait, and then Nord is asked as before.
const BUILT_IN: &[u8] = include_bytes!("../bootstrap.bin");

fn from_disk() -> Option<(i64, Vec<Pick>)> {
    let (made, servers) = unpack(&std::fs::read(path()).ok()?)?;
    Some(((crate::log::unix_now() - made).max(0), servers))
}

/// The servers built in: how long ago they were chosen, in seconds,
/// and the servers.
pub(crate) fn built_in() -> Option<(i64, Vec<Pick>)> {
    let (made, servers) = unpack(BUILT_IN)?;
    Some(((crate::log::unix_now() - made).max(0), servers))
}

/// Whether there is a copy of Nord's own list, and not only the few
/// servers built in.
pub(crate) fn have_nords() -> bool {
    from_disk().is_some()
}

/// What `whole` gives, in words for the log.
pub(crate) fn source() -> &'static str {
    if have_nords() {
        "the copy of Nord's list"
    } else {
        "the servers built into this program"
    }
}

/// The copy of Nord's list, or, before there is one, the servers built
/// in: its age in seconds, and all its servers.
pub(crate) fn whole() -> Option<(i64, Vec<Pick>)> {
    from_disk().or_else(built_in)
}

/// The list on disk: its age in seconds, and its servers for a place.
pub(crate) fn for_target(target: &Target, home_city: Option<u64>) -> Option<(i64, Vec<Pick>)> {
    let (age, servers) = whole()?;
    Some((age, choose(servers, target, home_city)))
}

/// "id, all" or "id, some" for each country with virtual servers,
/// counting the servers an ordinary connection could use.
pub(crate) fn virtual_countries(servers: &[Pick]) -> String {
    let mut by_country: std::collections::BTreeMap<u64, (u32, u32)> = std::collections::BTreeMap::new();
    for s in servers.iter().filter(|s| s.kinds == 0) {
        let entry = by_country.entry(s.country_id).or_default();
        entry.0 += 1;
        entry.1 += s.virtual_location as u32;
    }
    by_country.iter().filter(|(_, (_, v))| *v > 0).map(|(id, (all, v))| format!("{id}\t{}\n", if v == all { "all" } else { "some" })).collect()
}

// ---- Keeping it up to date ----

/// Set while a tunnel is up and answering; a fetch under way stops
/// when it is cleared, so that no page is asked for from our own
/// address.
pub(crate) static TUNNEL_UP: AtomicBool = AtomicBool::new(false);
static FETCHING: AtomicBool = AtomicBool::new(false);
/// Set when a fetch has put Nord's list on disk, by either way; the
/// worker takes it (`list_news`), to withdraw a message that there was
/// no list.
pub(crate) static RENEWED: AtomicBool = AtomicBool::new(false);
/// When a fetch was last started, so that a failing one is not tried
/// again within the hour.
static LAST_TRY: std::sync::Mutex<Option<std::time::Instant>> = std::sync::Mutex::new(None);

/// Called now and then while connected: if the list is older than the
/// setting allows, fetch it again, on a thread of its own so that the
/// service goes on answering.
pub(crate) fn refresh_if_due() {
    let days = crate::net::setting("server_list_days").and_then(|d| d.parse::<u64>().ok()).unwrap_or(DEFAULT_DAYS).min(365);
    let age = std::fs::metadata(path()).and_then(|m| m.modified()).ok().and_then(|t| t.elapsed().ok());
    if days == 0 || age.is_some_and(|age| age.as_secs() < days * 24 * 3600) {
        return;
    }
    let Ok(mut last) = LAST_TRY.lock() else { return };
    if last.is_some_and(|t| t.elapsed().as_secs() < 3600) || FETCHING.swap(true, Ordering::SeqCst) {
        return;
    }
    *last = Some(std::time::Instant::now());
    drop(last);
    let spawned = std::thread::Builder::new().name("server-list".into()).spawn(|| {
        match renew(true) {
            Ok((servers, bytes)) => crate::log::event("list", &format!("Nord's list of servers renewed through the tunnel: {servers} servers, {} KB kept", bytes / 1024)),
            Err(e) => crate::log::event("list", &format!("Nord's list of servers not renewed: {e:#}")),
        }
        FETCHING.store(false, Ordering::SeqCst);
    });
    if spawned.is_err() {
        FETCHING.store(false, Ordering::SeqCst);
    }
}

/// Fetch Nord's list now, from our own address, and keep it. Only ever
/// because a person asked for exactly that (`smuga locate
/// --fetch-list`): it shows the network the name of Nord's API, which
/// fetching through the tunnel is there to avoid. How many servers.
pub(crate) fn fetch_from_here() -> anyhow::Result<usize> {
    if FETCHING.swap(true, Ordering::SeqCst) {
        anyhow::bail!("the list is being fetched already");
    }
    let fetched = renew(false);
    FETCHING.store(false, Ordering::SeqCst);
    fetched.map(|(servers, _)| servers)
}

/// Fetch the list and put it on disk: how many servers, and bytes.
/// `through_tunnel`: stop if the tunnel goes down meanwhile.
fn renew(through_tunnel: bool) -> anyhow::Result<(usize, usize)> {
    let servers = fetch(through_tunnel)?;
    let bytes = pack(&servers, crate::log::unix_now());
    let part = path().with_extension("part");
    std::fs::write(&part, &bytes).and_then(|()| std::fs::rename(&part, path())).map_err(|e| anyhow::anyhow!("the list could not be written: {e}"))?;
    let _ = std::fs::write(virtual_path(), virtual_countries(&servers));
    RENEWED.store(true, Ordering::SeqCst);
    crate::worker::wake();
    Ok((servers.len(), bytes.len()))
}

fn fetch(through_tunnel: bool) -> anyhow::Result<Vec<Pick>> {
    let mut all = Vec::new();
    for page in 0..PAGES {
        if through_tunnel && !TUNNEL_UP.load(Ordering::Relaxed) {
            anyhow::bail!("the tunnel went down after {page} pages");
        }
        let (picks, listed) = crate::net::fetch_page(page * PAGE, PAGE)?;
        all.extend(picks);
        if listed < PAGE as usize {
            if all.len() < FEWEST {
                anyhow::bail!("only {} servers came, which is not Nord's list", all.len());
            }
            return Ok(all);
        }
    }
    anyhow::bail!("the list did not end within {PAGES} pages")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn server(n: u8, country: u64, city: u64, load: u32, kinds: u8, virtual_location: bool) -> Pick {
        Pick {
            hostname: if n % 2 == 0 { format!("xx{n}.nordvpn.com") } else { format!("odd-name-{n}.example.net") },
            station: Ipv4Addr::new(185, 9, 9, n),
            key: crate::net::PublicKey([n; 32]),
            place: format!("Country {country}, City {city}{}", if virtual_location { VIRTUAL } else { "" }),
            country_id: country,
            city_id: city,
            load,
            at: Some((48.85, 2.35)),
            clock_offset: None,
            id: 900_000 + n as u64,
            virtual_location,
            kinds,
        }
    }

    fn list() -> Vec<Pick> {
        vec![
            server(1, 81, 500, 40, 0, false),
            server(2, 81, 500, 10, 0, false),
            server(3, 81, 501, 5, 0, true),
            server(4, 81, 500, 1, DEDICATED, false),
            server(5, 227, 600, 30, DOUBLE, false),
            server(6, 16, 700, 20, 0, true),
        ]
    }

    #[test]
    fn a_list_survives_being_packed() {
        let (made, back) = unpack(&pack(&list(), 1_800_000_000)).unwrap();
        assert_eq!(made, 1_800_000_000);
        assert_eq!(back.len(), 6);
        for (a, b) in list().iter().zip(&back) {
            assert_eq!((&a.hostname, a.station, a.key, &a.place, a.country_id, a.city_id, a.load, a.id, a.virtual_location, a.kinds), (&b.hostname, b.station, b.key, &b.place, b.country_id, b.city_id, b.load, b.id, b.virtual_location, b.kinds));
            assert_eq!(b.at, Some((48.85, 2.35)));
        }
        // 45 bytes and the name for each server.
        let per = (pack(&list(), 0).len() - 18) as f64 / 6.0;
        println!("{per:.0} bytes a server in this small list, places included");
    }

    #[test]
    fn the_servers_for_a_place_are_the_usable_ones_in_order() {
        let hosts = |target: &Target, home| choose(list(), target, home).iter().map(|p| p.station.octets()[3]).collect::<Vec<_>>();
        // Physical before virtual, then by load; the dedicated one never.
        assert_eq!(hosts(&Target::Country(81), None), [2, 1, 3]);
        assert_eq!(hosts(&Target::City(500), None), [2, 1]);
        assert_eq!(hosts(&Target::Group("legacy_double_vpn".into()), None), [5]);
        assert!(hosts(&Target::Group("something_else".into()), None).is_empty());
        // "Fastest" only by a city known from before.
        assert!(hosts(&Target::Fastest, None).is_empty());
        assert_eq!(hosts(&Target::Fastest, Some(500)), [2, 1]);
        assert_eq!(virtual_countries(&list()), "16\tall\n81\tsome\n");
    }

    #[test]
    fn the_servers_built_in_are_sound() {
        let (age, servers) = built_in().expect("bootstrap.bin is read by the reader of the list on disk");
        println!("{} servers built in, chosen {} days ago, {} bytes", servers.len(), age / 86_400, BUILT_IN.len());
        assert!((100..=160).contains(&servers.len()) && BUILT_IN.len() < 12 * 1024);
        for s in &servers {
            assert!(crate::net::public_address(s.station) && !s.virtual_location && s.kinds == 0, "{}", s.hostname);
            assert!(s.hostname.ends_with(SUFFIX) && s.id != 0 && s.country_id != 0 && s.city_id != 0 && s.at.is_some(), "{}", s.hostname);
            assert!(s.place.contains(", "), "{}", s.place);
        }
        // No server twice, no key twice; every city once, and two dozen
        // of them twice (for the first connection: a server to spare).
        let distinct = |of: Vec<String>| of.iter().collect::<std::collections::BTreeSet<_>>().len();
        assert_eq!(distinct(servers.iter().map(|s| s.station.to_string()).collect()), servers.len());
        assert_eq!(distinct(servers.iter().map(|s| format!("{:?}", s.key.0)).collect()), servers.len());
        let cities = distinct(servers.iter().map(|s| s.city_id.to_string()).collect());
        assert!(cities >= 80 && servers.len() == cities + 24, "{cities} cities, {} servers", servers.len());
        // Every city of them can be timed.
        let timed = crate::locate::cities(&servers);
        assert!(timed.len() == cities && timed.iter().filter(|c| c.servers.len() == 2).count() == 24);
        // Packed again by our own packer, it is the same file but for the
        // load, which the maker does not know, and the time.
        let again = pack(&servers, 0);
        assert_eq!(again.len(), BUILT_IN.len());
    }

    /// Damaged at random, the file is refused or gives only servers on
    /// the internet, and never brings the reader down.
    #[test]
    fn a_damaged_list_is_refused_or_sound() {
        let valid = pack(&list(), 1_800_000_000);
        let mut state = 0x51ab_5eed_u64;
        let mut next = move |below: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state % below as u64) as usize
        };
        let (mut read, cases) = (0u32, 200_000);
        for _ in 0..cases {
            let mut bytes = valid.clone();
            for _ in 0..1 + next(3) {
                match next(3) {
                    0 => {
                        let at = next(bytes.len());
                        bytes[at] = next(256) as u8;
                    }
                    1 => bytes.truncate(next(bytes.len()).max(1)),
                    _ => {
                        let at = next(bytes.len());
                        bytes.insert(at, next(256) as u8);
                    }
                }
            }
            if let Some((_, servers)) = unpack(&bytes) {
                read += 1;
                assert!(servers.len() <= 6 && servers.iter().all(|s| crate::net::public_address(s.station) && !s.hostname.is_empty()));
            }
        }
        println!("{cases} damaged lists: {read} still read");
        assert!(read > 0 && read < cases);
    }

    /// Against Nord's API, so not part of the ordinary run: one page,
    /// asked for field by field, is read by the same reader as any reply.
    #[test]
    #[ignore]
    fn live_a_page_of_the_list_is_read() {
        let _ = crate::place::DATA_DIR.set(std::env::temp_dir().join("smuga-live-test"));
        let (picks, listed) = crate::net::fetch_page(0, PAGE).unwrap();
        println!("{listed} listed, {} read; {} virtual, {} dedicated; packed {} bytes", picks.len(), picks.iter().filter(|p| p.virtual_location).count(), picks.iter().filter(|p| p.kinds & DEDICATED != 0).count(), pack(&picks, 0).len());
        assert_eq!(listed, PAGE as usize);
        assert!(picks.len() > 600 && picks.iter().all(|p| p.id != 0 && p.country_id != 0));
        let (_, back) = unpack(&pack(&picks, 0)).unwrap();
        assert_eq!(back.len(), picks.len());
    }
}
