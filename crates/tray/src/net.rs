//! Nord's public country and city list, for the menu and the map. Read
//! and parsed here, in the unprivileged program.

use anyhow::Result;
use serde::{Deserialize, Serialize};

pub(crate) use crate::proto::Target;

const API_HOST: &str = "api.nordvpn.com";

#[derive(Deserialize, Serialize, Clone)]
pub(crate) struct CityInfo {
    pub(crate) id: u64,
    pub(crate) name: String,
    #[serde(default)]
    pub(crate) latitude: f64,
    #[serde(default)]
    pub(crate) longitude: f64,
    /// Nord's number for the state or province, where it gives one.
    #[serde(default, skip_serializing)]
    subdivision_id: Option<u64>,
    /// Its short code ("TX", "NSW"), filled in from the country's list.
    /// Nord gives these for five countries; elsewhere it is empty.
    #[serde(default)]
    pub(crate) state: String,
}

impl CityInfo {
    /// The city as shown: "Dallas, TX", or just the name.
    pub(crate) fn shown(&self) -> String {
        if self.state.is_empty() {
            self.name.clone()
        } else {
            format!("{}, {}", self.name, self.state)
        }
    }
}

#[derive(Deserialize, Clone)]
struct Subdivision {
    id: u64,
    #[serde(default)]
    code: String,
}

#[derive(Deserialize, Serialize, Clone)]
pub(crate) struct Country {
    pub(crate) id: u64,
    pub(crate) name: String,
    pub(crate) code: String,
    #[serde(default)]
    pub(crate) cities: Vec<CityInfo>,
    /// Index into `REGIONS`; ours, not Nord's (see `fetch_countries`).
    /// Absent from Nord's reply; present in our own cache file.
    #[serde(default)]
    pub(crate) region: usize,
    /// States or provinces, as Nord lists them; used once, then emptied.
    #[serde(default, skip_serializing)]
    subdivisions: Vec<Subdivision>,
}

/// The four regions Nord's API names.
pub(crate) const REGIONS: [&str; 4] = ["Europe", "Americas", "Asia Pacific", "Africa, Middle East, India"];
/// Countries the rule in `fetch_countries` misplaces, by Nord's own tags:
/// Seychelles (tagged Europe), Bahrain and Kuwait (tagged Asia Pacific).
const REGION_FIXES: [(&str, usize); 3] = [("SC", 3), ("BH", 3), ("KW", 3)];
/// Shorter names than the API's formal ones.
const NAME_FIXES: [(&str, &str); 3] = [("LY", "Libya"), ("LA", "Laos"), ("BN", "Brunei")];
const GROUP_ASIA_PACIFIC: u64 = 23;
const GROUP_AFRICA_MIDDLE_EAST_INDIA: u64 = 25;

fn countries(group: Option<u64>) -> Result<Vec<Country>> {
    let mut path = String::from("/v1/servers/countries");
    if let Some(id) = group {
        // "filters[servers_groups][id]", with the brackets escaped.
        path.push_str(&format!("?filters%5Bservers_groups%5D%5Bid%5D={id}"));
    }
    Ok(serde_json::from_slice(&api_get(&path)?)?)
}

/// One request to Nord's API, without asking anyone where it is unless
/// there is no other way.
///
/// In order: the addresses that last answered the service (it keeps them
/// in `data\api-addresses`, a file only administrators can change and
/// every user can read), then the two compiled in, and only if none
/// answers, a request by name, for which Windows asks the network's
/// resolver. Until 2026-11-29 the tray asked by name every time: a
/// question in the clear, to a resolver the network chose, saying that
/// this computer talks to Nord, even when no VPN was in use. (Seen in
/// a packet capture.)
///
/// Through a proxy, if the user has one set, the proxy does the looking
/// up whatever we do.
fn api_get(path: &str) -> Result<Vec<u8>> {
    let kept = std::fs::read_to_string(crate::link::install_dir().join("data").join("api-addresses")).unwrap_or_default();
    let mut addresses: Vec<std::net::Ipv4Addr> = kept.lines().filter_map(|l| l.trim().parse().ok()).take(8).collect();
    for ip in crate::http::NORD_API_BOOTSTRAP {
        if !addresses.contains(&ip) {
            addresses.push(ip);
        }
    }
    // A short limit for each address: a dead one must not cost the
    // user's menu a quarter of a minute.
    let known: Vec<std::net::Ipv4Addr> = addresses.into_iter().take(4).collect();
    // One request at one address, or by name.
    fn ask(path: &str, address: Option<std::net::Ipv4Addr>, timeout_ms: i32) -> Result<Vec<u8>> {
        let reply = crate::http::get(&crate::http::Ask { host: API_HOST, path, address, timeout_ms, user_proxy: true, authorities: &crate::http::NORD_API_AUTHORITIES, accept: None, body: None })?;
        if reply.trust == crate::http::Trust::Public {
            crate::log::event("warning", "Nord's API was vouched for by a public certificate authority other than the one this program expects; the reply was used; smuga wants updating");
        }
        Ok(reply.body)
    }
    // Overlapping, half a second apart (`http.rs`, `first_of`).
    let at_each = |addresses: Vec<std::net::Ipv4Addr>| -> Result<Vec<u8>> {
        let tries = addresses
            .into_iter()
            .map(|ip| {
                let path = path.to_owned();
                Box::new(move || ask(&path, Some(ip), 5_000)) as Box<dyn FnOnce() -> Result<Vec<u8>> + Send>
            })
            .collect();
        crate::http::first_of(tries, std::time::Duration::from_millis(500))
    };
    if let Ok(body) = at_each(known.clone()) {
        return Ok(body);
    }
    // What a public resolver says, asked over HTTPS; and last of all, by
    // name, for which Windows asks the network's own resolver.
    let found: Vec<std::net::Ipv4Addr> = crate::http::lookup(API_HOST, true).into_iter().filter(|ip| !known.contains(ip)).take(2).collect();
    if !found.is_empty() {
        if let Ok(body) = at_each(found) {
            crate::log::event("api", "none of the known addresses answered; Nord's API was found through a public resolver over HTTPS");
            return Ok(body);
        }
    }
    let body = ask(path, None, 15_000)?;
    crate::log::event("api", "none of the known addresses answered; Nord's API was found by name");
    Ok(body)
}

/// Nord's country list, sorted by name, each country placed in a region.
///
/// Nord tags servers with regions, not countries, and the tags overlap
/// (Canada appears under Europe). So: anything west of 25 degrees west is
/// the Americas; otherwise Nord's "Africa, the Middle East and India" tag
/// wins, then "Asia Pacific", and the rest is Europe. A heuristic, with
/// the exceptions in `REGION_FIXES`.
pub(crate) fn fetch_countries() -> Result<Vec<Country>> {
    let mut list = countries(None)?;
    let codes = |group| -> Result<std::collections::HashSet<String>> {
        Ok(countries(Some(group))?.into_iter().map(|c| c.code).collect())
    };
    let (amei, apac) = (codes(GROUP_AFRICA_MIDDLE_EAST_INDIA)?, codes(GROUP_ASIA_PACIFIC)?);
    for c in &mut list {
        let west = c.cities.first().is_some_and(|city| city.longitude < -25.0);
        c.region = if west {
            1
        } else if amei.contains(&c.code) {
            3
        } else if apac.contains(&c.code) {
            2
        } else {
            0
        };
        if let Some((_, region)) = REGION_FIXES.iter().find(|(code, _)| *code == c.code) {
            c.region = *region;
        }
        if let Some((_, name)) = NAME_FIXES.iter().find(|(code, _)| *code == c.code) {
            c.name = (*name).to_owned();
        }
        for city in &mut c.cities {
            if let Some(sub) = c.subdivisions.iter().find(|s| Some(s.id) == city.subdivision_id) {
                city.state = sub.code.chars().filter(|ch| ch.is_ascii_alphanumeric()).take(4).collect();
            }
        }
        c.subdivisions.clear();
        c.cities.sort_by(|a, b| a.name.cmp(&b.name));
    }
    list.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(list)
}


// ---- The list when Nord cannot be asked ----
//
// Three sources, best first: Nord's API (then saved to the cache), the
// cache file in the user's folder, and a copy compiled into the program.
// The last two may be stale: a place Nord has since dropped fails
// safely, because the service asks Nord for a server there and reports
// that there is none.

/// The copy compiled in, written by `smuga-tray --write-countries`.
/// Little-endian: u16 count, u32 date (seconds since 1970); per country
/// u16 id, 2 bytes code, u8 region, u8 name length, name, u8 cities; per
/// city u32 id, i16 latitude x100, i16 longitude x100, u8 name length,
/// name, u8 state length, state.
const BUILT_IN: &[u8] = include_bytes!("countries.bin");

fn cache_path() -> std::path::PathBuf {
    std::path::PathBuf::from(std::env::var_os("LOCALAPPDATA").unwrap_or_else(|| ".".into())).join("smuga").join("countries.json")
}

/// Save the list for next time: the fields we use, as compact JSON.
pub(crate) fn save_cache(list: &[Country]) {
    let path = cache_path();
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    if let Ok(text) = serde_json::to_vec(list) {
        let _ = std::fs::write(path, text);
    }
}

/// The countries Nord serves from elsewhere: registered there, running
/// in another country. `true`: every ordinary server; `false`: some.
/// From the file the service writes when it renews its copy of Nord's
/// list of servers (`store.rs`); empty until it has.
pub(crate) fn virtual_countries() -> std::collections::HashMap<u64, bool> {
    let text = std::fs::read_to_string(crate::link::install_dir().join("data").join("virtual-countries")).unwrap_or_default();
    text.lines().take(400).filter_map(|l| l.split_once('\t')).filter_map(|(id, how)| Some((id.parse().ok()?, how == "all"))).collect()
}

/// How old the saved list may be before Nord is asked for it again.
/// Until 2026-11-29 the tray asked at every start: three requests from
/// the computer's own address each time someone signed in, connected
/// or not, for a list that changes a few times a year. `list_refresh_days`
/// in the installation's `data\options` changes it; 0 is "every start".
const LIST_REFRESH_DAYS: u64 = 7;

/// Whether the saved list is recent enough to do without asking.
pub(crate) fn cache_is_fresh() -> bool {
    let options = std::fs::read_to_string(crate::link::install_dir().join("data").join("options")).unwrap_or_default();
    let days = options.lines().find_map(|l| l.trim().strip_prefix("list_refresh_days=")?.parse::<u64>().ok()).unwrap_or(LIST_REFRESH_DAYS).min(365);
    let age = std::fs::metadata(cache_path()).and_then(|m| m.modified()).ok().and_then(|t| t.elapsed().ok());
    age.is_some_and(|age| age.as_secs() < days * 24 * 3600)
}

/// The list to show before Nord has answered, and where it came from.
pub(crate) fn stored() -> (Vec<Country>, &'static str) {
    let cached = std::fs::read(cache_path()).ok().and_then(|bytes| {
        // Our own file, but in the user's folder: bound it and check it.
        if bytes.len() > 512 * 1024 {
            return None;
        }
        let list: Vec<Country> = serde_json::from_slice(&bytes).ok()?;
        let sane = !list.is_empty() && list.len() < 1000 && list.iter().all(|c| c.region < REGIONS.len() && c.cities.len() < 500);
        sane.then_some(list)
    });
    match cached {
        Some(list) => (list, "cache"),
        None => (unpack(BUILT_IN).unwrap_or_default(), "built-in copy"),
    }
}

pub(crate) fn pack(list: &[Country]) -> Vec<u8> {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as u32).unwrap_or(0);
    let short = |s: &str| -> Vec<u8> {
        let mut end = s.len().min(255);
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        let mut out = vec![end as u8];
        out.extend_from_slice(&s.as_bytes()[..end]);
        out
    };
    let mut out = Vec::new();
    out.extend((list.len() as u16).to_le_bytes());
    out.extend(now.to_le_bytes());
    for c in list {
        let code = c.code.as_bytes();
        out.extend((c.id as u16).to_le_bytes());
        out.extend([*code.first().unwrap_or(&b'?'), *code.get(1).unwrap_or(&b'?'), c.region as u8]);
        out.extend(short(&c.name));
        out.push(c.cities.len().min(255) as u8);
        for city in c.cities.iter().take(255) {
            out.extend((city.id as u32).to_le_bytes());
            out.extend(((city.latitude * 100.0).round() as i16).to_le_bytes());
            out.extend(((city.longitude * 100.0).round() as i16).to_le_bytes());
            out.extend(short(&city.name));
            out.extend(short(&city.state));
        }
    }
    out
}

fn unpack(data: &[u8]) -> Option<Vec<Country>> {
    let mut at = 0usize;
    let mut take = |n: usize| -> Option<&[u8]> {
        let slice = data.get(at..at + n)?;
        at += n;
        Some(slice)
    };
    let count = u16::from_le_bytes(take(2)?.try_into().ok()?);
    take(4)?; // the date
    let mut list = Vec::with_capacity(count as usize);
    for _ in 0..count {
        let id = u16::from_le_bytes(take(2)?.try_into().ok()?) as u64;
        let head = take(4)?.to_vec();
        let name = String::from_utf8(take(head[3] as usize)?.to_vec()).ok()?;
        let cities_n = take(1)?[0];
        let mut cities = Vec::with_capacity(cities_n as usize);
        for _ in 0..cities_n {
            let city_id = u32::from_le_bytes(take(4)?.try_into().ok()?) as u64;
            let latitude = i16::from_le_bytes(take(2)?.try_into().ok()?) as f64 / 100.0;
            let longitude = i16::from_le_bytes(take(2)?.try_into().ok()?) as f64 / 100.0;
            let length = take(1)?[0] as usize;
            let city_name = String::from_utf8(take(length)?.to_vec()).ok()?;
            let length = take(1)?[0] as usize;
            let state = String::from_utf8(take(length)?.to_vec()).ok()?;
            cities.push(CityInfo { id: city_id, name: city_name, latitude, longitude, subdivision_id: None, state });
        }
        let region = (head[2] as usize).min(REGIONS.len() - 1);
        list.push(Country { id, name, code: String::from_utf8_lossy(&head[..2]).into_owned(), cities, region, subdivisions: Vec::new() });
    }
    Some(list)
}
