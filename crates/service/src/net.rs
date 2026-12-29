//! Nord's recommendations API and the tunnel itself, as in experiment
//! 016. The country list is the tray's business, not ours.

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc, Mutex,
    },
    time::{Duration, Instant},
};

use anyhow::{anyhow, bail, Context, Result};
use serde::Deserialize;
pub(crate) use telio_crypto::PublicKey;
use telio_crypto::SecretKey;
use telio_model::constants::LOCAL_TUNNEL_IPV4;

use crate::helpers::*;

pub(crate) const ADAPTER_NAME: &str = "smuga";
pub(crate) const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(45);

// Giving up a wait because someone asked
//
// The worker reads no requests while it waits for a server's handshake,
// and that may be 45 s. A request to disconnect, to stop the service or
// to turn the kill switch off must not wait that long: with the kill
// switch on, the internet stays closed for as long as it does (seen in
// experiment 040). So whoever passes such a request to the worker counts
// it here first, and the worker takes it off the count when it reads
// it. While the count is above none, a wait for a handshake ends.

/// Requests on their way to the worker that end, or open, what it may be
/// waiting for.
static STOPS_WAITING: AtomicUsize = AtomicUsize::new(0);

/// One such request is about to be passed to the worker.
pub(crate) fn stop_is_waiting() {
    one_more(&STOPS_WAITING);
}

/// The worker has read one, or it could not be passed on.
pub(crate) fn stop_was_read() {
    one_fewer(&STOPS_WAITING);
}

pub(crate) fn stop_waits() -> bool {
    any(&STOPS_WAITING)
}

fn one_more(count: &AtomicUsize) {
    count.fetch_add(1, Ordering::SeqCst);
}

/// Never below none: a stop the worker makes up for itself (its
/// requests' channel closed) was not counted.
fn one_fewer(count: &AtomicUsize) {
    let _ = count.try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1));
}

fn any(count: &AtomicUsize) -> bool {
    count.load(Ordering::SeqCst) > 0
}

/// What a wait says when it was given up for that reason: a wait for a
/// server's handshake, or for Nord's API to say which server.
const CUT_SHORT: &str = "the wait was given up: a request to disconnect, to stop, or to change the kill switch is waiting";

/// Whether an attempt ended for that reason, and not because of the
/// server: nothing is then concluded about the server.
pub(crate) fn cut_short(e: &anyhow::Error) -> bool {
    format!("{e:#}").contains(CUT_SHORT)
}

/// How often a wait for a handshake looks whether it should go on.
/// (Not woken from outside instead: that would mean putting something
/// into the channel the tunnel's own news comes by, which a live
/// session reads too.)
const WAIT_LOOK: Duration = Duration::from_millis(25);

/// Wait until the server has answered (`true` on `events`): until
/// `limit` after `started`, or until `stop` says a request to stop is
/// waiting.
fn await_handshake(events: &mpsc::Receiver<bool>, started: Instant, limit: Duration, stop: impl Fn() -> bool) -> Result<()> {
    loop {
        if stop() {
            bail!("{CUT_SHORT}");
        }
        let Some(left) = limit.checked_sub(started.elapsed()) else {
            bail!("no handshake within {} s", limit.as_secs());
        };
        match events.recv_timeout(left.min(WAIT_LOOK)) {
            Ok(true) => return Ok(()),
            Ok(false) | Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => bail!("no handshake within {} s", limit.as_secs()),
        }
    }
}

#[cfg(test)]
mod wait_tests {
    use super::*;

    #[test]
    fn a_handshake_ends_the_wait() {
        let (tx, rx) = mpsc::channel();
        tx.send(false).unwrap();
        tx.send(true).unwrap();
        await_handshake(&rx, Instant::now(), Duration::from_secs(30), || false).expect("answered");
    }

    #[test]
    fn a_silent_server_is_waited_for_until_the_limit_and_no_longer() {
        let (_tx, rx) = mpsc::channel();
        let started = Instant::now();
        let e = await_handshake(&rx, started, Duration::from_millis(700), || false).expect_err("silent");
        assert!(started.elapsed() >= Duration::from_millis(700), "gave up after {:?}", started.elapsed());
        assert!(started.elapsed() < Duration::from_secs(5), "waited {:?}", started.elapsed());
        // The worker counts servers that "said nothing" by these words.
        assert!(format!("{e:#}").contains("no handshake"), "{e:#}");
        assert!(!cut_short(&e));
    }

    #[test]
    fn a_request_to_stop_ends_the_wait_long_before_the_limit() {
        let (_tx, rx) = mpsc::channel::<bool>();
        let started = Instant::now();
        // Asked 300 ms into a wait of 45 s.
        let e = await_handshake(&rx, started, HANDSHAKE_TIMEOUT, || started.elapsed() >= Duration::from_millis(300)).expect_err("cut short");
        assert!(started.elapsed() < Duration::from_secs(2), "still waited {:?}", started.elapsed());
        assert!(cut_short(&e), "{e:#}");
        // Not taken for a server that said nothing.
        assert!(!format!("{e:#}").contains("no handshake"), "{e:#}");
    }

    #[test]
    fn without_a_request_to_stop_the_same_wait_goes_on() {
        // The test above, less the request: it must still be waiting
        // well after the moment the other gave up.
        let (_tx, rx) = mpsc::channel::<bool>();
        let started = Instant::now();
        let e = await_handshake(&rx, started, Duration::from_millis(1500), || false).expect_err("silent");
        assert!(started.elapsed() >= Duration::from_millis(1500));
        assert!(!cut_short(&e));
    }

    #[test]
    fn requests_to_stop_are_counted_on_and_off() {
        // On a count of the test's own: the process's is touched by
        // every test that passes a request on.
        let count = AtomicUsize::new(0);
        assert!(!any(&count));
        one_fewer(&count);
        assert!(!any(&count), "taking one off none leaves none");
        one_more(&count);
        one_more(&count);
        assert!(any(&count));
        one_fewer(&count);
        assert!(any(&count), "one of two is still waiting");
        one_fewer(&count);
        assert!(!any(&count));
    }
}
/// Nord's resolvers, as hard-coded in nordvpnlite's `config.rs`.
pub(crate) const NORD_DNS: [Ipv4Addr; 2] = [Ipv4Addr::new(103, 86, 96, 100), Ipv4Addr::new(103, 86, 99, 100)];

pub(crate) use crate::proto::Target;

#[derive(Deserialize)]
struct Recommended {
    /// Nord's number for the server; what it can be asked about by.
    #[serde(default)]
    id: u64,
    /// Among them "virtual_location": the server is not in the country
    /// it is listed under, only registered as being there.
    #[serde(default)]
    specifications: Vec<Specification>,
    /// Nord's groups the server is in, by number.
    #[serde(default)]
    groups: Vec<Group>,
    station: IpAddr,
    hostname: String,
    #[serde(default)]
    load: u32,
    technologies: Vec<Technology>,
    #[serde(default)]
    locations: Vec<Location>,
}
#[derive(Deserialize)]
struct Group {
    #[serde(default)]
    id: u64,
}
#[derive(Deserialize)]
struct Specification {
    #[serde(default)]
    identifier: String,
}
impl Specification {
    /// By the name alone. Its value was "true" on every one of the 475
    /// servers that carried it (2026-11-29), and reading values of any
    /// shape would bring in serde_json's free-form reader, 17 KB, for
    /// nothing.
    fn is_virtual(&self) -> bool {
        self.identifier == "virtual_location"
    }
}
#[derive(Deserialize)]
struct Location {
    #[serde(default)]
    latitude: f64,
    #[serde(default)]
    longitude: f64,
    country: LocationCountry,
}
#[derive(Deserialize)]
struct LocationCountry {
    #[serde(default)]
    id: u64,
    name: String,
    city: City,
    /// The state or province, for the five countries where Nord gives it.
    #[serde(default)]
    subdivision: Option<Subdivision>,
}
#[derive(Deserialize)]
struct Subdivision {
    #[serde(default)]
    code: String,
}
#[derive(Deserialize)]
struct City {
    #[serde(default)]
    id: u64,
    name: String,
}

#[derive(Clone)]
pub(crate) struct Pick {
    pub(crate) hostname: String,
    pub(crate) station: Ipv4Addr,
    pub(crate) key: PublicKey,
    /// "Country, City".
    pub(crate) place: String,
    /// Nord's ids for the server's country and city; 0 when not given.
    pub(crate) country_id: u64,
    pub(crate) city_id: u64,
    pub(crate) load: u32,
    /// Latitude and longitude of the server's city.
    pub(crate) at: Option<(f64, f64)>,
    /// The API server's clock minus ours, in seconds, from its `Date` header.
    pub(crate) clock_offset: Option<i64>,
    /// Nord's number for the server; 0 when not known.
    pub(crate) id: u64,
    /// Registered in the country it is listed under, but not there.
    /// `place` then ends in `VIRTUAL`.
    pub(crate) virtual_location: bool,
    /// Nord's special groups it is in, as `store.rs` numbers them:
    /// dedicated addresses, double VPN, onion. 0 for an ordinary server.
    pub(crate) kinds: u8,
}

/// How a virtual location is told apart wherever a place is shown.
pub(crate) const VIRTUAL: &str = " (virtual)";
/// Servers read from one reply, however many it holds. The most we ask
/// for is twenty.
const SERVERS_PER_REPLY: usize = 64;

/// "Wed, 25 Nov 2026 09:12:33 GMT" as seconds since 1970.
fn http_date(s: &str) -> Option<i64> {
    let p: Vec<&str> = s.split_whitespace().collect();
    let [_, day, month, year, time, "GMT"] = p.as_slice() else { return None };
    let month = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]
        .iter()
        .position(|m| m == month)? as i64
        + 1;
    let t: Vec<i64> = time.split(':').filter_map(|x| x.parse().ok()).collect();
    let [h, m, sec] = t.as_slice() else { return None };
    let (year, day): (i64, i64) = (year.parse().ok()?, day.parse().ok()?);
    // The header is the server's to write: numbers outside a real date
    // are refused, not multiplied: a year of nineteen digits would
    // overflow.
    if !(1970..=9999).contains(&year) || !(1..=31).contains(&day) || !(0..24).contains(h) || !(0..60).contains(m) || !(0..=60).contains(sec) {
        return None;
    }
    Some(crate::log::days_from_civil(year, month, day) * 86_400 + h * 3600 + m * 60 + sec)
}

/// Whether an address can be a VPN server's: a public one. A reply naming
/// this computer, the local network, a tailnet (100.64.0.0/10) or a
/// multicast address as "the server" is refused, since the kill switch
/// would then be opened towards it.
pub(crate) fn public_address(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    !(o[0] == 0
        || ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_broadcast()
        || ip.is_documentation()
        || (o[0] == 100 && o[1] & 0xc0 == 64)
        || o[0] >= 240)
}

/// The server Nord recommends for the target.
pub(crate) fn fetch_server(target: &Target) -> Result<Pick> {
    // "Fastest" is Nord's own choice and has never been seen to be a
    // virtual location. For a place asked for by name, a few are asked
    // for, so that a server really there is taken before one only
    // registered there (decided 2026-11-29). Most countries Nord lists
    // have only virtual servers; they are used, and shown as such,
    // unless `virtual_locations=refuse` is set.
    let wanted = if matches!(target, Target::Fastest) { 1 } else { 5 };
    let mut list = fetch_servers(target, wanted)?;
    list.sort_by_key(|p| p.virtual_location);
    let pick = list.into_iter().next().context("no server recommended")?;
    if pick.virtual_location && setting("virtual_locations").as_deref() == Some("refuse") {
        anyhow::bail!("Nord has only virtual servers there (registered in that country, running in another), and this computer is set to refuse them");
    }
    Ok(pick)
}

/// Round trip through the tunnel, roughly: how long a TCP connection to
/// Nord's resolver takes to open. None when it does not open in 2 s.
/// Echo to the server's own address inside the tunnel: one round trip to
/// exactly the server we are connected to.
pub(crate) fn tunnel_ping() -> Option<u32> {
    tunnel_ping_within(2000)
}

pub(crate) fn tunnel_ping_within(timeout_ms: u32) -> Option<u32> {
    crate::helpers::ping(telio_model::constants::VPN_EXTERNAL_IPV4, timeout_ms)
}

pub(crate) fn tunnel_round_trip(resolver: Option<SocketAddr>) -> Option<Duration> {
    let started = Instant::now();
    std::net::TcpStream::connect_timeout(&resolver?, Duration::from_secs(2)).ok()?;
    Some(started.elapsed())
}

#[cfg(feature = "winhttp")]
use crate::http::NORD_API_BOOTSTRAP as API_BOOTSTRAP;
/// As in `shared/http.rs`, for the build that does not use it.
#[cfg(not(feature = "winhttp"))]
const API_BOOTSTRAP: [Ipv4Addr; 2] = [Ipv4Addr::new(104, 16, 208, 203), Ipv4Addr::new(104, 19, 159, 190)];
/// Addresses that answered before, best first.
static API_ADDRESSES: Mutex<Vec<Ipv4Addr>> = Mutex::new(Vec::new());
/// False while our rules block name lookups (holding, no tunnel).
static LOOKUPS_WORK: AtomicBool = AtomicBool::new(true);
/// Addresses of Nord's API that a lookup found and the kept ones did not
/// have, newest last, at most 8: reached while the hold stands too.
static FOUND: Mutex<Vec<Ipv4Addr>> = Mutex::new(Vec::new());

/// The kept addresses of Nord's API, read from `data\api-addresses` the
/// first time, with the two compiled in after them.
fn kept_addresses() -> Vec<Ipv4Addr> {
    let Ok(mut kept) = API_ADDRESSES.lock() else { return API_BOOTSTRAP.to_vec() };
    if kept.is_empty() {
        let saved = std::fs::read_to_string(addresses_path()).unwrap_or_default();
        kept.extend(saved.lines().filter_map(|l| l.trim().parse::<Ipv4Addr>().ok()).take(8));
        kept.extend(API_BOOTSTRAP);
    }
    kept.clone()
}

/// Where this program may go while the hold stands, by TCP to port 443
/// and nowhere else (`worker::hold_policy`): Nord's API at the addresses
/// it is tried at (kept, compiled in, found by a lookup), and the public
/// resolvers it is looked up with (the `winhttp` build).
pub(crate) fn api_reach() -> Vec<Ipv4Addr> {
    let mut reach = kept_addresses();
    reach.extend(API_BOOTSTRAP);
    #[cfg(feature = "winhttp")]
    reach.extend(crate::http::lookup_resolvers());
    if let Ok(found) = FOUND.lock() {
        reach.extend(found.iter().copied());
    }
    reach.sort();
    reach.dedup();
    reach
}

fn addresses_path() -> std::path::PathBuf {
    crate::data_dir().join("api-addresses")
}

/// Tell the API code whether a name lookup can succeed right now.
pub(crate) fn lookups_work(yes: bool) {
    LOOKUPS_WORK.store(yes, Ordering::Relaxed);
}

/// Ask Nord's API. While we hold the internet closed with no tunnel,
/// Windows cannot look names up, so the request goes to an address that
/// answered before (or a built-in one) with the name still checked by
/// TLS. Only this program is let out, and only it knows the address.
struct ApiReply {
    /// The server's Date header, if it sent one.
    date: Option<String>,
    body: Vec<u8>,
}

fn api_get(path: &str, query: &[(&str, String)]) -> Result<ApiReply> {
    // Where Nord's API is, in the order tried:
    //   1. addresses that answered before (kept in `data\api-addresses`);
    //   2. the two compiled in;
    //   3. only if none of those answers: what a public resolver says,
    //      asked over HTTPS (the `winhttp` build);
    //   4. and only then, and only while Windows can look names up at
    //      all: what the network's own resolver says.
    // Until 2026-11-29 the resolver was asked first, at every request:
    // a question in the clear, to whatever resolver the network handed
    // out, naming Nord's API. A wrong address from any of the three
    // cannot mislead: TLS requires Nord's name and (`http.rs`) Nord's
    // certificate authority.
    let mut known: Vec<Ipv4Addr> = kept_addresses();
    // The known ones overlapping, each started half a second after the
    // one before unless an answer has come: an address that has gone
    // dead costs half a second, not its eight-second limit.
    #[cfg(feature = "winhttp")]
    let mut last = {
        let owned: Vec<(String, String)> = query.iter().map(|(name, value)| ((*name).to_owned(), value.clone())).collect();
        let tries = known
            .iter()
            .copied()
            .take(4)
            .map(|ip| {
                let (path, owned) = (path.to_owned(), owned.clone());
                Box::new(move || {
                    let query: Vec<(&str, String)> = owned.iter().map(|(name, value)| (name.as_str(), value.clone())).collect();
                    api_get_at(ip, &path, &query)
                }) as Box<dyn FnOnce() -> Result<ApiReply> + Send>
            })
            .collect();
        // Given up as soon as a request to stop is waiting: the tries
        // begun are left to end by themselves, and nothing of theirs is
        // used.
        match crate::http::first_of_unless(tries, Duration::from_millis(500), &stop_waits) {
            Ok(reply) => return Ok(reply),
            Err(e) => e,
        }
    };
    if stop_waits() {
        bail!("{CUT_SHORT}");
    }
    #[cfg(not(feature = "winhttp"))]
    let mut last = {
        let mut last = anyhow!("no address to try for Nord's API");
        for ip in known.iter().copied().take(4) {
            match api_get_at(ip, path, query) {
                Ok(reply) => return Ok(reply),
                Err(e) => last = e,
            }
        }
        last
    };
    // A public resolver over HTTPS, at an address of its own that needs
    // no looking up (`http.rs`). It works while our rules hold the
    // internet closed too: they let this program out.
    #[cfg(feature = "winhttp")]
    {
        let found: Vec<Ipv4Addr> = crate::http::lookup_unless(API_HOST, false, &stop_waits).into_iter().filter(|ip| !known.contains(ip)).collect();
        if stop_waits() {
            bail!("{CUT_SHORT}");
        }
        if !found.is_empty() {
            crate::log::event("api", "none of the kept addresses answered; trying the ones a public resolver gives over HTTPS");
            if let Ok(mut kept) = FOUND.lock() {
                for ip in &found {
                    if !kept.contains(ip) {
                        kept.push(*ip);
                    }
                }
                let excess = kept.len().saturating_sub(8);
                kept.drain(..excess);
            }
            // While the hold stands its permit does not reach these yet.
            match crate::wfp::widen(&found[..found.len().min(2)]) {
                Ok(0) => {}
                Ok(n) => crate::log::event("api", &format!("the hold now lets this program reach {n} more of the API's addresses, by TCP to port 443")),
                Err(e) => crate::log::event("warning", &format!("could not let the hold reach the API's new addresses: {e:#}")),
            }
        }
        for ip in found.iter().copied().take(2) {
            if stop_waits() {
                bail!("{CUT_SHORT}");
            }
            match api_get_at(ip, path, query) {
                Ok(reply) => return Ok(reply),
                Err(e) => last = e,
            }
        }
        known.extend(found);
    }
    if stop_waits() {
        bail!("{CUT_SHORT}");
    }
    if LOOKUPS_WORK.load(Ordering::Relaxed) {
        let looked_up: Vec<Ipv4Addr> = (API_HOST, 443)
            .to_socket_addrs()
            .map(|found| found.filter_map(|a| if let IpAddr::V4(ip) = a.ip() { Some(ip) } else { None }).filter(|ip| !known.contains(ip)).collect())
            .unwrap_or_default();
        if !looked_up.is_empty() {
            crate::log::event("api", "still no answer; trying the addresses the network's own resolver gives (asked in the clear)");
        }
        for ip in looked_up.into_iter().take(2) {
            match api_get_at(ip, path, query) {
                Ok(reply) => return Ok(reply),
                Err(e) => last = e,
            }
        }
    }
    Err(last)
}

/// Set when a reply from Nord was vouched for by a public authority that
/// is not the one this program knows Nord to use.
static AUTHORITY_CHANGED: AtomicBool = AtomicBool::new(false);

/// Whether that has happened since the last call. For a notice to the
/// user; the log has a line each time.
pub(crate) fn authority_changed() -> bool {
    AUTHORITY_CHANGED.swap(false, Ordering::Relaxed)
}

/// One request to Nord's API at one address.
fn api_get_at(ip: Ipv4Addr, path: &str, query: &[(&str, String)]) -> Result<ApiReply> {
    let asked = Instant::now();
    #[cfg(feature = "winhttp")]
    let sent = {
        let path = format!("/v1/{path}{}", crate::http::query(query));
        crate::http::get(&crate::http::Ask { host: API_HOST, path: &path, address: Some(ip), timeout_ms: 8000, user_proxy: false, authorities: &crate::http::NORD_API_AUTHORITIES, accept: None, body: None }).map(|reply| {
            if reply.trust == crate::http::Trust::Public {
                crate::log::event("warning", "Nord's API was vouched for by a public certificate authority other than the one this program expects (http.rs). The reply was used. Nord has probably changed authority: this program wants updating");
                AUTHORITY_CHANGED.store(true, Ordering::Relaxed);
            }
            ApiReply { date: reply.date, body: reply.body }
        })
    };
    #[cfg(not(feature = "winhttp"))]
    let sent = client_with(ip, Duration::from_secs(8)).and_then(|client| {
        let reply = client.get(format!("{API_BASE}/{path}")).query(query).send()?.error_for_status()?;
        let date = reply.headers().get("date").and_then(|d| d.to_str().ok()).map(str::to_owned);
        Ok(ApiReply { date, body: reply.bytes()?.to_vec() })
    });
    match sent {
        Ok(response) => {
            crate::history::note_about(crate::history::Kind::ApiRequest, "api", asked.elapsed().as_millis(), 0);
            if let Ok(mut known) = API_ADDRESSES.lock() {
                if known.first() != Some(&ip) {
                    known.retain(|k| *k != ip);
                    known.insert(0, ip);
                    known.truncate(8);
                    let text: String = known.iter().map(|k| format!("{k}\n")).collect();
                    let _ = std::fs::write(addresses_path(), text);
                }
            }
            Ok(response)
        }
        Err(e) => {
            // Each failure costs the user up to the time limit, so it
            // is worth a line. The address is Nord's, not ours.
            crate::log::event("api", &format!("no answer from {ip} after {} ms: {}", asked.elapsed().as_millis(), crate::proto::tidy(&format!("{e:#}"), 160)));
            Err(anyhow!("{}", crate::proto::tidy(&format!("Nord's API at {ip}: {e}"), 200)))
        }
    }
}

/// Nord's recommendations for the target, best first. Servers the tunnel
/// cannot use (no WireGuard key, no IPv4 address) are left out.
pub(crate) fn fetch_servers(target: &Target, limit: u32) -> Result<Vec<Pick>> {
    let mut query = vec![
        ("filters[servers_technologies][id]", WIREGUARD_TECH_ID.to_string()),
        ("filters[servers_technologies][pivot][status]", "online".to_string()),
        ("limit", limit.to_string()),
    ];
    match target {
        Target::Fastest => {}
        Target::Country(id) => query.push(("filters[country_id]", id.to_string())),
        Target::City(id) => query.push(("filters[country_city_id]", id.to_string())),
        Target::Group(identifier) => query.push(("filters[servers_groups][identifier]", identifier.clone())),
    }
    let resp = api_get("servers/recommendations", &query)?;
    let clock_offset = resp
        .date
        .as_deref()
        .and_then(http_date)
        .map(|server| server - crate::log::unix_now());
    picks_from(&resp.body, clock_offset)
}

/// The servers in a reply from the recommendations API. The reply is
/// authenticated by TLS as Nord's, and still treated as something that
/// could be wrong: every text is cut to length and to printable
/// characters before it reaches the log or a menu, the address has to be
/// a public one, and a position has to be on the globe.
fn picks_from(body: &[u8], clock_offset: Option<i64>) -> Result<Vec<Pick>> {
    Ok(picks_in(body, clock_offset, SERVERS_PER_REPLY)?.0)
}

/// The same, reading at most `most` servers; and how many the reply
/// listed, usable or not.
fn picks_in(body: &[u8], clock_offset: Option<i64>, most: usize) -> Result<(Vec<Pick>, usize)> {
    use crate::proto::tidy;
    let servers: Vec<Recommended> = serde_json::from_slice(body)?;
    let listed = servers.len();
    let mut picks = Vec::new();
    for s in servers.into_iter().take(most) {
        // Nord's numbers for its groups: 9 dedicated addresses, 1 double VPN, 3 onion.
        let kinds = s.groups.iter().fold(0u8, |kinds, g| {
            kinds
                | match g.id {
                    9 => crate::store::DEDICATED,
                    1 => crate::store::DOUBLE,
                    3 => crate::store::ONION,
                    _ => 0,
                }
        });
        let virtual_location = s.specifications.iter().any(Specification::is_virtual);
        let key = s
            .technologies
            .iter()
            .filter(|t| t.id == WIREGUARD_TECH_ID)
            .flat_map(|t| &t.metadata)
            .find(|m| m.name == "public_key")
            .and_then(|m| m.value.parse::<PublicKey>().ok());
        let (Some(key), IpAddr::V4(station)) = (key, s.station) else { continue };
        if !public_address(station) {
            continue;
        }
        let hostname = tidy(&s.hostname, 64);
        if hostname.is_empty() {
            continue;
        }
        let place = s
            .locations
            .first()
            .map(|l| {
                let (country, city) = (tidy(&l.country.name, 40), tidy(&l.country.city.name, 40));
                match l.country.subdivision.as_ref().map(|s| tidy(&s.code, 4)).filter(|c| !c.is_empty()) {
                    Some(code) => format!("{country}, {city}, {code}"),
                    None => format!("{country}, {city}"),
                }
            })
            .unwrap_or_else(|| hostname.clone())
            + if virtual_location { VIRTUAL } else { "" };
        let at = s
            .locations
            .first()
            .map(|l| (l.latitude, l.longitude))
            .filter(|(lat, lon)| (-90.0..=90.0).contains(lat) && (-180.0..=180.0).contains(lon));
        let (country_id, city_id) = s.locations.first().map(|l| (l.country.id, l.country.city.id)).unwrap_or((0, 0));
        picks.push(Pick { hostname, station, key, place, country_id, city_id, load: s.load.min(100), at, clock_offset, id: s.id, virtual_location, kinds });
    }
    Ok((picks, listed))
}

pub(crate) struct Tunnel {
    client: crate::client::Client,
    borrowed: Option<Borrowed>,
    pub(crate) luid: u64,
    /// True: the server is connected and answering. False: it is not.
    pub(crate) events: mpsc::Receiver<bool>,
    /// The DNS servers the adapter was given (`dns.rs`): read from the
    /// settings when the tunnel came up, and kept for as long as it is.
    pub(crate) dns: crate::dns::Choice,
    /// Where Windows keeps "ask over HTTPS" for this adapter, if we
    /// set it: to be removed when the adapter goes.
    dns_https_key: Option<String>,
}

/// An option from `data\options`, a file only administrators can write.
/// Everything is on unless the file has a line `name=0`.
pub(crate) fn option(name: &str) -> bool {
    let text = std::fs::read_to_string(crate::data_dir().join("options")).unwrap_or_default();
    !text.lines().any(|l| l.trim() == format!("{name}=0"))
}

/// A setting with a value, from the same file: `name=value`.
pub(crate) fn setting(name: &str) -> Option<String> {
    let text = std::fs::read_to_string(crate::data_dir().join("options")).unwrap_or_default();
    text.lines().find_map(|l| l.trim().strip_prefix(name)?.strip_prefix('=').map(str::to_owned))
}

/// What Nord says now of a server we connected to from the kept list.
pub(crate) enum Confirmed {
    /// The same address and key.
    Same,
    /// Nord lists it with another key or address: what differs.
    Differs(String),
    /// Nord does not list it as online with WireGuard any more.
    NotListed,
}

/// Ask Nord, by the server's own number, whether the key and address we
/// hold for it are still its own. Through the tunnel when there is one.
pub(crate) fn confirm(pick: &Pick) -> Result<Confirmed> {
    let query = vec![
        ("filters[servers.id]", pick.id.to_string()),
        ("filters[servers_technologies][id]", WIREGUARD_TECH_ID.to_string()),
        ("filters[servers_technologies][pivot][status]", "online".to_string()),
        ("limit", "1".to_string()),
    ];
    let listed = picks_from(&api_get("servers", &query)?.body, None)?;
    Ok(match listed.into_iter().find(|p| p.id == pick.id) {
        None => Confirmed::NotListed,
        Some(now) if now.key == pick.key && now.station == pick.station => Confirmed::Same,
        Some(now) if now.key != pick.key => Confirmed::Differs(format!("Nord gives the key {} for it", now.key)),
        Some(now) => Confirmed::Differs(format!("Nord gives the address {} for it", now.station)),
    })
}

/// One page of Nord's whole list, asked for field by field so that it
/// fits the limit every reply is held to (`store.rs`): the servers in
/// it we could use, and how many it listed.
pub(crate) fn fetch_page(offset: u32, limit: u32) -> Result<(Vec<Pick>, usize)> {
    const FIELDS: [&str; 15] = [
        "servers.id",
        "servers.station",
        "servers.hostname",
        "servers.load",
        "servers.technologies.id",
        "servers.technologies.metadata",
        "servers.locations.latitude",
        "servers.locations.longitude",
        "servers.locations.country.id",
        "servers.locations.country.name",
        "servers.locations.country.city.id",
        "servers.locations.country.city.name",
        "servers.locations.country.subdivision.code",
        "servers.specifications.identifier",
        "servers.groups.id",
    ];
    let names: Vec<String> = FIELDS.iter().map(|f| format!("fields[{f}]")).collect();
    let mut query = vec![
        ("filters[servers_technologies][id]", WIREGUARD_TECH_ID.to_string()),
        ("filters[servers_technologies][pivot][status]", "online".to_string()),
        ("limit", limit.to_string()),
        ("offset", offset.to_string()),
    ];
    query.extend(names.iter().map(|n| (n.as_str(), String::new())));
    picks_in(&api_get("servers", &query)?.body, None, limit as usize)
}

/// Drop a server from those kept for a place.
pub(crate) fn forget_server(target: &Target, station: Ipv4Addr) {
    if let Ok(old) = std::fs::read_to_string(servers_path()) {
        let (key, station) = (target_key(target), station.to_string());
        let kept: Vec<&str> = old.lines().filter(|l| !(l.split('\t').next() == Some(key.as_str()) && l.split('\t').nth(2) == Some(station.as_str()))).collect();
        let _ = std::fs::write(servers_path(), kept.join("\n") + "\n");
    }
}

/// A test switch from the same file: on only if it has a line `name=1`.
pub(crate) fn flag(name: &str) -> bool {
    let text = std::fs::read_to_string(crate::data_dir().join("options")).unwrap_or_default();
    text.lines().any(|l| l.trim() == format!("{name}=1"))
}

/// A test: with `no_reports=1` in `data\options` the service asks Windows
/// for no reports of removed rules, removed routes or changed resolvers,
/// so that only the slow checks can find them. Read when each would be
/// asked for.
pub(crate) fn deaf() -> bool {
    flag("no_reports")
}

/// Whether the next `connect` asks for the post-quantum exchange.
static POST_QUANTUM: AtomicBool = AtomicBool::new(false);

pub(crate) fn post_quantum(on: bool) {
    POST_QUANTUM.store(on, Ordering::Relaxed);
}

pub(crate) fn post_quantum_asked() -> bool {
    POST_QUANTUM.load(Ordering::Relaxed)
}

impl Tunnel {
    /// See `Client::network_changed`.
    pub(crate) fn network_changed(&self) -> bool {
        self.client.network_changed()
    }

    pub(crate) fn create(key: SecretKey) -> Result<Self> {
        let (tx, rx) = mpsc::channel::<bool>();
        // Link detection: the adapter's byte counters are watched and the
        // link reported down after about 15 s of sending with nothing back.
        let exchange = crate::client::exchange_version(setting("post_quantum_version").as_deref());
        let client = crate::client::Client::start(key, ADAPTER_NAME, option("link_detection"), exchange, tx)?;
        let luid = client.luid;
        let mut tunnel = Tunnel { client, borrowed: None, luid, events: rx, dns: crate::dns::Choice::nords(), dns_https_key: None };
        if luid == 0 {
            bail!("could not get the adapter's LUID");
        }
        tunnel.borrowed = free_address(luid, LOCAL_TUNNEL_IPV4)?;
        retry(|| add_address(luid, LOCAL_TUNNEL_IPV4, 16))?;
        Ok(tunnel)
    }

    pub(crate) fn connect(&mut self, station: Ipv4Addr, server_key: PublicKey, limit: Duration) -> Result<()> {
        let started = Instant::now();
        // Post-quantum: a second key exchange (Kyber768) with the server,
        // its result added to WireGuard as a preshared key and renewed
        // on a timer. See `client.rs`.
        self.client.connect(SocketAddr::new(station.into(), WIREGUARD_PORT), server_key, post_quantum_asked())?;
        await_handshake(&self.events, started, limit, stop_waits)?;
        crate::history::note(crate::history::Kind::Handshake, started.elapsed().as_millis(), 0);
        Ok(())
    }

    /// Move to another server on the same adapter, so routes and firewall
    /// rules stay in place throughout.
    pub(crate) fn switch(&mut self, station: Ipv4Addr, server_key: PublicKey, limit: Duration) -> Result<()> {
        self.client.disconnect();
        // Forget news about the old server.
        while self.events.try_recv().is_ok() {}
        self.connect(station, server_key, limit)
    }

    /// Send everything through the tunnel: two half-default routes, which
    /// outrank the normal default route without replacing it.
    pub(crate) fn take_all_traffic(&mut self) -> Result<()> {
        let luid = self.luid;
        retry(|| add_route(luid, Ipv4Addr::new(0, 0, 0, 0), 1))?;
        retry(|| add_route(luid, Ipv4Addr::new(128, 0, 0, 0), 1))?;
        WATCHED_ADAPTER.store(luid, Ordering::SeqCst);
        // A line there that cannot be understood ends the connection
        // here: see `dns.rs`.
        self.give_dns(crate::dns::Choice::chosen()?)?;
        if let Err(e) = watch_dns(luid) {
            crate::log::event("warning", &format!("no reports of changed resolvers ({e:#}); the slow check still runs"));
        }
        Ok(())
    }

    /// Give the adapter these DNS servers: when the tunnel comes up, and
    /// when the choice is changed while it is up.
    pub(crate) fn give_dns(&mut self, dns: crate::dns::Choice) -> Result<()> {
        let luid = self.luid;
        // First, so that the check for meddling compares with what is
        // being set and not with what was.
        self.dns = dns;
        // Whatever this adapter, or an earlier one of its identity, was
        // told about HTTPS goes first, whichever way it is now to ask.
        let key = crate::dns_https::key_of(&adapter_guid(luid)?);
        if crate::dns_https::delete(&key)? && self.dns_https_key.is_none() {
            crate::log::event("dns", "an earlier connection's DNS-over-HTTPS setting was still in Windows; removed");
        }
        if self.dns_https_key.take().is_some() {
            let _ = std::fs::remove_file(crate::data_dir().join(crate::dns_https::NOTE));
        }
        if self.dns.over_https() {
            crate::dns_https::note(&crate::data_dir(), &key)?;
            self.dns_https_key = Some(key);
        }
        crate::dns::apply(luid, &self.dns)?;
        // Read back what was just set: `mend_dns` relies on the two
        // agreeing, and would otherwise "repair" at every check.
        match get_dns(luid) {
            Ok(now) if now == self.dns.as_text() => {}
            Ok(now) => crate::log::event("warning", &format!("the resolvers just set read back as {now:?}")),
            Err(e) => crate::log::event("warning", &format!("the resolvers just set could not be read back: {e:#}")),
        }
        Ok(())
    }

    /// Set the adapter's DNS servers again if it has others than it
    /// was given. Returns what was found there, if it was not ours.
    pub(crate) fn mend_dns(&self) -> Result<Option<Vec<String>>> {
        // First, so that a change made while we look is still reported.
        rearm_dns();
        let now = get_dns(self.luid)?;
        if now == self.dns.as_text() {
            return Ok(None);
        }
        crate::dns::apply(self.luid, &self.dns)?;
        Ok(Some(now))
    }

    /// Put back whichever of the two routes is missing. Returns how many
    /// were.
    pub(crate) fn mend_routes(&self) -> Result<usize> {
        let mut mended = 0;
        for half in HALVES {
            if !crate::helpers::route_present(self.luid, half, 1) {
                add_route(self.luid, half, 1)?;
                mended += 1;
            }
        }
        Ok(mended)
    }

    /// Changes of the exit node's state since the last call:
    /// Some(true) connected, Some(false) not, None no news.
    pub(crate) fn poll(&self) -> Option<bool> {
        let mut latest = None;
        while let Ok(up) = self.events.try_recv() {
            latest = Some(up);
        }
        latest
    }
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        // The routes go with the adapter: that removal is our own.
        WATCHED_ADAPTER.store(0, Ordering::SeqCst);
        unwatch_dns();
        // Dropping the client removes the adapter.
        self.client.disconnect();
        // Windows would keep this for the next adapter of the same
        // identity (`shared/dns_https.rs`).
        if self.dns_https_key.take().is_some() {
            if let Some(Err(e)) = crate::dns_https::forget_noted(&crate::data_dir()) {
                crate::log::event("warning", &format!("the DNS-over-HTTPS setting was not removed from Windows: {e:#}"));
            }
        }
        if let Some(b) = self.borrowed.take() {
            if let Err(e) = retry(|| add_address(b.luid, LOCAL_TUNNEL_IPV4, b.prefix)) {
                crate::log::event("warning", &format!("tunnel address not returned to the idle adapter: {e:#}"));
            }
        }
    }
}

// ---- Being told when a route of ours is removed ----
//
// Everything goes through the tunnel because of two routes, each for
// half of all addresses. Anything with administrator rights can delete
// them. With the kill switch on, traffic for that half is then blocked;
// with it off, it leaves by the normal network, outside the tunnel, and
// nothing looks different. Windows reports route changes to whoever
// asks; we look only at removals on our own adapter.

pub(crate) const HALVES: [Ipv4Addr; 2] = [Ipv4Addr::new(0, 0, 0, 0), Ipv4Addr::new(128, 0, 0, 0)];
/// The tunnel adapter while its routes are in place; 0 otherwise.
static WATCHED_ADAPTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static ROUTE_REMOVED: AtomicBool = AtomicBool::new(false);

unsafe extern "system" fn route_changed(
    _context: *const core::ffi::c_void,
    row: *const windows_sys::Win32::NetworkManagement::IpHelper::MIB_IPFORWARD_ROW2,
    kind: windows_sys::Win32::NetworkManagement::IpHelper::MIB_NOTIFICATION_TYPE,
) {
    use windows_sys::Win32::NetworkManagement::IpHelper::MibDeleteInstance;
    // SAFETY: Windows passes a valid row for the length of the call; of
    // its fields the adapter and the destination are filled in.
    let Some(row) = (unsafe { row.as_ref() }) else { return };
    let ours = WATCHED_ADAPTER.load(Ordering::SeqCst);
    // SAFETY: reading the plain 64-bit form of the adapter's id.
    if kind == MibDeleteInstance && ours != 0 && unsafe { row.InterfaceLuid.Value } == ours && !ROUTE_REMOVED.swap(true, Ordering::SeqCst) {
        crate::worker::wake();
    }
}

/// Ask Windows to tell us of route changes. Called once; the
/// registration lasts as long as the process.
pub(crate) fn watch_routes() -> bool {
    if deaf() {
        return false;
    }
    use windows_sys::Win32::{NetworkManagement::IpHelper::NotifyRouteChange2, Networking::WinSock::AF_INET};
    let mut handle = std::ptr::null_mut();
    // SAFETY: as in `watch_network`.
    unsafe { NotifyRouteChange2(AF_INET, Some(route_changed), std::ptr::null(), false, &mut handle) == 0 }
}

/// Whether a route on our adapter was reported removed since the last call.
pub(crate) fn route_removed() -> bool {
    ROUTE_REMOVED.swap(false, Ordering::SeqCst)
}

/// A test, for an administrator: delete one of the tunnel's two routes
/// from outside the service, as another program might.
#[cfg(feature = "tamper-test")]
pub(crate) fn drop_route() -> Result<()> {
    let luid = crate::wfp::luid_by_alias(ADAPTER_NAME).context("there is no tunnel adapter: connect first")?;
    crate::helpers::delete_route_via(luid, HALVES[0], 1, Ipv4Addr::UNSPECIFIED);
    Ok(())
}

// ---- Being told when the adapter's resolvers are changed ----
//
// Nord's resolvers are set on the tunnel adapter. Anything with
// administrator rights can set others. Windows keeps the setting in the
// registry, under a key per adapter, and reports changes to a key to
// whoever asks. The report is for the whole key and comes once, so each
// one is followed by a look at the setting and a new request.

struct DnsWatch {
    key: windows_sys::Win32::System::Registry::HKEY,
    event: windows_sys::Win32::Foundation::HANDLE,
    wait: windows_sys::Win32::Foundation::HANDLE,
}
// SAFETY: three kernel handles, usable from any thread.
unsafe impl Send for DnsWatch {}

static DNS_WATCH: std::sync::Mutex<Option<DnsWatch>> = std::sync::Mutex::new(None);
static DNS_TOUCHED: AtomicBool = AtomicBool::new(false);

/// Called by Windows, on one of its own threads, when the key changed.
unsafe extern "system" fn dns_key_changed(_context: *mut core::ffi::c_void, _timed_out: bool) {
    if !DNS_TOUCHED.swap(true, Ordering::SeqCst) {
        crate::worker::wake();
    }
}

fn arm(watch: &DnsWatch) -> bool {
    use windows_sys::Win32::System::Registry::{RegNotifyChangeKeyValue, REG_NOTIFY_CHANGE_LAST_SET, REG_NOTIFY_THREAD_AGNOSTIC};
    // SAFETY: our key and event. "Thread agnostic": the request outlives
    // the thread that made it.
    unsafe { RegNotifyChangeKeyValue(watch.key, 0, REG_NOTIFY_CHANGE_LAST_SET | REG_NOTIFY_THREAD_AGNOSTIC, watch.event, 1) == 0 }
}

fn rearm_dns() {
    if let Ok(watch) = DNS_WATCH.lock() {
        if let Some(w) = watch.as_ref() {
            arm(w);
        }
    }
}

fn watch_dns(luid: u64) -> Result<()> {
    use windows_sys::Win32::{
        NetworkManagement::{IpHelper::ConvertInterfaceLuidToGuid, Ndis::NET_LUID_LH},
        System::{
            Registry::{RegCloseKey, RegOpenKeyExW, HKEY_LOCAL_MACHINE, KEY_NOTIFY},
            Threading::{CreateEventW, RegisterWaitForSingleObject, INFINITE, WT_EXECUTEDEFAULT},
        },
    };
    unwatch_dns();
    if deaf() {
        bail!("no_reports is set in data\\options (a test)");
    }
    // SAFETY: plain-data structs and out-parameters; every handle made
    // here is either stored for `unwatch_dns` or closed on the way out.
    unsafe {
        let mut l: NET_LUID_LH = std::mem::zeroed();
        l.Value = luid;
        let mut g: windows_sys::core::GUID = std::mem::zeroed();
        if ConvertInterfaceLuidToGuid(&l, &mut g) != 0 {
            bail!("the adapter has no GUID");
        }
        let d = g.data4;
        let path = format!(
            "SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces\\{{{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}}}",
            g.data1, g.data2, g.data3, d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]
        );
        let wide: Vec<u16> = path.encode_utf16().chain(std::iter::once(0)).collect();
        let mut key = std::ptr::null_mut();
        let status = RegOpenKeyExW(HKEY_LOCAL_MACHINE, wide.as_ptr(), 0, KEY_NOTIFY, &mut key);
        if status != 0 {
            bail!("cannot open the adapter's registry key: Windows error {status}");
        }
        // Resets itself each time it is signalled.
        let event = CreateEventW(std::ptr::null(), 0, 0, std::ptr::null());
        if event.is_null() {
            RegCloseKey(key);
            bail!("cannot create an event: {}", std::io::Error::last_os_error());
        }
        let mut watch = DnsWatch { key, event, wait: std::ptr::null_mut() };
        if RegisterWaitForSingleObject(&mut watch.wait, event, Some(dns_key_changed), std::ptr::null(), INFINITE, WT_EXECUTEDEFAULT) == 0 || !arm(&watch) {
            let why = std::io::Error::last_os_error();
            release(watch);
            bail!("cannot ask for reports on the adapter's registry key: {why}");
        }
        match DNS_WATCH.lock() {
            Ok(mut slot) => *slot = Some(watch),
            Err(_) => release(watch),
        }
    }
    Ok(())
}

fn release(watch: DnsWatch) {
    use windows_sys::Win32::{
        Foundation::{CloseHandle, INVALID_HANDLE_VALUE},
        System::{Registry::RegCloseKey, Threading::UnregisterWaitEx},
    };
    // SAFETY: our handles, released once. Waiting for a callback in
    // progress to finish before the event it watches is closed.
    unsafe {
        if !watch.wait.is_null() {
            UnregisterWaitEx(watch.wait, INVALID_HANDLE_VALUE);
        }
        CloseHandle(watch.event);
        RegCloseKey(watch.key);
    }
}

fn unwatch_dns() {
    let old = DNS_WATCH.lock().ok().and_then(|mut slot| slot.take());
    if let Some(watch) = old {
        release(watch);
    }
    DNS_TOUCHED.store(false, Ordering::SeqCst);
}

/// Whether the adapter's registry key was reported changed since the last call.
pub(crate) fn dns_touched() -> bool {
    DNS_TOUCHED.swap(false, Ordering::SeqCst)
}

/// A test, for an administrator: set another resolver on the tunnel
/// adapter from outside the service, as another program might.
#[cfg(feature = "tamper-test")]
pub(crate) fn change_dns() -> Result<()> {
    let luid = crate::wfp::luid_by_alias(ADAPTER_NAME).context("there is no tunnel adapter: connect first")?;
    set_dns(luid, &[Ipv4Addr::new(192, 0, 2, 53)])
}

// ---- Noticing that the network changed ----

static NETWORK_CHANGED: AtomicBool = AtomicBool::new(false);

unsafe extern "system" fn address_changed(
    _context: *const core::ffi::c_void,
    _row: *const windows_sys::Win32::NetworkManagement::IpHelper::MIB_UNICASTIPADDRESS_ROW,
    _kind: windows_sys::Win32::NetworkManagement::IpHelper::MIB_NOTIFICATION_TYPE,
) {
    NETWORK_CHANGED.store(true, Ordering::Relaxed);
    crate::worker::wake();
}

/// Ask Windows to tell us when any adapter gains or loses an address:
/// Wi-Fi joining a network, a cable plugged in, a lease renewed. Called
/// once; the registration lasts as long as the process.
pub(crate) fn watch_network() -> bool {
    use windows_sys::Win32::{NetworkManagement::IpHelper::NotifyUnicastIpAddressChange, Networking::WinSock::AF_UNSPEC};
    let mut handle = std::ptr::null_mut();
    // SAFETY: the callback is a plain function that lives for the
    // process; the handle is deliberately never released.
    unsafe { NotifyUnicastIpAddressChange(AF_UNSPEC, Some(address_changed), std::ptr::null(), false, &mut handle) == 0 }
}

/// Whether an address changed since the last call.
pub(crate) fn network_changed() -> bool {
    NETWORK_CHANGED.swap(false, Ordering::Relaxed)
}

// ---- The server that worked last time ----
//
// For each place the user has connected to, the last server that worked:
// its address and public key. If Nord's API cannot be reached, we can
// still connect there. A stale entry (a server retired or re-keyed)
// simply does not answer. A forged entry is another matter: see
// `servers_path`.

/// In the folder only SYSTEM and administrators can open. Whoever can
/// write this file chooses the server all traffic goes to (address and
/// key together), and whoever can read it learns where the user has
/// connected. The folder's permissions are the whole protection.
fn servers_path() -> std::path::PathBuf {
    crate::data_dir().join("secret").join("last-servers")
}

/// What a place's servers are kept under. "Fastest" is a different
/// place on each network (`position.rs`), so it carries the name of the
/// network the connection was started on; a network that cannot be told
/// has the bare word, as every network did at first.
fn target_key(target: &Target) -> String {
    match target {
        Target::Fastest => fastest_key(&crate::position::network()),
        Target::Country(id) => format!("country:{id}"),
        Target::City(id) => format!("city:{id}"),
        Target::Group(name) => format!("group:{name}"),
    }
}

/// Servers kept for one place, and places kept in all.
pub(crate) const KEPT_PER_PLACE: usize = 8;
/// Of those, how many one listing from Nord may fill; the rest is for
/// servers known from before.
const KEPT_PER_LISTING: usize = 5;
/// A server neither listed by Nord nor seen to work for this long is
/// dropped when the place is next written.
const KEPT_AT_MOST_S: i64 = 30 * 24 * 3600;
const KEPT_PLACES: usize = 12;
/// A kept server is tried first, without asking Nord, only this long
/// after it was last seen in a reply from Nord or seen to work. Older,
/// it is still what is fallen back on when Nord cannot be asked.
pub(crate) const KEPT_FRESH_S: i64 = 7 * 24 * 3600;

/// One line for the file. Tab-separated: place key, host, address,
/// public key, country id, city id, latitude, longitude, place name,
/// when (seconds since 1970) it was last listed by Nord or worked, and
/// Nord's number for the server.
fn kept_line(key: &str, pick: &Pick, now: i64) -> String {
    let (lat, lon) = pick.at.unwrap_or((0.0, 0.0));
    format!(
        "{key}\t{}\t{}\t{}\t{}\t{}\t{lat}\t{lon}\t{}\t{now}\t{}",
        crate::proto::tidy(&pick.hostname, 80),
        pick.station,
        pick.key,
        pick.country_id,
        pick.city_id,
        crate::proto::tidy(&pick.place, 80),
        pick.id
    )
}

/// The file's text with `picks` put first for the place `key`, marked
/// as seen now. What was kept for the place before stays, behind them:
/// Nord's listings are "the best few", so a server missing from one has
/// not thereby gone. It leaves only by age, or by being pushed off the
/// end. Other places follow, the most lately used first, and the oldest
/// fall off the end.
fn with_kept(old: &str, key: &str, picks: &[Pick], now: i64) -> String {
    let place_of = |l: &str| l.split('\t').next().unwrap_or("").to_owned();
    let host_of = |l: &str| l.split('\t').nth(1).unwrap_or("").to_owned();
    let recent = |l: &&str| l.split('\t').nth(9).and_then(|t| t.parse::<i64>().ok()).is_some_and(|when| now - when <= KEPT_AT_MOST_S);
    let mut lines: Vec<String> = picks.iter().take(KEPT_PER_PLACE).map(|p| kept_line(key, p, now)).collect();
    let have: Vec<String> = lines.iter().map(|l| host_of(l)).collect();
    lines.extend(old.lines().filter(|l| place_of(l) == key && !have.contains(&host_of(l))).filter(recent).map(str::to_owned));
    lines.truncate(KEPT_PER_PLACE);
    let mut places = vec![key.to_owned()];
    for line in old.lines().filter(|l| place_of(l) != key) {
        let place = place_of(line);
        if !places.contains(&place) {
            if places.len() == KEPT_PLACES {
                continue;
            }
            places.push(place.clone());
        }
        if lines.iter().filter(|l| place_of(l) == place).count() < KEPT_PER_PLACE {
            lines.push(line.to_owned());
        }
    }
    lines.join("\n") + "\n"
}

fn fastest_key(network: &str) -> String {
    match network {
        "" => "fastest".to_owned(),
        name => format!("fastest@{name}"),
    }
}

/// The servers kept for `key` in the file's text, in its order, each
/// with when it was last listed or worked (0 for a line written before
/// that was recorded). A line that does not read as a server on the
/// internet is passed over.
fn kept_in(text: &str, key: &str) -> Vec<(Pick, i64)> {
    kept_where(text, &|k| k == key)
}

/// The servers kept for "fastest" on networks other than the one whose
/// key is `here`, the most lately used network's first.
fn kept_elsewhere_in(text: &str, here: &str) -> Vec<(Pick, i64)> {
    kept_where(text, &|k| k != here && (k == "fastest" || k.starts_with("fastest@")))
}

fn kept_where(text: &str, wanted: &dyn Fn(&str) -> bool) -> Vec<(Pick, i64)> {
    let read = |line: &str| -> Option<(Pick, i64)> {
        let f: Vec<&str> = line.split('\t').collect();
        // Nine fields at first; then the time; then Nord's number.
        let (when, id, f) = match f.len() {
            11 => (f[9].parse().ok()?, f[10].parse().ok()?, &f[..9]),
            10 => (f[9].parse().ok()?, 0, &f[..9]),
            _ => (0, 0, &f[..]),
        };
        let [place_key, host, station, server_key, country, city, lat, lon, place] = f else { return None };
        if !wanted(place_key) {
            return None;
        }
        let at = (lat.parse::<f64>().ok()?, lon.parse::<f64>().ok()?);
        Some((
            Pick {
                hostname: (*host).to_owned(),
                // The same rule as for a reply from Nord: never a local address.
                station: station.parse().ok().filter(|ip| public_address(*ip))?,
                key: server_key.parse::<PublicKey>().ok()?,
                place: (*place).to_owned(),
                country_id: country.parse().ok()?,
                city_id: city.parse().ok()?,
                load: 0,
                at: (at != (0.0, 0.0)).then_some(at),
                clock_offset: None,
                id,
                virtual_location: place.ends_with(VIRTUAL),
                kinds: 0,
            },
            when,
        ))
    };
    text.lines().filter_map(read).take(KEPT_PER_PLACE).collect()
}

/// The file's text with the server at `station` moved to the end of
/// those kept for `key`: it did not answer. Not removed, since one
/// silence may be the network's doing; it is merely tried last.
fn demoted(old: &str, key: &str, station: Ipv4Addr) -> String {
    let station = station.to_string();
    let place_of = |l: &str| l.split('\t').next() == Some(key);
    let is = |l: &str| place_of(l) && l.split('\t').nth(2) == Some(station.as_str());
    let last_of_place = old.lines().enumerate().filter(|(_, l)| place_of(l)).map(|(i, _)| i).last();
    let mut lines: Vec<&str> = Vec::new();
    for (i, line) in old.lines().enumerate() {
        if !is(line) {
            lines.push(line);
        }
        if Some(i) == last_of_place {
            lines.extend(old.lines().filter(|l| is(l)));
        }
    }
    lines.join("\n") + "\n"
}

/// A kept server did not answer: try it last from now on.
pub(crate) fn demote_server(target: &Target, station: Ipv4Addr) {
    if let Ok(old) = std::fs::read_to_string(servers_path()) {
        let _ = std::fs::write(servers_path(), demoted(&old, &target_key(target), station));
    }
}

/// This server just worked for this place: it goes first among those
/// kept for it.
pub(crate) fn remember_server(target: &Target, pick: &Pick) {
    let old = std::fs::read_to_string(servers_path()).unwrap_or_default();
    let _ = std::fs::write(servers_path(), with_kept(&old, &target_key(target), std::slice::from_ref(pick), crate::log::unix_now()));
}

/// Nord has just listed, through the tunnel, the servers like the one
/// in use: they go first among those kept for this place, the one in
/// use at their head (it is known to work), then the least loaded.
pub(crate) fn keep_servers(target: &Target, in_use: &str, listed: &[Pick]) {
    let mut picks: Vec<Pick> = listed.to_vec();
    picks.sort_by_key(|p| (p.hostname != in_use, p.virtual_location, p.load));
    if picks.first().is_none_or(|p| p.hostname != in_use) {
        // Nord does not list the one in use: leave what is kept alone.
        return;
    }
    picks.truncate(KEPT_PER_LISTING);
    let old = std::fs::read_to_string(servers_path()).unwrap_or_default();
    let _ = std::fs::write(servers_path(), with_kept(&old, &target_key(target), &picks, crate::log::unix_now()));
}

/// The servers kept for this place, in the order to try them, each
/// with its age in seconds.
pub(crate) fn kept_servers(target: &Target) -> Vec<(Pick, i64)> {
    let now = crate::log::unix_now();
    let text = std::fs::read_to_string(servers_path()).unwrap_or_default();
    kept_in(&text, &target_key(target)).into_iter().map(|(pick, when)| (pick, (now - when).max(0))).collect()
}

/// Servers kept for "fastest" on other networks, each with its age in
/// seconds: for a network Nord has not been asked from and cannot be
/// asked from now. They work from anywhere, only not as fast.
pub(crate) fn kept_elsewhere() -> Vec<(Pick, i64)> {
    let now = crate::log::unix_now();
    let text = std::fs::read_to_string(servers_path()).unwrap_or_default();
    kept_elsewhere_in(&text, &target_key(&Target::Fastest)).into_iter().map(|(pick, when)| (pick, (now - when).max(0))).collect()
}

#[cfg(test)]
#[path = "net_tests.rs"]
mod tests;
