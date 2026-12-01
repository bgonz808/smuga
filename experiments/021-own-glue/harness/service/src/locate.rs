//! Finding the city near this computer by timing, without asking Nord.
//!
//! Nord's "fastest" is, from what was measured (README, 2026-11-30),
//! the nearest city and then the load of its servers. The first half
//! can be had without telling anyone a name: every server of Nord's
//! answers a TCP connection to port 443, and how long that takes to
//! open is one trip there and back. The copy of Nord's list we keep
//! (`store.rs`) says where each server is. So: time a few, and the
//! soonest is near.
//!
//! Off unless `find_city=timing` is in `data\options` (owner,
//! 2026-11-30: "strict", for a network that should not see Nord's API
//! asked). What the network then sees is a connection opened and closed
//! to port 443 of a few dozen of Nord's addresses, and no name. The
//! second half, which server in that city, comes from the kept list or
//! the copy of Nord's list, and is put right through the tunnel once it
//! is up, as always.
//!
//! **What a delay says about distance** (owner, 2026-11-30: "pings are
//! a floor for helping us determine distance"). Distance puts a floor
//! under a delay: a packet cannot outrun light in glass, about 100 km
//! for each millisecond there and back. So the quickest answer from a
//! server is the one that counts, and a server that answers in 12 ms
//! is within 1200 km. It may be much nearer, on a slow path; it cannot
//! be farther. The search uses only that:
//!
//!   - if city S answered in `s` ms, we are within `100 * s` km of S;
//!   - so city C, `d` km from S, is at least `d - 100 * s` km from us,
//!     and cannot answer in less than `d / 100 - s` ms;
//!   - once some city has answered in `b` ms, any city whose least
//!     possible delay is `b` or more is out, untimed.
//!
//! It times a few cities far from one another, then, round by round,
//! the cities that could still be sooner than the soonest, least
//! possible delay first, until none could be. The answer is then not a
//! guess: no city left untimed could have answered sooner, slow paths
//! or not. (A slow path makes the search longer, not wrong.)
//!
//! Only servers that are where the list says: a "virtual location" is
//! registered in one country and runs in another, and its place on the
//! map is the advertised one (five of them answered sooner than light
//! allows, 2026-11-30).
//!
//! **How exact the map has to be** (owner: "do we care about geodetic
//! coords?"). Not very, as long as every error is towards "nearer":
//! a city wrongly thought nearer is timed for nothing, one wrongly
//! thought farther could be ruled out wrongly. Three things are
//! therefore short on purpose. The distance is the straight line
//! through the earth, not the way round. The earth's radius is the
//! least it has anywhere (it is not a ball: 6335 km of curvature
//! along a meridian at the equator, 6400 at the poles). And 50 km is
//! taken off at each end, because the list gives a city's centre to a
//! hundredth of a degree and the machines are in a hall somewhere
//! around it. That last is far more than the earth's shape ever
//! amounts to between cities near enough to matter.
//!
//! **What tells a lie from an answer** (owner: "should each round of
//! probes have negative testing too?"). Something between us and Nord
//! that answers port 443 itself (a sign-in page on a hotel's network, a
//! proxy, a security product) makes every server look next door. No
//! extra probe is needed to catch it: we are within reach of every
//! city timed, so any two of their circles must meet, and two cities
//! 9000 km apart that both answer in 2 ms cannot be. The first round is
//! cities far from one another, so it is the test. Timing is then
//! given up, and Nord is asked as ever. What it cannot catch is a
//! server that is merely slow to reach: that looks like a long way
//! round, and costs time, never the right answer. And whoever answers
//! the timing, the tunnel comes up only with the holder of the
//! server's own key; a lie here can cost speed, not safety.
//!
//! **Variety** (owner: "maximize ... entropy in ping candidate
//! diversity"). The first round starts from a city picked by the
//! clock, so no two searches open alike; it also times the cities this
//! computer has been near before on any network, which is usually
//! where it still is, and the search is then shorter. Each city is timed
//! by two servers, and the quicker counts: two machines, often two
//! paths. After the first round the cities timed are those with the
//! least possible delay, which are the ones whose answer rules out
//! the most.

use std::net::{Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use crate::net::Pick;

/// There and back, in glass, for each millisecond.
const KM_PER_MS: f64 = 100.0;
/// Cities timed in the first round, far from one another.
const FIRST: usize = 8;
/// Cities timed in each round after it.
const PER_ROUND: usize = 6;
/// Cities timed at most. Past this the soonest so far is taken, and
/// said not to be proven.
const MOST: usize = 40;
/// Connections opened to each of a city's servers; the quickest of all
/// counts. The others were held up somewhere, which says nothing about
/// distance.
const TRIES: u32 = 2;
/// How far a server may be from where the list puts its city.
const OFF_KM: f64 = 50.0;
/// Cities from before that are timed in the first round.
const FROM_BEFORE: usize = 4;
const WAIT: Duration = Duration::from_millis(1500);

pub(crate) struct City {
    pub(crate) id: u64,
    pub(crate) name: String,
    /// Latitude and longitude.
    pub(crate) at: (f64, f64),
    /// A server there to time, and a second in case the first is down.
    pub(crate) servers: Vec<Ipv4Addr>,
}

/// The cities of a list that can be timed: where Nord has ordinary
/// servers that really are there, with a place on the map. By Nord's
/// number, so that the same list gives the same search.
pub(crate) fn cities(servers: &[Pick]) -> Vec<City> {
    let mut by_city: std::collections::BTreeMap<u64, City> = std::collections::BTreeMap::new();
    let mut usable: Vec<&Pick> = servers.iter().filter(|p| !p.virtual_location && p.kinds == 0 && p.city_id != 0).collect();
    usable.sort_by_key(|p| p.load);
    for p in usable {
        let Some(at) = p.at else { continue };
        let city = by_city.entry(p.city_id).or_insert_with(|| City { id: p.city_id, name: p.place.clone(), at, servers: Vec::new() });
        if city.servers.len() < 2 {
            city.servers.push(p.station);
        }
    }
    by_city.into_values().collect()
}

/// Sine and cosine of an angle between a quarter turn back and a
/// quarter turn on, in radians, right to seven places: the first terms
/// of their series. Written out because the C library's versions (and
/// its arcsine) cost the service 9 KB, for the one use below.
fn sin_cos(x: f64) -> (f64, f64) {
    let x2 = x * x;
    let sin = x * (1.0 - x2 / 6.0 * (1.0 - x2 / 20.0 * (1.0 - x2 / 42.0 * (1.0 - x2 / 72.0 * (1.0 - x2 / 110.0)))));
    let cos = 1.0 - x2 / 2.0 * (1.0 - x2 / 12.0 * (1.0 - x2 / 30.0 * (1.0 - x2 / 56.0 * (1.0 - x2 / 90.0 * (1.0 - x2 / 132.0)))));
    (sin, cos)
}

/// Distance between two places (latitude, longitude), in km: straight
/// through the earth, not over it, and with the least radius the earth
/// has anywhere. Both err the same way, towards too short, which is the
/// way that keeps the search honest: a city is never ruled out for
/// being farther than it is. Up to 2000 km it is short by less than one
/// percent, and it is the near cities that decide.
pub(crate) fn km(a: (f64, f64), b: (f64, f64)) -> f64 {
    let half = |degrees: f64| (degrees / 2.0).to_radians();
    // The shorter way round, so that half of it is within a quarter turn.
    let around = (b.1 - a.1 + 540.0).rem_euclid(360.0) - 180.0;
    let ((up, _), (across, _)) = (sin_cos(half(b.0 - a.0)), sin_cos(half(around)));
    let (level_a, level_b) = (sin_cos(a.0.to_radians()).1, sin_cos(b.0.to_radians()).1);
    let h = up * up + level_a * level_b * across * across;
    2.0 * 6335.0 * h.clamp(0.0, 1.0).sqrt()
}

/// A delay to a tenth of a millisecond, as text. Written with whole
/// numbers: the compiler's own printing of fractions is 20 KB that
/// nothing else in the service uses.
fn tenths(ms: f64) -> String {
    let t = (ms * 10.0).round().clamp(0.0, 9_999_999.0) as u32;
    format!("{}.{}", t / 10, t % 10)
}

/// The least delay city `c` could have, given the delays measured to
/// others: see the top of the file.
fn least_ms(cities: &[City], timed: &[(usize, f64)], c: usize) -> f64 {
    timed.iter().map(|(s, ms)| apart_ms(cities, *s, c) - ms).fold(0.0, f64::max)
}

/// The least a packet needs from one city's servers to another's and
/// back, allowing for each being some way from its city's centre.
fn apart_ms(cities: &[City], a: usize, b: usize) -> f64 {
    (km(cities[a].at, cities[b].at) - 2.0 * OFF_KM).max(0.0) / KM_PER_MS
}

/// Two delays that cannot both be true: cities so far apart that
/// nothing could be within the measured reach of both.
fn impossible(cities: &[City], timed: &[(usize, f64)]) -> Option<((usize, f64), (usize, f64))> {
    timed.iter().enumerate().find_map(|(i, a)| timed[i + 1..].iter().find(|b| a.1 + b.1 < apart_ms(cities, a.0, b.0)).map(|b| (*a, *b)))
}

/// `count` cities far from one another: the one to start from, then
/// each time the one farthest from all chosen so far.
fn spread(cities: &[City], start: usize, count: usize) -> Vec<usize> {
    let mut chosen = vec![start % cities.len()];
    while chosen.len() < count.min(cities.len()) {
        let far = |c: &usize| chosen.iter().map(|o| km(cities[*c].at, cities[*o].at)).fold(f64::MAX, f64::min);
        let Some(next) = (0..cities.len()).filter(|c| !chosen.contains(c)).max_by(|a, b| far(a).total_cmp(&far(b))) else { break };
        chosen.push(next);
    }
    chosen
}

pub(crate) struct Found {
    /// Index of the soonest city.
    pub(crate) city: usize,
    pub(crate) ms: f64,
    /// How many cities were timed to find it.
    pub(crate) timed: usize,
    /// No city left untimed could have answered sooner.
    pub(crate) proven: bool,
}

/// The search. `start` is the city the first round spreads out from,
/// and `before` are cities to time in that round too (where this
/// computer was before). `time` is given cities' indexes and returns
/// each one's delay in ms, or None for no answer; `say` is told each
/// round, for the log. None if no city answered at all, or if the
/// answers cannot be true.
pub(crate) fn search(cities: &[City], start: usize, before: &[usize], time: &mut dyn FnMut(&[usize]) -> Vec<Option<f64>>, say: &mut dyn FnMut(String)) -> Option<Found> {
    if cities.is_empty() {
        return None;
    }
    let (mut asked, mut timed): (Vec<usize>, Vec<(usize, f64)>) = (Vec::new(), Vec::new());
    let mut round = spread(cities, start, FIRST);
    for city in before.iter().take(FROM_BEFORE) {
        if *city < cities.len() && !round.contains(city) {
            round.push(*city);
        }
    }
    let mut proven = false;
    for number in 1.. {
        let delays = time(&round);
        let line: Vec<String> = round.iter().zip(&delays).map(|(c, ms)| format!("{} {}", cities[*c].name, ms.map_or("-".into(), tenths))).collect();
        asked.extend(&round);
        timed.extend(round.iter().zip(delays).filter_map(|(c, ms)| Some((*c, ms?))));
        let Some(&(best, best_ms)) = timed.iter().min_by(|a, b| a.1.total_cmp(&b.1)) else {
            say(format!("round {number}: {}; nothing answered", line.join(", ")));
            return None;
        };
        if let Some(((a, a_ms), (b, b_ms))) = impossible(cities, &timed) {
            say(format!(
                "round {number}: {}; {} at {} ms and {} at {} ms cannot both be true, {} km apart: something nearer than Nord's servers is answering for them, and timing says nothing on this network",
                line.join(", "),
                cities[a].name,
                tenths(a_ms),
                cities[b].name,
                tenths(b_ms),
                km(cities[a].at, cities[b].at) as u32
            ));
            return None;
        }
        // Who could still be sooner, least possible delay first; among
        // equals (those the bounds say nothing about yet), nearest the
        // soonest so far.
        let mut open: Vec<(f64, f64, usize)> = (0..cities.len())
            .filter(|c| !asked.contains(c))
            .map(|c| (least_ms(cities, &timed, c), km(cities[best].at, cities[c].at), c))
            .filter(|(least, _, _)| *least < best_ms)
            .collect();
        open.sort_by(|a, b| a.0.total_cmp(&b.0).then(a.1.total_cmp(&b.1)));
        say(format!("round {number}: {}; soonest {} at {} ms; {} untimed could be sooner", line.join(", "), cities[best].name, tenths(best_ms), open.len()));
        if open.is_empty() {
            proven = true;
            break;
        }
        if asked.len() >= MOST {
            break;
        }
        round = open.iter().take(PER_ROUND.min(MOST - asked.len())).map(|(_, _, c)| *c).collect();
    }
    let (city, ms) = *timed.iter().min_by(|a, b| a.1.total_cmp(&b.1))?;
    Some(Found { city, ms, timed: asked.len(), proven })
}

/// How long a TCP connection to the server's port 443 takes to open:
/// the quickest of a few, in ms.
fn connect_ms(address: Ipv4Addr) -> Option<f64> {
    let mut best: Option<f64> = None;
    for _ in 0..TRIES {
        let started = Instant::now();
        if std::net::TcpStream::connect_timeout(&SocketAddr::new(address.into(), 443), WAIT).is_err() {
            // Down, or shut out: the other tries would only wait as long.
            break;
        }
        let ms = started.elapsed().as_secs_f64() * 1000.0;
        best = Some(best.map_or(ms, |b| b.min(ms)));
    }
    best
}

/// Time these cities, all at once: each by both its servers, the
/// quicker counting.
fn time(cities: &[City], which: &[usize]) -> Vec<Option<f64>> {
    std::thread::scope(|scope| {
        let waiting: Vec<_> = which.iter().map(|c| scope.spawn(|| cities[*c].servers.iter().filter_map(|s| connect_ms(*s)).reduce(f64::min))).collect();
        waiting.into_iter().map(|w| w.join().ok().flatten()).collect()
    })
}

/// Nord's number for the city that answers soonest from here, found
/// from a list of its servers. `before`: Nord's numbers for cities this
/// computer has been near. None if the list has no city that can be
/// timed, none answered, or the answers cannot be true.
pub(crate) fn find(servers: &[Pick], before: &[u64], say: &mut dyn FnMut(String)) -> Option<u64> {
    let cities = cities(servers);
    let started = Instant::now();
    // Not a secret, only a different opening each time.
    let start = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.subsec_nanos() as usize / 1000);
    let before: Vec<usize> = before.iter().filter_map(|id| cities.iter().position(|c| c.id == *id)).collect();
    let found = search(&cities, start, &before, &mut |which| time(&cities, which), say)?;
    say(format!(
        "{} at {} ms is the soonest of {} cities timed, out of {}, in {} ms{}",
        cities[found.city].name,
        tenths(found.ms),
        found.timed,
        cities.len(),
        started.elapsed().as_millis(),
        if found.proven { "; none of the rest could be sooner" } else { "; not all that could be sooner were timed" }
    ));
    Some(cities[found.city].id)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pick(city: u64, at: (f64, f64), last: u8, load: u32) -> Pick {
        Pick {
            hostname: format!("x{city}-{last}.nordvpn.com"),
            station: Ipv4Addr::new(198, 18, (city % 250) as u8, last),
            key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".parse().unwrap(),
            place: format!("City {city}"),
            country_id: 1,
            city_id: city,
            load,
            at: Some(at),
            clock_offset: None,
            id: city * 10 + last as u64,
            virtual_location: false,
            kinds: 0,
        }
    }

    /// A world of cities scattered over the globe, the same each time.
    fn world(count: u64) -> Vec<City> {
        let mut state = 0x5eed_10ca_7e00_u64;
        let mut next = move |below: f64| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state % 1_000_000) as f64 / 1_000_000.0 * below
        };
        let servers: Vec<Pick> = (1..=count).map(|city| pick(city, (next(140.0) - 70.0, next(360.0) - 180.0), 1, 10)).collect();
        cities(&servers)
    }

    /// Delays from `here` as a real network gives them: never less than
    /// light allows, usually nearly twice that and a little besides,
    /// and `slow` times worse to every seventh city.
    fn delays<'a>(cities: &'a [City], here: (f64, f64), slow: f64, timed: &'a std::cell::Cell<usize>) -> impl FnMut(&[usize]) -> Vec<Option<f64>> + 'a {
        move |which| {
            timed.set(timed.get() + which.len());
            which.iter().map(|c| Some((km(here, cities[*c].at) / KM_PER_MS * 1.8 + 2.0) * if c % 7 == 3 { slow } else { 1.0 })).collect()
        }
    }

    #[test]
    fn the_soonest_city_is_found_and_proven_without_timing_them_all() {
        let cities = world(96);
        let (mut most, mut total) = (0, 0);
        for (start, here) in [(37.8, -122.4), (51.5, -0.1), (-33.9, 151.2), (1.3, 103.8), (64.1, -21.9), (-54.8, -68.3), (0.0, -30.0)].into_iter().enumerate() {
            let start = start * 13;
            for slow in [1.0, 4.0] {
                let timed = std::cell::Cell::new(0);
                let found = search(&cities, start, &[], &mut delays(&cities, here, slow, &timed), &mut |_| {}).unwrap();
                // What timing every city would have found.
                let all: Vec<usize> = (0..cities.len()).collect();
                let every = delays(&cities, here, slow, &std::cell::Cell::new(0))(&all);
                let soonest = (0..cities.len()).min_by(|a, b| every[*a].unwrap().total_cmp(&every[*b].unwrap())).unwrap();
                assert_eq!(found.city, soonest, "from {here:?}, slow x{slow}");
                assert!(found.proven && found.timed == timed.get() && found.timed < cities.len(), "from {here:?}: {} timed", found.timed);
                most = most.max(found.timed);
                total += found.timed;
            }
        }
        println!("96 cities, 14 searches: {} timed on average, {most} at most", total / 14);
        assert!(most <= MOST);
    }

    #[test]
    fn the_least_possible_delay_is_never_more_than_the_real_one() {
        let cities = world(60);
        let all: Vec<usize> = (0..cities.len()).collect();
        for here in [(10.0, 10.0), (-40.0, 170.0), (70.0, -150.0), (0.0, 0.0)] {
            // Paths as good as light allows, and paths far worse.
            for stretch in [1.0, 1.8, 5.0] {
                let real: Vec<f64> = all.iter().map(|c| km(here, cities[*c].at) / KM_PER_MS * stretch).collect();
                let timed: Vec<(usize, f64)> = all.iter().step_by(5).map(|c| (*c, real[*c])).collect();
                for c in &all {
                    assert!(least_ms(&cities, &timed, *c) <= real[*c] + 1e-6, "city {c} from {here:?} x{stretch}");
                }
            }
        }
    }

    #[test]
    fn a_search_that_runs_out_says_it_is_not_proven() {
        // Every path so slow that the bounds rule nothing out.
        let cities = world(96);
        let found = search(&cities, 0, &[], &mut |which| which.iter().map(|c| Some(900.0 - *c as f64)).collect(), &mut |_| {}).unwrap();
        assert!(!found.proven && found.timed == MOST);
        // Nothing answers; no cities.
        assert!(search(&cities, 0, &[], &mut |which| vec![None; which.len()], &mut |_| {}).is_none());
        assert!(search(&[], 0, &[], &mut |_| Vec::new(), &mut |_| {}).is_none());
        // One city, and it answers.
        let one = world(1);
        let found = search(&one, 5, &[9], &mut |_| vec![Some(7.0)], &mut |_| {}).unwrap();
        assert!(found.proven && found.timed == 1 && found.city == 0);
    }

    #[test]
    fn answers_that_cannot_be_true_end_the_search() {
        // Something on the network answers for every server, at once.
        let cities = world(96);
        let mut said = Vec::new();
        assert!(search(&cities, 0, &[], &mut |which| vec![Some(1.5); which.len()], &mut |line| said.push(line)).is_none());
        assert!(said.len() == 1 && said[0].contains("cannot both be true"), "{said:?}");
        // The real thing, from anywhere, is never taken for that.
        for here in [(37.8, -122.4), (-54.8, -68.3), (0.0, -30.0), (89.0, 0.0)] {
            let all: Vec<usize> = (0..cities.len()).collect();
            let timed: Vec<(usize, f64)> = all.iter().map(|c| (*c, km(here, cities[*c].at) / KM_PER_MS)).collect();
            assert!(impossible(&cities, &timed).is_none(), "from {here:?}");
        }
    }

    #[test]
    fn where_it_was_before_is_timed_first_and_the_search_is_shorter() {
        let cities = world(96);
        let here = (51.5, -0.1);
        let all: Vec<usize> = (0..cities.len()).collect();
        let every = delays(&cities, here, 1.0, &std::cell::Cell::new(0))(&all);
        let soonest = (0..cities.len()).min_by(|a, b| every[*a].unwrap().total_cmp(&every[*b].unwrap())).unwrap();
        let (cold, warm) = (std::cell::Cell::new(0), std::cell::Cell::new(0));
        let without = search(&cities, 0, &[], &mut delays(&cities, here, 1.0, &cold), &mut |_| {}).unwrap();
        let with = search(&cities, 0, &[soonest], &mut delays(&cities, here, 1.0, &warm), &mut |_| {}).unwrap();
        assert_eq!((without.city, with.city), (soonest, soonest));
        assert!(with.proven && with.timed <= without.timed, "{} against {}", with.timed, without.timed);
        println!("with the city from before: {} timed; without: {}", with.timed, without.timed);
    }

    #[test]
    fn only_servers_that_are_where_they_say_are_timed() {
        let mut list = vec![pick(5, (10.0, 10.0), 1, 50), pick(5, (10.0, 10.0), 2, 20), pick(5, (10.0, 10.0), 3, 30), pick(6, (20.0, 20.0), 1, 1), pick(7, (30.0, 30.0), 1, 1), pick(8, (40.0, 40.0), 1, 1)];
        list[3].virtual_location = true;
        list[4].kinds = crate::store::DOUBLE;
        list[5].at = None;
        let cities = cities(&list);
        assert_eq!(cities.len(), 1);
        // The two least loaded, the less loaded first.
        assert_eq!((cities[0].id, &cities[0].servers[..]), (5, &[Ipv4Addr::new(198, 18, 5, 2), Ipv4Addr::new(198, 18, 5, 3)][..]));
    }

    #[test]
    fn a_delay_is_written_to_a_tenth() {
        assert_eq!((tenths(5.64), tenths(5.66), tenths(0.0), tenths(119.96), tenths(-3.0)), ("5.6".into(), "5.7".into(), "0.0".into(), "120.0".into(), "0.0".into()));
    }

    /// Over the globe, by the library's own functions: what `km` must
    /// never exceed.
    fn over_the_globe(a: (f64, f64), b: (f64, f64)) -> f64 {
        let (lat1, lon1, lat2, lon2) = (a.0.to_radians(), a.1.to_radians(), b.0.to_radians(), b.1.to_radians());
        let h = ((lat2 - lat1) / 2.0).sin().powi(2) + lat1.cos() * lat2.cos() * ((lon2 - lon1) / 2.0).sin().powi(2);
        2.0 * 6371.0 * h.sqrt().min(1.0).asin()
    }

    #[test]
    fn distances_are_never_too_long_and_nearly_right_where_it_matters() {
        for step in 0..=1000 {
            let x = -std::f64::consts::FRAC_PI_2 + std::f64::consts::PI * step as f64 / 1000.0;
            let (sin, cos) = sin_cos(x);
            assert!((sin - x.sin()).abs() < 1e-7 && (cos - x.cos()).abs() < 1e-7, "{x}");
        }
        let cities = world(80);
        for a in &cities {
            for b in &cities {
                let (ours, real) = (km(a.at, b.at), over_the_globe(a.at, b.at));
                assert!(ours <= real + 1e-6, "{:?} to {:?}: {ours} against {real}", a.at, b.at);
                assert!(real > 2000.0 || ours >= real * 0.99 - 0.01, "{:?} to {:?}: {ours} against {real}", a.at, b.at);
            }
        }
        // London to New York is 5570 km over the globe; across the date line; no distance.
        assert!((5300.0..5570.0).contains(&km((51.5, -0.1), (40.7, -74.0))));
        assert!(km((0.0, 179.0), (0.0, -179.0)) < 230.0);
        assert_eq!(km((12.0, 34.0), (12.0, 34.0)), 0.0);
    }

    /// Against Nord's real servers, so not part of the ordinary run:
    ///     ./build.sh test live_the_near_city -- --ignored
    /// Fetches Nord's list as the service does, times its cities from
    /// here, and prints each round and what Nord itself recommends.
    #[test]
    #[ignore]
    fn live_the_near_city_is_found_by_timing() {
        let mut servers = Vec::new();
        for page in 0..30 {
            let (picks, listed) = crate::net::fetch_page(page * 700, 700).unwrap();
            servers.extend(picks);
            if listed < 700 {
                break;
            }
        }
        println!("{} servers, {} cities that can be timed", servers.len(), cities(&servers).len());
        let found = find(&servers, &[], &mut |line| println!("{line}")).unwrap();
        let nord = crate::net::fetch_server(&crate::net::Target::Fastest).unwrap();
        println!("Nord recommends {} (city {}); timing found city {found}: {}", nord.place, nord.city_id, if nord.city_id == found { "the same" } else { "another" });
    }
}
