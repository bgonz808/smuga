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
//! cities that could still be sooner than the soonest, until none
//! could be. Which of those to time first is a guess, and a good guess
//! is what makes it quick: each is tried as "suppose we are there",
//! and the ones the delays so far fit best go first (`misfit`). A bad
//! guess costs a round; it cannot cost the answer. The answer is then not a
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
//! **One try says little** (owner: "don't just assume the first ping you
//! get characterizes it fully, it's path behavior variability").
//! Measured 2026-11-30, forty connections to one server in each of
//! twelve cities: the quickest of k tries one after another was above
//! the quickest of all forty by
//!
//!   k = 1: 3.4 ms in the middle, 53 ms one time in ten, 146 ms at worst
//!   k = 2: 2.0, 9.5, 106        k = 5: 1.1, 5.7, 101
//!   k = 8: 0.7, 2.3, 11         k = 12: 0.5, 1.8, 5.7
//!
//! Two far servers answered in one of two times a hundred ms apart,
//! try by try: two paths, and each new connection is put on one or the
//! other. So a city that could be the soonest is tried eight times,
//! over both its servers, and the quickest counts (the floor: nothing
//! can make a try quicker than the path allows, anything can make it
//! slower). A city whose first try is already far above the soonest so
//! far is not tried again: a delay that is too high only makes its
//! circle too wide, which rules out less and never wrongly. The middle
//! and the worst of the tries go to the log beside the floor.
//!
//! The tunnel is one flow and stays on whichever path it is given, so
//! the floor is the best it can get, not a promise. The tunnel's own
//! delay, measured once it is up (`worker.rs`), says what it got.
//!
//! **Variety** (owner: "maximize ... entropy in ping candidate
//! diversity"). The first round starts from a city picked by the
//! clock, so no two searches open alike; it also times the cities this
//! computer has been near before on any network, which is usually
//! where it still is, and the search is then shorter. A city's tries go
//! to two servers turn about: two machines, often two paths. After the
//! first round the cities timed are those the delays best fit, which
//! is where an answer rules out the most.

use std::net::{Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use crate::net::Pick;
use crate::proto::{Located, TimedCity};

/// There and back, in glass, for each millisecond.
const KM_PER_MS: f64 = 100.0;
/// Cities timed in the first round, far from one another.
const FIRST: usize = 8;
/// Cities timed in each round after it.
const PER_ROUND: usize = 6;
/// Cities timed at most. Past this the soonest so far is taken, and
/// said not to be proven.
const MOST: usize = crate::proto::MOST_TIMED;
/// Tries a city must have had before its own answers, and not only its
/// distance, may count it out.
const ENOUGH: u32 = 4;
/// Connections opened to a city's servers, turn about, while it could
/// still be the soonest; the quickest counts.
const TRIES: u32 = 8;
/// A city is tried again only while its quickest is within twice the
/// soonest city's and this much more, in millionths of a second.
const NEAR_ENOUGH_US: u32 = 10_000;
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

/// How badly "we are at city `c`" fits the delays measured: if we were
/// there, each delay would be the distance from `c` to that city times
/// some one number (how roundabout paths are, which nobody knows
/// beforehand, so the number that fits best is taken, and never less
/// than light allows). What is left over, each delay counting alike
/// whether long or short. The cities that fit best are timed first:
/// this is what makes the search quick. It proves nothing, and is not
/// asked to: what ends the search is `least_ms`.
fn misfit(cities: &[City], timed: &[(usize, f64)], c: usize) -> f64 {
    // Delay over distance, for each city timed; and the one ratio
    // that leaves least over when every delay counts alike.
    let ratios: Vec<f64> = timed.iter().map(|(s, ms)| km(cities[*s].at, cities[c].at).max(OFF_KM) / ms.max(0.1)).collect();
    let (sum, squares) = ratios.iter().fold((0.0, 0.0), |(sum, squares), r| (sum + r, squares + r * r));
    let roundabout = (sum / squares).max(1.0 / KM_PER_MS);
    ratios.iter().map(|r| (1.0 - roundabout * r).powi(2)).sum()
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
    /// Every city that answered, in the order they did: which, what
    /// its tries came to, and the round it first answered in.
    pub(crate) seen: Vec<(usize, Timed, u8)>,
}

/// The search. `start` is the city the first round spreads out from,
/// and `before` are cities to time in that round too (where this
/// computer was before). `time` is given cities' indexes, and whether
/// each is to be tried `ENOUGH` times whatever its first answer; it
/// returns what each one's tries came to, or None for no answer. `say`
/// is told each round, for the log. None if no city answered at all, or
/// if the answers cannot be true.
pub(crate) fn search(cities: &[City], start: usize, before: &[usize], time: &mut dyn FnMut(&[usize], bool) -> Vec<Option<Timed>>, say: &mut dyn FnMut(String)) -> Option<Found> {
    if cities.is_empty() {
        return None;
    }
    let (mut asked, mut seen): (Vec<usize>, Vec<(usize, Timed, u8)>) = (Vec::new(), Vec::new());
    let mut looked_again: Vec<usize> = Vec::new();
    let mut round = spread(cities, start, FIRST);
    for city in before.iter().take(FROM_BEFORE) {
        if *city < cities.len() && !round.contains(city) {
            round.push(*city);
        }
    }
    let (mut proven, mut thorough) = (false, false);
    for number in 1..=200u8 {
        let answers = time(&round, thorough);
        let line: Vec<String> = round.iter().zip(&answers).map(|(c, t)| format!("{} {}", cities[*c].name, t.map_or("-".into(), |t| t.told()))).collect();
        for (c, answer) in round.iter().zip(answers) {
            if !asked.contains(c) {
                asked.push(*c);
            }
            let Some(answer) = answer else { continue };
            match seen.iter_mut().find(|(s, _, _)| s == c) {
                Some((_, so_far, _)) => *so_far = so_far.with(answer),
                None => seen.push((*c, answer, number)),
            }
        }
        let timed: Vec<(usize, f64)> = seen.iter().map(|(c, t, _)| (*c, t.floor)).collect();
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
        // Who could still be sooner; of those, the ones that best fit
        // being where we are come first.
        let mut open: Vec<(f64, usize)> = (0..cities.len()).filter(|c| !asked.contains(c) && least_ms(cities, &timed, *c) < best_ms).map(|c| (misfit(cities, &timed, c), c)).collect();
        open.sort_by(|a, b| a.0.total_cmp(&b.0));
        // A city that answered slowly on one try or two is not thereby
        // out: one try in ten is far above what the path allows (the
        // table at the top). Unless its distance rules it out, it is
        // tried again, properly, once.
        let again: Vec<usize> = seen.iter().filter(|(c, t, _)| *c != best && t.tries < ENOUGH && !looked_again.contains(c) && least_ms(cities, &timed, *c) < best_ms).map(|(c, _, _)| *c).collect();
        say(format!(
            "round {number}: {}; soonest {} at {} ms; {} untimed could be sooner{}",
            line.join(", "),
            cities[best].name,
            tenths(best_ms),
            open.len(),
            if again.is_empty() { String::new() } else { format!(", and {} tried too few times to rule out are tried again", again.len()) }
        ));
        if open.is_empty() && again.is_empty() {
            proven = true;
            break;
        }
        if !again.is_empty() {
            looked_again.extend(&again);
            (round, thorough) = (again, true);
            continue;
        }
        if asked.len() >= MOST {
            break;
        }
        (round, thorough) = (open.iter().take(PER_ROUND.min(MOST - asked.len())).map(|(_, c)| *c).collect(), false);
    }
    let (city, ms) = seen.iter().map(|(c, t, _)| (*c, t.floor)).min_by(|a, b| a.1.total_cmp(&b.1))?;
    Some(Found { city, ms, timed: asked.len(), proven, seen })
}

/// What a city's tries came to, in ms.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct Timed {
    /// The quickest: what the path allows, and what the search goes by.
    pub(crate) floor: f64,
    /// The middle one and the slowest: how the path behaves.
    pub(crate) middle: f64,
    pub(crate) worst: f64,
    pub(crate) tries: u32,
}

impl Timed {
    fn of(mut tries: Vec<f64>) -> Option<Self> {
        tries.sort_by(f64::total_cmp);
        Some(Self { floor: *tries.first()?, middle: tries[tries.len() / 2], worst: *tries.last()?, tries: tries.len() as u32 })
    }

    /// These tries and some more of the same city.
    fn with(self, more: Self) -> Self {
        let fuller = if more.tries > self.tries { more } else { self };
        Self { floor: self.floor.min(more.floor), middle: fuller.middle, worst: self.worst.max(more.worst), tries: self.tries.saturating_add(more.tries) }
    }

    /// For the log: "5.3 (8 tries, middle 7.0, worst 69.3)".
    fn told(&self) -> String {
        match self.tries {
            1 => format!("{} (1 try)", tenths(self.floor)),
            n => format!("{} ({n} tries, middle {}, worst {})", tenths(self.floor), tenths(self.middle), tenths(self.worst)),
        }
    }
}

/// Time one city: connections to its servers, turn about, for as long
/// as it could still be the soonest (`soonest_us` is the quickest any
/// city has answered, kept up to date by all of them), and `at_least`
/// so many times whatever it answers.
fn time_city(servers: &[Ipv4Addr], soonest_us: &std::sync::atomic::AtomicU32, at_least: u32) -> Option<Timed> {
    use std::sync::atomic::Ordering::Relaxed;
    let (mut tries, mut failed) = (Vec::new(), 0);
    for turn in 0..TRIES as usize {
        match connect_once(*servers.get(turn % servers.len().max(1))?) {
            Some(ms) => tries.push(ms),
            // Down, or shut out. One more may be the other server; after
            // that there is only waiting to be had.
            None => {
                failed += 1;
                if failed == 2 {
                    break;
                }
                continue;
            }
        }
        let floor_us = (tries.iter().copied().fold(f64::MAX, f64::min) * 1000.0) as u32;
        let soonest = soonest_us.fetch_min(floor_us, Relaxed).min(floor_us);
        if tries.len() as u32 >= at_least && floor_us > soonest.saturating_mul(2).saturating_add(NEAR_ENOUGH_US) {
            break;
        }
    }
    Timed::of(tries)
}

/// One TCP connection to the server's port 443, opened and dropped:
/// how long the opening took, in ms.
fn connect_once(address: Ipv4Addr) -> Option<f64> {
    let started = Instant::now();
    std::net::TcpStream::connect_timeout(&SocketAddr::new(address.into(), 443), WAIT).ok()?;
    Some(started.elapsed().as_secs_f64() * 1000.0)
}

/// Time these cities, all at once.
fn time(cities: &[City], which: &[usize], thorough: bool, soonest_us: &std::sync::atomic::AtomicU32) -> Vec<Option<Timed>> {
    let at_least = if thorough { ENOUGH } else { 1 };
    std::thread::scope(|scope| {
        let waiting: Vec<_> = which.iter().map(|c| scope.spawn(move || time_city(&cities[*c].servers, soonest_us, at_least))).collect();
        waiting.into_iter().map(|w| w.join().ok().flatten()).collect()
    })
}

/// What a search found.
pub(crate) struct Search {
    /// Nord's number for the city that answered soonest, and in how
    /// many ms.
    pub(crate) city: u64,
    pub(crate) ms: f64,
    /// The whole of it, for the map and `smuga locate`.
    pub(crate) record: Located,
}

/// The city that answers soonest from here, found from a list of Nord's
/// servers. `before`: Nord's numbers for cities this computer has been
/// near. None if the list has no city that can be timed, none
/// answered, or the answers cannot be true.
pub(crate) fn find(servers: &[Pick], before: &[u64], say: &mut dyn FnMut(String)) -> Option<Search> {
    let cities = cities(servers);
    let started = Instant::now();
    // Not a secret, only a different opening each time.
    let start = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.subsec_nanos() as usize / 1000);
    let before: Vec<usize> = before.iter().filter_map(|id| cities.iter().position(|c| c.id == *id)).collect();
    let soonest_us = std::sync::atomic::AtomicU32::new(u32::MAX);
    let found = search(&cities, start, &before, &mut |which, thorough| time(&cities, which, thorough, &soonest_us), say)?;
    say(format!(
        "{} at {} ms is the soonest of {} cities timed, out of {}, in {} ms{}",
        cities[found.city].name,
        tenths(found.ms),
        found.timed,
        cities.len(),
        started.elapsed().as_millis(),
        if found.proven { "; none of the rest could be sooner" } else { "; not all that could be sooner were timed" }
    ));
    Some(Search { city: cities[found.city].id, ms: found.ms, record: record(&cities, &found, crate::log::unix_now()) })
}

// ---- Does an earlier search still hold? ----
//
// A search that has grown old, or that something has cast doubt on, is
// not thrown away and made again: it is checked (owner, 2026-11-30:
// "once we kinda know where we are, can we use the old results to
// validate our current position for error?"). The city it found
// nearest and the few it found next nearest are timed again, properly.
// If the nearest still answers, about as soon as it did, and is still
// the soonest of them, the computer is where it was: the search stands,
// with today's date and today's delays for those cities. Four cities
// in place of a dozen or more, and a fifth of a second.
//
// If not, a search is made as if there had been none.

/// Cities of an earlier search timed again to check it: the nearest
/// and this many of the next nearest.
const CHECKED: usize = 4;

/// Whether delays just measured agree with an earlier search. `was`
/// and `now` are of the same cities, the search's nearest first, in
/// ms; None for one that did not answer now.
fn holds(was: &[f64], now: &[Option<f64>]) -> bool {
    let (Some(&nearest_was), Some(&Some(nearest_now))) = (was.first(), now.first()) else { return false };
    // Not far above what it was (the rule for "the computer has
    // moved", `position::far_above`), and no other of them sooner.
    nearest_now <= nearest_was * 2.0 + 40.0 && now[1..].iter().flatten().all(|other| *other >= nearest_now)
}

/// Check an earlier search (see above). The search as it now stands,
/// if it holds; None if it does not, or cannot be checked.
pub(crate) fn check(servers: &[Pick], old: &Located, say: &mut dyn FnMut(String)) -> Option<Search> {
    let cities = cities(servers);
    let nearest = old.timed.get(usize::from(old.soonest))?;
    // The nearest, then the next nearest, as far as they are still cities of Nord's.
    let mut again: Vec<&TimedCity> = old.timed.iter().filter(|t| t.city != nearest.city).collect();
    again.sort_by_key(|t| t.tenths);
    again.truncate(CHECKED - 1);
    again.insert(0, nearest);
    let which: Vec<(usize, &TimedCity)> = again.into_iter().filter_map(|t| Some((cities.iter().position(|c| c.id == t.city)?, t))).collect();
    if which.first().is_none_or(|(_, t)| t.city != nearest.city) {
        say(format!("the city the earlier search found (id {}) is not in Nord's list any more", nearest.city));
        return None;
    }
    let started = Instant::now();
    let soonest_us = std::sync::atomic::AtomicU32::new(u32::MAX);
    let now = time(&cities, &which.iter().map(|(c, _)| *c).collect::<Vec<_>>(), true, &soonest_us);
    let was: Vec<f64> = which.iter().map(|(_, t)| f64::from(t.tenths) / 10.0).collect();
    let floors: Vec<Option<f64>> = now.iter().map(|t| t.map(|t| t.floor)).collect();
    let told: Vec<String> = which.iter().zip(&now).zip(&was).map(|(((c, _), t), was)| format!("{} {} (was {})", cities[*c].name, t.map_or("-".into(), |t| t.told()), tenths(*was))).collect();
    let stands = holds(&was, &floors);
    say(format!("the search of {} checked in {} ms: {}; {}", crate::proto::ago(crate::log::unix_now() - old.when), started.elapsed().as_millis(), told.join(", "), if stands { "it still holds" } else { "it does not hold any more" }));
    if !stands {
        return None;
    }
    // As it was, with today's delays for the cities timed again.
    let mut record = old.clone();
    (record.when, record.stale) = (crate::log::unix_now(), false);
    for ((_, old), new) in which.iter().zip(&now) {
        if let (Some(entry), Some(new)) = (record.timed.iter_mut().find(|t| t.city == old.city), new) {
            (entry.tenths, entry.tries) = ((new.floor * 10.0).round() as u32, new.tries.min(255) as u8);
        }
    }
    Some(Search { city: nearest.city, ms: floors[0]?, record })
}

/// A search as it is kept and shown.
fn record(cities: &[City], found: &Found, when: i64) -> Located {
    let timed: Vec<TimedCity> = found
        .seen
        .iter()
        .map(|(c, t, round)| TimedCity {
            city: cities[*c].id,
            lat: (cities[*c].at.0 * 100.0).round() as i16,
            lon: (cities[*c].at.1 * 100.0).round() as i16,
            tenths: (t.floor * 10.0).round() as u32,
            tries: t.tries.min(255) as u8,
            round: *round,
        })
        .collect();
    let soonest = found.seen.iter().position(|(c, _, _)| *c == found.city).unwrap_or(0) as u16;
    Located { when, timed, soonest, proven: found.proven, of: cities.len().min(u16::MAX as usize) as u16, stale: false }
}

// ---- The last search on each network, kept ----
//
// `data\secret\located`, a line a network, the most lately searched
// first: the network's name (`position.rs`), a tab, the search as JSON.
// Kept so that the map can show where this computer is taken to be
// without timing anything again (owner, 2026-11-30: "we should persist
// the assumed fast region"). Where it is: with the keys, for SYSTEM
// alone. Delays to a dozen cities say where a computer is to within a
// city; the tray is told only on asking, over the pipe.

/// Networks whose last search is kept.
const NETWORKS: usize = 12;

fn kept_path() -> std::path::PathBuf {
    crate::data_dir().join("secret").join("located")
}

fn kept_in(text: &str, network: &str) -> Option<Located> {
    let json = text.lines().find_map(|line| line.split_once('\t').filter(|(name, _)| *name == network).map(|(_, json)| json))?;
    serde_json::from_str::<Located>(json).ok()?.checked()
}

fn with_kept(text: &str, network: &str, record: &Located) -> String {
    let mut lines = vec![format!("{network}\t{}", serde_json::to_string(record).unwrap_or_default())];
    lines.extend(text.lines().filter(|line| line.split_once('\t').is_some_and(|(name, _)| name != network)).take(NETWORKS - 1).map(str::to_owned));
    lines.join("\n") + "\n"
}

/// A search is good for this many days, unless `locate_days` in
/// `data\options` says otherwise (0: for ever). A computer that stays
/// on one network can still find itself nearer another city: Nord adds
/// cities, and the networks between change their paths.
const GOOD_FOR_DAYS: i64 = 30;

fn is_stale(when: i64, now: i64, days: i64) -> bool {
    days != 0 && now - when > days * 86_400
}

/// The last search made on this network, if one is kept; marked if it
/// has grown old.
pub(crate) fn kept(network: &str) -> Option<Located> {
    let mut record = kept_in(&std::fs::read_to_string(kept_path()).unwrap_or_default(), network)?;
    let days = crate::net::setting("locate_days").and_then(|d| d.parse::<i64>().ok()).unwrap_or(GOOD_FOR_DAYS).clamp(0, 3650);
    record.stale = is_stale(record.when, crate::log::unix_now(), days);
    Some(record)
}

/// The network's search is no longer true (the delay through the
/// tunnel has said the computer moved): do not go on showing it.
pub(crate) fn forget(network: &str) {
    let text = std::fs::read_to_string(kept_path()).unwrap_or_default();
    let rest: String = text.lines().filter(|line| line.split_once('\t').is_some_and(|(name, _)| name != network)).map(|line| format!("{line}\n")).collect();
    if rest != text {
        let _ = std::fs::write(kept_path(), rest);
    }
}

pub(crate) fn keep(network: &str, record: &Located) {
    let text = std::fs::read_to_string(kept_path()).unwrap_or_default();
    let _ = std::fs::write(kept_path(), with_kept(&text, network, record));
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
    fn delays<'a>(cities: &'a [City], here: (f64, f64), slow: f64, timed: &'a std::cell::Cell<usize>) -> impl FnMut(&[usize], bool) -> Vec<Option<Timed>> + 'a {
        move |which, _| {
            timed.set(timed.get() + which.len());
            which.iter().map(|c| well((km(here, cities[*c].at) / KM_PER_MS * 1.8 + 2.0) * if c % 7 == 3 { slow } else { 1.0 })).collect()
        }
    }

    /// A city that answered in so many ms, every one of eight tries.
    fn well(ms: f64) -> Option<Timed> {
        Timed::of(vec![ms; 8])
    }

    /// A city that answered once, in so many ms.
    fn once(ms: f64) -> Option<Timed> {
        Timed::of(vec![ms])
    }

    #[test]
    fn the_quickest_try_is_the_floor_and_the_rest_are_told() {
        let timed = Timed::of(vec![7.0, 69.3, 5.3, 9.0]).unwrap();
        assert_eq!(timed, Timed { floor: 5.3, middle: 9.0, worst: 69.3, tries: 4 });
        assert_eq!(timed.told(), "5.3 (4 tries, middle 9.0, worst 69.3)");
        assert_eq!(once(251.84).unwrap().told(), "251.8 (1 try)");
        assert!(Timed::of(Vec::new()).is_none());
        // No servers: nothing to time, and no waiting.
        assert!(time_city(&[], &std::sync::atomic::AtomicU32::new(u32::MAX), 1).is_none());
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
                let every = delays(&cities, here, slow, &std::cell::Cell::new(0))(&all, false);
                let soonest = (0..cities.len()).min_by(|a, b| every[*a].unwrap().floor.total_cmp(&every[*b].unwrap().floor)).unwrap();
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
        let found = search(&cities, 0, &[], &mut |which, _| which.iter().map(|c| well(900.0 - *c as f64)).collect(), &mut |_| {}).unwrap();
        assert!(!found.proven && found.timed == MOST);
        // Nothing answers; no cities.
        assert!(search(&cities, 0, &[], &mut |which, _| vec![None; which.len()], &mut |_| {}).is_none());
        assert!(search(&[], 0, &[], &mut |_, _| Vec::new(), &mut |_| {}).is_none());
        // One city, and it answers.
        let one = world(1);
        let found = search(&one, 5, &[9], &mut |_, _| vec![once(7.0)], &mut |_| {}).unwrap();
        assert!(found.proven && found.timed == 1 && found.city == 0);
    }

    #[test]
    fn one_slow_answer_does_not_count_the_nearest_city_out() {
        // The nearest city's first try is one of the bad ones: 60 ms
        // where the path allows 5. Tried once and left at that, it
        // would lose to its neighbour.
        let cities = world(96);
        let here = (51.5, -0.1);
        let all: Vec<usize> = (0..cities.len()).collect();
        let real: Vec<f64> = all.iter().map(|c| km(here, cities[*c].at) / KM_PER_MS * 1.8 + 2.0).collect();
        let nearest = (0..cities.len()).min_by(|a, b| real[*a].total_cmp(&real[*b])).unwrap();
        let mut said = Vec::new();
        let found = search(
            &cities,
            0,
            &[],
            &mut |which, thorough| which.iter().map(|c| if *c == nearest && !thorough { once(real[*c] + 55.0) } else { well(real[*c]) }).collect(),
            &mut |line| said.push(line),
        )
        .unwrap();
        assert_eq!(found.city, nearest, "{said:#?}");
        assert!(found.proven && said.iter().any(|line| line.contains("tried again")));
        // What is kept of it: its floor after both looks, and all its tries.
        let (_, timed, _) = found.seen.iter().find(|(c, _, _)| *c == nearest).unwrap();
        assert_eq!((timed.floor, timed.tries), (real[nearest], 9));
        // A city that never answers a second look is not asked for ever.
        let found = search(&cities, 0, &[], &mut |which, thorough| which.iter().map(|c| if thorough { None } else { once(real[*c]) }).collect(), &mut |_| {}).unwrap();
        assert_eq!(found.city, nearest);
    }

    #[test]
    fn an_earlier_search_holds_while_its_nearest_city_is_still_the_nearest() {
        // Nearest first: what it was, what it is now.
        let was = [3.5, 13.0, 17.3, 22.5];
        assert!(holds(&was, &[Some(3.8), Some(12.6), Some(18.0), Some(23.1)]));
        // A busy evening is not a move; nor is a neighbour that no longer answers.
        assert!(holds(&was, &[Some(9.0), Some(14.0), None, Some(40.0)]));
        assert!(holds(&was, &[Some(47.0), Some(60.0), Some(70.0), Some(80.0)]));
        // The nearest is silent; is far above what it was; or another is now sooner.
        assert!(!holds(&was, &[None, Some(12.6), Some(18.0), Some(23.1)]));
        assert!(!holds(&was, &[Some(47.1), Some(60.0), Some(70.0), Some(80.0)]));
        assert!(!holds(&was, &[Some(13.0), Some(3.6), Some(18.0), Some(23.1)]));
        // Nothing to check by.
        assert!(!holds(&[], &[]) && holds(&[3.5], &[Some(4.0)]));
    }

    #[test]
    fn a_search_whose_city_nord_no_longer_has_cannot_be_checked() {
        let servers = vec![pick(5, (10.0, 10.0), 1, 1), pick(6, (20.0, 20.0), 1, 1)];
        let timed = |city: u64, tenths: u32| TimedCity { city, lat: 0, lon: 0, tenths, tries: 8, round: 1 };
        let old = Located { when: 0, timed: vec![timed(6, 300), timed(99, 35), timed(5, 120)], soonest: 1, proven: true, of: 3, stale: true };
        let mut said = Vec::new();
        // City 99 was the nearest and is gone: nothing is timed, and it says why.
        assert!(check(&servers, &old, &mut |line| said.push(line)).is_none());
        assert!(said.len() == 1 && said[0].contains("not in Nord's list"), "{said:?}");
        assert!(check(&servers, &Located { soonest: 9, ..old }, &mut |_| {}).is_none());
    }

    #[test]
    fn a_search_is_kept_for_its_network_and_read_back_checked() {
        let cities = world(30);
        let found = search(&cities, 0, &[], &mut delays(&cities, (10.0, 20.0), 1.0, &std::cell::Cell::new(0)), &mut |_| {}).unwrap();
        let made = record(&cities, &found, 1_800_000_000);
        assert_eq!(made.timed.len(), found.seen.len());
        assert_eq!(made.timed[made.soonest as usize].city, cities[found.city].id);
        assert!(made.proven && made.of == 30 && made.timed.iter().all(|t| t.round >= 1 && t.tries == 8));
        let text = with_kept("", "aaaa", &made);
        assert_eq!(kept_in(&text, "aaaa"), Some(made.clone()));
        assert_eq!(kept_in(&text, "bbbb"), None);
        // Another network's goes first; the same network's takes its own place.
        let text = with_kept(&text, "", &made);
        let text = with_kept(&text, "aaaa", &made);
        assert_eq!(text.lines().count(), 2);
        assert!(text.starts_with("aaaa\t") && kept_in(&text, "").is_some());
        let mut text = text;
        for n in 0..20 {
            text = with_kept(&text, &format!("net{n}"), &made);
        }
        assert_eq!(text.lines().count(), NETWORKS);
        // Good for so many days, and for ever if the owner says 0.
        assert!(!is_stale(1000, 1000 + 30 * 86_400, 30) && is_stale(1000, 1001 + 30 * 86_400, 30));
        assert!(!is_stale(1000, i64::MAX / 2, 0) && is_stale(0, 86_401, 1));
        // Damaged on disk: nothing, or what can be shown safely.
        assert_eq!(kept_in("aaaa\tnot json\n", "aaaa"), None);
        assert_eq!(kept_in("aaaa\t{\"when\":1,\"timed\":[],\"soonest\":0,\"proven\":true,\"of\":3}\n", "aaaa"), None);
        let wild = "aaaa\t{\"when\":1,\"timed\":[{\"city\":5,\"lat\":32000,\"lon\":-32000,\"tenths\":4000000000,\"tries\":1,\"round\":1}],\"soonest\":0,\"proven\":false,\"of\":3}\n";
        let read = kept_in(wild, "aaaa").unwrap();
        assert_eq!((read.timed[0].lat, read.timed[0].lon, read.timed[0].tenths), (9000, -18000, 100_000));
        assert_eq!(kept_in(&wild.replace("\"soonest\":0", "\"soonest\":1"), "aaaa"), None);
    }

    #[test]
    fn answers_that_cannot_be_true_end_the_search() {
        // Something on the network answers for every server, at once.
        let cities = world(96);
        let mut said = Vec::new();
        assert!(search(&cities, 0, &[], &mut |which, _| vec![once(1.5); which.len()], &mut |line| said.push(line)).is_none());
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
        let every = delays(&cities, here, 1.0, &std::cell::Cell::new(0))(&all, false);
        let soonest = (0..cities.len()).min_by(|a, b| every[*a].unwrap().floor.total_cmp(&every[*b].unwrap().floor)).unwrap();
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

    fn nords_list() -> Vec<Pick> {
        let mut servers = Vec::new();
        for page in 0..30 {
            let (picks, listed) = crate::net::fetch_page(page * 700, 700).unwrap();
            servers.extend(picks);
            if listed < 700 {
                break;
            }
        }
        servers
    }

    /// The value a `part` of the way up a sorted list (0.5: the middle).
    fn at(sorted: &[f64], part: f64) -> f64 {
        sorted[((sorted.len() - 1) as f64 * part).round() as usize]
    }

    /// How many tries does it take to find a host's floor, and does the
    /// kind of packet matter? Forty connections to one server in each
    /// of twelve cities (the six nearest and six far apart), all
    /// cities at once as the search does it, and ten echoes to the
    /// same servers. The floor is the quickest of the forty.
    ///     scripts/build.sh test live_how_many_tries -- --ignored
    #[test]
    #[ignore]
    fn live_how_many_tries_find_the_floor() {
        let servers = nords_list();
        let cities = cities(&servers);
        let near = find(&servers, &[], &mut |_| {}).unwrap().city;
        let near = cities.iter().position(|c| c.id == near).unwrap();
        let mut chosen: Vec<usize> = (0..cities.len()).collect();
        chosen.sort_by(|a, b| km(cities[near].at, cities[*a].at).total_cmp(&km(cities[near].at, cities[*b].at)));
        chosen.truncate(6);
        for far in spread(&cities, near, 7).into_iter().skip(1) {
            chosen.push(far);
        }
        let measured: Vec<(usize, Vec<f64>, Option<u32>)> = std::thread::scope(|scope| {
            let waiting: Vec<_> = chosen
                .iter()
                .map(|c| {
                    let server = cities[*c].servers[0];
                    scope.spawn(move || {
                        let tcp: Vec<f64> = (0..40).filter_map(|_| connect_once(server)).collect();
                        let echo = (0..10).filter_map(|_| crate::helpers::ping(server, 1500)).min();
                        (*c, tcp, echo)
                    })
                })
                .collect();
            waiting.into_iter().filter_map(|w| w.join().ok()).collect()
        });
        println!("city: connections answered; floor, middle, nine in ten under, worst (ms); quickest echo (whole ms)");
        let tries = [1usize, 2, 3, 5, 8, 12];
        let mut over: Vec<Vec<f64>> = vec![Vec::new(); tries.len()];
        let mut over_part: Vec<Vec<f64>> = vec![Vec::new(); tries.len()];
        for (c, tcp, echo) in &measured {
            if tcp.len() < 12 {
                println!("  {}: only {} answered", cities[*c].name, tcp.len());
                continue;
            }
            let mut sorted = tcp.clone();
            sorted.sort_by(f64::total_cmp);
            let floor = sorted[0];
            println!("  {}: {}; {} {} {} {}; echo {}", cities[*c].name, tcp.len(), tenths(floor), tenths(at(&sorted, 0.5)), tenths(at(&sorted, 0.9)), tenths(sorted[sorted.len() - 1]), echo.map_or("-".into(), |e| e.to_string()));
            // Every run of k tries one after another, as a search would make them.
            for (i, k) in tries.iter().enumerate() {
                for run in tcp.windows(*k) {
                    let found = run.iter().copied().fold(f64::MAX, f64::min);
                    over[i].push(found - floor);
                    over_part[i].push((found - floor) / floor * 100.0);
                }
            }
        }
        println!("how far above the floor the quickest of k tries was: middle, nine in ten under, worst (ms; and as a part of the floor)");
        for (i, k) in tries.iter().enumerate() {
            over[i].sort_by(f64::total_cmp);
            over_part[i].sort_by(f64::total_cmp);
            println!("  {k:2} tries: {} {} {} ms; {}% {}% {}%", tenths(at(&over[i], 0.5)), tenths(at(&over[i], 0.9)), tenths(at(&over[i], 1.0)), tenths(at(&over_part[i], 0.5)), tenths(at(&over_part[i], 0.9)), tenths(at(&over_part[i], 1.0)));
        }
        assert!(!over[0].is_empty());
    }

    /// Against Nord's real servers, so not part of the ordinary run:
    ///     scripts/build.sh test live_the_near_city -- --ignored
    /// Fetches Nord's list as the service does, times its cities from
    /// here, and prints each round and what Nord itself recommends.
    #[test]
    #[ignore]
    fn live_the_near_city_is_found_by_timing() {
        let servers = nords_list();
        println!("{} servers, {} cities that can be timed", servers.len(), cities(&servers).len());
        let found = find(&servers, &[], &mut |line| println!("{line}")).unwrap().city;
        let nord = crate::net::fetch_server(&crate::net::Target::Fastest).unwrap();
        println!("Nord recommends {} (city {}); timing found city {found}: {}", nord.place, nord.city_id, if nord.city_id == found { "the same" } else { "another" });
    }
}
