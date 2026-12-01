//! Times counted into bins: how long a kind of thing takes, kept in a
//! fixed half kilobyte however many are counted, and added together
//! at will (owner, 2026-11-30: "per class histograms ... so histogram
//! math is possible", "a rolling set of hists and a session").
//!
//! **The bins.** Four to each doubling: 4, 5, 6, 7, then 8, 10, 12,
//! 14, then 16, 20, 24, 28 nanoseconds and so on, to about 69
//! seconds. So a bin is never wider than a quarter of the value it
//! starts at, and whatever is read back (the middle, nine in ten) is
//! within a quarter of the truth, at any size, without choosing the
//! sizes beforehand. Finding the bin is one count of leading zeros and
//! a shift: no table, no division, no search.
//!
//! **The arithmetic.** Two histograms with the same bins are added bin
//! by bin, and the sum is the histogram of both sets of times. That is
//! what makes the rest possible: one for each resolver and one for
//! all; one for each ten minutes, added for "the last hour"
//! (`Rolling`); the same from every thread. With the count and the sum
//! of the times kept beside the bins, the mean and the rate are exact,
//! and "how many took at most so long" (`at_most`) is what a
//! Prometheus histogram's `le` buckets hold.
//!
//! Nothing here knows about DNS. It is written to be lifted into the
//! product's shared files as it is.

use std::time::{Duration, Instant};

/// Bins: four below four nanoseconds, then four to a doubling up to
/// 2^36 ns. Anything longer is counted in the last.
pub(crate) const BINS: usize = 4 + 4 * 34;

#[derive(Clone)]
pub(crate) struct Hist {
    bins: [u32; BINS],
    pub(crate) count: u64,
    /// Of all the times, in nanoseconds: with `count`, the mean.
    pub(crate) sum: u64,
    pub(crate) least: u64,
    pub(crate) most: u64,
}

impl Default for Hist {
    fn default() -> Self {
        Self { bins: [0; BINS], count: 0, sum: 0, least: u64::MAX, most: 0 }
    }
}

fn bin_of(ns: u64) -> usize {
    if ns < 4 {
        return ns as usize;
    }
    // Which doubling, and which quarter of it: the two bits after the
    // leading one.
    let doubling = 63 - ns.leading_zeros() as usize;
    let quarter = ((ns >> (doubling - 2)) & 3) as usize;
    (4 + (doubling - 2) * 4 + quarter).min(BINS - 1)
}

/// The least time that falls in a bin.
fn floor_of(bin: usize) -> u64 {
    if bin < 4 {
        return bin as u64;
    }
    let (doubling, quarter) = ((bin - 4) / 4 + 2, ((bin - 4) % 4) as u64);
    (4 + quarter) << (doubling - 2)
}

impl Hist {
    pub(crate) fn note(&mut self, ns: u64) {
        let bin = &mut self.bins[bin_of(ns)];
        *bin = bin.saturating_add(1);
        self.count += 1;
        self.sum = self.sum.saturating_add(ns);
        self.least = self.least.min(ns);
        self.most = self.most.max(ns);
    }

    /// Add another's times to these.
    pub(crate) fn add(&mut self, other: &Hist) {
        for (mine, theirs) in self.bins.iter_mut().zip(&other.bins) {
            *mine = mine.saturating_add(*theirs);
        }
        self.count += other.count;
        self.sum = self.sum.saturating_add(other.sum);
        self.least = self.least.min(other.least);
        self.most = self.most.max(other.most);
    }

    /// The time that `per_thousand` of every thousand were no longer
    /// than (500: the middle; 900: nine in ten): the top of the bin it
    /// falls in, and never outside what was really seen. `None` with
    /// nothing counted.
    pub(crate) fn at(&self, per_thousand: u64) -> Option<u64> {
        if self.count == 0 {
            return None;
        }
        // The how-manyth, counting from one, rounded up.
        let wanted = (self.count * per_thousand).div_ceil(1000).max(1);
        let mut seen = 0u64;
        for (bin, &n) in self.bins.iter().enumerate() {
            seen += n as u64;
            if seen >= wanted {
                let top = if bin + 1 < BINS { floor_of(bin + 1) - 1 } else { self.most };
                return Some(top.clamp(self.least, self.most));
            }
        }
        Some(self.most)
    }

    /// How many took no longer than `ns`: exactly, where `ns` is the
    /// top of a bin, and otherwise those in the bins wholly below it
    /// (so never more than the truth). What an `le` bucket holds.
    #[allow(dead_code)]
    pub(crate) fn at_most(&self, ns: u64) -> u64 {
        self.bins.iter().enumerate().take_while(|(bin, _)| *bin + 1 < BINS && floor_of(bin + 1) - 1 <= ns).map(|(_, &n)| n as u64).sum()
    }

    pub(crate) fn mean(&self) -> Option<u64> {
        (self.count > 0).then(|| self.sum / self.count)
    }
}

/// The last so-many spans of time, each with a histogram of its own,
/// and one for everything since the start. A time is counted into the
/// span it happens in and into the whole; a span that has grown old is
/// emptied and used again. "The last hour" is then the spans added
/// together, which costs nothing while times are being counted.
#[allow(dead_code)]
pub(crate) struct Rolling<const SPANS: usize> {
    spans: [Hist; SPANS],
    /// The span being counted into, and when it began.
    now: usize,
    began: Instant,
    each: Duration,
    /// Everything since the start (a session, a connection).
    pub(crate) whole: Hist,
}

#[allow(dead_code)]
impl<const SPANS: usize> Rolling<SPANS> {
    pub(crate) fn new(each: Duration, at: Instant) -> Self {
        Self { spans: std::array::from_fn(|_| Hist::default()), now: 0, began: at, each, whole: Hist::default() }
    }

    /// Move on to the span `at` falls in, emptying those passed over.
    fn turn(&mut self, at: Instant) {
        let passed = (at.saturating_duration_since(self.began).as_nanos() / self.each.as_nanos().max(1)) as usize;
        for _ in 0..passed.min(SPANS) {
            self.now = (self.now + 1) % SPANS;
            self.spans[self.now] = Hist::default();
        }
        self.began += self.each * passed as u32;
    }

    pub(crate) fn note(&mut self, ns: u64, at: Instant) {
        self.turn(at);
        self.spans[self.now].note(ns);
        self.whole.note(ns);
    }

    /// The spans still held, added together: the last `SPANS` times
    /// `each`, or less if less has passed.
    pub(crate) fn lately(&mut self, at: Instant) -> Hist {
        self.turn(at);
        let mut all = Hist::default();
        for span in &self.spans {
            all.add(span);
        }
        all
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_time_has_a_bin_no_wider_than_a_quarter_of_it() {
        for ns in (0..5000u64).chain([10_381_000, 270_602_000, 1_772_159_000, (1 << 36) - 1, 1 << 36, u64::MAX]) {
            let bin = bin_of(ns);
            assert!(bin < BINS);
            if bin + 1 < BINS {
                let (floor, next) = (floor_of(bin), floor_of(bin + 1));
                assert!(floor <= ns && ns < next, "{ns} in {floor}..{next}");
                assert!(next - floor <= (floor / 4).max(1), "{floor}..{next}");
            }
        }
        // The floors go up without a gap.
        for bin in 1..BINS {
            assert!(floor_of(bin) > floor_of(bin - 1));
        }
    }

    #[test]
    fn what_is_read_back_is_within_a_quarter_of_the_truth() {
        // A thousand times from 1 to 100 ms, evenly.
        let mut h = Hist::default();
        let times: Vec<u64> = (1..=1000u64).map(|i| i * 100_000).collect();
        for &ns in &times {
            h.note(ns);
        }
        for per_thousand in [10, 250, 500, 900, 990, 1000] {
            let truth = times[(per_thousand as usize * times.len()).div_ceil(1000) - 1];
            let read = h.at(per_thousand).unwrap();
            assert!(read >= truth && read <= truth + truth / 4, "{per_thousand}: {read} for {truth}");
        }
        assert_eq!((h.count, h.least, h.most, h.mean()), (1000, 100_000, 100_000_000, Some(50_050_000)));
        assert_eq!(Hist::default().at(500), None);
        // One time alone is read back as itself.
        let mut one = Hist::default();
        one.note(12_345);
        assert_eq!((one.at(1), one.at(500), one.at(1000)), (Some(12_345), Some(12_345), Some(12_345)));
        // "No longer than": everything at or below a bin's top, never more.
        assert_eq!(h.at_most(0), 0);
        assert_eq!(h.at_most(u64::MAX), 1000);
        let below = h.at_most(10_000_000);
        assert!(below <= 100 && below >= 75, "{below}");
    }

    #[test]
    fn two_added_are_the_histogram_of_both() {
        let (mut a, mut b, mut both) = (Hist::default(), Hist::default(), Hist::default());
        for i in 0..500u64 {
            let (x, y) = (1000 + i * 37, 5_000_000 + i * 9001);
            a.note(x);
            b.note(y);
            both.note(x);
            both.note(y);
        }
        a.add(&b);
        assert_eq!((a.count, a.sum, a.least, a.most), (both.count, both.sum, both.least, both.most));
        for per_thousand in [1, 250, 500, 750, 999] {
            assert_eq!(a.at(per_thousand), both.at(per_thousand));
        }
    }

    #[test]
    fn the_last_spans_and_the_whole() {
        let start = Instant::now();
        let minute = Duration::from_secs(60);
        let mut r: Rolling<3> = Rolling::new(minute, start);
        r.note(1_000, start);
        r.note(2_000, start + minute);
        r.note(3_000, start + minute * 2);
        assert_eq!(r.lately(start + minute * 2).count, 3);
        // A fourth minute: the first is forgotten by "lately", not by the whole.
        r.note(4_000, start + minute * 3);
        let lately = r.lately(start + minute * 3);
        assert_eq!((lately.count, lately.least, lately.most), (3, 2_000, 4_000));
        assert_eq!((r.whole.count, r.whole.least), (4, 1_000));
        // Nothing for a long while: lately is empty, the whole is not.
        assert_eq!(r.lately(start + minute * 60).count, 0);
        assert_eq!(r.whole.count, 4);
        r.note(5_000, start + minute * 61);
        assert_eq!(r.lately(start + minute * 61).count, 1);
    }
}
