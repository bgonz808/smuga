//! What was answered lately, so as not to ask again.
//!
//! Small on purpose. Windows' DNS Client keeps answers too and is the
//! only one allowed to ask us, so most repeats never arrive. What does
//! arrive: a name whose time is up at Windows and not here (never, the
//! times being the same), a question of our own (a validator asks for
//! the same zone keys again and again), and whatever Windows forgets
//! early. So this is a few hundred entries in memory, nothing on disk,
//! emptied whenever the caller says the world changed (the tunnel went
//! up or down: an answer fetched through one exit is about that exit).
//!
//! Kept: an answer, for its least TTL but no longer than `LONGEST`.
//! "No such name" and "nothing of that kind", for what the zone's SOA
//! record allows (RFC 2308, "DNS NCACHE") but no longer than
//! `LONGEST_NO`. As that RFC has it (section 5): "nothing of that
//! kind" is kept for the name and the kind asked; "no such name" for
//! the name whatever is asked of it, since a name that is not there
//! has no records of any kind.
//!
//! "Could not say" is kept too, briefly (RFC 9520: a resolver "MUST
//! implement a cache for resolution failures", for at least a second
//! and at most five minutes, and should wait longer each time the same
//! thing fails again). Until 2026-12-01 it was not kept at all, and a
//! name that failed was asked for again at every question. Now: five
//! seconds after the first failure, doubling to five minutes, when a
//! resolver said it could not say; one second doubling to thirty when
//! nobody answered at all, which is more likely our own connection and
//! should mend as soon as that does. `forget_failures` is for the
//! caller that knows the connection has changed.
//!
//! A failure never takes the place of a good answer that is merely
//! past its time: that answer stays, to be given instead (RFC 8767),
//! and is marked not to be asked for again until the wait is over.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use crate::wire::Kind;

/// However long a record says: a name's owner can move it, and we
/// would rather ask a resolver hourly than serve yesterday's address.
pub(crate) const LONGEST: u32 = 3600;
/// A name that is not there may be there soon (a typo corrected, a new
/// site): five minutes, the least of the common resolvers' limits.
pub(crate) const LONGEST_NO: u32 = 300;
/// 4,096: an answer without its padding is 60 to 300 bytes, so this is
/// about a megabyte at the very most. A computer in use asks for a few
/// hundred different names in an hour and a validator for a few
/// hundred zone keys; `crowded_out` says if it is ever too few.
pub(crate) const MOST: usize = 4096;
/// How long past its time an answer may still be given when nobody
/// can be asked: a day (RFC 8767, 5: "one to three days").
pub(crate) const PAST_LONGEST: u64 = 86_400;

/// A question, as far as answers to it are the same: the name in lower
/// case, what was asked of it, and whether signatures were wanted (an
/// answer with them is not the answer without).
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub(crate) struct Key {
    pub(crate) name: String,
    pub(crate) kind: u16,
    pub(crate) class: u16,
    pub(crate) signatures: bool,
    /// Asked for unchecked: such an answer may be a forgery, and must
    /// never be served to one who asked for it checked.
    pub(crate) unchecked: bool,
}

struct Kept {
    reply: Vec<u8>,
    since: Instant,
    until: Instant,
    /// Somebody is already asking again for this one.
    asking: bool,
    /// How many times running asking for this has failed. On an entry
    /// that is itself a failure, `reply` is the failure to give.
    failures: u8,
    /// This entry is a failure, not an answer.
    is_failure: bool,
    /// Nobody is to be asked for this before then: a failure is being
    /// waited out.
    quiet_until: Option<Instant>,
}

/// The waits after a failure: the first, and the longest.
const AFTER_A_REFUSAL: (u64, u64) = (5, 300);
const AFTER_SILENCE: (u64, u64) = (1, 30);

fn wait_after(failures: u8, nobody: bool) -> Duration {
    let (first, longest) = if nobody { AFTER_SILENCE } else { AFTER_A_REFUSAL };
    Duration::from_secs((first << (failures.saturating_sub(1)).min(10)).min(longest))
}

/// What the memory has for a question.
pub(crate) enum Had {
    /// Within its time: the answer, and the seconds it has been kept.
    Fresh(Vec<u8>, u32),
    /// Past its time by so many seconds, and not yet by a day.
    /// `asking`: somebody was already asking again when this was looked
    /// up; if not, whoever gets this is the one to ask (`asked` when
    /// that is over). `quiet`: asking for it failed lately and is not
    /// to be tried again yet: this is the answer there is.
    Past { reply: Vec<u8>, by: u64, asking: bool, quiet: bool },
    /// Asking for this failed lately: the failure to give, without
    /// asking again.
    Failed(Vec<u8>),
}

#[derive(Default)]
pub(crate) struct Cache {
    kept: HashMap<Key, Kept>,
    pub(crate) served: u64,
    pub(crate) missed: u64,
    /// Put out to make room while still good: if this is not nothing,
    /// the memory is too small for what is asked.
    pub(crate) crowded_out: u64,
    /// Questions answered with a remembered failure, nobody asked.
    pub(crate) failures_served: u64,
}

/// The kind a "no such name" is kept under: no kind at all.
const ANY_KIND: u16 = 0;

impl Cache {
    /// The answer kept for this question, and for how many seconds it
    /// has been kept (to count its TTLs down by).
    #[cfg(test)]
    pub(crate) fn get(&mut self, key: &Key, now: Instant) -> Option<(Vec<u8>, u32)> {
        match self.look(key, now) {
            Some(Had::Fresh(reply, kept_for)) => Some((reply, kept_for)),
            _ => None,
        }
    }

    /// Whether this question would be answered now without asking
    /// anybody: an answer within its time is kept, or a failure that is
    /// still being waited out. Counts nothing and changes nothing: for
    /// deciding whether to ask ahead of need (validate.rs).
    #[cfg_attr(not(feature = "validate"), allow(dead_code))]
    pub(crate) fn settled(&self, key: &Key, now: Instant) -> bool {
        let whole_name = Key { kind: ANY_KIND, ..key.clone() };
        [key, &whole_name].into_iter().filter_map(|k| self.kept.get(k)).any(|kept| now < kept.until)
    }

    /// What is kept for this question: within its time, or past it.
    pub(crate) fn look(&mut self, key: &Key, now: Instant) -> Option<Had> {
        // Under the question itself, or under the name as one that is
        // not there.
        let whole_name = Key { kind: ANY_KIND, ..key.clone() };
        let key = if self.kept.contains_key(key) { key } else { &whole_name };
        match self.kept.get_mut(key) {
            Some(k) if k.is_failure && now < k.until => {
                self.failures_served += 1;
                Some(Had::Failed(k.reply.clone()))
            }
            // A failure whose wait is over: as if nothing were kept. It
            // stays, so that the next failure waits longer.
            Some(k) if k.is_failure && now < k.until + Duration::from_secs(2 * AFTER_A_REFUSAL.1) => {
                self.missed += 1;
                None
            }
            Some(k) if !k.is_failure && now < k.until => {
                self.served += 1;
                Some(Had::Fresh(k.reply.clone(), now.duration_since(k.since).as_secs() as u32))
            }
            Some(k) if !k.is_failure && now < k.until + Duration::from_secs(PAST_LONGEST) => {
                let quiet = k.quiet_until.is_some_and(|until| now < until);
                let asking = if quiet { true } else { std::mem::replace(&mut k.asking, true) };
                Some(Had::Past { reply: k.reply.clone(), by: now.duration_since(k.until).as_secs(), asking, quiet })
            }
            Some(_) => {
                self.kept.remove(key);
                self.missed += 1;
                None
            }
            None => {
                self.missed += 1;
                None
            }
        }
    }

    /// The asking again for this question is over, however it went.
    pub(crate) fn asked(&mut self, key: &Key) {
        let whole_name = Key { kind: ANY_KIND, ..key.clone() };
        for key in [key, &whole_name] {
            if let Some(k) = self.kept.get_mut(key) {
                k.asking = false;
            }
        }
    }

    /// Keep an answer that says it may be kept for `seconds`.
    #[cfg(test)]
    pub(crate) fn put(&mut self, key: Key, reply: &[u8], kind: Kind, seconds: Option<u32>, now: Instant) {
        self.put_as(key, reply, kind, seconds, now, false);
    }

    /// The same. `through_an_alias`: the answer is "no such name" with
    /// records in it: the name asked for is an alias, and it is what
    /// the alias points to that is not there (RFC 6604, 3). The name
    /// asked for does exist, so the answer is kept for the question
    /// that was asked and not for the name whatever is asked of it.
    pub(crate) fn put_as(&mut self, key: Key, reply: &[u8], kind: Kind, seconds: Option<u32>, now: Instant, through_an_alias: bool) {
        let most = match kind {
            Kind::Found => LONGEST,
            Kind::Nothing | Kind::NoName => LONGEST_NO,
            Kind::Failed => return,
        };
        let seconds = match seconds {
            Some(s) if s > 0 => s.min(most),
            _ => return,
        };
        let key = if kind == Kind::NoName && !through_an_alias { Key { kind: ANY_KIND, ..key } } else { key };
        if self.kept.len() >= MOST && !self.kept.contains_key(&key) {
            // Room: what is out of date goes; if nothing is, whatever
            // would have gone soonest.
            self.kept.retain(|_, k| now < k.until);
            if self.kept.len() >= MOST {
                if let Some(soonest) = self.kept.iter().min_by_key(|(_, k)| k.until).map(|(key, _)| key.clone()) {
                    self.kept.remove(&soonest);
                    self.crowded_out += 1;
                }
            }
        }
        self.kept.insert(key, Kept { reply: reply.to_vec(), since: now, until: now + Duration::from_secs(seconds as u64), asking: false, failures: 0, is_failure: false, quiet_until: None });
    }

    /// Asking for this failed: `reply` is what the asker was told.
    /// `nobody`: no resolver answered at all (as against one saying it
    /// could not say). Kept for a wait that doubles each time running,
    /// and never in place of an answer that could still be given.
    pub(crate) fn fail(&mut self, key: Key, reply: &[u8], nobody: bool, now: Instant) {
        let whole_name = Key { kind: ANY_KIND, ..key.clone() };
        for held in [&key, &whole_name] {
            if let Some(k) = self.kept.get_mut(held) {
                if !k.is_failure && now < k.until + Duration::from_secs(PAST_LONGEST) {
                    k.failures = k.failures.saturating_add(1);
                    k.quiet_until = Some(now + wait_after(k.failures, nobody));
                    return;
                }
            }
        }
        let failures = match self.kept.get(&key) {
            Some(k) if k.is_failure => k.failures.saturating_add(1),
            _ => 1,
        };
        if self.kept.len() >= MOST && !self.kept.contains_key(&key) {
            // No room is made for a failure by putting out an answer: a
            // flood of names that fail must not empty the memory.
            self.kept.retain(|_, k| now < k.until);
            if self.kept.len() >= MOST {
                return;
            }
        }
        self.kept.insert(key, Kept { reply: reply.to_vec(), since: now, until: now + wait_after(failures, nobody), asking: false, failures, is_failure: true, quiet_until: None });
    }

    /// Forget every failure, and every wait: the connection has changed,
    /// and what could not be reached a moment ago may be reachable now.
    #[allow(dead_code)]
    pub(crate) fn forget_failures(&mut self) {
        self.kept.retain(|_, k| !k.is_failure);
        for k in self.kept.values_mut() {
            k.quiet_until = None;
            k.failures = 0;
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.kept.len()
    }

    /// What is kept weighs: how many answers, the bytes of the answers
    /// themselves, the bytes of the names they are kept under, and the
    /// longest answer.
    pub(crate) fn weight(&self) -> (usize, usize, usize, usize) {
        let answers = self.kept.values().map(|k| k.reply.len());
        (self.kept.len(), answers.clone().sum(), self.kept.keys().map(|key| key.name.len()).sum(), answers.max().unwrap_or(0))
    }

    /// What each answer costs besides its own bytes and its name's:
    /// the two records it is kept as, laid out as the compiler lays
    /// them. (The table they are in adds its own share, a byte or so
    /// each, and room it has not filled yet.)
    pub(crate) fn fixed_cost() -> usize {
        std::mem::size_of::<Key>() + std::mem::size_of::<Kept>()
    }

    /// Forget everything: the answers were for a world that has changed.
    #[allow(dead_code)]
    pub(crate) fn empty(&mut self) {
        self.kept.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(name: &str) -> Key {
        Key { name: name.into(), kind: 1, class: 1, signatures: false, unchecked: false }
    }

    #[test]
    fn an_answer_is_kept_for_its_time_and_no_longer() {
        let (mut c, t) = (Cache::default(), Instant::now());
        c.put(key("a"), b"answer", Kind::Found, Some(60), t);
        assert_eq!(c.get(&key("a"), t + Duration::from_secs(59)), Some((b"answer".to_vec(), 59)));
        assert_eq!(c.get(&key("a"), t + Duration::from_secs(60)), None);
        c.asked(&key("a"));
        // Past its time it is still there, for a day, marked as such;
        // the first to look is told nobody is asking again yet, the
        // next that somebody is.
        for expected in [false, true] {
            match c.look(&key("a"), t + Duration::from_secs(70)) {
                Some(Had::Past { by: 10, asking, .. }) => assert_eq!(asking, expected),
                _ => panic!("not there past its time"),
            }
        }
        c.asked(&key("a"));
        assert!(matches!(c.look(&key("a"), t + Duration::from_secs(70)), Some(Had::Past { asking: false, .. })));
        assert!(c.look(&key("a"), t + Duration::from_secs(60 + PAST_LONGEST)).is_none());
        assert_eq!(c.len(), 0);
        // With signatures is another question.
        c.put(key("a"), b"answer", Kind::Found, Some(60), t);
        assert_eq!(c.get(&Key { signatures: true, ..key("a") }, t), None);
    }

    #[test]
    fn a_name_that_is_not_there_is_not_there_for_any_kind() {
        let (mut c, t) = (Cache::default(), Instant::now());
        c.put(key("gone"), b"no such name", Kind::NoName, Some(60), t);
        // Asked for its IPv6 address, its mail servers: the same answer.
        for kind in [1, 28, 15, 65] {
            assert_eq!(c.get(&Key { kind, ..key("gone") }, t), Some((b"no such name".to_vec(), 0)), "kind {kind}");
        }
        assert_eq!(c.len(), 1);
        // An alias to a name that is not there: "no such name", with
        // the alias in it. The name asked for is there; kept for the
        // kind asked, and another kind is asked for afresh.
        c.put_as(key("alias"), b"an alias, and no such name", Kind::NoName, Some(60), t, true);
        assert!(c.get(&key("alias"), t).is_some());
        assert!(c.get(&Key { kind: 5, ..key("alias") }, t).is_none());
        // "Nothing of that kind" is for that kind alone.
        c.put(key("there"), b"nothing", Kind::Nothing, Some(60), t);
        assert!(c.get(&key("there"), t).is_some());
        assert!(c.get(&Key { kind: 28, ..key("there") }, t).is_none());
        // And with signatures wanted it is another question still.
        assert!(c.get(&Key { signatures: true, ..key("gone") }, t).is_none());
    }

    #[test]
    fn the_limits_hold() {
        let (mut c, t) = (Cache::default(), Instant::now());
        // A day is cut to an hour; a missing name's hour to five minutes.
        c.put(key("long"), b"x", Kind::Found, Some(86_400), t);
        c.put(key("none"), b"x", Kind::NoName, Some(3600), t);
        assert!(c.get(&key("long"), t + Duration::from_secs(3599)).is_some());
        assert!(c.get(&key("long"), t + Duration::from_secs(3600)).is_none());
        assert!(c.get(&key("none"), t + Duration::from_secs(299)).is_some());
        assert!(c.get(&key("none"), t + Duration::from_secs(300)).is_none());
        // Not kept this way: a failure (which has `fail`), a TTL of
        // nothing, an answer that names no time.
        c.put(key("failed"), b"x", Kind::Failed, Some(60), t);
        c.put(key("zero"), b"x", Kind::Found, Some(0), t);
        c.put(key("unsaid"), b"x", Kind::NoName, None, t);
        // (The two above are still held, past their time.)
        assert_eq!(c.len(), 2);
        for name in ["failed", "zero", "unsaid"] {
            assert!(c.look(&key(name), t).is_none(), "{name}");
        }
    }

    #[test]
    fn it_never_grows_past_its_size() {
        let (mut c, t) = (Cache::default(), Instant::now());
        for i in 0..MOST {
            c.put(key(&format!("n{i}")), b"x", Kind::Found, Some(100 + i as u32), t);
        }
        // Full, nothing out of date: the soonest to go makes room.
        c.put(key("new"), b"x", Kind::Found, Some(1000), t);
        assert_eq!((c.len(), c.crowded_out), (MOST, 1));
        assert!(c.get(&key("n0"), t).is_none());
        assert!(c.get(&key("n1"), t).is_some());
        assert!(c.get(&key("new"), t).is_some());
    }

    #[test]
    fn a_failure_is_kept_briefly_and_longer_each_time() {
        let (mut c, t) = (Cache::default(), Instant::now());
        let after = |seconds: u64| t + Duration::from_secs(seconds);
        // A resolver said it could not say: five seconds without asking.
        c.fail(key("broken"), b"failed", false, t);
        assert!(matches!(c.look(&key("broken"), after(4)), Some(Had::Failed(reply)) if reply == b"failed"));
        assert!(c.look(&key("broken"), after(5)).is_none());
        // Again, and again: ten seconds, twenty, and never past five minutes.
        c.fail(key("broken"), b"failed", false, after(5));
        assert!(matches!(c.look(&key("broken"), after(14)), Some(Had::Failed(_))));
        assert!(c.look(&key("broken"), after(15)).is_none());
        let mut now = after(15);
        for _ in 0..12 {
            c.fail(key("broken"), b"failed", false, now);
            now += Duration::from_secs(300);
            assert!(c.look(&key("broken"), now).is_none(), "never kept longer than five minutes");
        }
        c.fail(key("broken"), b"failed", false, now);
        assert!(matches!(c.look(&key("broken"), now + Duration::from_secs(299)), Some(Had::Failed(_))));
        // Nobody answered at all: one second, then two, to thirty.
        c.fail(key("silent"), b"failed", true, t);
        assert!(matches!(c.look(&key("silent"), t), Some(Had::Failed(_))));
        assert!(c.look(&key("silent"), after(1)).is_none());
        // It is for the question that failed, not for its neighbours.
        assert!(c.look(&Key { kind: 28, ..key("silent") }, t).is_none());
        assert!(c.look(&key("other"), t).is_none());
        // An answer puts an end to it.
        c.put(key("broken"), b"answer", Kind::Found, Some(60), now);
        assert!(matches!(c.look(&key("broken"), now), Some(Had::Fresh(..))));
        assert_eq!(c.failures_served, 4);
    }

    #[test]
    fn a_failure_does_not_take_the_place_of_an_answer_past_its_time() {
        let (mut c, t) = (Cache::default(), Instant::now());
        let after = |seconds: u64| t + Duration::from_secs(seconds);
        c.put(key("a"), b"answer", Kind::Found, Some(60), t);
        c.fail(key("a"), b"failed", true, after(70));
        // Still the answer, and marked: not to be asked for yet.
        assert!(matches!(c.look(&key("a"), after(70)), Some(Had::Past { reply, quiet: true, asking: true, .. }) if reply == b"answer"));
        // When the wait is over, the first to look is the one to ask.
        assert!(matches!(c.look(&key("a"), after(71)), Some(Had::Past { quiet: false, asking: false, .. })));
        // The caller says the connection changed: every wait is over.
        c.fail(key("a"), b"failed", true, after(71));
        c.fail(key("b"), b"failed", false, after(71));
        c.forget_failures();
        c.asked(&key("a"));
        assert!(matches!(c.look(&key("a"), after(71)), Some(Had::Past { quiet: false, asking: false, .. })));
        assert!(c.look(&key("b"), after(71)).is_none());
    }

    #[test]
    fn failures_cannot_crowd_answers_out() {
        let (mut c, t) = (Cache::default(), Instant::now());
        for i in 0..MOST {
            c.put(key(&format!("n{i}")), b"x", Kind::Found, Some(1000), t);
        }
        for i in 0..1000 {
            c.fail(key(&format!("bad{i}")), b"failed", false, t);
        }
        assert_eq!((c.len(), c.crowded_out), (MOST, 0));
        assert!(c.get(&key("n0"), t).is_some());
    }
}
