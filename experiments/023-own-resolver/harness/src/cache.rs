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
//! has no records of any kind. "Could
//! not say" is not kept here at all: the caller keeps asking, which is
//! right for a failure that may pass, and the DNS Client spaces its
//! own retries.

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
}

/// What the memory has for a question.
pub(crate) enum Had {
    /// Within its time: the answer, and the seconds it has been kept.
    Fresh(Vec<u8>, u32),
    /// Past its time by so many seconds, and not yet by a day.
    /// `asking`: somebody was already asking again when this was looked
    /// up; if not, whoever gets this is the one to ask (`asked` when
    /// that is over).
    Past { reply: Vec<u8>, by: u64, asking: bool },
}

#[derive(Default)]
pub(crate) struct Cache {
    kept: HashMap<Key, Kept>,
    pub(crate) served: u64,
    pub(crate) missed: u64,
    /// Put out to make room while still good: if this is not nothing,
    /// the memory is too small for what is asked.
    pub(crate) crowded_out: u64,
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

    /// What is kept for this question: within its time, or past it.
    pub(crate) fn look(&mut self, key: &Key, now: Instant) -> Option<Had> {
        // Under the question itself, or under the name as one that is
        // not there.
        let whole_name = Key { kind: ANY_KIND, ..key.clone() };
        let key = if self.kept.contains_key(key) { key } else { &whole_name };
        match self.kept.get_mut(key) {
            Some(k) if now < k.until => {
                self.served += 1;
                Some(Had::Fresh(k.reply.clone(), now.duration_since(k.since).as_secs() as u32))
            }
            Some(k) if now < k.until + Duration::from_secs(PAST_LONGEST) => {
                let asking = std::mem::replace(&mut k.asking, true);
                Some(Had::Past { reply: k.reply.clone(), by: now.duration_since(k.until).as_secs(), asking })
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
    pub(crate) fn put(&mut self, key: Key, reply: &[u8], kind: Kind, seconds: Option<u32>, now: Instant) {
        let most = match kind {
            Kind::Found => LONGEST,
            Kind::Nothing | Kind::NoName => LONGEST_NO,
            Kind::Failed => return,
        };
        let seconds = match seconds {
            Some(s) if s > 0 => s.min(most),
            _ => return,
        };
        let key = if kind == Kind::NoName { Key { kind: ANY_KIND, ..key } } else { key };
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
        self.kept.insert(key, Kept { reply: reply.to_vec(), since: now, until: now + Duration::from_secs(seconds as u64), asking: false });
    }

    pub(crate) fn len(&self) -> usize {
        self.kept.len()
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
        // Not kept: a failure, a TTL of nothing, an answer that names no time.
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
}
