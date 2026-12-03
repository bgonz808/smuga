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

use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::BuildHasher;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::wire::{Age, Kind};

/// However long a record says: a name's owner can move it, and we
/// would rather ask a resolver hourly than serve yesterday's address.
pub(crate) const LONGEST: u32 = 3600;
/// A name that is not there may be there soon (a typo corrected, a new
/// site): five minutes, the least of the common resolvers' limits.
pub(crate) const LONGEST_NO: u32 = 300;
/// 3,584: a computer in use asks for a few hundred different names in
/// an hour and a validator for a few hundred zone keys; `crowded_out`
/// says if it is ever too few. 3,584 and not 4,096 (until 2026-12-02):
/// the table fills 7 slots in 8 and comes in powers of two (`slots_for`),
/// so 4,096 answers took 8,192 slots, half of them empty (1.25 MB at 152
/// bytes a slot), and 3,584 take 4,096 (0.62 MB).
pub(crate) const MOST: usize = 3584;

/// The longest answer that is kept like any other. Of 1,129 answers
/// measured on 2026-12-02 (README), 99.8 per cent were within this,
/// and the rest were the text records of a few large companies (the
/// longest 6,307 bytes; the protocol allows 65,535). A longer one is
/// kept too, but in a small room that all such answers share
/// (`LONG_BYTES`), so that one of them cannot put out a hundred
/// ordinary answers to make room for itself.
///
/// Why 4,096 and not 1,232, within which 99.4 per cent fell: what
/// lies between the two is not a scattering. It is the keys of
/// particular zones (europa.eu's are 1,972 bytes) and the parent's
/// word for them, wanted again for every name under those zones. And
/// since an answer takes the room of its own length and no more, a
/// lower limit would save nothing.
pub(crate) const LONGEST_KEPT: usize = 4096;

/// The room for answers longer than that, all of them together: two
/// of the longest there can be, or twenty of the longest seen. When it
/// is full, the one that would be out of date soonest goes for the
/// new one.
pub(crate) const LONG_BYTES: usize = 128 * 1024;

/// The most bytes this memory holds, everything counted (`held`): the
/// answers, the names they are kept under, the table's slots (at the
/// size it would grow to for one more), the counts of who holds each
/// answer, and the list of answers put out while still good. 3 MB.
/// Until 2026-12-02 the limit was 2 MB of answers alone, beside which
/// the table could take 1.25 MB more and the names theirs: the whole
/// was nowhere stated. With `MOST` and `LONGEST_KEPT`, what the memory
/// of answers can ever hold is now one number known beforehand.
pub(crate) const MOST_BYTES: usize = 3 * 1024 * 1024;
/// How long past its time an answer may still be given when nobody
/// can be asked: a day (RFC 8767, 5: "one to three days").
pub(crate) const PAST_LONGEST: u64 = 86_400;

/// How long an answer that is not known to be signed is kept as good,
/// whatever its TTL says: a quarter of an hour (the owner, 2026-12-02,
/// "yes 15 min"). One resolver that lies about a name no signature
/// covers is believed, at worst, for this long, and not for the hour.
/// An answer whose signatures were checked and hold is kept for its
/// TTL up to `LONGEST` (`vouch`). Not for zones' keys and their
/// parents' word for them, which are checked every time they are used.
pub(crate) const LONGEST_UNCHECKED: u32 = 900;

/// The longest a new answer is kept as good before anything is known of
/// its signatures, by the kind of record asked for (`kind`) and what the
/// answer says: and so the most an asker is told to keep one that has
/// just come (wire.rs, `Age`). One rule for both, here.
pub(crate) fn longest_unchecked(kind: u16, said: Kind) -> u32 {
    match said {
        Kind::Found if matches!(kind, 43 | 48) => LONGEST,
        Kind::Found => LONGEST_UNCHECKED,
        Kind::Nothing | Kind::NoName => LONGEST_NO,
        Kind::Failed => 0,
    }
}

/// How long this has been kept, and how much longer it is kept as good.
fn age_of(kept: &Kept, until: Instant, now: Instant) -> Age {
    Age { kept_for: now.duration_since(kept.since).as_secs() as u32, left: until.saturating_duration_since(now).as_secs() as u32 }
}

/// An answer as the memory keeps it: one copy, shared by whoever holds
/// it, never changed, and wiped (every byte set to nothing) by whoever
/// lets go of it last, so that an answer put out of memory does not
/// linger in memory that is free (the owner, 2026-12-02: wipe what is
/// let go, "now").
#[derive(Clone)]
pub(crate) struct Shared(Arc<[u8]>);

impl Shared {
    fn of(bytes: &[u8]) -> Self {
        Self(Arc::from(bytes))
    }

    /// Wipe the bytes if this is the last holder (nobody else can be
    /// reading them); otherwise leave them to whoever is last.
    fn wipe_if_last(&mut self) -> bool {
        match Arc::get_mut(&mut self.0) {
            Some(bytes) => {
                crate::wire::wipe(bytes);
                // Counted only if it is so: every byte nothing.
                #[cfg(test)]
                if bytes.iter().all(|&b| b == 0) {
                    tests::ANSWERS_WIPED.set(tests::ANSWERS_WIPED.get() + 1);
                }
                true
            }
            None => false,
        }
    }
}

impl Drop for Shared {
    fn drop(&mut self) {
        self.wipe_if_last();
    }
}

/// Two answers are the same if their bytes are.
impl PartialEq for Shared {
    fn eq(&self, other: &Self) -> bool {
        *self.0 == *other.0
    }
}

impl std::fmt::Debug for Shared {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} bytes", self.0.len())
    }
}

/// A name as the memory keeps it: wiped when let go, as the answers
/// are (`Shared`). The name is the most private part of what is kept,
/// and the key it is in is kept as long as its answer.
#[derive(Clone, PartialEq, Eq, Hash)]
pub(crate) struct Name(String);

impl Name {
    pub(crate) fn capacity(&self) -> usize {
        self.0.capacity()
    }
}

impl From<&str> for Name {
    fn from(name: &str) -> Self {
        Self(name.to_owned())
    }
}

impl std::ops::Deref for Name {
    type Target = str;
    fn deref(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for Name {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl Drop for Name {
    fn drop(&mut self) {
        // SAFETY: bytes of nothing are a valid string, and this one is
        // not read again.
        crate::wire::wipe(unsafe { self.0.as_bytes_mut() });
        // Counted only if it is so: every byte nothing.
        #[cfg(test)]
        if self.0.bytes().all(|b| b == 0) {
            tests::NAMES_WIPED.set(tests::NAMES_WIPED.get() + 1);
        }
    }
}

impl std::ops::Deref for Shared {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.0
    }
}

/// What the counters of the memory say, for deciding its size (README,
/// 2026-12-02: "Build the additional counters so you have actionable
/// feedback").
#[derive(Clone, Copy, Default, Debug)]
pub(crate) struct Sizing {
    /// Given from memory, and asked for and not there, for answers,
    /// for zones' keys and their parents' word, and for the tops of
    /// chains (`Key::class`).
    pub(crate) served_by: [u64; 3],
    pub(crate) missed_by: [u64; 3],
    /// Answers given past their time (serving stale).
    pub(crate) stale_given: u64,
    /// Asked for again after being put out to make room while still
    /// good: each would have been given from memory had there been
    /// more room. The measure of what more room would buy.
    pub(crate) ghost_hits: u64,
    /// Put out while still good, and how long they had left: in all,
    /// and the most.
    pub(crate) crowded_out: u64,
    pub(crate) life_left_seconds: u64,
    pub(crate) life_left_most: u64,
    /// The time spent making room, in all and at the most, in
    /// nanoseconds.
    pub(crate) making_room_ns: u64,
    pub(crate) making_room_most_ns: u64,
    /// The most answers held at once, and the most bytes of them.
    pub(crate) most_held: usize,
    pub(crate) most_bytes_held: usize,
    /// The most bytes held at once, everything counted (`held`).
    pub(crate) most_held_in_all: usize,
}

/// A question, as far as answers to it are the same: the name in lower
/// case, what was asked of it, and whether signatures were wanted (an
/// answer with them is not the answer without).
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub(crate) struct Key {
    pub(crate) name: Name,
    pub(crate) kind: u16,
    pub(crate) class: u16,
    pub(crate) signatures: bool,
    /// Asked for unchecked: such an answer may be a forgery, and must
    /// never be served to one who asked for it checked.
    pub(crate) unchecked: bool,
}

impl Key {
    /// The root's keys, a top zone's keys, and the root's word for a
    /// top zone's keys: what every chain of signatures under that zone
    /// ends in. Good for hours where the answers under it are good for
    /// minutes (README, "How long each kind is good for"), and wanted
    /// again by the next name that is new.
    fn top_of_a_chain(&self) -> bool {
        matches!(self.kind, 43 | 48) && !self.name.contains('.')
    }

    /// For the counters: 0 an answer, 1 a zone's keys or its parent's
    /// word for them, 2 the top of a chain.
    fn class(&self) -> usize {
        if self.top_of_a_chain() {
            2
        } else if matches!(self.kind, 43 | 48) {
            1
        } else {
            0
        }
    }
}

struct Kept {
    /// The answer, written once when it is put and never changed: each
    /// time it is looked up, the one copy is shared (a count goes up),
    /// not copied. (Until 2026-12-02 each look made a copy of it: an
    /// allocation and its bytes, for every answer given from memory.)
    /// Whoever gives it to an asker writes their own copy then, with
    /// the asker's number and the times counted down, which it must do
    /// whatever this holds.
    reply: Shared,
    since: Instant,
    until: Instant,
    /// How long it may be kept as good if its signatures are found to
    /// hold: its TTL, up to `LONGEST`. Until then `until` is no later
    /// than `LONGEST_UNCHECKED` from its putting.
    signed_until: Instant,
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
    /// Which putting this is: no two the same, so that what was made
    /// of one answer is never written against another that has since
    /// taken its place.
    mark: u64,
    /// What the checker made of these very bytes, and until when that
    /// stands: never past `until`, and never past the end of a
    /// signature it rests on (`vouch`).
    vouched: Option<(Vouched, Instant)>,
}

/// The waits after a failure: the first, and the longest.
const AFTER_A_REFUSAL: (u64, u64) = (5, 300);
const AFTER_SILENCE: (u64, u64) = (1, 30);

fn wait_after(failures: u8, nobody: bool) -> Duration {
    let (first, longest) = if nobody { AFTER_SILENCE } else { AFTER_A_REFUSAL };
    Duration::from_secs((first << (failures.saturating_sub(1)).min(10)).min(longest))
}

/// What a checker of signatures made of an answer that is kept: its
/// signatures hold all the way up, or it is proved to lie in a zone
/// that is not signed. (An answer that is wrongly signed, or that
/// could not be settled, is never written down as anything: it is
/// judged again each time.)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(not(feature = "validate"), allow(dead_code))]
pub(crate) enum Vouched {
    Signed,
    Unsigned,
}

/// Which putting-into-memory an answer is (each has a number of its
/// own), and what was made of it, if that was written down and still
/// stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Stamp {
    pub(crate) mark: u64,
    pub(crate) vouched: Option<Vouched>,
}

/// What the memory has for a question.
pub(crate) enum Had {
    /// Within its time: the answer, the seconds it has been kept, and
    /// its stamp.
    Fresh(Shared, Age, Stamp),
    /// Past its time by so many seconds, and not yet by a day.
    /// `asking`: somebody was already asking again when this was looked
    /// up; if not, whoever gets this is the one to ask (`asked` when
    /// that is over). `quiet`: asking for it failed lately and is not
    /// to be tried again yet: this is the answer there is.
    Past { reply: Shared, by: u64, asking: bool, quiet: bool },
    /// Asking for this failed lately: the failure to give, without
    /// asking again.
    Failed(Shared),
}

pub(crate) struct Cache {
    kept: HashMap<Key, Kept>,
    /// Room: answers, and bytes of everything held (`MOST`,
    /// `MOST_BYTES`, unless made otherwise: `with_room`).
    most: usize,
    most_bytes: usize,
    /// The counters for sizing (`Sizing`), and what the ghost hits are
    /// counted against: the keys (hashed, with a key of this memory's
    /// own) of answers put out while still good, the latest `most`.
    sizing: Sizing,
    ghosts: HashSet<u64>,
    ghost_order: VecDeque<u64>,
    hashing: std::collections::hash_map::RandomState,
    pub(crate) served: u64,
    pub(crate) missed: u64,
    /// Put out to make room while still good: if this is not nothing,
    /// the memory is too small for what is asked.
    pub(crate) crowded_out: u64,
    /// Questions answered with a remembered failure, nobody asked.
    pub(crate) failures_served: u64,
    /// How many answers were ever put: the next one's mark.
    puts: u64,
    /// Answers longer than `LONGEST_KEPT`: kept in the room set aside
    /// for them; put out of it for another; and not kept at all, being
    /// longer than the room itself.
    pub(crate) long_kept: u64,
    pub(crate) long_put_out: u64,
    pub(crate) too_long: u64,
}

/// The kind a "no such name" is kept under: no kind at all.
const ANY_KIND: u16 = 0;

/// How many slots a table that can hold `capacity` has. The standard
/// library's map is hashbrown's (0.17.1, its Cargo.lock), which fills a
/// table of more than 8 slots to 7 in 8 of them, and one of up to 8 to
/// all but one (`bucket_mask_to_capacity`, read 2026-12-02); slots come
/// in powers of two. So 4,096 answers take 8,192 slots, and 3,584 take
/// 4,096.
fn slots_for(capacity: usize) -> usize {
    match capacity {
        0 => 0,
        c if c < 8 => c + 1,
        c => c / 7 * 8,
    }
}

/// How many slots a table needs to hold `n` (hashbrown 0.17.1,
/// `capacity_to_buckets`: 4 below 4, 8 below 8, else the power of two
/// at or above eight sevenths of it).
fn slots_to_hold(n: usize) -> usize {
    match n {
        0 => 0,
        n if n < 4 => 4,
        n if n < 8 => 8,
        n => (n * 8 / 7).next_power_of_two(),
    }
}

impl Default for Cache {
    fn default() -> Self {
        Self::with_room(MOST, MOST_BYTES)
    }
}

impl Cache {
    /// A memory with room for so many answers and so many bytes of
    /// them.
    pub(crate) fn with_room(most: usize, most_bytes: usize) -> Self {
        Self {
            kept: HashMap::new(),
            most,
            most_bytes,
            sizing: Sizing::default(),
            ghosts: HashSet::new(),
            ghost_order: VecDeque::new(),
            hashing: Default::default(),
            served: 0,
            missed: 0,
            crowded_out: 0,
            failures_served: 0,
            puts: 0,
            long_kept: 0,
            long_put_out: 0,
            too_long: 0,
        }
    }

    /// What the counters say.
    pub(crate) fn sizing(&self) -> Sizing {
        Sizing { crowded_out: self.crowded_out, ..self.sizing }
    }

    /// Put out to make room while still good: remembered (as a hash)
    /// for counting ghost hits, and how much life it had left.
    fn crowded(&mut self, key: &Key, until: Instant, now: Instant) {
        self.crowded_out += 1;
        let left = until.saturating_duration_since(now).as_secs();
        self.sizing.life_left_seconds += left;
        self.sizing.life_left_most = self.sizing.life_left_most.max(left);
        let hash = self.hashing.hash_one(key);
        if self.ghosts.insert(hash) {
            self.ghost_order.push_back(hash);
        }
        while self.ghost_order.len() > self.most {
            if let Some(oldest) = self.ghost_order.pop_front() {
                self.ghosts.remove(&oldest);
            }
        }
    }

    /// Not there: was it put out to make room while still good?
    fn missed_for(&mut self, asked: &Key) {
        self.missed += 1;
        self.sizing.missed_by[asked.class()] += 1;
        let whole_name = Key { kind: ANY_KIND, ..asked.clone() };
        for key in [asked, &whole_name] {
            let hash = self.hashing.hash_one(key);
            if self.ghosts.remove(&hash) {
                self.sizing.ghost_hits += 1;
                break;
            }
        }
    }

    /// What keeping what is kept costs besides the answers themselves:
    /// the table's slots (with the room it has not filled yet), the
    /// names, and each answer's count of holders. Bytes asked of the
    /// allocator; its own headers and rounding are not in it.
    pub(crate) fn keeping(&self) -> usize {
        let table = slots_for(self.kept.capacity()) * (std::mem::size_of::<(Key, Kept)>() + 1) + 16;
        let names = self.kept.keys().map(|key| key.name.capacity()).sum::<usize>();
        let counts = self.kept.len() * 2 * std::mem::size_of::<usize>();
        let ghosts = slots_for(self.ghosts.capacity()) * 9 + self.ghost_order.capacity() * 8;
        table + names + counts + ghosts
    }

    /// Everything this memory holds, in bytes: its answers, and what
    /// keeping them costs (`keeping`). What `MOST_BYTES` limits.
    pub(crate) fn held(&self) -> usize {
        self.kept.values().map(|k| k.reply.len()).sum::<usize>() + self.keeping()
    }

    /// What it would hold with one more answer of `answer` bytes, kept
    /// under a name of `name` bytes, the table grown as it would grow
    /// to take it.
    fn held_with(&self, answer: usize, name: usize) -> usize {
        let slot = std::mem::size_of::<(Key, Kept)>() + 1;
        let now = slots_for(self.kept.capacity());
        let grown = slots_to_hold(self.kept.len() + 1).max(now);
        self.held() - now * slot + grown * slot + answer + name + 2 * std::mem::size_of::<usize>()
    }

    /// The slots of the table, laid out: how many there are, how many
    /// are filled, and the bytes of each.
    pub(crate) fn slots(&self) -> (usize, usize, usize) {
        (slots_for(self.kept.capacity()), self.kept.len(), std::mem::size_of::<(Key, Kept)>())
    }

    /// What the answers kept now would take in blocks of fixed sizes,
    /// by each way of choosing the sizes: the bytes of the blocks, and
    /// the bytes of the answers. (An answer longer than `LONGEST_KEPT`
    /// is in a room of its own, in a block of its own length.)
    pub(crate) fn in_blocks(&self) -> Vec<(&'static str, usize, usize)> {
        let lengths: Vec<usize> = self.kept.values().map(|k| k.reply.len()).collect();
        let ways: [(&'static str, fn(usize) -> usize); 6] = [
            ("one size, 4096", |n| if n <= LONGEST_KEPT { LONGEST_KEPT } else { n }),
            ("powers of two", |n| n.next_power_of_two()),
            ("four to each power of two", |n| {
                let step = (n.next_power_of_two() / 8).max(16);
                n.div_ceil(step) * step
            }),
            ("steps of 256", |n| n.div_ceil(256) * 256),
            ("steps of 64", |n| n.div_ceil(64) * 64),
            ("steps of 16", |n| n.div_ceil(16) * 16),
        ];
        let answers = lengths.iter().sum();
        ways.iter().map(|(said, block)| (*said, lengths.iter().map(|&n| block(n)).sum(), answers)).collect()
    }

    /// The answer kept for this question, and for how many seconds it
    /// has been kept (to count its TTLs down by).
    #[cfg(test)]
    pub(crate) fn get(&mut self, key: &Key, now: Instant) -> Option<(Shared, u32)> {
        match self.look(key, now) {
            Some(Had::Fresh(reply, age, _)) => Some((reply, age.kept_for)),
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
        let asked = key;
        // Under the question itself, or under the name as one that is
        // not there (a second key, made only when the first finds
        // nothing: it costs an allocation).
        let whole_name;
        let key = if self.kept.contains_key(key) {
            key
        } else {
            whole_name = Key { kind: ANY_KIND, ..key.clone() };
            &whole_name
        };
        match self.kept.get_mut(key) {
            Some(k) if k.is_failure && now < k.until => {
                self.failures_served += 1;
                Some(Had::Failed(k.reply.clone()))
            }
            // A failure whose wait is over: as if nothing were kept. It
            // stays, so that the next failure waits longer.
            Some(k) if k.is_failure && now < k.until + Duration::from_secs(2 * AFTER_A_REFUSAL.1) => {
                self.missed_for(asked);
                None
            }
            Some(k) if !k.is_failure && now < k.until => {
                self.served += 1;
                self.sizing.served_by[asked.class()] += 1;
                let vouched = k.vouched.filter(|(_, until)| now < *until).map(|(how, _)| how);
                Some(Had::Fresh(k.reply.clone(), age_of(k, k.until, now), Stamp { mark: k.mark, vouched }))
            }
            Some(k) if !k.is_failure && now < k.until + Duration::from_secs(PAST_LONGEST) => {
                let quiet = k.quiet_until.is_some_and(|until| now < until);
                let asking = if quiet { true } else { std::mem::replace(&mut k.asking, true) };
                self.sizing.stale_given += 1;
                Some(Had::Past { reply: k.reply.clone(), by: now.duration_since(k.until).as_secs(), asking, quiet })
            }
            Some(_) => {
                self.kept.remove(key);
                self.missed_for(asked);
                None
            }
            None => {
                self.missed_for(asked);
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

    /// The answer kept for this question, only if it is within its time
    /// and a verdict on it is written down and still stands: the bytes,
    /// the seconds they have been kept, the stamp. Anything else (no
    /// answer, a failure, one past its time, one nobody has judged or
    /// whose verdict has run out) is nothing, and nothing is changed
    /// by the looking: what to do then is for the one who judges.
    pub(crate) fn vouched_fresh(&mut self, key: &Key, now: Instant) -> Option<(Shared, Age, Stamp)> {
        let class = key.class();
        let whole_name;
        let key = if self.kept.contains_key(key) {
            key
        } else {
            whole_name = Key { kind: ANY_KIND, ..key.clone() };
            &whole_name
        };
        let kept = self.kept.get(key)?;
        let (how, stands_until) = kept.vouched?;
        if kept.is_failure || now >= kept.until || now >= stands_until {
            return None;
        }
        self.served += 1;
        self.sizing.served_by[class] += 1;
        // Given with its verdict: not to be kept by the asker past the
        // verdict either.
        Some((kept.reply.clone(), age_of(kept, kept.until.min(stands_until), now), Stamp { mark: kept.mark, vouched: Some(how) }))
    }

    /// Write down what the checker of signatures made of the answer
    /// kept for this question, to stand until `until`. Only if what is
    /// kept is still the putting that was judged (`mark`): an answer
    /// that has taken its place since was not judged, and gets nothing
    /// written against it. Never for longer than the answer itself is
    /// kept as good; never against a failure. Says whether it was
    /// written.
    pub(crate) fn vouch(&mut self, key: &Key, mark: u64, how: Vouched, until: Instant) -> bool {
        // Under the question itself, or under the name as one that is
        // not there (`look` finds it the same way).
        let whole_name = Key { kind: ANY_KIND, ..key.clone() };
        let key = if self.kept.contains_key(key) { key } else { &whole_name };
        match self.kept.get_mut(key) {
            Some(kept) if !kept.is_failure && kept.mark == mark => {
                // Its signatures hold: kept as good for its TTL (up to an
                // hour), not the quarter of an hour of an answer nobody
                // has checked, as long as the verdict stands.
                if how == Vouched::Signed {
                    kept.until = kept.until.max(until.min(kept.signed_until));
                }
                // (The lesser of the two is belt and braces: an answer
                // past its own time is not given with a stamp at all.)
                kept.vouched = Some((how, until.min(kept.until)));
                true
            }
            _ => false,
        }
    }

    /// The same. `through_an_alias`: the answer is "no such name" with
    /// records in it: the name asked for is an alias, and it is what
    /// the alias points to that is not there (RFC 6604, 3). The name
    /// asked for does exist, so the answer is kept for the question
    /// that was asked and not for the name whatever is asked of it.
    ///
    /// Gives back the mark of this putting, or nothing if the answer
    /// was not kept.
    pub(crate) fn put_as(&mut self, key: Key, reply: &[u8], kind: Kind, seconds: Option<u32>, now: Instant, through_an_alias: bool) -> Option<u64> {
        let most = match kind {
            Kind::Found => LONGEST,
            Kind::Nothing | Kind::NoName => LONGEST_NO,
            Kind::Failed => return None,
        };
        let signed_seconds = match seconds {
            Some(s) if s > 0 => s.min(most),
            _ => return None,
        };
        // Zones' keys and their parents' word are checked whenever they
        // are used; anything else is believed for a quarter of an hour
        // at most until its signatures are found to hold.
        let seconds = signed_seconds.min(longest_unchecked(key.kind, kind));
        let key = if kind == Kind::NoName && !through_an_alias { Key { kind: ANY_KIND, ..key } } else { key };
        if reply.len() > LONGEST_KEPT {
            // A long answer: into the room that long answers share,
            // the soonest out of date among them making way for it.
            // (One longer than the room is not kept, and puts nothing
            // out: the first writing of this emptied the room for it
            // before finding that it would not fit, which a test saw.)
            if reply.len() > LONG_BYTES {
                self.too_long += 1;
                return None;
            }
            let others = |c: &Self| c.kept.iter().filter(|(k, v)| v.reply.len() > LONGEST_KEPT && **k != key).map(|(k, v)| (k.clone(), v.reply.len(), v.until)).collect::<Vec<_>>();
            while others(self).iter().map(|(_, bytes, _)| bytes).sum::<usize>() + reply.len() > LONG_BYTES {
                let Some((soonest, _, _)) = others(self).into_iter().min_by_key(|(_, _, until)| *until) else { break };
                self.kept.remove(&soonest);
                self.long_put_out += 1;
            }
            self.long_kept += 1;
        }
        // Full by number, or by the bytes of everything held with this
        // one in it (counted afresh each time, which is a walk over all
        // of it: only when an answer is put, which follows a trip to a
        // resolver, and it cannot come to disagree with what is there as
        // a running total could).
        let name = key.name.capacity();
        let full = |c: &Self| c.kept.len() >= c.most || c.held_with(reply.len(), name) > c.most_bytes;
        let making_room = Instant::now();
        if !self.kept.contains_key(&key) && full(self) {
            // Room: what is out of date goes; if nothing is, whatever
            // would have gone soonest, one after another until there is.
            self.kept.retain(|_, k| now < k.until);
            while full(self) {
                // Not the top of a chain, while there is anything
                // else to put out. (Going by what is out of date
                // soonest keeps it in any case, as it is good for
                // the longest; said here so that it stays true under
                // whatever rule comes after this one.)
                let goes = |top: bool| self.kept.iter().filter(|(key, _)| key.top_of_a_chain() == top).min_by_key(|(_, k)| k.until).map(|(key, _)| key.clone());
                let Some(soonest) = goes(false).or_else(|| goes(true)) else { break };
                if let Some(gone) = self.kept.remove(&soonest) {
                    self.crowded(&soonest, gone.until, now);
                }
            }
            let took = making_room.elapsed().as_nanos() as u64;
            self.sizing.making_room_ns += took;
            self.sizing.making_room_most_ns = self.sizing.making_room_most_ns.max(took);
        }
        self.puts += 1;
        self.kept.insert(
            key,
            Kept {
                reply: Shared::of(reply),
                since: now,
                until: now + Duration::from_secs(seconds as u64),
                signed_until: now + Duration::from_secs(signed_seconds as u64),
                asking: false,
                failures: 0,
                is_failure: false,
                quiet_until: None,
                mark: self.puts,
                vouched: None,
            },
        );
        // The table grows when the room left in it is used up, and slots
        // emptied by putting out leave marks that use it up too: more than
        // half full, it then doubles rather than clearing them (hashbrown
        // 0.17.1, `reserve_rehash`), though it holds no more than before.
        // Found 2026-12-02 by the test of the whole limit: 219 answers in
        // 512 slots, where 256 do. Over the limit, it is made the size
        // what it holds needs, the marks gone: once, when it happens.
        let mut in_all = self.held();
        if in_all > self.most_bytes {
            self.kept.shrink_to(0);
            in_all = self.held();
        }
        self.sizing.most_held = self.sizing.most_held.max(self.kept.len());
        let bytes = self.kept.values().map(|k| k.reply.len()).sum::<usize>();
        self.sizing.most_bytes_held = self.sizing.most_bytes_held.max(bytes);
        self.sizing.most_held_in_all = self.sizing.most_held_in_all.max(in_all);
        Some(self.puts)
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
        if self.kept.len() >= self.most && !self.kept.contains_key(&key) {
            // No room is made for a failure by putting out an answer: a
            // flood of names that fail must not empty the memory.
            self.kept.retain(|_, k| now < k.until);
            if self.kept.len() >= self.most {
                return;
            }
        }
        self.puts += 1;
        let until = now + wait_after(failures, nobody);
        self.kept.insert(key, Kept { reply: Shared::of(reply), since: now, until, signed_until: until, asking: false, failures, is_failure: true, quiet_until: None, mark: self.puts, vouched: None });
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

    /// Forget everything: the answers were for a world that has
    /// changed, or the computer is about to sleep (and what is in memory
    /// may be written to its disk). Each answer is wiped as it goes
    /// (`Shared`); so are the ghosts' hashes.
    pub(crate) fn empty(&mut self) {
        self.kept.clear();
        self.ghosts.clear();
        self.ghost_order.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What a checker made of an answer is written against that
    /// putting of it and no other: not against the answer that has
    /// taken its place, not against a failure, not for longer than
    /// the answer is kept as good, and not at all once it is past its
    /// time.
    #[test]
    fn a_verdict_is_written_against_the_answer_that_was_judged_and_no_other() {
        let t = Instant::now();
        let later = |seconds: u64| t + Duration::from_secs(seconds);
        let vouched = |c: &mut Cache, now: Instant| match c.look(&key("a"), now) {
            Some(Had::Fresh(_, _, stamp)) => Some(stamp),
            _ => None,
        };
        let mut c = Cache::default();
        let first = c.put_as(key("a"), b"the first answer", Kind::Found, Some(60), t, false).expect("kept");
        assert_eq!(vouched(&mut c, t), Some(Stamp { mark: first, vouched: None }));

        // Another answer takes its place before the verdict on the
        // first comes back: the verdict is not written.
        let second = c.put_as(key("a"), b"another answer", Kind::Found, Some(60), t, false).expect("kept");
        assert_ne!(first, second);
        assert!(!c.vouch(&key("a"), first, Vouched::Signed, later(30)));
        assert_eq!(vouched(&mut c, t), Some(Stamp { mark: second, vouched: None }));

        // Against the one that was judged: written, and it stands
        // until the time given and not a second longer.
        assert!(c.vouch(&key("a"), second, Vouched::Signed, later(30)));
        assert_eq!(vouched(&mut c, later(29)), Some(Stamp { mark: second, vouched: Some(Vouched::Signed) }));
        assert_eq!(vouched(&mut c, later(30)), Some(Stamp { mark: second, vouched: None }));

        // Never for longer than the answer itself is kept as good.
        assert!(c.vouch(&key("a"), second, Vouched::Unsigned, later(3600)));
        assert_eq!(vouched(&mut c, later(59)), Some(Stamp { mark: second, vouched: Some(Vouched::Unsigned) }));
        assert_eq!(vouched(&mut c, later(60)), None, "past its time it is not given as fresh at all");

        // Nothing is kept under this name, or a failure is: nothing written.
        assert!(!c.vouch(&key("nobody"), 1, Vouched::Signed, later(30)));
        c.fail(key("f"), b"could not say", false, t);
        for mark in 0..8 {
            assert!(!c.vouch(&key("f"), mark, Vouched::Signed, later(30)));
        }

        // A name that is not there is kept for the name whatever is
        // asked of it, and its verdict with it.
        let gone = c.put_as(key("gone"), b"no such name", Kind::NoName, Some(60), t, false).expect("kept");
        assert!(c.vouch(&key("gone"), gone, Vouched::Signed, later(30)));
        let other_kind = Key { kind: 28, ..key("gone") };
        assert!(matches!(c.look(&other_kind, later(1)), Some(Had::Fresh(_, _, Stamp { vouched: Some(Vouched::Signed), .. }))));
    }

    /// An answer nobody has found signed is good for a quarter of an
    /// hour, whatever its TTL; found signed, for its TTL up to the hour;
    /// zones' keys for their TTL. (The owner, 2026-12-02.)
    #[test]
    fn what_is_not_known_to_be_signed_is_kept_a_quarter_of_an_hour() {
        let t = Instant::now();
        let at = |s: u64| t + Duration::from_secs(s);
        let mut c = Cache::default();
        let mark = c.put_as(key("a"), b"answer", Kind::Found, Some(3600), t, false).unwrap();
        assert!(c.get(&key("a"), at(899)).is_some());
        assert!(c.get(&key("a"), at(900)).is_none());
        // Found signed: its hour, as long as the verdict stands.
        assert!(c.vouch(&key("a"), mark, Vouched::Signed, at(3000)));
        let given = c.sizing().served_by[0];
        assert!(c.vouched_fresh(&key("a"), at(2000)).is_some());
        assert_eq!(c.sizing().served_by[0], given + 1, "given with its verdict: counted by kind");
        assert!(c.get(&key("a"), at(2999)).is_some());
        assert!(c.get(&key("a"), at(3000)).is_none());
        // Found unsigned: the quarter of an hour still.
        let mark = c.put_as(key("b"), b"answer", Kind::Found, Some(3600), t, false).unwrap();
        assert!(c.vouch(&key("b"), mark, Vouched::Unsigned, at(3000)));
        assert!(c.get(&key("b"), at(900)).is_none());
        // A zone's keys: its TTL, up to the hour.
        let keys = Key { kind: 48, ..key("example") };
        c.put_as(keys.clone(), b"keys", Kind::Found, Some(3600), t, false);
        assert!(c.get(&keys, at(3599)).is_some());
    }

    /// Asked for again after being put out to make room while still
    /// good: a ghost hit, counted once; and what life it had left.
    #[test]
    fn what_was_put_out_while_still_good_is_counted_when_asked_for_again() {
        let t = Instant::now();
        let mut c = Cache::with_room(2, 1 << 20);
        c.put(key("a"), b"x", Kind::Found, Some(100), t);
        c.put(key("b"), b"x", Kind::Found, Some(200), t);
        c.put(key("c"), b"x", Kind::Found, Some(300), t);
        let s = c.sizing();
        assert_eq!((s.crowded_out, s.life_left_seconds, s.most_held), (1, 100, 2));
        assert!(c.get(&key("a"), t).is_none());
        assert!(c.get(&key("a"), t).is_none());
        assert!(c.get(&key("never"), t).is_none());
        let s = c.sizing();
        assert_eq!((s.ghost_hits, s.missed_by[0]), (1, 3));
        // Emptied: nothing remembered of what was put out either.
        c.put(key("d"), b"x", Kind::Found, Some(300), t);
        c.empty();
        assert!(c.get(&key("b"), t).is_none());
        assert_eq!(c.sizing().ghost_hits, 1);
    }

    /// The last to let go of an answer wipes it; one who is not last
    /// does not (somebody may still be reading it).
    #[test]
    fn an_answer_is_wiped_by_whoever_lets_go_of_it_last() {
        let mut first = Shared::of(b"secret.example");
        let second = first.clone();
        assert!(!first.wipe_if_last());
        assert_eq!(&*second, b"secret.example");
        drop(second);
        assert!(first.wipe_if_last());
        assert!(first.iter().all(|&b| b == 0));
    }

    /// What making room costs, by how much room there is: an ignored
    /// test, for measuring (`cargo test -- --ignored --nocapture`).
    #[test]
    #[ignore]
    fn what_making_room_costs_by_size() {
        for most in [1_000usize, 4_096, 16_384, 100_000] {
            let t = Instant::now();
            let mut c = Cache::with_room(most, usize::MAX);
            for i in 0..most {
                c.put(key(&format!("name{i}.example")), &[1u8; 300], Kind::Found, Some(600 + (i % 900) as u32), t);
            }
            let began = Instant::now();
            let tries = 200;
            for i in 0..tries {
                c.put(key(&format!("more{i}.example")), &[1u8; 300], Kind::Found, Some(600), t);
            }
            let s = c.sizing();
            println!("room for {most:>7}: a new answer when full takes {:>9.1} us on average (making room {:.1} us at the most); keeping {:.1} MB besides {:.1} MB of answers", began.elapsed().as_secs_f64() * 1e6 / tries as f64, s.making_room_most_ns as f64 / 1e3, c.keeping() as f64 / 1e6, c.weight().1 as f64 / 1e6);
        }
    }

    thread_local! {
        /// Answers and names wiped on this thread (each test has its own).
        pub(super) static ANSWERS_WIPED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
        pub(super) static NAMES_WIPED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    /// Whatever way an answer leaves the memory (put out for room, put
    /// again in its place, out of date, the memory emptied), it is
    /// wiped, by the memory or by whoever still holds it when they let
    /// go; and a name let go is wiped. (The owner, 2026-12-02: wipe what
    /// is let go, "now".)
    #[test]
    fn what_is_let_go_is_wiped() {
        let t = Instant::now();
        let mut c = Cache::with_room(1, 1 << 20);
        c.put(key("a"), b"one", Kind::Found, Some(100), t);
        let before = ANSWERS_WIPED.get();
        let wiped = || ANSWERS_WIPED.get() - before;
        c.put(key("b"), b"two", Kind::Found, Some(100), t);
        assert_eq!(wiped(), 1, "put out for room");
        c.put(key("b"), b"three", Kind::Found, Some(100), t);
        assert_eq!(wiped(), 2, "put again in its place");
        let held = c.get(&key("b"), t).unwrap().0;
        c.empty();
        assert_eq!((wiped(), &*held), (2, &b"three"[..]), "not while somebody holds it");
        drop(held);
        assert_eq!(wiped(), 3, "by the last to hold it");
        c.put(key("c"), b"four", Kind::Found, Some(1), t);
        c.put(key("d"), b"five", Kind::Found, Some(100), t + Duration::from_secs(2));
        assert_eq!(wiped(), 4, "out of date");
        let names = NAMES_WIPED.get();
        drop(Name::from("secret.example"));
        assert_eq!(NAMES_WIPED.get(), names + 1, "a name");
    }

    /// The table's slots, as hashbrown lays them out: checked against
    /// the map itself, so that a change in the standard library shows.
    #[test]
    fn the_slots_are_counted_as_the_map_has_them() {
        let mut c = Cache::with_room(1 << 20, usize::MAX);
        let t = Instant::now();
        for (i, slots) in [(1, 4), (3, 4), (4, 8), (7, 8), (8, 16), (14, 16), (15, 32), (3584, 4096), (3585, 8192)] {
            while c.len() < i {
                c.put(key(&format!("n{}", c.len())), b"x", Kind::Found, Some(100), t);
            }
            assert_eq!(c.slots().0, slots, "{i} held");
            assert_eq!(slots_to_hold(i), slots, "{i} held");
        }
        assert_eq!(slots_for(MOST), 4096, "a full table: 4,096 slots, not 8,192");
    }

    fn key(name: &str) -> Key {
        Key { name: name.into(), kind: 1, class: 1, signatures: false, unchecked: false }
    }

    #[test]
    fn an_answer_is_kept_for_its_time_and_no_longer() {
        let (mut c, t) = (Cache::default(), Instant::now());
        c.put(key("a"), b"answer", Kind::Found, Some(60), t);
        assert_eq!(c.get(&key("a"), t + Duration::from_secs(59)).map(|(r, k)| (r.to_vec(), k)), Some((b"answer".to_vec(), 59)));
        // Looked up twice: the same bytes, shared, not two copies.
        let (once, twice) = (c.get(&key("a"), t).unwrap().0, c.get(&key("a"), t).unwrap().0);
        assert!(Arc::ptr_eq(&once.0, &twice.0));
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
            assert_eq!(c.get(&Key { kind, ..key("gone") }, t).map(|(r, k)| (r.to_vec(), k)), Some((b"no such name".to_vec(), 0)), "kind {kind}");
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
        // A day is cut to a quarter of an hour for an answer nobody has
        // found signed, and to an hour for one that was; a missing
        // name's hour to five minutes.
        let mark = c.put_as(key("long"), b"x", Kind::Found, Some(86_400), t, false).unwrap();
        assert!(c.get(&key("long"), t + Duration::from_secs(899)).is_some());
        assert!(c.get(&key("long"), t + Duration::from_secs(900)).is_none());
        c.vouch(&key("long"), mark, Vouched::Signed, t + Duration::from_secs(86_400));
        assert!(c.get(&key("long"), t + Duration::from_secs(3599)).is_some());
        assert!(c.get(&key("long"), t + Duration::from_secs(3600)).is_none());
        c.put(key("none"), b"x", Kind::NoName, Some(3600), t);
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

    /// When room must be made, the top of every chain (the root's
    /// keys, a top zone's keys and the root's word for them) stays,
    /// even when it is what would be out of date soonest; a zone's keys
    /// lower down are put out like anything else.
    #[test]
    fn the_top_of_every_chain_is_the_last_to_be_put_out() {
        let (mut c, t) = (Cache::default(), Instant::now());
        let of_a_zone = |name: &str, kind: u16| Key { kind, signatures: true, unchecked: true, ..key(name) };
        let tops = [of_a_zone("", 48), of_a_zone("com", 48), of_a_zone("com", 43)];
        // Good for the shortest time of anything here.
        for top in &tops {
            c.put(top.clone(), b"keys", Kind::Found, Some(30), t);
        }
        c.put(of_a_zone("example.com", 48), b"keys lower down", Kind::Found, Some(31), t);
        for i in 0..MOST {
            c.put(key(&format!("name{i}.example")), b"an address", Kind::Found, Some(60 + (i % 100) as u32), t);
        }
        // Four more were put than there is room for: four went, and
        // none of them a top.
        assert_eq!((c.len(), c.crowded_out), (MOST, 4));
        for top in &tops {
            assert!(c.get(top, t).is_some(), "{top:?}");
        }
        assert!(c.get(&of_a_zone("example.com", 48), t).is_none(), "a zone's keys lower down go like anything else");
    }

    /// Bounded in bytes as well as in number, and an answer longer
    /// than is worth keeping is not kept at all (it is still given to
    /// whoever asked: that is not this module's business).
    #[test]
    fn it_never_holds_more_bytes_than_it_may_and_keeps_nothing_too_long() {
        let (mut c, t) = (Cache::default(), Instant::now());
        // Longer than an ordinary answer may be: kept all the same, in
        // the room such answers share. Longer than that room: not.
        assert!(c.put_as(key("longest"), &vec![7u8; LONGEST_KEPT], Kind::Found, Some(60), t, false).is_some());
        assert!(c.put_as(key("long"), &vec![7u8; LONGEST_KEPT + 1], Kind::Found, Some(60), t, false).is_some());
        assert!(c.put_as(key("too-long"), &vec![7u8; LONG_BYTES + 1], Kind::Found, Some(60), t, false).is_none());
        assert!(c.get(&key("long"), t).is_some() && c.get(&key("too-long"), t).is_none());
        assert_eq!((c.len(), c.long_kept, c.too_long), (2, 1, 1));

        // Long answers one after another, among a hundred ordinary
        // ones: the long ones never hold more than their room, the
        // newest is always there, the soonest out of date has gone for
        // it, and not one ordinary answer was put out for them.
        let (mut c, t) = (Cache::default(), Instant::now());
        for i in 0..100 {
            c.put_as(key(&format!("ordinary{i}")), &[1u8; 300], Kind::Found, Some(30), t, false);
        }
        let long_now = |c: &Cache| c.kept.values().filter(|k| k.reply.len() > LONGEST_KEPT).map(|k| k.reply.len()).sum::<usize>();
        for i in 0..60 {
            assert!(c.put_as(key(&format!("text{i}")), &vec![2u8; 6000], Kind::Found, Some(100 + i as u32), t, false).is_some());
            assert!(long_now(&c) <= LONG_BYTES, "after {i}: {}", long_now(&c));
        }
        let fit = LONG_BYTES / 6000;
        assert_eq!((c.len(), c.long_put_out, c.crowded_out), (100 + fit, 60 - fit as u64, 0));
        assert!(c.get(&key("text59"), t).is_some() && c.get(&key("text0"), t).is_none());
        assert!((0..100).all(|i| c.get(&key(&format!("ordinary{i}")), t).is_some()));
        let (mut c, t) = (Cache::default(), Instant::now());
        c.put_as(key("longest"), &vec![7u8; LONGEST_KEPT], Kind::Found, Some(60), t, false);

        // Long answers until everything held would be more than there is
        // room for: far fewer than `MOST` of them, and each one more
        // puts out the one that would have gone soonest.
        let fit = MOST_BYTES / LONGEST_KEPT;
        assert!(fit < MOST / 2);
        for i in 0..fit + 5 {
            c.put_as(key(&format!("long{i}")), &vec![1u8; LONGEST_KEPT], Kind::Found, Some(100 + i as u32), t, false);
            assert!(c.held() <= MOST_BYTES, "after {i}: {} bytes", c.held());
        }
        assert!(c.len() < fit && c.crowded_out as usize == fit + 6 - c.len(), "{} held, {} put out", c.len(), c.crowded_out);
        assert!(c.get(&key("longest"), t).is_none() && c.get(&key("long0"), t).is_none());
        assert!(c.get(&key(&format!("long{}", fit + 4)), t).is_some());

        // One long answer makes room among many short ones by putting
        // out as many as it takes.
        let (mut c, t) = (Cache::default(), Instant::now());
        for i in 0..MOST - 1 {
            c.put_as(key(&format!("n{i}")), &vec![2u8; MOST_BYTES / MOST], Kind::Found, Some(100 + (i % 500) as u32), t, false);
        }
        c.put_as(key("big"), &vec![3u8; LONGEST_KEPT], Kind::Found, Some(60), t, false);
        assert!(c.held() <= MOST_BYTES && c.len() < MOST - 1, "{} bytes in {}", c.held(), c.len());
        assert!(c.get(&key("big"), t).is_some());
    }

    /// **The limit counts everything the memory holds**, not its answers
    /// alone. Small answers under long names, in a memory of 64 kB: the
    /// table, the names and the counts weigh more than the answers, and
    /// still the whole never passes the limit. Counting the answers alone
    /// (as until 2026-12-02), it would hold some two and a half times it.
    /// And the table is counted at the size it grows to: never more than
    /// the limit just after it grows.
    #[test]
    fn everything_the_memory_holds_stays_within_its_limit() {
        let (mut c, t) = (Cache::with_room(MOST, 64 * 1024), Instant::now());
        let long_name = "x".repeat(60);
        for i in 0..2000 {
            c.put(key(&format!("{long_name}{i}")), &[9u8; 40], Kind::Found, Some(100 + (i % 700) as u32), t);
            assert!(c.held() <= 64 * 1024, "after {i}: {} bytes held, {} answers", c.held(), c.len());
        }
        let (held, answers) = (c.held(), c.weight().1);
        assert!(answers * 2 < held, "{answers} bytes of answers in {held}");
        assert!(c.crowded_out > 0);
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
        assert!(matches!(c.look(&key("broken"), after(4)), Some(Had::Failed(reply)) if *reply == *b"failed"));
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
        assert!(matches!(c.look(&key("a"), after(70)), Some(Had::Past { reply, quiet: true, asking: true, .. }) if *reply == *b"answer"));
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
