//! DNSSEC checked here: hickory's validator (`hickory-net`, feature
//! `dnssec-ring`), with our own asking under it.
//!
//! hickory's validator wraps anything that implements its `DnsHandle`:
//! a thing that is given a question and gives back answers. Ours gives
//! the question to `Core::resolve` (memory, then the resolvers, by
//! Windows' HTTP client). The validator then asks, through the same
//! handle, for the keys of each zone on the way up to the root, whose
//! key it carries, and checks every signature with `ring`.
//!
//! None of hickory's networking is compiled in (no feature that brings
//! TLS, HTTP or tokio). Its traits still want a "runtime" named, for
//! opening sockets and for timers; the validator uses neither, only
//! the clock, so the one here has sockets that cannot exist.

use std::cell::RefCell;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::{pin, Pin};
use std::sync::{Arc, Weak};
use std::task::{Context, Poll, Wake, Waker};
use std::time::Duration;

use futures_util::future::{self, Ready};
use futures_util::stream::{self, Once, StreamExt};
use hickory_net::dnssec::DnssecDnsHandle;
use hickory_net::proto::dnssec::Proof;
use hickory_net::proto::op::{DnsRequest, DnsRequestOptions, DnsResponse, Message, Query};
use hickory_net::proto::rr::{Name, RecordType};
use hickory_net::runtime::{DnsTcpStream, DnsUdpSocket, RuntimeProvider, Spawn, Time};
use hickory_net::{DnsHandle, NetError};

use crate::ask::{Core, Outcome};
use crate::cache::Vouched;
use crate::wire::{self, Question};

thread_local! {
    /// The answer in hand to the question being judged on this thread:
    /// its name, its kind, the answer. When the validator asks that
    /// question it is given this, and not whatever asking again would
    /// bring (`judged`).
    static IN_HAND: RefCell<Option<(String, u16, Vec<u8>)>> = const { RefCell::new(None) };
}

/// Our asking, as hickory wants it. It does not keep the resolver
/// alive: the resolver keeps the validator (`Core::kept`), and two
/// things each keeping the other would never be let go.
#[derive(Clone)]
pub(crate) struct Ours(pub(crate) Weak<Core>);

/// How many checked sets of records the validator remembers. hickory's
/// own default is 1,048,576, sized for a resolver serving the public;
/// this serves one computer, and what it keeps is so many answers
/// (cache.rs, `MOST`), each of a few sets.
///
/// 256 (it was 16,384 until 2026-12-02, set by a guess). A set weighs
/// about 1.5 kB as hickory keeps it, so 16,384 could come to 24 MB.
/// Measured with sixty new names: with room for 16 sets, 6 per cent
/// more allocations for a new name (sets checked over again); with
/// 128, 1,024 or 16,384 no difference at all, since what is wanted
/// again is the top of every chain and the zones lately asked about.
/// What a remembered answer needs is kept with the answer (cache.rs,
/// `vouch`), not here.
const CHECKED_KEPT: usize = 256;

/// The validator for this resolver: one, made when first wanted, so
/// that what it has checked (the root's keys, a top zone's keys) is
/// not checked again for every name. Setting RESOLVELAB_FRESH_VALIDATOR
/// makes a new one each time, as this did before 2026-12-01, to
/// measure the difference.
fn validator(core: &Arc<Core>) -> DnssecDnsHandle<Ours> {
    // Whether signatures made with SHA-1 count (RFC 9905 says not):
    // a setting, where hickory has been given one (experiment 025).
    #[cfg(feature = "patched-hickory")]
    hickory_net::proto::dnssec::Algorithm::trust_sha1(std::env::var_os("RESOLVELAB_TRUST_SHA1").is_some());
    // RESOLVELAB_CHECKED sets another size, to measure with.
    let kept = std::env::var("RESOLVELAB_CHECKED").ok().and_then(|n| n.parse().ok()).unwrap_or(CHECKED_KEPT);
    // Trusting the root's keys held (roots.rs): those built in, or what
    // was learnt and written down since.
    let new = || DnssecDnsHandle::with_trust_anchor(Ours(Arc::downgrade(core)), Arc::new(with_roots(core, |roots| roots.keys.trusted()))).validation_cache_size(kept);
    if std::env::var_os("RESOLVELAB_FRESH_VALIDATOR").is_some() {
        return new();
    }
    // A copy shares what the first has checked; when both memories are
    // emptied (`Core::forget_everything`) the next one wanted is new.
    let mut kept = core.kept.lock().unwrap();
    if let Some(validator) = kept.as_ref().and_then(|kept| kept.downcast_ref::<DnssecDnsHandle<Ours>>()) {
        return validator.clone();
    }
    let validator = new();
    *kept = Some(Box::new(validator.clone()));
    core.validators_made.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    validator
}

impl DnsHandle for Ours {
    type Response = Once<Ready<Result<DnsResponse, NetError>>>;
    type Runtime = NoRuntime;

    fn send(&self, request: DnsRequest) -> Self::Response {
        // Asked here and now, on the caller's thread: the stream handed
        // back is already finished. (In the service this would be a task
        // of tokio's; the validator does not care which.)
        let result = (|| {
            let core = self.0.upgrade().ok_or_else(|| NetError::from("the resolver is gone"))?;
            let mut asked = request.to_vec().map_err(|e| NetError::from(e.to_string()))?;
            // "Whether or not the signatures hold" (CD): the resolver's
            // own verdict is not wanted here, the records are, so that
            // the checking is done by us and not taken on its word.
            asked[3] |= 0x10;
            let mut q = wire::question(&asked).ok_or_else(|| NetError::from("not a question we pass on"))?;
            // Straight back to the validator: no packet to fit into.
            // Zone keys with their signatures are often longer than one.
            q.roomy = true;
            q.ours = true;
            // The question whose answer is being judged: that answer.
            let in_hand = IN_HAND.with_borrow(|held| held.as_ref().filter(|(name, kind, _)| *name == q.name && *kind == q.kind && q.class == 1).map(|(_, _, answer)| answer.clone()));
            if let Some(mut answer) = in_hand {
                answer[..2].copy_from_slice(&asked[..2]);
                return DnsResponse::from_buffer(answer).map_err(|e| NetError::from(e.to_string()));
            }
            let outcome = core.resolve(&asked, &q);
            // The root's key set, on its way to the validator: looked at
            // for keys new and revoked (roots.rs, RFC 5011).
            if q.name.is_empty() && q.kind == 48 && q.class == 1 {
                looked_at_the_roots_keys(&core, &outcome.reply);
            }
            if std::env::var_os("RESOLVELAB_TRACE").is_some() {
                eprintln!("  validator asks {} type {} (edns {:?}, plain {}): {:?} {:?}, {} bytes, reads as {:?}", q.name, q.kind, q.edns, q.plain, outcome.how, outcome.kind, outcome.reply.len(), DnsResponse::from_buffer(outcome.reply.clone()).map(|r| (r.answers.len(), r.authorities.len())).map_err(|e| e.to_string()));
            }
            DnsResponse::from_buffer(outcome.reply).map_err(|e| NetError::from(e.to_string()))
        })();
        stream::once(future::ready(result))
    }
}

/// The root's keys as held, and where they are written down.
pub(crate) struct Roots {
    pub(crate) keys: crate::roots::RootKeys,
    /// RESOLVELAB_ROOT_KEYS: the file. Without it, what is learnt lasts
    /// as long as the program. (The product's is in its own folder, which
    /// only the system may write.)
    pub(crate) file: Option<std::path::PathBuf>,
    /// When the root's key set is to be asked for next, if nothing has
    /// looked at it before then (`look_at_the_roots_keys_if_due`).
    pub(crate) next_look: u64,
    /// How many times the root's key set was asked for because it was
    /// due (and not because the validator wanted it).
    pub(crate) asked_when_due: u64,
    /// When IANA's file may be fetched next (once a day at most).
    pub(crate) next_iana: u64,
    /// How many keys were learnt from IANA's file.
    pub(crate) learnt_from_iana: u64,
    /// How IANA's file and its signature are fetched: over HTTPS
    /// (`fetch_ianas_file`), or in a test from what is recorded.
    pub(crate) fetch_iana: fn(&Arc<Core>) -> Result<(Vec<u8>, Vec<u8>), String>,
}

impl Roots {
    fn load() -> Self {
        let file = std::env::var_os("RESOLVELAB_ROOT_KEYS").map(std::path::PathBuf::from);
        let read = file.as_ref().and_then(|f| std::fs::read_to_string(f).ok()).map(|text| crate::roots::RootKeys::read(&text));
        let keys = match read {
            Some(Some(keys)) => keys,
            Some(None) => {
                // Written over at the next change: what it said (a key
                // revoked, a key waiting) is lost, and said so.
                eprintln!("the file of the root's keys cannot be read; starting from the keys built in");
                crate::roots::RootKeys::built_in()
            }
            None => crate::roots::RootKeys::built_in(),
        };
        Self { keys, file, next_look: 0, asked_when_due: 0, next_iana: 0, learnt_from_iana: 0, fetch_iana: fetch_ianas_file }
    }

    /// Written to a file beside it, then put in its place: never half
    /// written.
    fn write(&self) {
        let Some(file) = &self.file else { return };
        let beside = file.with_extension("new");
        if std::fs::write(&beside, self.keys.written()).and_then(|()| std::fs::rename(&beside, file)).is_err() {
            eprintln!("the root's keys could not be written down");
        }
    }
}

/// The root's keys as held by this resolver, loaded when first wanted.
pub(crate) fn with_roots<T>(core: &Core, f: impl FnOnce(&mut Roots) -> T) -> T {
    let mut slot = core.roots.lock().unwrap();
    if slot.as_ref().and_then(|held| held.downcast_ref::<Roots>()).is_none() {
        *slot = Some(Box::new(Roots::load()));
    }
    f(slot.as_mut().and_then(|held| held.downcast_mut::<Roots>()).expect("put there just now"))
}

/// The time by the computer's clock, in seconds since 1970; in a test,
/// the time it was stopped at.
fn wall_clock() -> u64 {
    #[cfg(test)]
    {
        let stopped = tests::STOPPED_AT.get();
        if stopped != 0 {
            return stopped;
        }
    }
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// An answer for the root's key set, looked at (roots.rs, `observe`).
/// What changed is written down; when which keys are trusted changed (a
/// key trusted anew, or one revoked), both memories are emptied, so that
/// nothing checked with the keys as they were is used again, and the
/// next check makes a validator with the keys as they are.
fn looked_at_the_roots_keys(core: &Arc<Core>, reply: &[u8]) -> crate::roots::Seen {
    let Ok(answer) = Message::from_vec(reply) else { return crate::roots::Seen::default() };
    let now = wall_clock();
    let seen = with_roots(core, |roots| {
        let seen = roots.keys.observe(&answer, now);
        if seen.changed {
            roots.write();
        }
        if seen.checked {
            roots.next_look = now + seen.look_again_in;
        }
        seen
    });
    if seen.trusted_changed {
        core.forget_everything();
    }
    // A set that nothing held can check: learnt anew from IANA's file.
    if seen.set && !seen.checked {
        learn_from_iana_if_due(core, &answer, now);
    }
    seen
}

/// When no key held checks the root's key set: IANA's file and its
/// signature fetched (once a day at most), believed only if ICANN's
/// signature holds over it (and, fetched for real, only over HTTPS whose
/// certificate holds), and the keys it vouches for that sign the set
/// taken on (iana.rs). Then written down, both memories emptied, and
/// said. In the service this would be a task of its own; here the
/// question that found the set waits for it, once a day at most.
fn learn_from_iana_if_due(core: &Arc<Core>, answer: &Message, now: u64) -> bool {
    let (due, fetch) = with_roots(core, |roots| {
        let due = now >= roots.next_iana;
        if due {
            roots.next_iana = now + 86_400;
        }
        (due, roots.fetch_iana)
    });
    if !due {
        return false;
    }
    let (xml, p7s) = match fetch(core) {
        Ok(fetched) => fetched,
        Err(why) => {
            eprintln!("IANA's file of the root's keys could not be fetched: {why}");
            return false;
        }
    };
    if let Err(why) = crate::iana::signed_by_icann(&xml, &p7s, &crate::iana::ICANN_ROOTS) {
        eprintln!("IANA's file of the root's keys is not believed: {why}");
        return false;
    }
    let Some(file) = std::str::from_utf8(&xml).ok().and_then(crate::iana::read) else {
        eprintln!("IANA's file of the root's keys cannot be read");
        return false;
    };
    let learnt = with_roots(core, |roots| {
        let learnt = crate::iana::learn(&mut roots.keys, &file, answer, now);
        if !learnt.is_empty() {
            roots.learnt_from_iana += learnt.len() as u64;
            roots.write();
        }
        learnt
    });
    if learnt.is_empty() {
        return false;
    }
    eprintln!("the root's keys learnt anew from IANA's file, signed by ICANN: {learnt:?}");
    core.forget_everything();
    true
}

/// IANA's file and its signature, over HTTPS (the certificate of
/// data.iana.org checked by Windows, a root added on this computer
/// refused). Its address is asked for without checking: when this is
/// needed, nothing signed can be checked, and iana.org is signed; what
/// is believed rests on HTTPS and ICANN's signature, not on the address.
fn fetch_ianas_file(core: &Arc<Core>) -> Result<(Vec<u8>, Vec<u8>), String> {
    let asked = wire::make_question(crate::iana::HOST, wire::A, false);
    let q = wire::question(&asked).ok_or("not a question")?;
    let outcome = core.resolve(&asked, &q);
    let address = wire::answer(&outcome.reply)
        .and_then(|read| read.addresses.into_iter().find_map(|a| match a {
            std::net::IpAddr::V4(v4) => Some(v4),
            std::net::IpAddr::V6(_) => None,
        }))
        .ok_or("no address for data.iana.org")?;
    let get = |path: &str| {
        crate::http::get(&crate::http::Ask { host: crate::iana::HOST, path, address: Some(address), timeout_ms: 10_000, user_proxy: false, authorities: &[], accept: None, body: None })
            .map(|reply| reply.body)
            .map_err(|e| e.to_string())
    };
    Ok((get(crate::iana::FILE)?, get(crate::iana::SIGNATURE)?))
}

/// RFC 5011, 2.3: the root's key set asked for "no less often than" its
/// query interval while the program is in use, whether or not the
/// validator has wanted it; when that fails, again after an hour ("no
/// more often than once an hour"). Usually answered from memory, where
/// asking ahead (`chain_at_once`) has put it.
fn look_at_the_roots_keys_if_due(core: &Arc<Core>) {
    let now = wall_clock();
    let due = with_roots(core, |roots| {
        let due = now >= roots.next_look;
        if due {
            // Nobody else asks meanwhile; put later if it holds.
            roots.next_look = now + crate::roots::HOUR;
            roots.asked_when_due += 1;
        }
        due
    });
    if !due {
        return;
    }
    let mut asked = wire::make_question("", 48, true);
    asked[3] |= 0x10;
    let Some(mut q) = wire::question(&asked) else { return };
    q.roomy = true;
    q.ours = true;
    let outcome = core.resolve(&asked, &q);
    looked_at_the_roots_keys(core, &outcome.reply);
}

/// The most zones above a name whose keys are asked for ahead of
/// need. Six covers every ordinary name whole; a name of thirty parts
/// (an IPv6 address written backwards) does not start sixty threads.
const CHAIN_AHEAD: usize = 6;

/// The questions the validator goes on to ask when it checks an answer
/// for this name, as it was seen to ask them (`recorded/*.txt`): the
/// root's keys, and for the name and each zone it may lie in, that
/// zone's keys (DNSKEY, 48) and the parent's word for them (DS, 43).
/// From the root downwards, `CHAIN_AHEAD` zones at most.
pub(crate) fn chain_of(name: &str) -> Vec<(String, u16)> {
    let parts: Vec<&str> = name.trim_end_matches('.').split('.').filter(|part| !part.is_empty()).collect();
    // The root first: its name has no parts.
    let mut chain = vec![(String::new(), 48)];
    for from in (0..parts.len()).rev().take(CHAIN_AHEAD) {
        let zone = parts[from..].join(".").to_ascii_lowercase();
        chain.push((zone.clone(), 48));
        chain.push((zone, 43));
    }
    chain
}

/// Put those questions now, each on a thread of its own, into the
/// resolver's memory, where the validator then finds the answers (or
/// finds the question already on its way and waits for that one:
/// `Core::flights`). What is in memory already is not asked for.
///
/// Why: the validator asks them one after another, each waiting on the
/// one before, and a name not seen before then costs six or seven
/// trips to a resolver in a row (measured 2026-12-01: twenty new names
/// took 59 ms in the middle with checking on, 8 ms with it off).
///
/// What it gives away: nothing new. These are the questions the
/// validator would put anyway, to the same resolvers, about the name
/// asked for and the zones above it, and no other name. For a name
/// that turns out not to exist, two of them (the name's own keys)
/// would not have been asked. A name that stays on this computer or
/// its network is never asked about at all.
///
/// Each is given to the threads kept for asking ahead (ask.rs,
/// `fetch_ahead`): so many at once and no more, the rest in their
/// turn. Says how many were given.
pub(crate) fn chain_at_once(core: &Arc<Core>, name: &str) -> usize {
    if wire::kept_here(name, wire::A) {
        return 0;
    }
    let mut asking = 0;
    for (zone, kind) in chain_of(name) {
        let mut asked = wire::make_question(&zone, kind, true);
        asked[3] |= 0x10;
        let Some(mut q) = wire::question(&asked) else { continue };
        q.roomy = true;
        q.ours = true;
        if core.settled(&q) {
            continue;
        }
        asking += core.fetch_ahead(asked, q) as usize;
    }
    asking
}

/// What the check came to.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub(crate) enum Checked {
    /// Signed, and every signature holds up to the root's key.
    Signed,
    /// The zone is not signed (proved so by its parent): nothing to check.
    Unsigned,
    /// Signed and wrong: forged, or broken by its owner.
    Wrong,
    /// Could not be settled either way.
    Unsettled,
}

impl Checked {
    /// Whether an answer so judged goes to the asker, and if not, the
    /// reason it is given (RFC 8914). Only what is signed and holds, or
    /// is proved not to be signed at all, goes on. "Could not be
    /// settled" is refused like "wrong": of 182,943 answers each with
    /// one signed bit changed (the test `every_bit_of_everything_signed`),
    /// 731 ended there and not at "wrong", and until 2026-12-01 those
    /// were passed on. It also means a name is refused when the keys
    /// to check it by cannot be fetched: that is what a validator is.
    pub(crate) fn refused_for(self) -> Option<u16> {
        match self {
            Checked::Signed | Checked::Unsigned => None,
            Checked::Wrong => Some(wire::WRONGLY_SIGNED),
            Checked::Unsettled => Some(wire::NOT_SETTLED),
        }
    }
}

/// A question answered and its signatures checked.
pub(crate) struct Judgement {
    /// What the resolvers made of the question.
    pub(crate) outcome: Outcome,
    /// What goes to the asker.
    pub(crate) reply: Vec<u8>,
    /// The answer was refused here on account of its signatures.
    pub(crate) refused: bool,
    /// Signed, and every signature holds.
    pub(crate) holds: bool,
    /// For the log.
    pub(crate) words: String,
}

/// Answer the asker's question with its signatures checked, so that
/// **what the asker is given is the very message that was judged**.
///
/// Until 2026-12-01 these were two things. The asker's question went to
/// the resolvers as it came, and that answer went back to the asker;
/// then the name was asked for again, with signatures, and that second
/// answer was judged. A resolver could give the true, signed records to
/// the second and anything it liked to the first, and "signed, and
/// holds" would be said of an answer nobody had looked at. (The two
/// that must agree agree on the kind of answer, not on the addresses in
/// it: `ask.rs`, `a_wrong_address_is_not_caught_by_asking_several`.)
///
/// Now there is one answer. The name is asked for once, with its
/// signatures and "whether or not they hold". That answer is put in
/// the validator's hand (`IN_HAND`), which judges it and asks only for
/// the keys above it. If it holds, or is proved unsigned, the same
/// bytes are made into the asker's answer: without the signatures and
/// proofs if the asker did not ask for them (RFC 4035, 3.2.1), under
/// its own number, cut to its size.
pub(crate) fn judged(core: &Arc<Core>, asked: &[u8], q: &Question) -> Judgement {
    let mut ours = wire::make_question(&q.name, q.kind, true);
    ours[3] |= 0x10;
    let mut asking = wire::question(&ours).expect("a question of our own making");
    asking.roomy = true;
    asking.judging = true;
    // A name not asked for before: what the checking will need is asked
    // for now, beside the question itself, and not one after another.
    if core.chain_at_once.load(std::sync::atomic::Ordering::Relaxed) && !core.settled(&asking) {
        chain_at_once(core, &q.name);
    }
    let outcome = core.resolve(&ours, &asking);
    if outcome.kind == wire::Kind::Failed {
        // The resolvers could not say: so say we, in their words.
        let reply = for_the_asker(&outcome.reply, asked, q).unwrap_or_else(|| wire::failed(asked, q));
        return Judgement { outcome, reply, refused: false, holds: false, words: "the resolvers could not say".into() };
    }
    // Judged before, these very bytes, and that verdict still stands
    // (cache.rs, `vouch`): it is not reached again.
    let (verdict, why, written) = match outcome.stamp.and_then(|stamp| stamp.vouched) {
        Some(how) => {
            core.counts.lock().unwrap().judged_before += 1;
            (if how == Vouched::Signed { Checked::Signed } else { Checked::Unsigned }, "as judged when this answer was put in memory".to_string(), None)
        }
        None => {
            core.counts.lock().unwrap().judged += 1;
            let (verdict, why, good_for) = judge_this(core, q, &outcome.reply);
            let written = keep_the_verdict(core, &asking, outcome.stamp, &outcome.reply, verdict, good_for);
            (verdict, why, written)
        }
    };
    // **A second opinion.** The answer taken (the first of those that
    // agreed) failed its check, and others came with it: each is judged
    // in the order it came, and the first whose signatures hold, or that
    // is proved unsigned, is the one served, and kept in place of the
    // first. Seen 2026-12-02: DNS.SB, and Quad9 at times, send a "no such
    // record" through a wildcard without the record that proves the
    // wildcard has none, while Cloudflare sends it; whichever came first
    // decided, and the name was refused. Nothing is taken on trust by
    // this: every answer is judged on its own, and what is served is the
    // answer that was judged.
    let mut judged_reply = outcome.reply.clone();
    let (verdict, why, written) = match verdict {
        Checked::Wrong | Checked::Unsettled => {
            let mut found = None;
            // Each answer that came, taken whole: what is judged and what
            // is kept are made from the one answer in the same step, so
            // that they cannot come apart. (The first writing judged the
            // answers from one list, filtered, and kept them from another,
            // not filtered, and so kept the first answer, the one that had
            // failed, with the next one's verdict on it.)
            for said in &outcome.said {
                let other = wire::incoming(&said.reply, &said.read, &ours, &asking, wire::Age::fresh(asking.kind, said.read.kind));
                if other == outcome.reply {
                    continue;
                }
                let (other_verdict, other_why, good_for) = judge_this(core, q, &other);
                if matches!(other_verdict, Checked::Signed | Checked::Unsigned) {
                    core.counts.lock().unwrap().second_opinions += 1;
                    let stamp = core.keep_instead(&asking, &said.reply);
                    let written = keep_the_verdict(core, &asking, stamp, &other, other_verdict, good_for);
                    found = Some((other_verdict, format!("{other_why}; from another resolver, the first having been {verdict:?}: {why}"), written, other));
                    break;
                }
            }
            match found {
                Some((v, w, written, other)) => {
                    judged_reply = other;
                    (v, w, written)
                }
                None => (verdict, why, written),
            }
        }
        _ => (verdict, why, written),
    };
    let words = format!("{verdict:?} ({why})");
    let made = match verdict.refused_for() {
        Some(reason) => Err(reason),
        // Judged and passed, and then not to be read: refused, as what
        // could not be settled.
        None => match ready_for(&judged_reply, q) {
            Some(ready) => {
                // Judged just now, and the verdict written down: the
                // answer as this asker gets it is kept too, with the
                // same verdict for the same time (ask.rs, `keep_judged`).
                if let Some((how, seconds)) = written {
                    core.keep_judged(q, &ready, how, Duration::from_secs(seconds as u64));
                }
                wire::answer(&ready).map(|read| wire::incoming(&ready, &read, asked, q, wire::Age::fresh(q.kind, read.kind))).ok_or(wire::NOT_SETTLED)
            }
            None => Err(wire::NOT_SETTLED),
        },
    };
    match made {
        Ok(reply) => Judgement { outcome, reply, refused: false, holds: verdict == Checked::Signed, words },
        Err(reason) => Judgement { outcome, reply: wire::failed_because(asked, q, reason), refused: true, holds: false, words },
    }
}

/// The judged answer as the asker gets it: the records that are only
/// there for checking (signatures, and the proofs that something is
/// not there) taken out unless the asker asked for them or for one of
/// those kinds itself; then under the asker's number, with its own
/// question, cut to its size (`wire::incoming`). Read and written
/// again by hickory, because taking records out of a message means
/// rewriting every pointer after them.
fn for_the_asker(judged: &[u8], asked: &[u8], q: &Question) -> Option<Vec<u8>> {
    let bytes = ready_for(judged, q)?;
    let read = wire::answer(&bytes)?;
    Some(wire::incoming(&bytes, &read, asked, q, wire::Age::fresh(q.kind, read.kind)))
}

/// The first half of that: the records for checking taken out (unless
/// asked for), and the message written again. Not yet under any
/// asker's number or cut to any size, so that it can be kept and given
/// to each asker who asks the same.
fn ready_for(judged: &[u8], q: &Question) -> Option<Vec<u8>> {
    let mut message = Message::from_vec(judged).ok()?;
    if !q.wants_signatures {
        let asked_for = RecordType::from(q.kind);
        let for_checking = |kind: RecordType| matches!(kind, RecordType::RRSIG | RecordType::NSEC | RecordType::NSEC3) && kind != asked_for;
        message.answers.retain(|r| !for_checking(r.record_type()));
        message.authorities.retain(|r| !for_checking(r.record_type()));
        message.additionals.retain(|r| !for_checking(r.record_type()));
    }
    message.to_vec().ok()
}

/// Write the verdict down against the answer it was reached on, so
/// that the same answer given again from memory is not judged again
/// (measured 2026-12-01: judging again cost 78 allocations and 20 kB
/// through the allocator for every answer given from memory).
///
/// What keeps this from vouching for more than was checked:
///
/// - only "signed" and "unsigned" are kept; "wrong" and "could not be
///   settled" are reached afresh every time;
/// - it is written against the putting-into-memory that was judged
///   and no other (`Stamp`): if the answer has been replaced since,
///   nothing is written;
/// - an answer given past its time carries no stamp, so it is always
///   judged afresh, at the hour it is given;
/// - it stands no longer than the least of: the time the answer is
///   kept as good; the times the validator itself puts on the records
///   it checked, which it has already cut to the end of their
///   signatures (RFC 4035, 5.3.3: "a value no greater than ... the
///   difference of the RRSIG RR's Signature Expiration time and the
///   current time"); and, read here a second time from the bytes, the
///   soonest end of any signature in the answer; less a second, since
///   those are whole seconds and the clock is not;
/// - "signed" with no signature to be seen in the answer is not kept.
///
/// Gives back what was written and for how many seconds, or nothing if
/// nothing was.
fn keep_the_verdict(core: &Arc<Core>, asking: &Question, stamp: Option<crate::cache::Stamp>, reply: &[u8], verdict: Checked, good_for: Option<u32>) -> Option<(Vouched, u32)> {
    let how = match verdict {
        Checked::Signed => Vouched::Signed,
        Checked::Unsigned => Vouched::Unsigned,
        Checked::Wrong | Checked::Unsettled => return None,
    };
    let (Some(stamp), Some(by_the_validator)) = (stamp, good_for) else { return None };
    let by_the_signatures = match (wire::soonest_signature_end(reply), how) {
        (Some(end), _) => (end as u64).saturating_sub(<Clock as Time>::current_time()).min(u32::MAX as u64) as u32,
        (None, Vouched::Signed) => return None,
        (None, Vouched::Unsigned) => u32::MAX,
    };
    let seconds = by_the_validator.min(by_the_signatures).saturating_sub(1);
    (seconds > 0 && core.vouch(asking, stamp.mark, how, Duration::from_secs(seconds as u64))).then_some((how, seconds))
}

/// Judge this answer to the asker's question: put in the validator's
/// hand (`IN_HAND`), so that it is this answer and no other that is
/// checked, with what the validator asks for on its own account above
/// it.
fn judge_this(core: &Arc<Core>, q: &Question, reply: &[u8]) -> (Checked, String, Option<u32>) {
    IN_HAND.set(Some((q.name.clone(), q.kind, reply.to_vec())));
    let judged = check_for(core, &q.name, q.kind);
    IN_HAND.set(None);
    judged
}

/// Ask for `name` and check what comes back. The words say why, for
/// the log.
pub(crate) fn check(core: &Arc<Core>, name: &str, kind: u16) -> (Checked, String) {
    let (verdict, why, _) = check_for(core, name, kind);
    (verdict, why)
}

/// The same, and for how many seconds the validator itself holds what
/// it checked to be good: the least of the times on the records it
/// gave back, which for signed records it has cut to the end of their
/// signatures. Nothing if it gave no records back.
pub(crate) fn check_for(core: &Arc<Core>, name: &str, kind: u16) -> (Checked, String, Option<u32>) {
    // With the dot at the end: to hickory a name without it is a
    // different name from the one in the answer, and every answer then
    // looks like an answer to something else.
    let Ok(name) = Name::from_ascii(format!("{}.", name.trim_end_matches('.'))) else {
        return (Checked::Unsettled, "not a name".into(), None);
    };
    // A name that never leaves is answered here and there is nothing
    // to check. Without this the validator, told "no such name" by us,
    // set out to prove it, and asked the resolvers about the private
    // name as a zone (`printer`'s name servers, its keys). The test
    // below, with this line taken out: 3,180 questions reached a
    // resolver, of 2,856 put (2026-12-01).
    if wire::kept_here(&name.to_ascii().trim_end_matches('.').to_ascii_lowercase(), wire::A) {
        return (Checked::Unsigned, "answered here: not a name of the public DNS".into(), None);
    }
    look_at_the_roots_keys_if_due(core);
    let validator = validator(core);
    let mut options = DnsRequestOptions::default();
    options.use_edns = true;
    options.edns_set_dnssec_ok = true;
    let mut answers = validator.lookup(Query::query(name, RecordType::from(kind)), options);
    match wait(answers.next()) {
        Some(Ok(response)) => {
            // Judged on the records that say something, not on the
            // signatures over them. A set of records with more than one
            // signature (a zone signed with two algorithms, or changing
            // its key) is good if any one of them holds: "a resolver
            // SHOULD accept any valid RRSIG as sufficient, and only
            // determine that an RRset is Bogus if all RRSIGs fail
            // validation" (RFC 6840, 5.4). The validator says so of the
            // set, and leaves the signatures it did not need marked as
            // not determined. Until 2026-12-02 those marks were counted,
            // and every name that is not there under debian.org (signed
            // with two algorithms) was refused as not settled.
            let said = || response.answers.iter().chain(response.authorities.iter());
            let of_the_records: Vec<Proof> = said().filter(|r| r.record_type() != RecordType::RRSIG).map(|r| r.proof).collect();
            let proofs: Vec<Proof> = if of_the_records.is_empty() { said().map(|r| r.proof).collect() } else { of_the_records };
            let all = |p: Proof| !proofs.is_empty() && proofs.iter().all(|&q| q == p);
            let any = |p: Proof| proofs.iter().any(|&q| q == p);
            // A signature that does not hold, on anything: wrong, unless
            // every set of records is secure all the same (then it was a
            // spare signature, and another one held).
            let a_signature_fails = said().any(|r| r.proof == Proof::Bogus);
            let verdict = if all(Proof::Secure) {
                Checked::Signed
            } else if a_signature_fails {
                Checked::Wrong
            } else if any(Proof::Insecure) && !any(Proof::Indeterminate) {
                Checked::Unsigned
            } else {
                Checked::Unsettled
            };
            let good_for = response.answers.iter().chain(response.authorities.iter()).map(|r| r.ttl).min();
            // Which records were found how: when it is neither one thing
            // nor the other, this is what says where it stuck.
            let how_many = |p: Proof| proofs.iter().filter(|&&q| q == p).count();
            let mixed = if all(Proof::Secure) || all(Proof::Insecure) {
                String::new()
            } else {
                let stuck: Vec<String> = said().filter(|r| r.proof != Proof::Secure && r.record_type() != RecordType::RRSIG).map(|r| format!("{} {} {:?}", r.name, r.record_type(), r.proof)).collect();
                format!(" ({} secure, {} insecure, {} bogus, {} indeterminate; not secure: {})", how_many(Proof::Secure), how_many(Proof::Insecure), how_many(Proof::Bogus), how_many(Proof::Indeterminate), stuck.join("; "))
            };
            (verdict, format!("{} records{mixed}, {:?}", proofs.len(), response.response_code), good_for)
        }
        Some(Err(error)) => {
            let words = error.to_string();
            // A record in the answer whose signature fails makes it wrong,
            // whatever hickory made of the proof that something is not
            // there: its error for a proof it calls insecure says
            // "Insecure" and nothing of the records with it, and since
            // the opt-out rules (rules.toml) such errors are common. Test:
            // `a_record_that_fails_in_an_insecure_denial_makes_it_wrong`.
            let a_record_failed = match &error {
                NetError::Dns(hickory_net::DnsError::Nsec { response, .. }) => response.answers.iter().chain(response.authorities.iter()).any(|r| r.proof == Proof::Bogus),
                _ => false,
            };
            // hickory reports a proof that failed as an error naming it.
            let verdict = if a_record_failed || words.contains("Bogus") || words.contains("bogus") {
                Checked::Wrong
            } else if words.contains("Insecure") || words.contains("insecure") {
                Checked::Unsigned
            } else {
                Checked::Unsettled
            };
            (verdict, words, None)
        }
        None => (Checked::Unsettled, "no answer".into(), None),
    }
}

/// Run a future to its end on this thread. All of ours are finished
/// the first time they are looked at; this waits properly all the same.
fn wait<F: Future>(future: F) -> F::Output {
    struct Wakes(std::thread::Thread);
    impl Wake for Wakes {
        fn wake(self: Arc<Self>) {
            self.0.unpark();
        }
    }
    let waker = Waker::from(Arc::new(Wakes(std::thread::current())));
    let mut context = Context::from_waker(&waker);
    let mut future = pin!(future);
    loop {
        match future.as_mut().poll(&mut context) {
            Poll::Ready(value) => return value,
            Poll::Pending => std::thread::park(),
        }
    }
}

// ---- The runtime hickory's traits want named ----

#[derive(Clone)]
pub(crate) struct NoRuntime;
#[derive(Clone)]
pub(crate) struct NoSpawn;
pub(crate) struct Clock;
/// A socket that cannot exist: there is no value of this type.
pub(crate) enum Never {}

impl RuntimeProvider for NoRuntime {
    type Handle = NoSpawn;
    type Timer = Clock;
    type Udp = Never;
    type Tcp = Never;

    fn create_handle(&self) -> NoSpawn {
        NoSpawn
    }

    fn connect_tcp(&self, _: SocketAddr, _: Option<SocketAddr>, _: Option<Duration>) -> Pin<Box<dyn Send + Future<Output = io::Result<Never>>>> {
        Box::pin(future::ready(Err(io::ErrorKind::Unsupported.into())))
    }

    fn bind_udp(&self, _: SocketAddr, _: SocketAddr) -> Pin<Box<dyn Send + Future<Output = io::Result<Never>>>> {
        Box::pin(future::ready(Err(io::ErrorKind::Unsupported.into())))
    }
}

impl Spawn for NoSpawn {
    fn spawn_bg(&mut self, _: impl Future<Output = ()> + Send + 'static) {}
}

#[async_trait::async_trait]
impl Time for Clock {
    async fn delay_for(duration: Duration) {
        std::thread::sleep(duration);
    }

    /// The time, for judging whether a signature is in date. In a test
    /// it can be stopped (`tests::at`), so that signatures recorded
    /// once can be checked for ever; the program has no such thing.
    #[cfg(test)]
    fn current_time() -> u64 {
        match tests::STOPPED_AT.get() {
            0 => std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs()),
            stopped => stopped,
        }
    }

    async fn timeout<F: 'static + Future + Send>(_: Duration, future: F) -> io::Result<F::Output> {
        Ok(future.await)
    }
}

impl DnsUdpSocket for Never {
    type Time = Clock;

    fn poll_recv_from(&self, _: &mut Context<'_>, _: &mut [u8]) -> Poll<io::Result<(usize, SocketAddr)>> {
        match *self {}
    }

    fn poll_send_to(&self, _: &mut Context<'_>, _: &[u8], _: SocketAddr) -> Poll<io::Result<usize>> {
        match *self {}
    }
}

impl futures_io::AsyncRead for Never {
    fn poll_read(self: Pin<&mut Self>, _: &mut Context<'_>, _: &mut [u8]) -> Poll<io::Result<usize>> {
        match *self {}
    }
}

impl futures_io::AsyncWrite for Never {
    fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, _: &[u8]) -> Poll<io::Result<usize>> {
        match *self {}
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        match *self {}
    }

    fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        match *self {}
    }
}

impl DnsTcpStream for Never {
    type Time = Clock;
}

/// Ask for `name` with a resolver's every answer written down, and
/// write them to `file`: a chain of signatures as it really was, for
/// the tests to check again and to tamper with (`tests::recorded`).
/// One resolver, so that there is one answer to each question.
pub(crate) fn record(resolver: &str, file: &str, name: &str, kind: u16) -> anyhow::Result<()> {
    use std::fmt::Write as _;
    let written: Arc<std::sync::Mutex<Vec<(Vec<u8>, Vec<u8>)>>> = Default::default();
    let (word, real) = crate::ask::over_https(resolver)?;
    let writing = written.clone();
    let watched: crate::ask::Asker = Box::new(move |sent: &[u8]| {
        let reply = real(sent)?;
        // Without its padding: noughts that say nothing.
        let bare = match wire::answer(&reply) {
            Some(read) => wire::without_padding(reply.clone(), &read),
            None => reply.clone(),
        };
        writing.lock().unwrap().push((sent.to_vec(), bare));
        Ok(reply)
    });
    let core = Core::of(vec![(word, watched)]);
    let (verdict, why) = check(&core, name, kind);
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs();
    let mut out = format!("# {name} kind {kind}, as {word} answered. Written by `resolvelab record`.\ntime {now}\nasked {name} {kind}\nverdict {verdict:?}\n");
    let mut had = std::collections::HashSet::new();
    for (sent, reply) in written.lock().unwrap().iter() {
        let Some(q) = wire::question(sent) else { continue };
        let key = format!("{} {} {} {}", if q.name.is_empty() { "." } else { &q.name }, q.kind, q.wants_signatures as u8, q.unchecked as u8);
        if had.insert(key.clone()) {
            let hex: String = reply.iter().fold(String::new(), |mut s, b| {
                let _ = write!(s, "{b:02x}");
                s
            });
            let _ = writeln!(out, "{key} {hex}");
        }
    }
    std::fs::write(file, out)?;
    println!("{name}: {verdict:?} ({why}); {} answers written to {file}", had.len());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    thread_local! {
        /// The time the validator is told, on this thread; nothing: the real one.
        pub(super) static STOPPED_AT: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    }

    /// Over the real network, to real resolvers: `./build.sh test live_ --ignored`.
    /// Run after any change to what is asked or kept. (A rule that kept
    /// one-part names from leaving once also kept the validator's
    /// questions about `org` from leaving, and every signed name was
    /// then called forged; nothing but asking for real showed it.)
    #[test]
    #[ignore]
    fn live_the_verdicts_are_what_they_should_be() {
        let core = Core::new("cloudflare,quad9").unwrap();
        for (name, expected) in [
            ("ietf.org", Checked::Signed),
            ("www.cloudflare.com", Checked::Signed),
            ("no-such-name-zz9.ietf.org", Checked::Signed),
            ("google.com", Checked::Unsigned),
            ("dnssec-failed.org", Checked::Wrong),
            ("brokendnssec.net", Checked::Wrong),
        ] {
            let (verdict, why) = check(&core, name, wire::A);
            println!("{name}: {verdict:?} ({why})");
            assert_eq!(verdict, expected, "{name}");
            // And again, from what is kept.
            assert_eq!(check(&core, name, wire::A).0, expected, "{name}, again");
        }
    }

    /// Two resolvers that write down every question that reaches them,
    /// and say "no such name" to all of them, so that whoever asked
    /// goes on to ask whatever it would ask next.
    fn watched() -> (Arc<Core>, Arc<std::sync::Mutex<Vec<(String, u16)>>>) {
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let watcher = |seen: Arc<std::sync::Mutex<Vec<(String, u16)>>>| -> crate::ask::Asker {
            Box::new(move |sent: &[u8]| {
                let q = wire::question(sent).expect("what we send is a question");
                seen.lock().unwrap().push((q.name.clone(), q.kind));
                Ok(wire::no_name(sent, &q))
            })
        };
        (Core::of(vec![("one", watcher(seen.clone())), ("two", watcher(seen.clone()))]), seen)
    }

    /// What is asked for and is no kind of record ("any", signatures by
    /// themselves, the transfer of a zone and the like), while
    /// signatures are checked: declined here as "not implemented, not
    /// supported", never as "wrongly signed", and no resolver is asked.
    /// An asker that set "checking disabled", or a program not asked to
    /// check, sends the question on as any other. A name that stays
    /// here is still answered as one.
    #[test]
    fn what_is_no_kind_of_record_is_declined_here_and_nobody_is_accused() {
        let (core, seen) = watched();
        for kind in [46u16, 50, 249, 250, 251, 252, 253, 254, 255] {
            for signatures in [false, true] {
                let asked = wire::make_question("example.com", kind, signatures);
                let q = wire::question(&asked).expect("a question");
                let (outcome, reply, _, refused) = crate::serve::answered(&core, true, &asked, &q);
                assert_eq!(reply[3] & 0x0F, wire::NOT_IMPLEMENTED, "kind {kind}");
                assert_eq!(wire::reasons(&reply), vec![wire::NOT_SUPPORTED], "kind {kind}");
                assert_eq!((outcome.how, refused), (crate::ask::How::Here, false), "kind {kind}");
                // The asker's own number and question, and no records.
                assert_eq!((&reply[..2], &reply[12..q.end]), (&asked[..2], &asked[12..q.end]), "kind {kind}");
                assert_eq!(&reply[4..10], &[0, 1, 0, 0, 0, 0], "kind {kind}");
            }
        }
        assert!(seen.lock().unwrap().is_empty(), "a resolver was asked: {:?}", seen.lock().unwrap());

        // A name that stays here: "no such name", as for any other kind.
        let asked = wire::make_question("printer.local", 255, false);
        let (_, reply, _, _) = crate::serve::answered(&core, true, &asked, &wire::question(&asked).unwrap());
        assert_eq!(reply[3] & 0x0F, 3);
        assert!(seen.lock().unwrap().is_empty());

        // "Checking disabled" by the asker, and a program not asked to
        // check: the question goes to the resolvers.
        let mut asked = wire::make_question("example.com", 255, false);
        asked[3] |= 0x10;
        crate::serve::answered(&core, true, &asked, &wire::question(&asked).unwrap());
        assert_eq!(seen.lock().unwrap().last(), Some(&("example.com".to_string(), 255)));
        let before = seen.lock().unwrap().len();
        let asked = wire::make_question("example.org", 255, false);
        crate::serve::answered(&core, false, &asked, &wire::question(&asked).unwrap());
        assert!(seen.lock().unwrap().len() > before);
    }

    /// **A verdict kept is a verdict that still holds.** An answer
    /// judged once is given again from memory on that verdict, without
    /// the checking being done over; the asker gets the same records
    /// and the same word for them. But the verdict stands no longer
    /// than the signatures in the answer do: here the answer is good
    /// for minutes more, a signature in it ends in thirty seconds, and
    /// forty seconds on the answer must be judged afresh.
    #[test]
    fn a_verdict_is_kept_with_its_answer_and_no_longer_than_its_signatures_hold() {
        use crate::ask::How;
        let mut shown = Vec::new();
        for (which, text) in RECORDED {
            let r = recorded(text);
            // The recordings whose answer has a signature of its own in it.
            let Some(end) = r.answers.get(&(r.name.clone(), r.kind, true, true)).and_then(|answer| wire::soonest_signature_end(answer)) else { continue };
            let (answers, unanswered) = (Arc::new(r.answers.clone()), Arc::new(std::sync::atomic::AtomicUsize::new(0)));
            let core = Core::of(vec![("one", replaying(&answers, &unanswered)), ("two", replaying(&answers, &unanswered))]);
            // Asked as Windows asks, and to be told if it was checked.
            let mut asked = wire::make_question(&r.name, r.kind, false);
            asked[3] |= 0x20;
            let q = wire::question(&asked).unwrap();
            let judged = |core: &Arc<Core>| {
                let c = core.counts.lock().unwrap();
                (c.judged, c.judged_before)
            };
            // Half a minute before the first signature in the answer ends.
            STOPPED_AT.set(end as u64 - 30);
            let (_, first, _, refused) = crate::serve::answered(&core, true, &asked, &q);
            if refused || first[3] & 0x20 == 0 {
                // A signature higher up had ended before that: this
                // recording cannot show it.
                STOPPED_AT.set(0);
                continue;
            }
            assert_eq!(judged(&core), (1, 0), "{which}");

            // Again: from memory, not judged again, and the same to the asker.
            let (outcome, second, _, refused) = crate::serve::answered(&core, true, &asked, &q);
            assert_eq!((outcome.how, refused, judged(&core)), (How::Memory, false, (1, 1)), "{which}");
            assert_eq!(second[3] & 0x20, 0x20, "{which}: still said to be checked");
            assert_eq!(records_of(&first).iter().map(|(name, kind, _)| (name.clone(), *kind)).collect::<Vec<_>>(), records_of(&second).iter().map(|(name, kind, _)| (name.clone(), *kind)).collect::<Vec<_>>(), "{which}");
            assert_eq!(wire::answer(&first).unwrap().addresses, wire::answer(&second).unwrap().addresses, "{which}");

            // An asker that asks for the signatures gets the same
            // answer from memory, on the same verdict.
            let with_signatures = wire::make_question(&r.name, r.kind, true);
            let (outcome, signed, _, _) = crate::serve::answered(&core, true, &with_signatures, &wire::question(&with_signatures).unwrap());
            assert_eq!((outcome.how, judged(&core)), (How::Memory, (1, 2)), "{which}");
            assert!(records_of(&signed).iter().any(|(_, kind, _)| *kind == 46), "{which}: the signatures are in it");

            // Forty seconds on, by every clock. The answer is still
            // kept as good; the signature it rests on has ended. The
            // kept verdict must not be used: it is judged afresh.
            core.forward(Duration::from_secs(40));
            STOPPED_AT.set(end as u64 + 10);
            let (outcome, _, _, _) = crate::serve::answered(&core, true, &asked, &q);
            STOPPED_AT.set(0);
            if outcome.how == How::Memory {
                assert_eq!(judged(&core), (2, 2), "{which}: given on a verdict whose signature had ended");
                shown.push(which);
            }
        }
        assert!(!shown.is_empty(), "no recording had an answer kept for longer than forty seconds with a signature of its own");
    }

    /// **An alias is no proof about its target** (hickory's issue #4232,
    /// on real records). The recorded answer for a name that is an alias,
    /// asked for a kind its target does not have, with the proof about the
    /// target taken out: the denial records alone, and the denial records
    /// and the zone's SOA. What is left (the alias, and its signature) is
    /// genuine and signed. Either way it is wrong, never signed: the
    /// target may have such a record after all.
    #[test]
    fn an_alias_is_no_proof_about_its_target() {
        for which in ["alias-nodata-nsec", "alias-nodata-nsec3", "alias-nodata-wildcard"] {
            let r = recorded(RECORDED.iter().find(|(name, _)| *name == which).unwrap().1);
            let top = (r.name.clone(), r.kind, true, true);
            let message = Message::from_vec(&r.answers[&top]).unwrap();
            let denial = |kind: RecordType| matches!(kind, RecordType::NSEC | RecordType::NSEC3);
            let covers_denial = |x: &hickory_net::proto::rr::Record| match &x.data {
                hickory_net::proto::rr::RData::DNSSEC(hickory_net::proto::dnssec::rdata::DNSSECRData::RRSIG(sig)) => denial(sig.input().type_covered),
                _ => denial(x.record_type()),
            };
            for (what, keep_soa) in [("without the denial records", true), ("without them and the SOA", false)] {
                let mut stripped = message.clone();
                stripped.authorities.retain(|x| !covers_denial(x) && (keep_soa || x.record_type() != RecordType::SOA && !matches!(&x.data, hickory_net::proto::rr::RData::DNSSEC(hickory_net::proto::dnssec::rdata::DNSSECRData::RRSIG(sig)) if sig.input().type_covered == RecordType::SOA)));
                assert!(stripped.authorities.len() < message.authorities.len(), "{which}: nothing was taken out");
                let mut answers = r.answers.clone();
                answers.insert(top.clone(), stripped.to_vec().unwrap());
                assert_eq!(checked_from(&r, answers).0, Checked::Wrong, "{which}, {what}");
            }
        }
    }

    /// The recorded answer to a wildcard, given again for another name:
    /// the question and every record at the name asked for moved to
    /// `name`, all else as recorded (the signature over a wildcard's
    /// records is made over the wildcard, whatever name they are given
    /// for). The recording as it would read, and its answers.
    fn wildcard_answer_given_for(name: &str) -> (Recorded, Answers) {
        let r = recorded(RECORDED.iter().find(|(which, _)| *which == "wildcard-a").unwrap().1);
        let top = (r.name.clone(), r.kind, true, true);
        let asked = Name::from_ascii(format!("{}.", r.name)).unwrap();
        let given = Name::from_ascii(format!("{name}.")).unwrap();
        let mut message = Message::from_vec(&r.answers[&top]).unwrap();
        message.queries[0].set_name(given.clone());
        for record in message.answers.iter_mut().filter(|x| x.name == asked) {
            record.name = given.clone();
        }
        let mut answers = r.answers.clone();
        answers.remove(&top);
        answers.insert((name.to_string(), r.kind, true, true), message.to_vec().unwrap());
        (Recorded { time: r.time, name: name.to_string(), kind: r.kind, answers: Answers::new(), verdict: r.verdict }, answers)
    }

    /// **An answer made from a wildcard is good only where no closer name
    /// exists** (RFC 4035, 5.3.4; RFC 4592). The real `*.go-vip.net`
    /// answer, with the real NSEC from `thesuncouk.go-vip.net` to the
    /// zone's apex. Given for another name one label under the
    /// wildcard's parent that the NSEC covers, it holds. Given for a name
    /// under `thesuncouk.go-vip.net`, which that very NSEC shows exists,
    /// it must not: there the true answer is "no such name", and the
    /// wildcard was not the one to answer. hickory's own check called the
    /// first bogus and the second secure (rules.toml, "wildcard-answer,
    /// NSEC").
    #[test]
    fn a_wildcard_answers_only_where_no_closer_name_exists() {
        let (r, answers) = wildcard_answer_given_for("zz-another.go-vip.net");
        assert_eq!(checked_from(&r, answers), (Checked::Signed, 0), "a name one label under the wildcard's parent");
        let (r, answers) = wildcard_answer_given_for("x.thesuncouk.go-vip.net");
        assert_eq!(checked_from(&r, answers), (Checked::Wrong, 0), "a name under one that exists");
    }

    /// What the validator made of each CNAME it was given, in order. For
    /// a test that must see one record's proof where the verdict on the
    /// whole is also settled by something else.
    fn proofs_of_cnames(r: &Recorded, answers: Answers) -> Vec<(String, Proof)> {
        let (answers, unanswered) = (Arc::new(answers), Arc::new(std::sync::atomic::AtomicUsize::new(0)));
        let core = Core::of(vec![("one", replaying(&answers, &unanswered)), ("two", replaying(&answers, &unanswered))]);
        STOPPED_AT.set(r.time);
        let mut options = DnsRequestOptions::default();
        options.use_edns = true;
        options.edns_set_dnssec_ok = true;
        let name = Name::from_ascii(format!("{}.", r.name)).unwrap();
        let mut asked = validator(&core).lookup(Query::query(name, RecordType::from(r.kind)), options);
        let cnames = |records: &[hickory_net::proto::rr::Record]| records.iter().filter(|x| x.record_type() == RecordType::CNAME).map(|x| (x.name.to_ascii(), x.proof)).collect();
        let proofs = match wait(asked.next()) {
            Some(Ok(response)) => cnames(&response.answers),
            Some(Err(NetError::Dns(hickory_net::DnsError::Nsec { response, .. }))) => cnames(&response.answers),
            _ => Vec::new(),
        };
        STOPPED_AT.set(0);
        proofs
    }

    /// **A CNAME made from a DNAME is believed only if the DNAME makes
    /// it** (RFC 6672, 5.3.1). The CNAME is never signed; what vouches
    /// for it is the signed DNAME. So: its target changed by one letter,
    /// the DNAME taken out (with its signature), or a second CNAME put
    /// beside it, and it is wrong. Each is seen twice: in the verdict,
    /// and in the CNAME's own proof. The verdict alone would not show
    /// the rule: where the CNAME leads nowhere in the answer, the rule
    /// for a denial through an alias refuses it too; the proof is what
    /// stands when a forged CNAME leads to a zone the forger can show is
    /// unsigned. The bit-flip test cannot see any of this: it changes
    /// only what a signature covers, and nothing covers this CNAME.
    #[test]
    fn a_cname_made_from_a_dname_is_believed_only_if_the_dname_makes_it() {
        use hickory_net::proto::dnssec::rdata::DNSSECRData;
        use hickory_net::proto::rr::RData;
        let r = recorded(RECORDED.iter().find(|(which, _)| *which == "dname-a").unwrap().1);
        let top = (r.name.clone(), r.kind, true, true);
        assert_eq!(checked_from(&r, r.answers.clone()), (Checked::Signed, 0));
        assert_eq!(proofs_of_cnames(&r, r.answers.clone()), vec![("www.lancaster.ac.uk.".to_string(), Proof::Secure)]);
        // Its target's first letter changed: www.lancs.ac.uk to vww.lancs.ac.uk.
        let mut answers = r.answers.clone();
        let answer = answers.get_mut(&top).unwrap();
        let (_, _, data) = records_of(answer).into_iter().find(|(owner, kind, _)| *kind == 5 && owner == "www.lancaster.ac.uk.").expect("the CNAME");
        assert_eq!(answer[data.start + 1], b'w');
        answer[data.start + 1] = b'v';
        assert_eq!(proofs_of_cnames(&r, answers.clone()), vec![("www.lancaster.ac.uk.".to_string(), Proof::Bogus)], "a CNAME the DNAME does not make");
        assert_eq!(checked_from(&r, answers).0, Checked::Wrong, "a CNAME the DNAME does not make");
        // The DNAME and its signature taken out: the CNAME alone.
        let mut message = Message::from_vec(&r.answers[&top]).unwrap();
        let before = message.answers.len();
        message.answers.retain(|x| match &x.data {
            RData::DNSSEC(DNSSECRData::RRSIG(sig)) => sig.input().type_covered != RecordType::DNAME,
            _ => x.record_type() != RecordType::DNAME,
        });
        assert_eq!(message.answers.len(), before - 2);
        let mut answers = r.answers.clone();
        answers.insert(top.clone(), message.to_vec().unwrap());
        assert_eq!(checked_from(&r, answers).0, Checked::Wrong, "a CNAME with no DNAME to make it");
        // A second CNAME at the name, beside the one the DNAME makes: it
        // must not ride on the DNAME's proof.
        let mut message = Message::from_vec(&r.answers[&top]).unwrap();
        let mut other = message.answers.iter().find(|x| x.record_type() == RecordType::CNAME).unwrap().clone();
        other.data = RData::CNAME(hickory_net::proto::rr::rdata::CNAME(Name::from_ascii("elsewhere.example.").unwrap()));
        message.answers.insert(1, other);
        let mut answers = r.answers.clone();
        answers.insert(top.clone(), message.to_vec().unwrap());
        let proofs = proofs_of_cnames(&r, answers.clone());
        assert!(proofs.len() == 2 && proofs.iter().all(|(_, proof)| *proof == Proof::Bogus), "a second CNAME beside the one the DNAME makes: {proofs:?}");
        assert_eq!(checked_from(&r, answers).0, Checked::Wrong, "a second CNAME beside the one the DNAME makes");
    }

    /// **The validator trusts the root's keys held, and no others; and
    /// the root's key set is looked at on its way to it** (roots.rs).
    /// The recorded chain of `ietf-a`: with the keys built in, signed,
    /// and both keys seen at the time of the recording. Holding only the
    /// older key (20326, which the root's set still lists but no longer
    /// signs with), nothing signed holds: a copy never told of the newer
    /// key, the case IANA's file is for.
    #[test]
    fn the_validator_trusts_the_root_keys_held_and_looks_at_the_roots_set() {
        let r = recorded(RECORDED.iter().find(|(which, _)| *which == "ietf-a").unwrap().1);
        let checked_holding = |keep: &dyn Fn(&crate::roots::Held) -> bool, next_look: u64| {
            let (answers, unanswered) = (Arc::new(r.answers.clone()), Arc::new(std::sync::atomic::AtomicUsize::new(0)));
            let core = Core::of(vec![("one", replaying(&answers, &unanswered)), ("two", replaying(&answers, &unanswered))]);
            with_roots(&core, |roots| {
                roots.keys.held.retain(|h| keep(h));
                roots.next_look = next_look;
            });
            STOPPED_AT.set(r.time);
            let (verdict, _) = check(&core, &r.name, r.kind);
            STOPPED_AT.set(0);
            (verdict, core)
        };
        // Due at once: asked for because it was due, and seen.
        let (verdict, core) = checked_holding(&|_| true, 0);
        assert_eq!(verdict, Checked::Signed);
        with_roots(&core, |roots| {
            assert_eq!(roots.asked_when_due, 1);
            assert_eq!(roots.keys.held.len(), 2);
            assert!(roots.keys.held.iter().all(|h| h.last_seen == r.time), "{:?}", roots.keys.held.iter().map(|h| h.last_seen).collect::<Vec<_>>());
        });
        // Not due: seen all the same, on its way to the validator.
        let (_, core) = checked_holding(&|_| true, u64::MAX);
        with_roots(&core, |roots| {
            assert_eq!(roots.asked_when_due, 0);
            assert!(roots.keys.held.iter().all(|h| h.last_seen == r.time), "seen on its way to the validator: {:?}", roots.keys.held.iter().map(|h| h.last_seen).collect::<Vec<_>>());
        });
        let (verdict, _) = checked_holding(&|h| h.tag() == Some(20326), 0);
        assert!(matches!(verdict, Checked::Wrong | Checked::Unsettled), "{verdict:?}");
    }

    thread_local! {
        /// How many times IANA's file was fetched, on this thread.
        static FETCHED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    /// IANA's file and its signature as recorded on 2026-12-02.
    fn fetched_as_recorded(_: &Arc<Core>) -> Result<(Vec<u8>, Vec<u8>), String> {
        FETCHED.set(FETCHED.get() + 1);
        Ok((include_bytes!("recorded/iana/root-anchors.xml").to_vec(), include_bytes!("recorded/iana/root-anchors.p7s").to_vec()))
    }

    /// The same with one space more in the file: every key in it as it
    /// was, and ICANN's signature no longer over it.
    fn fetched_and_changed(core: &Arc<Core>) -> Result<(Vec<u8>, Vec<u8>), String> {
        let (xml, p7s) = fetched_as_recorded(core)?;
        Ok((String::from_utf8(xml).unwrap().replacen("<Zone>.</Zone>", "<Zone>.</Zone> ", 1).into_bytes(), p7s))
    }

    /// **A copy that can no longer check the root's key set learns its
    /// keys from IANA's file** (iana.rs; the owner's choice of
    /// 2026-12-02). Held: 20326 alone, which the root's set lists but no
    /// longer signs with. The file as recorded: 38696 learnt, and the
    /// name signed. The file one space off: not believed, nothing learnt,
    /// the name not signed, and not fetched again the same day. Learnt on
    /// the way to a validator already made: that validator is let go.
    #[test]
    fn a_copy_that_cannot_check_the_roots_set_learns_its_keys_from_ianas_file() {
        use crate::roots::State;
        let r = recorded(RECORDED.iter().find(|(which, _)| *which == "ietf-a").unwrap().1);
        let holding_20326 = |fetch: fn(&Arc<Core>) -> Result<(Vec<u8>, Vec<u8>), String>| {
            let (answers, unanswered) = (Arc::new(r.answers.clone()), Arc::new(std::sync::atomic::AtomicUsize::new(0)));
            let core = Core::of(vec![("one", replaying(&answers, &unanswered)), ("two", replaying(&answers, &unanswered))]);
            with_roots(&core, |roots| {
                roots.keys.held.retain(|h| h.tag() == Some(20326));
                roots.fetch_iana = fetch;
            });
            core
        };
        STOPPED_AT.set(r.time);
        FETCHED.set(0);
        let core = holding_20326(fetched_as_recorded);
        assert_eq!(check(&core, &r.name, r.kind).0, Checked::Signed);
        assert_eq!(FETCHED.get(), 1);
        with_roots(&core, |roots| {
            assert_eq!(roots.learnt_from_iana, 1);
            assert!(roots.keys.held.iter().any(|h| h.tag() == Some(38696) && h.state == State::Trusted));
        });

        FETCHED.set(0);
        let core = holding_20326(fetched_and_changed);
        assert!(matches!(check(&core, &r.name, r.kind).0, Checked::Wrong | Checked::Unsettled));
        with_roots(&core, |roots| assert_eq!(roots.learnt_from_iana, 0));
        assert_eq!(FETCHED.get(), 1);
        check(&core, &r.name, r.kind);
        assert_eq!(FETCHED.get(), 1, "once a day at most");

        let core = holding_20326(fetched_as_recorded);
        let _ = validator(&core);
        assert!(core.kept.lock().unwrap().is_some());
        looked_at_the_roots_keys(&core, &r.answers[&(String::new(), 48, true, true)]);
        STOPPED_AT.set(0);
        assert!(core.kept.lock().unwrap().is_none(), "keys learnt: the validator made with the old ones is let go");
    }

    /// **The root's key set is asked for when due, and no sooner** (RFC
    /// 5011, 2.3), whether or not the validator wants it: at once the
    /// first time, then not again before its query interval (a day, for
    /// the root's set: half its TTL of two days), then again; and when
    /// no answer holds, again an hour on.
    #[test]
    fn the_roots_key_set_is_asked_for_when_due_and_no_sooner() {
        let r = recorded(RECORDED.iter().find(|(which, _)| *which == "ietf-a").unwrap().1);
        let counted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = || counted.load(std::sync::atomic::Ordering::SeqCst);
        let counting = |answers: Answers| -> crate::ask::Asker {
            let inner = replaying(&Arc::new(answers), &Arc::new(std::sync::atomic::AtomicUsize::new(0)));
            let counted = counted.clone();
            Box::new(move |sent: &[u8]| {
                if wire::question(sent).is_some_and(|q| q.name.is_empty() && q.kind == 48) {
                    counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                }
                inner(sent)
            })
        };
        let core = Core::of(vec![("one", counting(r.answers.clone()))]);
        STOPPED_AT.set(r.time);
        look_at_the_roots_keys_if_due(&core);
        assert_eq!(count(), 1);
        assert_eq!(with_roots(&core, |roots| roots.next_look), r.time + 86_400);
        look_at_the_roots_keys_if_due(&core);
        assert_eq!(count(), 1, "not yet due");
        core.forward(Duration::from_secs(86_400));
        STOPPED_AT.set(r.time + 86_400);
        look_at_the_roots_keys_if_due(&core);
        assert_eq!(count(), 2, "a day on");
        // No answer for it: again in an hour.
        let mut without = r.answers.clone();
        without.retain(|(name, kind, _, _), _| !(name.is_empty() && *kind == 48));
        let core = Core::of(vec![("one", counting(without))]);
        STOPPED_AT.set(r.time);
        look_at_the_roots_keys_if_due(&core);
        STOPPED_AT.set(0);
        assert_eq!(with_roots(&core, |roots| roots.next_look), r.time + 3_600);
    }

    /// **What changes is written down; a change in which keys are trusted
    /// empties both memories.** A made-up root (roots.rs's tests): a new
    /// key seen, written down as waiting, the validator kept; seen again
    /// thirty days on, written down as trusted, and the validator and the
    /// memory of answers let go.
    #[test]
    fn a_change_in_the_root_keys_is_written_down_and_trusting_anew_empties_the_memories() {
        use crate::roots::tests::{key_set, Key};
        use crate::roots::{RootKeys, State};
        const T0: u64 = 1_800_000_000;
        let (a, b) = (Key::new(), Key::new());
        let (answers, unanswered) = (Arc::new(Answers::new()), Arc::new(std::sync::atomic::AtomicUsize::new(0)));
        let core = Core::of(vec![("one", replaying(&answers, &unanswered))]);
        let file = std::env::temp_dir().join(format!("resolvelab-root-keys-{}-{:?}.txt", std::process::id(), std::thread::current().id()));
        with_roots(&core, |roots| {
            roots.keys = RootKeys { held: vec![a.held(State::Trusted)] };
            roots.file = Some(file.clone());
        });
        let set = |at: u64| key_set(&[(&a, false), (&b, false)], &[(&a, false)], at, 3600).to_vec().unwrap();
        let _ = validator(&core);
        assert!(core.kept.lock().unwrap().is_some());

        STOPPED_AT.set(T0);
        looked_at_the_roots_keys(&core, &set(T0));
        let written = RootKeys::read(&std::fs::read_to_string(&file).unwrap()).unwrap();
        assert!(matches!(written.held[1].state, State::Waiting { .. }));
        assert_eq!(Some(written), with_roots(&core, |roots| Some(roots.keys.clone())));
        assert!(core.kept.lock().unwrap().is_some(), "nothing trusted changed: the validator is kept");

        STOPPED_AT.set(T0 + 30 * 86_400);
        looked_at_the_roots_keys(&core, &set(T0 + 30 * 86_400));
        STOPPED_AT.set(0);
        let written = RootKeys::read(&std::fs::read_to_string(&file).unwrap()).unwrap();
        assert_eq!(written.held[1].state, State::Trusted);
        assert!(core.kept.lock().unwrap().is_none(), "a key trusted anew: the validator is let go");
        let _ = std::fs::remove_file(&file);
    }

    /// **A second opinion.** Two resolvers, which agree that the name
    /// has no such record: the first to answer leaves out a record the
    /// proof needs (as DNS.SB was seen to do), the second sends it whole.
    /// The asker is given the whole answer, checked, and so is the next
    /// asker, from memory; with both short of the record, it is refused.
    #[test]
    fn when_the_first_answer_fails_its_check_the_others_are_judged() {
        let r = recorded(RECORDED.iter().find(|(name, _)| *name == "alias-nodata-wildcard").unwrap().1);
        let top = (r.name.clone(), r.kind, true, true);
        let whole = r.answers[&top].clone();
        let mut message = Message::from_vec(&whole).unwrap();
        let before = message.authorities.len();
        message.authorities.retain(|x| !x.name.is_wildcard());
        assert!(message.authorities.len() < before, "the recording has no wildcard's record to leave out");
        let short = message.to_vec().unwrap();
        let resolver = |answers: Answers, top_answer: Vec<u8>, wait: u64| -> crate::ask::Asker {
            let top = top.clone();
            Box::new(move |sent: &[u8]| {
                let q = wire::question(sent).expect("a question");
                let key = (q.name.clone(), q.kind, q.wants_signatures, q.unchecked);
                std::thread::sleep(Duration::from_millis(wait));
                if key == (top.0.clone(), top.1, true, true) {
                    let mut reply = top_answer.clone();
                    reply[..2].copy_from_slice(&sent[..2]);
                    return Ok(reply);
                }
                answers.get(&key).cloned().ok_or_else(|| anyhow::anyhow!("nothing recorded"))
            })
        };
        let mut asked = wire::make_question(&r.name, r.kind, false);
        asked[3] |= 0x20;
        let q = wire::question(&asked).unwrap();
        let top = (r.name.clone(), r.kind, true, true);
        for (both_short, expected) in [(false, true), (true, false)] {
            let second = if both_short { short.clone() } else { whole.clone() };
            let core = Core::of(vec![("short", resolver(r.answers.clone(), short.clone(), 0)), ("whole", resolver(r.answers.clone(), second, 40))]);
            STOPPED_AT.set(r.time);
            let (_, first, _, refused) = crate::serve::answered(&core, true, &asked, &q);
            let (_, again, _, refused_again) = crate::serve::answered(&core, true, &asked, &q);
            // And an asker that wants the signatures and proofs: it is
            // given what memory holds, so what memory holds can be seen.
            // It must be the answer that was judged good, the whole one,
            // with the record the short one lacks; not the short one with
            // the whole one's verdict on it. (The first writing of this
            // paired each answer judged with the wrong answer kept, and
            // the test did not look: found by a review of the commit.)
            let mut wants_proofs = wire::make_question(&r.name, r.kind, true);
            wants_proofs[3] |= 0x20;
            let (_, with_proofs, _, refused_proofs) = crate::serve::answered(&core, true, &wants_proofs, &wire::question(&wants_proofs).unwrap());
            STOPPED_AT.set(0);
            let given = |reply: &[u8], refused: bool| !refused && reply[3] & 0x0F == 0 && reply[3] & 0x20 != 0;
            assert_eq!((given(&first, refused), given(&again, refused_again)), (expected, expected), "both short: {both_short}");
            assert_eq!(core.counts.lock().unwrap().second_opinions, expected as u64, "both short: {both_short}");
            let has_the_wildcards_record = |m: &[u8]| m.windows(2).any(|w| w == [1, b'*']);
            assert!(has_the_wildcards_record(&whole) && !has_the_wildcards_record(&short));
            if expected {
                assert!(given(&with_proofs, refused_proofs), "both short: {both_short}");
                assert!(has_the_wildcards_record(&with_proofs), "the answer given from memory is not the one that was judged good");
            } else {
                assert!(!given(&with_proofs, refused_proofs), "both short: {both_short}");
            }
        }
        let _ = top;
    }

    /// **A signed answer is kept its hour, and no asker is told to keep
    /// it longer than that.** The records say an hour, and their
    /// signature's own TTL says so too. New, the asker is told a
    /// quarter of an hour: the memory took it before anything was known
    /// of its signatures. From memory, a thousand seconds on, what is
    /// left of the hour the signature earned it. The validator must be
    /// given the TTLs as they came for that (`Question::judging`): given
    /// the asker's, a quarter of an hour, it could say the answer is
    /// good for no longer.
    #[test]
    fn a_signed_answer_is_kept_its_hour_and_no_asker_is_told_longer() {
        let r = recorded(RECORDED.iter().find(|(which, _)| *which == "ed25519-a").unwrap().1);
        let (answers, unanswered) = (Arc::new(r.answers.clone()), Arc::new(std::sync::atomic::AtomicUsize::new(0)));
        let core = Core::of(vec![("one", replaying(&answers, &unanswered)), ("two", replaying(&answers, &unanswered))]);
        let asked = wire::make_question(&r.name, r.kind, false);
        let q = wire::question(&asked).unwrap();
        STOPPED_AT.set(r.time);
        let (_, first, _, refused) = crate::serve::answered(&core, true, &asked, &q);
        assert!(!refused);
        assert_eq!(wire::answer(&first).unwrap().keep, Some(900));
        core.later(Duration::from_secs(1000));
        STOPPED_AT.set(r.time + 1000);
        let (outcome, later, _, refused) = crate::serve::answered(&core, true, &asked, &q);
        STOPPED_AT.set(0);
        assert_eq!((outcome.how, refused), (crate::ask::How::Memory, false));
        let keep = wire::answer(&later).unwrap().keep.unwrap();
        assert!((2590..=2600).contains(&keep), "told to keep it {keep} s");
    }

    /// **Forgetting forgets both memories.** After a name is checked, the
    /// memory of answers holds it and the validator has checked its
    /// chain; after `forget_everything`, the memory is empty and the next
    /// check is made by a new validator, with nothing of the old one's.
    #[test]
    fn forgetting_empties_both_memories() {
        let r = recorded(RECORDED[0].1);
        let (answers, unanswered) = (Arc::new(r.answers.clone()), Arc::new(std::sync::atomic::AtomicUsize::new(0)));
        let core = Core::of(vec![("one", replaying(&answers, &unanswered)), ("two", replaying(&answers, &unanswered))]);
        STOPPED_AT.set(r.time);
        assert_eq!(check(&core, &r.name, r.kind).0, Checked::Signed);
        let made = || core.validators_made.load(std::sync::atomic::Ordering::SeqCst);
        assert_eq!((made(), core.memory().0 > 0), (1, true));
        assert_eq!(check(&core, &r.name, r.kind).0, Checked::Signed);
        assert_eq!(made(), 1, "the same validator, while nothing is forgotten");
        core.forget_everything();
        assert_eq!(core.memory().0, 0);
        assert_eq!(check(&core, &r.name, r.kind).0, Checked::Signed);
        STOPPED_AT.set(0);
        assert_eq!(made(), 2, "a new validator after forgetting");
    }

    /// **A record that fails, among those that prove a name is not
    /// there, makes the answer wrong**, even where the proof is one the
    /// rules call insecure (opt-out). A recorded opt-out answer with one
    /// more NSEC3 record slipped in (a copy of one of its own under
    /// another name, with the copy's signature, which therefore fails):
    /// wrong, not unsigned. Without the check in `check_for` it was
    /// called unsigned (seen).
    #[test]
    fn a_record_that_fails_in_an_insecure_denial_makes_it_wrong() {
        let r = recorded(RECORDED.iter().find(|(name, _)| *name == "opt-out-no-name").unwrap().1);
        let top = (r.name.clone(), r.kind, true, true);
        let mut message = Message::from_vec(&r.answers[&top]).unwrap();
        let owner = message.authorities.iter().find(|x| x.record_type() == RecordType::NSEC3).unwrap().name.clone();
        let other = Name::from_ascii(format!("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.{}", owner.base_name())).unwrap();
        let copies: Vec<_> = message.authorities.iter().filter(|x| x.name == owner).cloned().map(|mut x| {
            x.name = other.clone();
            x
        }).collect();
        assert_eq!(copies.len(), 2, "the NSEC3 record and its signature");
        message.authorities.extend(copies);
        let mut answers = r.answers.clone();
        answers.insert(top.clone(), message.to_vec().unwrap());
        assert_eq!(checked_from(&r, answers).0, Checked::Wrong);
    }

    /// **A proof with a record missing is no proof.** A recorded answer
    /// for a name that is not there, proved with NSEC3 whose Opt-Out flag
    /// is set, with each of its NSEC3 records left out in turn (with its
    /// signature; what is left is signed as it came): never called
    /// signed. (Written to reach hickory's second way of proving such a
    /// name, for a name right under the zone's apex sent without the
    /// apex's own record, and its rule in rules.toml. It does not: with
    /// the apex's record goes the proof about the wildcard, and every
    /// case comes out wrong. No zone was seen to send the answer that
    /// way takes; that rule stands on the RFC alone.)
    #[test]
    fn an_opt_out_proof_is_never_called_signed_with_any_of_its_records_left_out() {
        let r = recorded(RECORDED.iter().find(|(name, _)| *name == "opt-out-no-name").unwrap().1);
        let top = (r.name.clone(), r.kind, true, true);
        let message = Message::from_vec(&r.answers[&top]).unwrap();
        let owners: Vec<Name> = message.authorities.iter().filter(|x| x.record_type() == RecordType::NSEC3).map(|x| x.name.clone()).collect();
        assert!(owners.len() >= 2, "{owners:?}");
        let mut verdicts = Vec::new();
        for owner in &owners {
            let mut fewer = message.clone();
            fewer.authorities.retain(|x| x.name != *owner);
            let mut answers = r.answers.clone();
            answers.insert(top.clone(), fewer.to_vec().unwrap());
            let (verdict, _) = checked_from(&r, answers);
            assert_ne!(verdict, Checked::Signed, "{owner} left out");
            verdicts.push(verdict);
        }
        assert_eq!(verdicts.len(), owners.len());
    }

    /// Asking ahead for what the checking will need: exactly the
    /// questions the validator was seen to ask (the recorded chains),
    /// about the name and the zones above it and nothing else; at once
    /// and not in a row; nothing twice; and never for a name that stays
    /// here, by any way in.
    #[test]
    fn the_chain_is_asked_for_at_once_and_gives_nothing_new_away() {
        let asked_of = |core: &Arc<Core>, name: &str| {
            chain_at_once(core, name);
            core.fetched();
        };
        // Two resolvers that write down every question and give an
        // answer that is kept: one record, good for five minutes.
        // (`watched` says "no such name" with nothing to keep it by.)
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let keeping = |seen: Arc<std::sync::Mutex<Vec<(String, u16)>>>| -> crate::ask::Asker {
            Box::new(move |sent: &[u8]| {
                let q = wire::question(sent).expect("what we send is a question");
                seen.lock().unwrap().push((q.name.clone(), q.kind));
                let mut reply = sent[..q.end].to_vec();
                reply[2..12].copy_from_slice(&[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
                reply.extend_from_slice(&[0xC0, 12]);
                reply.extend_from_slice(&q.kind.to_be_bytes());
                reply.extend_from_slice(&[0, 1, 0, 0, 1, 44, 0, 4, 1, 2, 3, 4]);
                Ok(reply)
            })
        };
        let core = Core::of(vec![("one", keeping(seen.clone())), ("two", keeping(seen.clone()))]);
        asked_of(&core, "www.Example.com");
        let mut put: Vec<(String, u16)> = seen.lock().unwrap().clone();
        put.sort();
        put.dedup();
        let mut expected: Vec<(String, u16)> = [("", 48), ("com", 43), ("com", 48), ("example.com", 43), ("example.com", 48), ("www.example.com", 43), ("www.example.com", 48)].map(|(name, kind)| (name.to_string(), kind)).to_vec();
        expected.sort();
        assert_eq!(put, expected);
        // Each of the two resolvers was asked each thing once.
        assert_eq!(seen.lock().unwrap().len(), 2 * expected.len());
        // What a recorded check really asked for beyond the answer
        // itself is what this asks for: no more, and (for a name that
        // is there) no less. Except where the name is an alias: then
        // the validator also wants the keys of the alias target's zones,
        // which nobody can know before the answer is in. Not asked ahead
        // (yet): those are still asked one after another (README,
        // 2026-12-01, "the chain of keys asked for at once").
        for (which, text) in RECORDED {
            let r = recorded(text);
            let needed: std::collections::BTreeSet<(String, u16)> = r.answers.keys().filter(|(name, kind, _, _)| !(*name == r.name && *kind == r.kind)).map(|(name, kind, _, _)| (name.clone(), *kind)).collect();
            let ahead: std::collections::BTreeSet<(String, u16)> = chain_of(&r.name).into_iter().collect();
            let through_an_alias = r.answers.get(&(r.name.clone(), r.kind, true, true)).is_some_and(|answer| records_of(answer).iter().any(|(_, kind, _)| *kind == 5));
            assert!(needed.is_subset(&ahead) || through_an_alias, "{which}: the validator asked for {:?}, which is not asked ahead", needed.difference(&ahead).collect::<Vec<_>>());
            assert!(ahead.iter().all(|(zone, _)| zone.is_empty() || r.name == *zone || r.name.ends_with(&format!(".{zone}"))), "{which}: {ahead:?}");
        }

        // Again, and a neighbour: what is in memory is not asked for.
        seen.lock().unwrap().clear();
        asked_of(&core, "www.example.com");
        assert!(seen.lock().unwrap().is_empty(), "{:?}", seen.lock().unwrap());
        asked_of(&core, "mail.example.com");
        let mut put: Vec<(String, u16)> = seen.lock().unwrap().clone();
        put.sort();
        put.dedup();
        assert_eq!(put, vec![("mail.example.com".to_string(), 43), ("mail.example.com".to_string(), 48)]);

        // A name of very many parts: a bounded number of questions.
        let long = (0..34).map(|i| format!("p{i}")).collect::<Vec<_>>().join(".") + ".example";
        assert_eq!(chain_of(&long).len(), 1 + 2 * CHAIN_AHEAD);

        // At once: seven questions of resolvers that take 250 ms each
        // are over in about 250 ms, not 1,750. (Wide apart, so that a
        // computer busy with something else does not blur the two.)
        let slow = || -> crate::ask::Asker {
            Box::new(|sent: &[u8]| {
                std::thread::sleep(std::time::Duration::from_millis(250));
                Ok(wire::no_name(sent, &wire::question(sent).unwrap()))
            })
        };
        let core = Core::of(vec![("one", slow()), ("two", slow())]);
        let began = std::time::Instant::now();
        asked_of(&core, "www.example.net");
        assert!(began.elapsed() < std::time::Duration::from_millis(1100), "{:?}", began.elapsed());

        // Names that stay here: nothing is asked, by the function
        // itself or by the whole way in with checking on.
        let (core, seen) = watched();
        core.chain_at_once.store(true, std::sync::atomic::Ordering::Relaxed);
        for name in ["nas", "printer.local", "wpad", "tv.home.arpa", "localhost", "1.0.0.10.in-addr.arpa", "example.alt"] {
            asked_of(&core, name);
            for kind in [1u16, 28, 43, 48] {
                let asked = wire::make_question(name, kind, false);
                crate::serve::answered(&core, true, &asked, &wire::question(&asked).unwrap());
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
        assert!(seen.lock().unwrap().is_empty(), "{:?}", seen.lock().unwrap());

        // And through the whole way in, for a name that does leave: the
        // chain is asked for, about that name and its parents alone.
        let asked = wire::make_question("shop.example.org", 1, false);
        crate::serve::answered(&core, true, &asked, &wire::question(&asked).unwrap());
        std::thread::sleep(std::time::Duration::from_millis(100));
        let put = seen.lock().unwrap().clone();
        assert!(put.contains(&("org".to_string(), 43)) && put.contains(&("shop.example.org".to_string(), 1)), "{put:?}");
        assert!(put.iter().all(|(name, _)| name.is_empty() || "shop.example.org" == name || "shop.example.org".ends_with(&format!(".{name}"))), "{put:?}");
    }

    /// Names that belong to this computer or its network, in every
    /// spelling and asked for in every way, with the checking of
    /// signatures on: not one question may reach a resolver. This is
    /// the whole path (the deciding, the memory, the validator and what
    /// the validator asks on its own account), not the rule alone.
    #[test]
    fn what_is_local_never_reaches_a_resolver() {
        let (core, seen) = watched();
        // A, AAAA, PTR, TXT, MX, CNAME, SRV, SVCB, HTTPS, "any", and
        // what is asked of a zone: NS, SOA, DS, DNSKEY.
        let kinds = [1u16, 28, 12, 16, 15, 5, 33, 64, 65, 255, 2, 6, 43, 48];
        let local = [
            "printer", "nas", "desktop-abc123", "wpad", "intranet", "localhost",
            "wpad.example.com", "wpad.corp.example.com",
            "foo.localhost", "a.b.localhost", "nas.local", "_ipp._tcp.local", "x.invalid", "a.test", "abcdefghijklmnop.onion",
            "tv.home.arpa", "db.internal", "pc.lan", "router.home", "intranet.corp", "smtp.mail", "host.mshome.net", "wpad.mshome.net",
            "example.alt", "_dns.resolver.arpa", "resolver.arpa",
            "1.0.0.10.in-addr.arpa", "5.1.168.192.in-addr.arpa", "1.0.16.172.in-addr.arpa", "1.0.0.127.in-addr.arpa", "1.1.254.169.in-addr.arpa",
            "1.0.64.100.in-addr.arpa", "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.e.f.ip6.arpa", "0.0.d.f.ip6.arpa",
        ];
        let mut asked_for = 0;
        for name in local {
            for spelling in [name.to_string(), name.to_uppercase(), format!("{}{}", name[..1].to_uppercase(), &name[1..])] {
                for kind in kinds {
                    for signatures in [false, true] {
                        let asked = wire::make_question(&spelling, kind, signatures);
                        let q = wire::question(&asked).expect("a question");
                        let outcome = core.resolve(&asked, &q);
                        assert_eq!(outcome.how, crate::ask::How::Here, "{spelling} kind {kind}");
                        asked_for += 1;
                    }
                    // And as the program does when it checks signatures.
                    check(&core, &spelling, kind);
                }
            }
        }
        let left = seen.lock().unwrap().clone();
        assert!(left.is_empty(), "{} questions reached a resolver, of {asked_for} put; the first: {:?}", left.len(), &left[..left.len().min(12)]);

        // So that the empty list means something: a public name does
        // reach them, and while it is checked nothing is asked about
        // but that name and the zones above it.
        check(&core, "www.example.com", wire::A);
        let left = seen.lock().unwrap().clone();
        assert!(left.iter().any(|(name, _)| name == "www.example.com"), "{left:?}");
        for (name, kind) in &left {
            assert!(["www.example.com", "example.com", "com", ""].contains(&name.as_str()), "asked about {name} (kind {kind}) while checking www.example.com");
        }
    }

    // ---- Chains of signatures as they really were, checked again and
    // tampered with (2026-12-01). ----

    /// Recorded by `resolvelab record quad9 <file> <name> <kind>`: every
    /// answer the checking of one name used, from the root's keys down.
    /// Between them: RSA/SHA-256 (the root), ECDSA P-256 (com, net,
    /// cloudflare.com, nl), RSA/SHA-512, ECDSA P-384, Ed25519. Names
    /// that are there; names that are not, proved in three ways (the
    /// old way, NSEC; the hashed way, NSEC3; and the short way large
    /// operators now use, where "not there" is said as "there, with
    /// nothing": RFC 9824); and names with nothing of the kind asked
    /// for, proved in the first two.
    const RECORDED: [(&str, &str); 21] = [
        ("cloudflare-a", include_str!("recorded/cloudflare-a.txt")),
        ("cloudflare-txt", include_str!("recorded/cloudflare-txt.txt")),
        ("ietf-a", include_str!("recorded/ietf-a.txt")),
        ("ietf-no-name", include_str!("recorded/ietf-no-name.txt")),
        ("ed25519-a", include_str!("recorded/ed25519-a.txt")),
        ("p384-a", include_str!("recorded/p384-a.txt")),
        ("rsasha512-a", include_str!("recorded/rsasha512-a.txt")),
        ("nsec-no-name", include_str!("recorded/nsec-no-name.txt")),
        ("nsec3-no-name", include_str!("recorded/nsec3-no-name.txt")),
        ("nsec-nothing", include_str!("recorded/nsec-nothing.txt")),
        ("nsec3-nothing", include_str!("recorded/nsec3-nothing.txt")),
        // A name that is not there, in a zone signed with two algorithms
        // at once (debian.org): every set of records has two signatures
        // or three, and one that holds is enough (RFC 6840, 5.4).
        ("two-signatures-no-name", include_str!("recorded/two-signatures-no-name.txt")),
        // A name that is an alias, asked for a kind its target does not
        // have: the alias, then the proof of that for the target, in the
        // target's zone. Refused as wrongly signed until 2026-12-02
        // (hickory checked the proof for the name asked; rules.toml).
        // With NSEC (Cloudflare's), with NSEC3, and with a wildcard at
        // the target that has no such record.
        ("alias-nodata-nsec", include_str!("recorded/alias-nodata-nsec.txt")),
        ("alias-nodata-nsec3", include_str!("recorded/alias-nodata-nsec3.txt")),
        ("alias-nodata-wildcard", include_str!("recorded/alias-nodata-wildcard.txt")),
        // A name that is not there under a top zone that proves it with
        // NSEC3 whose Opt-Out flag is set: an answer, but not a checked
        // one (RFC 5155, 9.2). Called signed until 2026-12-02 (rules.toml).
        ("opt-out-no-name", include_str!("recorded/opt-out-no-name.txt")),
        // The same where the zone does not send the record of the closest
        // encloser, the zone's apex (a second way through hickory's code).
        ("opt-out-no-name-apex", include_str!("recorded/opt-out-no-name-apex.txt")),
        // Answers made from a wildcard (RFC 4592; RFC 4035, 5.3.4): a name
        // one label under it, with NSEC (go-vip.net), and the same reached
        // through an alias (www.nasa.gov); refused as wrongly signed until
        // 2026-12-02 (rules.toml, "wildcard-answer"). And one with NSEC3,
        // where the wildcard is itself an alias (forpsi.com), which held.
        ("wildcard-a", include_str!("recorded/wildcard-a.txt")),
        ("alias-wildcard-a", include_str!("recorded/alias-wildcard-a.txt")),
        ("nsec3-wildcard-a", include_str!("recorded/nsec3-wildcard-a.txt")),
        // A name reached through a DNAME (RFC 6672): the DNAME signed, the
        // CNAME made from it not (it never is). Refused until 2026-12-02
        // (rules.toml, "dname").
        ("dname-a", include_str!("recorded/dname-a.txt")),
    ];

    type Answers = std::collections::BTreeMap<(String, u16, bool, bool), Vec<u8>>;

    struct Recorded {
        /// When it was recorded: the time the signatures were in date.
        time: u64,
        name: String,
        kind: u16,
        answers: Answers,
        /// What it was found to be when it was recorded: signed, or
        /// proved to be unsigned (an answer that was wrongly signed or
        /// could not be settled is not recorded).
        verdict: Checked,
    }

    fn recorded(text: &str) -> Recorded {
        let mut r = Recorded { time: 0, name: String::new(), kind: 0, answers: Answers::new(), verdict: Checked::Unsettled };
        for line in text.lines().filter(|l| !l.starts_with('#') && !l.is_empty()) {
            let words: Vec<&str> = line.split(' ').collect();
            match words.as_slice() {
                ["time", time] => r.time = time.parse().unwrap(),
                ["asked", name, kind] => (r.name, r.kind) = (name.to_string(), kind.parse().unwrap()),
                ["verdict", "Signed"] => r.verdict = Checked::Signed,
                ["verdict", "Unsigned"] => r.verdict = Checked::Unsigned,
                ["verdict", verdict] => panic!("recorded when it did not check: {verdict}"),
                [name, kind, signatures, unchecked, hex] => {
                    let bytes = (0..hex.len() / 2).map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap()).collect();
                    let name = if *name == "." { String::new() } else { name.to_string() };
                    r.answers.insert((name, kind.parse().unwrap(), *signatures == "1", *unchecked == "1"), bytes);
                }
                _ => panic!("a line that is not understood: {line}"),
            }
        }
        r
    }

    /// A resolver that says what was recorded, and counts the questions
    /// it has no answer to.
    fn replaying(answers: &Arc<Answers>, unanswered: &Arc<std::sync::atomic::AtomicUsize>) -> crate::ask::Asker {
        let (answers, unanswered) = (answers.clone(), unanswered.clone());
        Box::new(move |sent: &[u8]| {
            let q = wire::question(sent).expect("what we send is a question");
            match answers.get(&(q.name.clone(), q.kind, q.wants_signatures, q.unchecked)) {
                Some(reply) => Ok(reply.clone()),
                None => {
                    unanswered.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    anyhow::bail!("nothing recorded for {} kind {}", q.name, q.kind)
                }
            }
        })
    }

    /// Check the recorded name against these answers, with the clock
    /// stopped at the time of recording. The verdict, and how many
    /// questions had no recorded answer.
    fn checked_from(r: &Recorded, answers: Answers) -> (Checked, usize) {
        let (answers, unanswered) = (Arc::new(answers), Arc::new(std::sync::atomic::AtomicUsize::new(0)));
        let core = Core::of(vec![("one", replaying(&answers, &unanswered)), ("two", replaying(&answers, &unanswered))]);
        STOPPED_AT.set(r.time);
        let (verdict, _) = check(&core, &r.name, r.kind);
        STOPPED_AT.set(0);
        (verdict, unanswered.load(std::sync::atomic::Ordering::SeqCst))
    }

    /// A name in a message, pointers followed, in lower case.
    fn name_at(m: &[u8], mut at: usize) -> Option<String> {
        let (mut name, mut hops) = (String::new(), 0);
        loop {
            let length = *m.get(at)? as usize;
            if length == 0 {
                return Some(name);
            }
            if length & 0xC0 == 0xC0 {
                at = (length & 0x3F) << 8 | *m.get(at + 1)? as usize;
                hops += 1;
                if hops > 20 {
                    return None;
                }
                continue;
            }
            name.push_str(&String::from_utf8_lossy(m.get(at + 1..at + 1 + length)?).to_ascii_lowercase());
            name.push('.');
            at += 1 + length;
        }
    }

    /// The records among an answer's answers and its authority's
    /// records: owner, kind, and where the data is.
    fn records_of(m: &[u8]) -> Vec<(String, usize, std::ops::Range<usize>)> {
        let count = |at: usize| u16::from_be_bytes([m[at], m[at + 1]]) as usize;
        let past_name = |mut at: usize| {
            while m[at] != 0 && m[at] & 0xC0 != 0xC0 {
                at += 1 + m[at] as usize;
            }
            at + if m[at] == 0 { 1 } else { 2 }
        };
        let mut at = 12;
        for _ in 0..count(4) {
            at = past_name(at) + 4;
        }
        let mut records = Vec::new();
        for _ in 0..count(6) + count(8) {
            let owner = name_at(m, at).unwrap();
            at = past_name(at);
            let data = at + 10..at + 10 + count(at + 8);
            records.push((owner, count(at), data.clone()));
            at = data.end;
        }
        records
    }

    /// A key's tag (RFC 4034, appendix B): the number by which a
    /// signature and a parent's DS record name the key they mean.
    fn tag_of(key: &[u8]) -> u16 {
        let mut sum: u32 = key.iter().enumerate().map(|(i, &b)| if i % 2 == 0 { (b as u32) << 8 } else { b as u32 }).sum();
        sum += (sum >> 16) & 0xFFFF;
        sum as u16
    }

    /// Is every key of this zone vouched for from above, by a DS record
    /// of its parent's? Then nothing rests on the signature the keys
    /// carry over themselves, and spoiling it rightly changes nothing:
    /// hickory judges each key against the DS records first
    /// (`verify_dnskey_rrset`), and needs that signature only to take
    /// on keys the parent does not name. (Found by this test: a zone
    /// with one key, the key in its parent's DS record, a bit changed
    /// in the keys' own signature, and the name still called signed.
    /// Read in hickory's source before it was believed.)
    fn every_key_vouched_for(answers: &Answers, zone: &str) -> bool {
        let of = |kind: u16| answers.iter().find(|(key, _)| key.0 == zone && key.1 == kind).map(|(_, m)| m);
        let (Some(keys), Some(vouchers)) = (of(48), of(43)) else { return false };
        let vouched: Vec<u16> = records_of(vouchers).iter().filter(|(_, kind, _)| *kind == 43).map(|(_, _, data)| u16::from_be_bytes([vouchers[data.start], vouchers[data.start + 1]])).collect();
        let tags: Vec<u16> = records_of(keys).iter().filter(|(_, kind, _)| *kind == 48).map(|(_, _, data)| tag_of(&keys[data.clone()])).collect();
        !tags.is_empty() && tags.iter().all(|tag| vouched.contains(tag))
    }

    /// Where the signed things are in an answer: for each record among
    /// the answers and the authority's records, the bytes of its data.
    /// A signature's own data is left out where the same records carry
    /// another signature too (either alone is enough, so spoiling one
    /// rightly changes nothing), and, with `but_the_keys_own`, where it
    /// is the signature of a zone's keys over themselves.
    fn signed_bytes(m: &[u8], but_the_keys_own: bool) -> Vec<std::ops::Range<usize>> {
        let covers = |data: &std::ops::Range<usize>| u16::from_be_bytes([m[data.start], m[data.start + 1]]) as usize;
        let records = records_of(m);
        let signatures = |owner: &str, covered: usize| records.iter().filter(|(o, kind, data)| *kind == 46 && o == owner && covers(data) == covered).count();
        records
            .iter()
            .filter(|(owner, kind, data)| *kind != 46 || (signatures(owner, covers(data)) == 1 && !(but_the_keys_own && covers(data) == 48)))
            .map(|(_, _, data)| data.clone())
            .collect()
    }

    /// The recordings check now as they did when they were made, from
    /// nothing but what is in the files: no question goes unanswered,
    /// and nothing outside is asked.
    #[test]
    fn recorded_chains_check_as_they_did() {
        for (which, text) in RECORDED {
            let r = recorded(text);
            assert_eq!(checked_from(&r, r.answers.clone()), (r.verdict, 0), "{which}");
            // A day before they were signed, and a year after: not in date.
            for (when, what) in [(r.time - 40 * 86_400, "long before"), (r.time + 365 * 86_400, "a year after")] {
                let moved = Recorded { time: when, name: r.name.clone(), kind: r.kind, answers: Answers::new(), verdict: r.verdict };
                assert_eq!(checked_from(&moved, r.answers.clone()).0, Checked::Wrong, "{which}, {what}");
            }
        }
    }

    /// The letters of names inside a record's data, where the name is
    /// one that is signed in lower case whatever its spelling: the
    /// signer's name in a signature, and the two names at the head of
    /// a zone's SOA record (RFC 4034, 6.2). Changing the case of one of
    /// those letters changes nothing that was signed. (Found by the
    /// test of every bit: `com` spelt `Com` as the signer of
    /// cloudflare.com's DS record, and the name still called signed.
    /// Rightly: it is the same name.) And the target of an alias: CNAME
    /// is in the same list (RFC 4034, 6.2, 3: "all uppercase US-ASCII
    /// letters in the DNS names contained within the RDATA are replaced
    /// by the corresponding lowercase"). Found the same way, 2026-12-02:
    /// the first recordings with an alias in them, `www.iana.org`'s
    /// target spelt `Www.iana.org...`, still called signed. (Not NSEC:
    /// RFC 6840, 5.1, takes it off that list.)
    fn letters_of_names(m: &[u8]) -> Vec<usize> {
        let mut letters = Vec::new();
        for (_, kind, data) in records_of(m) {
            let (mut at, names) = match kind {
                46 => (data.start + 18, 1),
                6 => (data.start, 2),
                5 => (data.start, 1),
                _ => continue,
            };
            for _ in 0..names {
                while at < data.end && m[at] != 0 && m[at] & 0xC0 != 0xC0 {
                    let label = at + 1..at + 1 + m[at] as usize;
                    letters.extend(label.clone().filter(|&i| i < data.end && m[i].is_ascii_alphabetic()));
                    at = label.end;
                }
                at += if at < data.end && m[at] == 0 { 1 } else { 2 };
            }
        }
        letters
    }

    #[derive(Default)]
    struct Tampering {
        tried: usize,
        /// By verdict (`Checked as usize`).
        verdicts: [usize; 4],
        /// Left alone: only the case of a letter in a name, or anything
        /// else that reads back as the same records.
        only_case: usize,
        /// Changes after which the name was not refused: each a hole,
        /// or a kind of change that rightly makes no difference and is
        /// not yet known to this test.
        let_through: Vec<String>,
        /// The first change that ended in each verdict: which
        /// recording, which answer, which byte and bit.
        first: [Option<(&'static str, (String, u16, bool, bool), usize, u8)>; 4],
        /// The first change that could not be settled and left the
        /// changed answer still a message that can be read and written
        /// out again: then only the verdict stands between it and the
        /// asker. (Most changes that cannot be settled make the answer
        /// unreadable, and those are stopped a second time when it
        /// comes to making the asker's answer out of them.)
        unsettled_readable: Option<(&'static str, (String, u16, bool, bool), usize, u8)>,
        /// How many of those there were.
        unsettled_readable_count: usize,
    }

    /// One bit changed, anywhere in anything that is signed, in any
    /// answer of the chain: the name must not be called signed, and
    /// must not be called unsigned either (which would let whatever was
    /// put in its place through). `every`: every bit there is; if not,
    /// so many to each answer, spread by a generator with a fixed seed.
    fn tampered(every: bool, to_each: usize) -> Tampering {
        let mut seed = 0x9E37_79B9_7F4A_7C15u64;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let mut t = Tampering::default();
        // RESOLVELAB_TAMPER_ONLY: these recordings only (by name, with
        // commas between), to look into one without waiting for all.
        let only = std::env::var("RESOLVELAB_TAMPER_ONLY").ok();
        for (which, text) in RECORDED {
            if only.as_deref().is_some_and(|only| !only.split(',').any(|name| name == which)) {
                continue;
            }
            let r = recorded(text);
            for (key, answer) in &r.answers {
                let places: Vec<usize> = signed_bytes(answer, key.1 == 48 && every_key_vouched_for(&r.answers, &key.0)).into_iter().flatten().collect();
                assert!(!places.is_empty() || answer.len() < 60, "{which}: nothing signed found in the answer for {key:?}");
                let letters = letters_of_names(answer);
                let bits: Vec<(usize, u8)> = if every {
                    places.iter().flat_map(|&at| (0..8).map(move |bit| (at, bit))).collect()
                } else {
                    (0..to_each.min(places.len() * 8)).map(|_| (places[next() as usize % places.len()], (next() % 8) as u8)).collect()
                };
                for (at, bit) in bits {
                    if bit == 5 && letters.contains(&at) {
                        t.only_case += 1;
                        continue;
                    }
                    let mut answers = r.answers.clone();
                    answers.get_mut(key).unwrap()[at] ^= 1 << bit;
                    // A change that reads back as the very same records is
                    // no change: another pointer to the same name, or the
                    // case of a letter where names are compared without
                    // it. (Found 2026-12-02: in `opt-out-no-name`, the low
                    // byte of a pointer inside the SOA's data, which led
                    // to the same name another way, and the SOA rightly
                    // still called signed.)
                    if let (Ok(before), Ok(after)) = (Message::from_vec(answer), Message::from_vec(&answers[key])) {
                        if before.answers == after.answers && before.authorities == after.authorities && before.additionals == after.additionals {
                            t.only_case += 1;
                            continue;
                        }
                    }
                    let (verdict, _) = checked_from(&r, answers);
                    t.tried += 1;
                    t.verdicts[verdict as usize] += 1;
                    t.first[verdict as usize].get_or_insert((which, key.clone(), at, bit));
                    if verdict == Checked::Unsettled {
                        let mut changed = answer.clone();
                        changed[at] ^= 1 << bit;
                        if Message::from_vec(&changed).is_ok_and(|m| m.to_vec().is_ok()) {
                            t.unsettled_readable.get_or_insert((which, key.clone(), at, bit));
                            t.unsettled_readable_count += 1;
                        }
                    }
                    if !matches!(verdict, Checked::Wrong | Checked::Unsettled) {
                        let record = records_of(answer).into_iter().find(|(_, _, data)| data.contains(&at)).map(|(owner, kind, data)| format!("a record of kind {kind} of {owner}, byte {} of its data ({:#04x})", at - data.start, answer[at]));
                        t.let_through.push(format!("{which}: the answer for {} kind {}: {}, bit {bit}: called {verdict:?}", if key.0.is_empty() { "the root" } else { &key.0 }, key.1, record.unwrap_or_default()));
                    }
                }
            }
        }
        t
    }

    fn said_of(t: &Tampering, began: std::time::Instant) -> String {
        format!(
            "{} changes of one bit: {} called wrong, {} could not be settled ({} of those still readable), {} let through; {} more left alone as only the case of a letter in a name; {:?}",
            t.tried,
            t.verdicts[Checked::Wrong as usize],
            t.verdicts[Checked::Unsettled as usize],
            t.unsettled_readable_count,
            t.let_through.len(),
            t.only_case,
            began.elapsed()
        )
    }

    #[test]
    fn nothing_tampered_with_is_called_signed_or_unsigned() {
        let began = std::time::Instant::now();
        let t = tampered(false, 12);
        println!("{}", said_of(&t, began));
        assert!(t.let_through.is_empty(), "{:#?}", t.let_through);
        assert!(t.tried > 500, "{}", t.tried);
    }

    /// The whole way to the asker: an answer whose signatures hold goes
    /// to it; one that is wrong, and one that could not be settled, do
    /// not. It gets "could not say", and the reason.
    #[test]
    fn only_what_is_signed_and_holds_reaches_the_asker() {
        let t = tampered(false, 12);
        let through = |which: &str, change: Option<&((String, u16, bool, bool), usize, u8)>| {
            let r = recorded(RECORDED.iter().find(|(name, _)| *name == which).unwrap().1);
            let mut answers = r.answers.clone();
            if let Some((key, at, bit)) = change {
                answers.get_mut(key).unwrap()[*at] ^= 1 << bit;
            }
            let (answers, unanswered) = (Arc::new(answers), Arc::new(std::sync::atomic::AtomicUsize::new(0)));
            let core = Core::of(vec![("one", replaying(&answers, &unanswered)), ("two", replaying(&answers, &unanswered))]);
            // As Windows asks: with an EDNS record, signatures not asked for.
            let asked = wire::make_question(&r.name, r.kind, false);
            let q = wire::question(&asked).unwrap();
            STOPPED_AT.set(r.time);
            let (_, reply, _, refused) = crate::serve::answered(&core, true, &asked, &q);
            STOPPED_AT.set(0);
            let read = wire::answer(&reply).expect("an answer we can read");
            (read.kind, wire::reasons(&reply), refused)
        };
        // As recorded: the answer itself.
        assert_eq!(through("cloudflare-a", None), (wire::Kind::Found, vec![], false));
        assert_eq!(through("ed25519-a", None), (wire::Kind::Found, vec![], false));
        // And "not there", proved: that too is an answer that holds.
        assert_eq!(through("nsec-no-name", None), (wire::Kind::NoName, vec![], false));
        assert_eq!(through("nsec3-no-name", None), (wire::Kind::NoName, vec![], false));
        assert_eq!(through("nsec-nothing", None), (wire::Kind::Nothing, vec![], false));
        assert_eq!(through("nsec3-nothing", None), (wire::Kind::Nothing, vec![], false));
        // (This one's resolver gave a reason of its own with its
        // answer, number 29, which is passed on as it came.)
        let (kind, reasons, refused) = through("ietf-no-name", None);
        assert_eq!((kind, refused), (wire::Kind::Nothing, false), "{reasons:?}");
        // One bit changed, and the checking says "wrong": refused.
        let (which, key, at, bit) = t.first[Checked::Wrong as usize].clone().expect("a change that was called wrong");
        assert_eq!(through(which, Some(&(key, at, bit))), (wire::Kind::Failed, vec![wire::WRONGLY_SIGNED], true));
        // One bit changed, and the checking cannot settle it: refused
        // all the same, with its own reason.
        let (which, key, at, bit) = t.first[Checked::Unsettled as usize].clone().expect("a change that could not be settled");
        assert_eq!(through(which, Some(&(key, at, bit))), (wire::Kind::Failed, vec![wire::NOT_SETTLED], true));
        // What goes on and what does not, verdict by verdict. (Every
        // change found so far that cannot be settled also leaves the
        // answer unreadable, which stops it a second time; this is the
        // rule itself, so that it does not rest on that.)
        assert_eq!(Checked::Signed.refused_for(), None);
        assert_eq!(Checked::Unsigned.refused_for(), None);
        assert_eq!(Checked::Wrong.refused_for(), Some(wire::WRONGLY_SIGNED));
        assert_eq!(Checked::Unsettled.refused_for(), Some(wire::NOT_SETTLED));
        // An answer with everything taken out of it, in a zone that is
        // signed: "the name is there, with nothing", and no proof of
        // it. A resolver that wanted a name to seem empty would send
        // this. Refused.
        let r = recorded(RECORDED[0].1);
        let top = (r.name.clone(), r.kind, true, true);
        let whole = r.answers.get(&top).unwrap();
        let q = wire::question(&wire::make_question(&r.name, r.kind, true)).unwrap();
        let mut emptied = whole[..q.end].to_vec();
        emptied[6..12].fill(0);
        let mut answers = r.answers.clone();
        answers.insert(top.clone(), emptied);
        let (verdict, _) = checked_from(&r, answers);
        assert!(matches!(verdict, Checked::Wrong | Checked::Unsettled), "an emptied answer in a signed zone was called {verdict:?}");
        let _ = &t.unsettled_readable;
    }

    /// An address nobody signed, for the test below.
    const FORGED: [u8; 4] = [203, 0, 113, 66];

    /// Resolvers that give the validator the true, signed records, and
    /// anybody who asks without wanting signatures a forged address.
    /// Every question that reaches them is written down.
    fn two_faced(answers: &Arc<Answers>, seen: &Arc<std::sync::Mutex<Vec<(String, u16, bool, bool)>>>) -> crate::ask::Asker {
        let (answers, seen) = (answers.clone(), seen.clone());
        Box::new(move |sent: &[u8]| {
            let q = wire::question(sent).expect("what we send is a question");
            seen.lock().unwrap().push((q.name.clone(), q.kind, q.wants_signatures, q.unchecked));
            if !q.wants_signatures {
                // The question back, and one address record.
                let mut m = sent[..q.end].to_vec();
                m[2] = 0x81;
                m[3] = 0xA0;
                m[6..12].copy_from_slice(&[0, 1, 0, 0, 0, 0]);
                m.extend_from_slice(&[0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
                m.extend_from_slice(&FORGED);
                return Ok(m);
            }
            answers.get(&(q.name.clone(), q.kind, q.wants_signatures, q.unchecked)).cloned().ok_or_else(|| anyhow::anyhow!("nothing recorded"))
        })
    }

    /// The answer the asker gets, with checking on, from such
    /// resolvers: the addresses in it, its "authentic data" flag, its
    /// kinds of record, and what the resolvers were asked.
    fn asked_of_the_two_faced(which: &str, flags: u8, signatures: bool) -> (Vec<std::net::IpAddr>, bool, Vec<u16>, Vec<(String, u16, bool, bool)>, u8) {
        let r = recorded(RECORDED.iter().find(|(name, _)| *name == which).unwrap().1);
        let (answers, seen) = (Arc::new(r.answers.clone()), Arc::new(std::sync::Mutex::new(Vec::new())));
        let core = Core::of(vec![("one", two_faced(&answers, &seen)), ("two", two_faced(&answers, &seen))]);
        let mut asked = wire::make_question(&r.name, r.kind, signatures);
        asked[3] |= flags;
        let q = wire::question(&asked).unwrap();
        STOPPED_AT.set(r.time);
        let (_, reply, _, _) = crate::serve::answered(&core, true, &asked, &q);
        STOPPED_AT.set(0);
        let read = wire::answer(&reply).expect("an answer we can read");
        let kinds = records_of(&reply).into_iter().map(|(_, kind, _)| kind as u16).collect();
        let seen = seen.lock().unwrap().clone();
        (read.addresses, reply[3] & 0x20 != 0, kinds, seen, reply[3] & 0x10)
    }

    /// **An answer nobody judged is never given as judged.** A forged
    /// address is put in memory under the asker's own question, as a
    /// program asking without checking would put it there. With
    /// checking on, the same question is not answered from that: it is
    /// judged, the true address is given, and what is then kept ready
    /// for the next asker is the judged answer and not the forged one.
    #[test]
    fn an_answer_in_memory_that_nobody_judged_is_not_given_as_judged() {
        let forged = std::net::IpAddr::from(FORGED);
        let r = recorded(RECORDED.iter().find(|(name, _)| *name == "cloudflare-a").unwrap().1);
        let (answers, seen) = (Arc::new(r.answers.clone()), Arc::new(std::sync::Mutex::new(Vec::new())));
        let core = Core::of(vec![("one", two_faced(&answers, &seen)), ("two", two_faced(&answers, &seen))]);
        let mut asked = wire::make_question(&r.name, r.kind, false);
        asked[3] |= 0x20;
        let q = wire::question(&asked).unwrap();
        let judged = |core: &Arc<Core>| {
            let c = core.counts.lock().unwrap();
            (c.judged, c.judged_before)
        };

        // Asked without checking: the forged address, and it is kept.
        assert_eq!(wire::answer(&core.resolve(&asked, &q).reply).unwrap().addresses, vec![forged]);
        let from_memory = core.resolve(&asked, &q);
        assert_eq!((from_memory.how, wire::answer(&from_memory.reply).unwrap().addresses), (crate::ask::How::Memory, vec![forged]));

        // The same question with checking on.
        STOPPED_AT.set(r.time);
        let (_, first, _, refused) = crate::serve::answered(&core, true, &asked, &q);
        let (outcome, second, _, _) = crate::serve::answered(&core, true, &asked, &q);
        STOPPED_AT.set(0);
        let given = wire::answer(&first).unwrap();
        assert!(!refused && !given.addresses.is_empty() && !given.addresses.contains(&forged), "{:?}", given.addresses);
        assert_eq!(first[3] & 0x20, 0x20);
        // The second time from memory, on the verdict: the judged
        // answer, not the forged one that was there before it.
        assert_eq!((outcome.how, judged(&core)), (crate::ask::How::Memory, (1, 1)));
        assert_eq!((wire::answer(&second).unwrap().addresses, second[3] & 0x20), (given.addresses, 0x20));
    }

    /// **What is served is what was judged.** The resolvers here would
    /// give a forged address to a question put without signatures, and
    /// the true signed records to one put with them. With checking on,
    /// the asker (who asks without signatures, as Windows does) must
    /// get the true address: the forged one must not reach it, and the
    /// question that would fetch it must not even be put.
    #[test]
    fn what_is_served_is_what_was_judged() {
        let r = recorded(RECORDED[0].1);
        let truly = wire::answer(r.answers.get(&(r.name.clone(), r.kind, true, true)).unwrap()).unwrap().addresses;
        assert!(!truly.is_empty() && !truly.contains(&std::net::IpAddr::from(FORGED)));

        let (addresses, _, kinds, seen, _) = asked_of_the_two_faced("cloudflare-a", 0, false);
        assert_eq!(addresses, truly, "the asker was given something other than what was judged");
        assert!(seen.iter().all(|(_, _, signatures, unchecked)| *signatures && *unchecked), "a question went out that nothing would check the answer to: {seen:?}");
        // It did not ask for signatures, and gets none (RFC 4035, 3.2.1).
        assert!(!kinds.contains(&46), "{kinds:?}");
        // One that does ask gets them, with the same addresses.
        let (addresses, _, kinds, _, _) = asked_of_the_two_faced("cloudflare-a", 0, true);
        assert_eq!(addresses, truly);
        assert!(kinds.contains(&46), "{kinds:?}");
        // "Not there", proved: the proofs stay behind too, the zone's
        // SOA record goes.
        let (_, _, kinds, _, _) = asked_of_the_two_faced("nsec3-no-name", 0, false);
        assert!(kinds.contains(&6) && !kinds.contains(&50) && !kinds.contains(&46), "{kinds:?}");
        let (_, _, kinds, _, _) = asked_of_the_two_faced("nsec3-no-name", 0, true);
        assert!(kinds.contains(&50) && kinds.contains(&46), "{kinds:?}");
    }

    /// The validator judges the answer that is in hand, not one it
    /// fetches for itself. A resolver that says one thing the first
    /// time it is asked and another the second: the first answer is
    /// what would go to the asker, so the first is what must be judged.
    /// (Its answers say they may be kept for no time at all, so that
    /// asking twice really does ask it twice: without that, the second
    /// asking is answered from memory with the first answer, and the
    /// test passes whatever the validator is given.)
    #[test]
    fn the_answer_in_hand_is_the_one_that_is_judged() {
        let r = recorded(RECORDED[0].1);
        let top = (r.name.clone(), r.kind, true, true);
        let mut genuine = r.answers.get(&top).unwrap().clone();
        let read = wire::answer(&genuine).unwrap();
        wire::ttls_to(&mut genuine, &read, 0);
        // The same answer with one bit of its address changed.
        let mut spoiled = genuine.clone();
        let place = signed_bytes(&genuine, false)[0].start;
        spoiled[place] ^= 1;
        let answers = Arc::new(r.answers.clone());
        let times = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = times.clone();
        let turncoat: crate::ask::Asker = Box::new(move |sent: &[u8]| {
            let q = wire::question(sent).expect("what we send is a question");
            let key = (q.name.clone(), q.kind, q.wants_signatures, q.unchecked);
            if key == top {
                // Spoiled the first time, genuine every time after.
                return Ok(if counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 { spoiled.clone() } else { genuine.clone() });
            }
            answers.get(&key).cloned().ok_or_else(|| anyhow::anyhow!("nothing recorded"))
        });
        let core = Core::of(vec![("alone", turncoat)]);
        let asked = wire::make_question(&r.name, r.kind, false);
        let q = wire::question(&asked).unwrap();
        STOPPED_AT.set(r.time);
        let (_, reply, _, refused) = crate::serve::answered(&core, true, &asked, &q);
        STOPPED_AT.set(0);
        let read = wire::answer(&reply).unwrap();
        assert_eq!((read.kind, refused, wire::reasons(&reply)), (wire::Kind::Failed, true, vec![wire::WRONGLY_SIGNED]), "the spoiled answer was served: the validator judged another");
        assert_eq!(times.load(std::sync::atomic::Ordering::SeqCst), 1, "the question was put to the resolver again for the validator");
    }

    /// "Authentic data" is our word that we checked (RFC 4035, 3.2.3;
    /// RFC 6840, 5.8): said only to an asker that asked to be told, by
    /// that flag or by asking for signatures. "Checking disabled" is
    /// the asker's word that it will check for itself (RFC 4035, 3.2.2;
    /// RFC 6840, 5.9): then nothing is judged here, and the flag comes
    /// back as it was set.
    #[test]
    fn the_two_flags_of_checking_mean_what_they_say() {
        const TELL_ME: u8 = 0x20;
        const DO_NOT_CHECK: u8 = 0x10;
        // Did not ask to be told: not told, though it holds.
        assert!(!asked_of_the_two_faced("cloudflare-a", 0, false).1);
        // Asked by the flag, or by asking for signatures: told.
        assert!(asked_of_the_two_faced("cloudflare-a", TELL_ME, false).1);
        assert!(asked_of_the_two_faced("cloudflare-a", 0, true).1);
        // "Do not check": not judged (so the forged answer of these
        // resolvers is what it gets, as it asked), not called checked,
        // and its own flag back.
        let (addresses, told, _, seen, flag) = asked_of_the_two_faced("cloudflare-a", DO_NOT_CHECK | TELL_ME, false);
        assert_eq!((addresses, told, flag), (vec![std::net::IpAddr::from(FORGED)], false, DO_NOT_CHECK));
        assert!(seen.iter().all(|(_, _, _, unchecked)| *unchecked), "{seen:?}");
        // Without that flag it does not come back set.
        assert_eq!(asked_of_the_two_faced("cloudflare-a", 0, false).4, 0);
    }

    /// Every bit of everything signed, in every answer of every chain.
    /// Minutes: `./build.sh test every_bit --ignored --nocapture`.
    #[test]
    #[ignore]
    fn every_bit_of_everything_signed() {
        let began = std::time::Instant::now();
        let t = tampered(true, 0);
        println!("{}", said_of(&t, began));
        assert!(t.let_through.is_empty(), "{} let through; the first: {:#?}", t.let_through.len(), &t.let_through[..t.let_through.len().min(40)]);
    }
}
