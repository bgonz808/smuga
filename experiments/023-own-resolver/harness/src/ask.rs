//! Asking several resolvers the same question at once, over HTTPS by
//! Windows' own client (experiment 021's `shared/http.rs`, one kept
//! session each), and deciding what to answer from what they say.

use std::net::Ipv4Addr;
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{bail, Result};

use crate::cache::{Cache, Had, Key};
use crate::hist::Hist;
use crate::http;
use crate::wire::{self, Answer, Kind, Question};

pub(crate) struct Resolver {
    pub(crate) word: &'static str,
    host: &'static str,
    /// Connected to by address: the resolver's own name is never looked
    /// up, by us or by Windows.
    address: Ipv4Addr,
    path: &'static str,
}

/// The three the service offers (experiment 021, `service/src/dns.rs`).
pub(crate) const OFFERED: [Resolver; 3] = [
    Resolver { word: "cloudflare", host: "cloudflare-dns.com", address: Ipv4Addr::new(1, 1, 1, 1), path: "/dns-query" },
    Resolver { word: "quad9", host: "dns.quad9.net", address: Ipv4Addr::new(9, 9, 9, 9), path: "/dns-query" },
    Resolver { word: "dnssb", host: "doh.dns.sb", address: Ipv4Addr::new(185, 222, 222, 222), path: "/dns-query" },
];

/// How many must say the same kind of thing before it is believed
/// without waiting for the rest.
const ENOUGH: usize = 2;
/// An answer no more than this far past its time is given at once,
/// and asked for again behind the asker's back: the asker is not kept
/// waiting, and the next one gets the new answer. Nothing is asked
/// that the asker did not ask; it is only answered sooner. Further
/// past (to a day), it is given only if nobody can be asked.
const WHILE_ASKING: u64 = 3600;
/// What an answer given past its time says it may be kept for.
const PAST_TTL: u32 = 30;
/// How long the slowest is waited for.
const WAIT: Duration = Duration::from_millis(2000);
const KIND: &str = "application/dns-message";

/// One resolver, as the deciding sees it: a question in, an answer
/// out. Over HTTPS in the program; whatever a test likes in a test,
/// which is how a resolver that lies is stood up.
pub(crate) type Asker = Box<dyn Fn(&[u8]) -> Result<Vec<u8>> + Send + Sync>;

/// A session of Windows' HTTP client. Its handles may be used from
/// several threads at once (Microsoft's documentation of WinHTTP says
/// so of session handles); the type that holds one does not say so
/// because it holds a raw pointer.
struct Kept(http::Session);
unsafe impl Send for Kept {}
unsafe impl Sync for Kept {}

impl Kept {
    /// Through the wrapper, so that a closure which asks holds the
    /// wrapper (which may cross threads) and not the session inside it.
    fn get(&self, ask: &http::Ask) -> Result<http::Reply> {
        self.0.get(ask)
    }
}

/// What one resolver said to one question.
pub(crate) struct Said {
    pub(crate) who: usize,
    /// By the clock that only goes forward (`Instant`), in nanoseconds.
    pub(crate) ns: u64,
    pub(crate) reply: Vec<u8>,
    pub(crate) read: Answer,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum How {
    /// Served from memory; nobody asked.
    Memory,
    /// Enough of them said the same kind of thing.
    Agreed,
    /// They answered and did not agree: the most cautious answer went back.
    Split,
    /// Only one answered in time.
    Alone,
    /// Nobody answered.
    Nobody,
    /// A name that is never sent out (`wire::kept_here`): answered
    /// here, as missing.
    Here,
    /// From memory, past its time (RFC 8767): either while it is being
    /// asked for again behind this answer, or because nobody answered.
    Past,
}

pub(crate) struct Outcome {
    pub(crate) how: How,
    /// What goes back to the asker.
    pub(crate) reply: Vec<u8>,
    pub(crate) kind: Kind,
    /// Everything that had arrived when it was decided, in order.
    pub(crate) said: Vec<Said>,
    /// From the question to the decision, in nanoseconds.
    pub(crate) ns: u64,
}

#[derive(Default)]
pub(crate) struct Counts {
    pub(crate) questions: u64,
    pub(crate) how: [u64; 7],
    /// Askings begun behind an answer given past its time.
    pub(crate) asked_behind: u64,
    /// Questions for names in their international form (`xn--`).
    /// Counted, nothing more: they are names like any other here.
    pub(crate) international: u64,
    /// Answers that gave a private or loopback address for a name on
    /// the internet. Counted and passed on: some services do it on
    /// purpose, and it is also how a web page is pointed at the
    /// asker's own network.
    pub(crate) private_answers: u64,
    /// Found by two or more, with different addresses.
    pub(crate) other_addresses: u64,
    /// Nanoseconds from the first answer to the decision, when enough
    /// agreed: what waiting for a second opinion cost.
    pub(crate) waited: Hist,
    /// From the question to the decision, for each way of deciding.
    pub(crate) took: [Hist; 7],
    pub(crate) each: Vec<Each>,
}

/// One resolver's part.
#[derive(Default)]
pub(crate) struct Each {
    pub(crate) answered: u64,
    /// Times it was the first to answer.
    pub(crate) first: u64,
    /// No answer: refused, timed out, not HTTP 200.
    pub(crate) failed: u64,
    /// Something came that was not a DNS answer we can read, or was an
    /// answer to another question. Never used; counted, because a
    /// resolver that does this is one to stop asking.
    pub(crate) unusable: u64,
    pub(crate) ns: Hist,
}

pub(crate) struct Core {
    asked: Vec<(&'static str, Asker)>,
    cache: Mutex<Cache>,
    pub(crate) counts: Mutex<Counts>,
    /// How far ahead of the real clock this one runs: nothing, but in
    /// tests, which cannot wait an hour.
    ahead: Mutex<Duration>,
    /// For the checker of signatures (validate.rs), which this file
    /// knows nothing about: the one it keeps for as long as this
    /// resolver lives, with what it has already checked.
    pub(crate) kept: std::sync::OnceLock<Box<dyn std::any::Any + Send + Sync>>,
}

impl Core {
    /// `words`: resolvers by their words, with commas between.
    pub(crate) fn new(words: &str) -> Result<Arc<Self>> {
        let mut asked: Vec<(&'static str, Asker)> = Vec::new();
        for word in words.split(',') {
            let Some(resolver) = OFFERED.iter().find(|r| r.word == word) else {
                bail!("no resolver called {word}: one of cloudflare, quad9, dnssb");
            };
            // HTTP/2 offered (1); HTTP/3 is left for a measurement of its own.
            let session = Kept(http::Session::open(false, WAIT.as_millis() as i32, 1, false)?);
            asked.push((
                resolver.word,
                Box::new(move |question: &[u8]| {
                    let reply = session.get(&http::Ask {
                        host: resolver.host,
                        path: resolver.path,
                        address: Some(resolver.address),
                        timeout_ms: 0,
                        user_proxy: false,
                        authorities: &[],
                        accept: Some(KIND),
                        body: Some((KIND, question)),
                    })?;
                    Ok(reply.body)
                }),
            ));
        }
        Ok(Self::of(asked))
    }

    /// With resolvers given as they are.
    pub(crate) fn of(asked: Vec<(&'static str, Asker)>) -> Arc<Self> {
        let counts = Counts { each: asked.iter().map(|_| Default::default()).collect(), ..Default::default() };
        Arc::new(Self { asked, cache: Mutex::new(Cache::default()), counts: Mutex::new(counts), ahead: Mutex::new(Duration::ZERO), kept: Default::default() })
    }

    pub(crate) fn words(&self) -> Vec<&'static str> {
        self.asked.iter().map(|(word, _)| *word).collect()
    }

    /// Kept; served; not there; put out while still good.
    pub(crate) fn memory(&self) -> (usize, u64, u64, u64) {
        let c = self.cache.lock().unwrap();
        (c.len(), c.served, c.missed, c.crowded_out)
    }

    fn one(&self, who: usize, question: &[u8]) -> Result<Vec<u8>> {
        (self.asked[who].1)(question)
    }

    /// Answer a question: from memory, or by asking every resolver at
    /// once and deciding.
    pub(crate) fn resolve(self: &Arc<Self>, asked: &[u8], q: &Question) -> Outcome {
        let started = Instant::now();
        // A name of one part asked about as a zone goes out only when
        // it is our own validator asking (`q.ours`): from anybody else
        // it is judged as a machine's name would be.
        if wire::kept_here(&q.name, if q.ours { q.kind } else { wire::A }) {
            let mut c = self.counts.lock().unwrap();
            c.questions += 1;
            c.how[How::Here as usize] += 1;
            return Outcome { how: How::Here, reply: wire::no_name(asked, q), kind: Kind::NoName, said: Vec::new(), ns: started.elapsed().as_nanos() as u64 };
        }
        if q.name.split('.').any(|label| label.starts_with("xn--")) {
            self.counts.lock().unwrap().international += 1;
        }
        let key = Key { name: q.name.clone(), kind: q.kind, class: q.class, signatures: q.wants_signatures, unchecked: q.unchecked };
        let ordinary = q.plain || q.edns.is_some();
        let now = self.now();
        let mut past = None;
        if ordinary {
            let had = self.cache.lock().unwrap().look(&key, now);
            match had {
                Some(Had::Fresh(reply, kept_for)) => {
                    if let Some(read) = wire::answer(&reply) {
                        return self.from_memory(How::Memory, wire::incoming(&reply, &read, asked, q, kept_for), read.kind, started);
                    }
                }
                Some(Had::Past { reply, by, asking }) if by <= WHILE_ASKING => {
                    if !asking {
                        let (core, asked, q, key) = (self.clone(), asked.to_vec(), q.clone(), key.clone());
                        self.counts.lock().unwrap().asked_behind += 1;
                        std::thread::spawn(move || {
                            core.ask(&asked, &q, key.clone(), true, now);
                            core.cache.lock().unwrap().asked(&key);
                        });
                    }
                    if let Some(read) = wire::answer(&reply) {
                        let mut out = wire::incoming(&reply, &read, asked, q, 0);
                        wire::ttls_to(&mut out, &read, PAST_TTL);
                        return self.from_memory(How::Past, out, read.kind, started);
                    }
                }
                Some(Had::Past { reply, .. }) => past = Some(reply),
                None => {}
            }
        }
        let outcome = self.ask(asked, q, key.clone(), ordinary, now);
        if past.is_some() {
            self.cache.lock().unwrap().asked(&key);
        }
        match (outcome.how, past.and_then(|reply| wire::answer(&reply).map(|read| (reply, read)))) {
            // Nobody could be asked, and there is an old answer: better
            // that than none.
            (How::Nobody, Some((reply, read))) => {
                let mut out = wire::incoming(&reply, &read, asked, q, 0);
                wire::ttls_to(&mut out, &read, PAST_TTL);
                self.from_memory(How::Past, out, read.kind, started)
            }
            _ => outcome,
        }
    }

    fn now(&self) -> Instant {
        Instant::now() + *self.ahead.lock().unwrap()
    }

    fn from_memory(&self, how: How, reply: Vec<u8>, kind: Kind, started: Instant) -> Outcome {
        let ns = started.elapsed().as_nanos() as u64;
        let mut c = self.counts.lock().unwrap();
        c.questions += 1;
        c.how[how as usize] += 1;
        c.took[how as usize].note(ns);
        Outcome { how, reply, kind, said: Vec::new(), ns }
    }

    /// Put the question to every resolver at once and decide. What is
    /// agreed is kept, as of `now`.
    fn ask(self: &Arc<Self>, asked: &[u8], q: &Question, key: Key, ordinary: bool, now: Instant) -> Outcome {
        let started = Instant::now();
        let question = Arc::new(wire::outgoing(asked, q));
        let (tell, told) = mpsc::channel();
        for who in 0..self.asked.len() {
            let (core, question, tell) = (self.clone(), question.clone(), tell.clone());
            std::thread::spawn(move || {
                let began = Instant::now();
                let reply = core.one(who, &question);
                let _ = tell.send((who, reply, began.elapsed().as_nanos() as u64));
            });
        }
        drop(tell);
        let enough = ENOUGH.min(self.asked.len());
        let mut said: Vec<Said> = Vec::new();
        let (mut failures, mut unusable) = (Vec::new(), Vec::new());
        let mut chosen = None;
        while chosen.is_none() {
            let Some(left) = WAIT.checked_sub(started.elapsed()) else { break };
            let Ok((who, reply, ns)) = told.recv_timeout(left) else { break };
            let Ok(reply) = reply else {
                failures.push(who);
                continue;
            };
            match wire::answer(&reply).filter(|read| wire::answers(&reply, read, &question, q)) {
                Some(read) => {
                    let reply = wire::without_padding(reply, &read);
                    let kind = read.kind;
                    said.push(Said { who, ns, reply, read });
                    if said.iter().filter(|s| s.read.kind == kind).count() >= enough {
                        // The first to have said it: the fastest of those who agree.
                        chosen = said.iter().position(|s| s.read.kind == kind);
                    }
                }
                None => unusable.push(who),
            }
        }
        let how = match (chosen, said.len()) {
            (Some(_), _) => How::Agreed,
            (None, 0) => How::Nobody,
            (None, 1) => {
                chosen = Some(0);
                How::Alone
            }
            (None, _) => {
                // No two alike. The most cautious: a refusal (which is
                // what a resolver that checks DNSSEC says of a forgery,
                // and what one that filters says of a name it blocks)
                // before "no such name", before an answer.
                let caution = |k: Kind| match k {
                    Kind::Failed => 0,
                    Kind::NoName => 1,
                    Kind::Nothing => 2,
                    Kind::Found => 3,
                };
                chosen = (0..said.len()).min_by_key(|&i| caution(said[i].read.kind));
                How::Split
            }
        };
        let ns = started.elapsed().as_nanos() as u64;
        let (reply, kind) = match chosen {
            Some(i) => {
                let s = &said[i];
                if ordinary && how == How::Agreed {
                    self.cache.lock().unwrap().put(key, &s.reply, s.read.kind, s.read.keep, now);
                }
                (wire::incoming(&s.reply, &s.read, asked, q, 0), s.read.kind)
            }
            None => (wire::failed(asked, q), Kind::Failed),
        };
        let mut c = self.counts.lock().unwrap();
        c.questions += 1;
        c.how[how as usize] += 1;
        c.took[how as usize].note(ns);
        if how == How::Agreed {
            c.waited.note(ns.saturating_sub(said[0].ns));
        }
        let mut found = said.iter().filter(|s| s.read.kind == Kind::Found).map(|s| {
            let mut a = s.read.addresses.clone();
            a.sort();
            a
        });
        if let Some(first) = found.next() {
            if found.any(|other| other != first) {
                c.other_addresses += 1;
            }
        }
        let not_public = |a: &std::net::IpAddr| match a {
            std::net::IpAddr::V4(a) => a.is_private() || a.is_loopback() || a.is_link_local() || a.is_unspecified(),
            std::net::IpAddr::V6(a) => a.is_loopback() || a.is_unspecified() || (a.segments()[0] & 0xFE00) == 0xFC00 || (a.segments()[0] & 0xFFC0) == 0xFE80,
        };
        if said.iter().any(|s| s.read.addresses.iter().any(not_public)) {
            c.private_answers += 1;
        }
        for (i, s) in said.iter().enumerate() {
            let each = &mut c.each[s.who];
            each.answered += 1;
            each.first += (i == 0) as u64;
            each.ns.note(s.ns);
        }
        for who in failures {
            c.each[who].failed += 1;
        }
        for who in unusable {
            c.each[who].unusable += 1;
        }
        drop(c);
        Outcome { how, reply, kind, said, ns }
    }
}

#[cfg(test)]
mod tests {
    //! Resolvers that lie, answer something else, answer rubbish or do
    //! not answer, and what is decided then. They are stood up at the
    //! point where an answer arrives, not behind TLS: what is tested is
    //! the deciding, which is all that is ours.

    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// An answer to the question as sent: one address, for a minute.
    fn found(sent: &[u8], address: [u8; 4]) -> Vec<u8> {
        let q = wire::question(sent).unwrap();
        let mut m = sent[..q.end].to_vec();
        m[2] = 0x81;
        m[3] = 0x80;
        m[6..12].copy_from_slice(&[0, 1, 0, 0, 0, 0]);
        m.extend_from_slice(&[0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
        m.extend_from_slice(&address);
        m
    }

    fn no_name(sent: &[u8]) -> Vec<u8> {
        wire::no_name(sent, &wire::question(sent).unwrap())
    }

    fn says(reply: fn(&[u8]) -> Result<Vec<u8>>) -> Asker {
        Box::new(reply)
    }

    fn honest(sent: &[u8]) -> Result<Vec<u8>> {
        Ok(found(sent, [192, 0, 2, 7]))
    }
    fn elsewhere(sent: &[u8]) -> Result<Vec<u8>> {
        Ok(found(sent, [198, 51, 100, 66]))
    }
    fn missing(sent: &[u8]) -> Result<Vec<u8>> {
        Ok(no_name(sent))
    }
    fn silent(_: &[u8]) -> Result<Vec<u8>> {
        anyhow::bail!("no answer")
    }
    fn rubbish(_: &[u8]) -> Result<Vec<u8>> {
        Ok(b"<html>sign in to the hotel's network</html>".to_vec())
    }
    /// A well-formed answer, to a question nobody put.
    fn about_another(_: &[u8]) -> Result<Vec<u8>> {
        Ok(found(&wire::make_question("bank.example", wire::A, false), [198, 51, 100, 66]))
    }

    fn ask(core: &Arc<Core>, name: &str) -> Outcome {
        let asked = wire::make_question(name, wire::A, false);
        core.resolve(&asked, &wire::question(&asked).unwrap())
    }

    fn address_in(outcome: &Outcome) -> Option<std::net::IpAddr> {
        wire::answer(&outcome.reply).and_then(|a| a.addresses.first().copied())
    }

    #[test]
    fn one_liar_is_outvoted() {
        let core = Core::of(vec![("liar", says(elsewhere)), ("a", says(missing)), ("b", says(missing))]);
        let outcome = ask(&core, "example.com");
        assert_eq!((outcome.how, outcome.kind), (How::Agreed, Kind::NoName));
        // The other way about: a name two find and one denies is found,
        // and the address is one of the two's.
        let core = Core::of(vec![("denier", says(missing)), ("a", says(honest)), ("b", says(honest))]);
        let outcome = ask(&core, "example.com");
        assert_eq!((outcome.how, outcome.kind), (How::Agreed, Kind::Found));
        assert_eq!(address_in(&outcome), Some("192.0.2.7".parse().unwrap()));
    }

    /// What asking several cannot do. Two that say the same kind of
    /// thing are believed, and "found" is one kind whatever address is
    /// given: so of two that find a name, the faster one's address goes
    /// back, be it the honest one's or not. Agreement catches a
    /// resolver that denies or refuses what the others find; it does
    /// not catch one that sends the asker elsewhere. Only the name's
    /// own signature does that (`validate.rs`), where the name has one.
    #[test]
    fn a_wrong_address_is_not_caught_by_asking_several() {
        let core = Core::of(vec![("liar", says(elsewhere)), ("honest", says(honest))]);
        let outcome = ask(&core, "example.com");
        assert_eq!((outcome.how, outcome.kind), (How::Agreed, Kind::Found));
        // Counted, at least: the two gave other addresses.
        assert_eq!(core.counts.lock().unwrap().other_addresses, 1);
    }

    #[test]
    fn an_answer_to_another_question_or_rubbish_is_counted_and_not_used() {
        let core = Core::of(vec![("other", says(about_another)), ("rubbish", says(rubbish)), ("a", says(honest)), ("b", says(honest))]);
        let outcome = ask(&core, "example.com");
        assert_eq!((outcome.how, outcome.kind), (How::Agreed, Kind::Found));
        assert_eq!(address_in(&outcome), Some("192.0.2.7".parse().unwrap()));
        // Deciding does not wait for everyone, so the two may not have
        // been heard yet when it was made; but neither was ever used.
        assert!(outcome.said.iter().all(|s| s.who >= 2));
        // With nobody else to decide early, both are heard and counted.
        let core = Core::of(vec![("other", says(about_another)), ("rubbish", says(rubbish)), ("silent", says(silent))]);
        let outcome = ask(&core, "example.com");
        assert_eq!((outcome.how, outcome.kind), (How::Nobody, Kind::Failed));
        let c = core.counts.lock().unwrap();
        assert_eq!((c.each[0].unusable, c.each[1].unusable, c.each[2].failed), (1, 1, 1));
    }

    #[test]
    fn no_two_alike_gives_the_cautious_answer_and_keeps_nothing() {
        static ASKED: AtomicUsize = AtomicUsize::new(0);
        fn counted(sent: &[u8]) -> Result<Vec<u8>> {
            ASKED.fetch_add(1, Ordering::SeqCst);
            honest(sent)
        }
        let core = Core::of(vec![("finds", says(counted)), ("denies", says(missing)), ("silent", says(silent))]);
        let outcome = ask(&core, "example.com");
        assert_eq!((outcome.how, outcome.kind), (How::Split, Kind::NoName));
        // Not kept: the next asker's question is put to them again.
        assert_eq!(ask(&core, "example.com").how, How::Split);
        assert_eq!(ASKED.load(Ordering::SeqCst), 2);
        // One alone is used, and not kept either.
        let core = Core::of(vec![("finds", says(honest)), ("silent", says(silent))]);
        assert_eq!(ask(&core, "example.com").how, How::Alone);
        assert_eq!(ask(&core, "example.com").how, How::Alone);
    }

    #[test]
    fn what_was_agreed_is_served_from_memory_and_nobody_is_asked() {
        static ASKED: AtomicUsize = AtomicUsize::new(0);
        fn counted(sent: &[u8]) -> Result<Vec<u8>> {
            ASKED.fetch_add(1, Ordering::SeqCst);
            honest(sent)
        }
        let core = Core::of(vec![("a", says(counted)), ("b", says(honest))]);
        assert_eq!(ask(&core, "example.com").how, How::Agreed);
        let again = ask(&core, "EXAMPLE.com");
        assert_eq!((again.how, again.kind), (How::Memory, Kind::Found));
        assert_eq!(ASKED.load(Ordering::SeqCst), 1);
    }

    impl Core {
        fn later(&self, by: Duration) {
            *self.ahead.lock().unwrap() += by;
        }
    }

    fn ttl_in(outcome: &Outcome) -> Option<u32> {
        wire::answer(&outcome.reply).and_then(|a| a.keep)
    }

    #[test]
    fn past_its_time_an_answer_is_given_at_once_and_asked_for_again_behind() {
        static ASKED: AtomicUsize = AtomicUsize::new(0);
        fn counted(sent: &[u8]) -> Result<Vec<u8>> {
            ASKED.fetch_add(1, Ordering::SeqCst);
            honest(sent)
        }
        let core = Core::of(vec![("a", says(counted)), ("b", says(honest))]);
        assert_eq!(ask(&core, "example.com").how, How::Agreed);
        // Its minute is up, by ten seconds.
        core.later(Duration::from_secs(70));
        let late = ask(&core, "example.com");
        assert_eq!((late.how, late.kind, ttl_in(&late)), (How::Past, Kind::Found, Some(PAST_TTL)));
        // Behind that answer it was asked for again, once; and the next
        // asker gets the new one, within its time.
        for _ in 0..200 {
            if core.counts.lock().unwrap().how[How::Agreed as usize] == 2 {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(ASKED.load(Ordering::SeqCst), 2);
        let next = ask(&core, "example.com");
        assert_eq!((next.how, ttl_in(&next)), (How::Memory, Some(60)));
        assert_eq!(core.counts.lock().unwrap().asked_behind, 1);
    }

    #[test]
    fn long_past_its_time_an_answer_is_given_only_if_nobody_answers() {
        use std::sync::atomic::AtomicBool;
        static DOWN: AtomicBool = AtomicBool::new(false);
        fn sometimes(sent: &[u8]) -> Result<Vec<u8>> {
            if DOWN.load(Ordering::SeqCst) { silent(sent) } else { honest(sent) }
        }
        let core = Core::of(vec![("a", says(sometimes)), ("b", says(sometimes))]);
        assert_eq!(ask(&core, "example.com").how, How::Agreed);
        // Two hours on, the resolvers there: asked, as if nothing were kept.
        core.later(Duration::from_secs(7200));
        assert_eq!(ask(&core, "example.com").how, How::Agreed);
        // Two hours more, and nobody answers: the old answer, for thirty seconds.
        core.later(Duration::from_secs(7200));
        DOWN.store(true, Ordering::SeqCst);
        let old = ask(&core, "example.com");
        assert_eq!((old.how, old.kind, ttl_in(&old)), (How::Past, Kind::Found, Some(PAST_TTL)));
        // A name never asked for has nothing to fall back on.
        assert_eq!(ask(&core, "example.org").how, How::Nobody);
        // And after a day it is gone.
        core.later(Duration::from_secs(90_000));
        assert_eq!(ask(&core, "example.com").how, How::Nobody);
        DOWN.store(false, Ordering::SeqCst);
    }

    #[test]
    fn a_name_that_stays_here_reaches_no_resolver() {
        static ASKED: AtomicUsize = AtomicUsize::new(0);
        fn counted(sent: &[u8]) -> Result<Vec<u8>> {
            ASKED.fetch_add(1, Ordering::SeqCst);
            honest(sent)
        }
        let core = Core::of(vec![("a", says(counted)), ("b", says(counted))]);
        for name in ["wpad.mshome.net", "printer.local", "nas", "1.1.168.192.in-addr.arpa"] {
            let outcome = ask(&core, name);
            assert_eq!((outcome.how, outcome.kind), (How::Here, Kind::NoName), "{name}");
        }
        assert_eq!(ASKED.load(Ordering::SeqCst), 0);
        let c = core.counts.lock().unwrap();
        assert_eq!((c.questions, c.how[How::Here as usize]), (4, 4));
    }

    #[test]
    fn a_private_address_for_a_public_name_is_counted() {
        fn inward(sent: &[u8]) -> Result<Vec<u8>> {
            Ok(found(sent, [192, 168, 1, 1]))
        }
        let core = Core::of(vec![("a", says(inward)), ("b", says(inward))]);
        assert_eq!(ask(&core, "example.com").kind, Kind::Found);
        assert_eq!(core.counts.lock().unwrap().private_answers, 1);
        let core = Core::of(vec![("a", says(honest)), ("b", says(honest))]);
        ask(&core, "xn--mnchen-3ya.de");
        let c = core.counts.lock().unwrap();
        assert_eq!((c.private_answers, c.international), (0, 1));
    }
}
