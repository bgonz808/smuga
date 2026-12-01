//! Asking several resolvers the same question at once, over HTTPS by
//! Windows' own client (experiment 021's `shared/http.rs`, one kept
//! session each), and deciding what to answer from what they say.

use std::net::Ipv4Addr;
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{bail, Result};

use crate::cache::{Cache, Key};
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
/// How long the slowest is waited for.
const WAIT: Duration = Duration::from_millis(2000);
const KIND: &str = "application/dns-message";

/// A session of Windows' HTTP client. Its handles may be used from
/// several threads at once (Microsoft's documentation of WinHTTP says
/// so of session handles); the type that holds one does not say so
/// because it holds a raw pointer.
struct Kept(http::Session);
unsafe impl Send for Kept {}
unsafe impl Sync for Kept {}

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
    pub(crate) how: [u64; 5],
    /// Found by two or more, with different addresses.
    pub(crate) other_addresses: u64,
    /// Nanoseconds from the first answer to the decision, when enough
    /// agreed: what waiting for a second opinion cost.
    pub(crate) waited: Vec<u64>,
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
    pub(crate) ns: Vec<u64>,
}

pub(crate) struct Core {
    asked: Vec<(&'static Resolver, Kept)>,
    cache: Mutex<Cache>,
    pub(crate) counts: Mutex<Counts>,
}

impl Core {
    /// `words`: resolvers by their words, with commas between.
    pub(crate) fn new(words: &str) -> Result<Arc<Self>> {
        let mut asked = Vec::new();
        for word in words.split(',') {
            let Some(resolver) = OFFERED.iter().find(|r| r.word == word) else {
                bail!("no resolver called {word}: one of cloudflare, quad9, dnssb");
            };
            // HTTP/2 offered (1); HTTP/3 is left for a measurement of its own.
            asked.push((resolver, Kept(http::Session::open(false, WAIT.as_millis() as i32, 1, false)?)));
        }
        let counts = Counts { each: asked.iter().map(|_| Default::default()).collect(), ..Default::default() };
        Ok(Arc::new(Self { asked, cache: Mutex::new(Cache::default()), counts: Mutex::new(counts) }))
    }

    pub(crate) fn words(&self) -> Vec<&'static str> {
        self.asked.iter().map(|(r, _)| r.word).collect()
    }

    pub(crate) fn memory(&self) -> (usize, u64, u64) {
        let c = self.cache.lock().unwrap();
        (c.len(), c.served, c.missed)
    }

    fn one(&self, who: usize, question: &[u8]) -> Result<Vec<u8>> {
        let (resolver, session) = &self.asked[who];
        let reply = session.0.get(&http::Ask {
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
    }

    /// Answer a question: from memory, or by asking every resolver at
    /// once and deciding.
    pub(crate) fn resolve(self: &Arc<Self>, asked: &[u8], q: &Question) -> Outcome {
        let started = Instant::now();
        let key = Key { name: q.name.clone(), kind: q.kind, class: q.class, signatures: q.wants_signatures, unchecked: q.unchecked };
        let ordinary = q.plain || q.edns.is_some();
        if ordinary {
            if let Some((reply, kept_for)) = self.cache.lock().unwrap().get(&key, started) {
                if let Some(read) = wire::answer(&reply) {
                    let mut c = self.counts.lock().unwrap();
                    c.questions += 1;
                    c.how[How::Memory as usize] += 1;
                    return Outcome { how: How::Memory, reply: wire::incoming(&reply, &read, asked, q, kept_for), kind: read.kind, said: Vec::new(), ns: started.elapsed().as_nanos() as u64 };
                }
            }
        }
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
                    self.cache.lock().unwrap().put(key, &s.reply, s.read.kind, s.read.keep, started);
                }
                (wire::incoming(&s.reply, &s.read, asked, q, 0), s.read.kind)
            }
            None => (wire::failed(asked, q), Kind::Failed),
        };
        let mut c = self.counts.lock().unwrap();
        c.questions += 1;
        c.how[how as usize] += 1;
        if how == How::Agreed {
            c.waited.push(ns.saturating_sub(said[0].ns));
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
        for (i, s) in said.iter().enumerate() {
            let each = &mut c.each[s.who];
            each.answered += 1;
            each.first += (i == 0) as u64;
            each.ns.push(s.ns);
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
