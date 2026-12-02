//! Listening: questions in by UDP and TCP on this computer's own
//! address, each answered or refused, none left without a word.
//!
//! What is done with a packet (`take`), from RFC 5625 (guidelines for a
//! DNS proxy), 1035, 6891, 8906 and 9619:
//!
//! - too short to carry a number, or itself an answer: nothing. An
//!   answer to an answer could go round for ever.
//! - any operation but a question (a status request, a notification,
//!   an update): "not implemented", under its own number.
//! - a question we cannot read (none or two in one message, a name
//!   that runs off the end, bytes after the last record): "format
//!   error". RFC 5625, 6.3: a proxy "SHOULD synthesise a suitable DNS
//!   error response ... instead of dropping the packet", so that the
//!   asker knows at once and does not wait out its retries.
//! - a question in a version of EDNS other than 0: "bad version".
//! - anything else is a question, whatever flags are set in it, whatever
//!   kind and class it asks for, with or without an EDNS record and
//!   whatever options that carries.
//!
//! Limits, because every question in hand is a thread and memory
//! (RFC 9210: a server "SHOULD actively manage" its connections):
//! so many questions in hand at once, so many TCP connections, so long
//! a connection may sit idle. Past a limit the asker is told "could not
//! say" at once, or the connection is closed: never silence.
//!
//! Only on a loopback address (RFC 5625, 6.2; RFC 5358): `run` refuses
//! any other.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context, Result};

use crate::ask::{Core, Outcome};
use crate::threads::{idle_time, Threads, KEPT_QUIET};
use crate::wire::{self, Question};

/// What a packet is to us.
pub(crate) enum Taken {
    Question(Question),
    /// Not a question we answer: this goes back instead.
    Refused(Vec<u8>),
    /// Not to be answered at all.
    Nothing,
}

pub(crate) fn take(packet: &[u8]) -> Taken {
    // No answer to what has no number, nor to an answer.
    if wire::refusal(packet, 0).is_none() {
        return Taken::Nothing;
    }
    let refused = |code| wire::refusal(packet, code).map_or(Taken::Nothing, Taken::Refused);
    if packet[2] & 0x78 != 0 {
        return refused(wire::NOT_IMPLEMENTED);
    }
    match wire::question(packet) {
        None => refused(wire::FORMAT_ERROR),
        Some(q) if q.version != 0 => Taken::Refused(wire::bad_version(packet, &q)),
        Some(q) => Taken::Question(q),
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Limits {
    /// Questions being answered at one moment.
    pub(crate) in_hand: usize,
    /// TCP connections open at one moment.
    pub(crate) connections: usize,
    /// How long a TCP connection may say nothing.
    pub(crate) idle: Duration,
    /// How often the flag that says "stop" is looked at. Nothing that
    /// waits for a question waits by this: see `run`.
    pub(crate) tick: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self { in_hand: 256, connections: 32, idle: Duration::from_secs(5), tick: Duration::from_millis(200) }
    }
}

/// What came and what was done with it.
#[derive(Default)]
pub(crate) struct Tally {
    /// Packets refused with an answer code (not a question we answer).
    pub(crate) refused: AtomicU64,
    /// Packets not answered at all (too short, or answers).
    pub(crate) unanswerable: AtomicU64,
    pub(crate) connections: AtomicU64,
    /// Questions told "could not say" because too many were in hand,
    /// and connections closed because too many were open.
    pub(crate) turned_away: AtomicU64,
    /// Answers refused here as wrongly signed.
    pub(crate) wrongly_signed: AtomicU64,
    /// Threads started for questions that came by UDP (`Threads`): far
    /// fewer than the questions, when one is asked at a time.
    pub(crate) threads_started: AtomicU64,
}

/// A question answered, and with `check` its signatures checked: what
/// the resolvers made of it, what goes back to the asker, a word for
/// the log, and whether the answer was refused here on account of its
/// signatures. Refused: "could not say", with the reason, in place of
/// the answer, whenever the checking does not end in "signed and
/// holds" or "proved unsigned".
///
/// Not checked, though `check` is set: a name that never leaves (it is
/// answered here); a class that is not the internet's; a message with
/// a signature over itself (passed on as it came); and a question from
/// an asker that set "checking disabled", which wants the records
/// whether or not they hold, to check them itself (RFC 4035, 3.2.2;
/// RFC 6840, 5.9).
///
/// "Authentic data" in an answer is our word that we checked. It is
/// set when we did, the signatures hold, and the asker asked to be
/// told (by that flag, or by asking for signatures: RFC 6840, 5.8).
/// Otherwise it is taken off: a resolver's own claim to have checked
/// is not passed on as ours. "Checking disabled" goes back as the
/// asker set it.
pub(crate) fn answered(core: &Arc<Core>, check: bool, asked: &[u8], q: &Question) -> (Outcome, Vec<u8>, String, bool) {
    let to_check = check && !q.unchecked && !q.verbatim && q.class == 1 && !wire::kept_here(&q.name, wire::A);
    if to_check && wire::not_a_record(q.kind) {
        // Nothing that could come back can be checked as the answer to
        // this (wire.rs, `not_a_record`): said so here, and not asked.
        let reply = wire::not_supported(asked, q);
        let outcome = Outcome { how: crate::ask::How::Here, reply: reply.clone(), kind: wire::Kind::Failed, said: Vec::new(), ns: 0, raw: None, stamp: None };
        return (outcome, reply, " not a kind of record: nothing to check, so not asked".into(), false);
    }
    // Judged before, and kept ready for an asker like this one, with
    // a verdict that still stands: given as it is (ask.rs,
    // `judged_before`). Anything else is judged now.
    let before = if to_check { core.judged_before(asked, q) } else { None };
    let (outcome, mut reply, note, refused, holds) = match before {
        Some((mut outcome, holds)) => {
            // The reply is taken from the outcome, not copied: nothing
            // reads it there afterwards (the log reads what was said).
            let reply = std::mem::take(&mut outcome.reply);
            (outcome, reply, String::from(" checked here: as judged when this answer was put in memory"), false, holds)
        }
        None => {
            let judged = if to_check { crate::judged(core, asked, q) } else { None };
            match judged {
                Some(j) => (j.outcome, j.reply, format!(" checked here: {}", j.words), j.refused, j.holds),
                None => {
                    let mut outcome = core.resolve(asked, q);
                    let reply = std::mem::take(&mut outcome.reply);
                    (outcome, reply, String::new(), false, false)
                }
            }
        }
    };
    // **No address of this computer or its network for a public name.**
    // Without this, a page from anywhere can have its own name answered
    // with 127.0.0.1 or 192.168.1.1, and the browser then talks to this
    // computer's own services, or the router, as if they were the page's
    // own site ("DNS rebinding"). The kill switch keeps the local network
    // out of reach while connected, but not this computer, nor a tailnet.
    // Refused whole, with the reason, and not cut down to what is public:
    // an answer with a public and a private address for one name is the
    // rebinding trick itself, and taking records out of a message means
    // rewriting it. Names answered here (localhost and the like) are
    // ours to answer as we do; names allowed by the owner (`may_be_private`)
    // pass. The memory is untouched: what is refused is the asker's copy.
    let mut note = note;
    if !wire::kept_here(&q.name, wire::A) && !core.may_be_private(&q.name) {
        let found = wire::private_address(&reply);
        if found != Ok(None) {
            core.counts.lock().unwrap().rebinding_refused += 1;
            let what = found.map_or_else(|_| "a message that could not be read to its end".to_string(), |a| a.map(|a| a.to_string()).unwrap_or_default());
            note.push_str(&format!(" refused: a public name with an address that is not public ({what})"));
            reply = wire::failed_because(asked, q, wire::BLOCKED);
        }
    }
    if !q.verbatim && reply.len() >= 12 {
        let asked_to_be_told = asked[3] & 0x20 != 0 || q.wants_signatures;
        let told = if holds && asked_to_be_told { 0x20 } else { 0 };
        reply[3] = (reply[3] & !0x30) | told | (asked[3] & 0x10);
    }
    (outcome, reply, note, refused)
}

/// Counted while it lives: a question in hand, or a connection open.
struct Held(Arc<AtomicUsize>);

impl Held {
    /// `None` if that would be more than `most`.
    fn one_more(count: &Arc<AtomicUsize>, most: usize) -> Option<Self> {
        let mut now = count.load(Ordering::SeqCst);
        loop {
            if now >= most {
                return None;
            }
            match count.compare_exchange(now, now + 1, Ordering::SeqCst, Ordering::SeqCst) {
                Ok(_) => return Some(Self(count.clone())),
                Err(seen) => now = seen,
            }
        }
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

struct Serving {
    core: Arc<Core>,
    check: bool,
    limits: Limits,
    tally: Arc<Tally>,
    in_hand: Arc<AtomicUsize>,
    say: bool,
}

impl Serving {
    /// One question answered: what goes back.
    fn answer(&self, asked: &[u8], q: &Question, by: &str) -> Vec<u8> {
        let (outcome, reply, note, refused) = answered(&self.core, self.check, asked, q);
        if refused {
            self.tally.wrongly_signed.fetch_add(1, Ordering::SeqCst);
        }
        if self.say {
            println!("{by} {} {}: {:?}, {:?}, {}, {} bytes back. {}{note}", q.name, q.kind, outcome.how, outcome.kind, crate::ms(outcome.ns), reply.len(), crate::said(&self.core, &outcome));
        }
        reply
    }

    /// What goes back for a packet, or nothing. `roomy`: by a way with
    /// room for all of it (TCP).
    fn reply_to(&self, packet: &[u8], roomy: bool, by: &str) -> Option<Vec<u8>> {
        match take(packet) {
            Taken::Nothing => {
                self.tally.unanswerable.fetch_add(1, Ordering::SeqCst);
                None
            }
            Taken::Refused(reply) => {
                self.tally.refused.fetch_add(1, Ordering::SeqCst);
                Some(reply)
            }
            Taken::Question(mut q) => {
                q.roomy = roomy;
                Some(self.answer(packet, &q, by))
            }
        }
    }

    /// Questions over one TCP connection (RFC 7766): each with its
    /// length in front, as many as the asker sends, until it closes or
    /// says nothing for `idle`. Nothing is cut short here.
    fn by_tcp(&self, mut stream: TcpStream) {
        let _ = stream.set_nonblocking(false);
        let _ = stream.set_read_timeout(Some(self.limits.idle));
        let _ = stream.set_write_timeout(Some(self.limits.idle));
        loop {
            let mut length = [0u8; 2];
            if stream.read_exact(&mut length).is_err() {
                return;
            }
            let mut asked = vec![0u8; u16::from_be_bytes(length) as usize];
            if stream.read_exact(&mut asked).is_err() {
                return;
            }
            // Something we will not answer, on a connection: there is
            // nothing to say and no knowing where the next message
            // starts being sense. Closed.
            let Some(reply) = self.reply_to(&asked, true, "tcp") else { return };
            let Ok(length) = u16::try_from(reply.len()) else { return };
            let sent = stream.write_all(&length.to_be_bytes()).and_then(|_| stream.write_all(&reply));
            wire::give_back(reply);
            if sent.is_err() {
                return;
            }
        }
    }
}

/// Is this one of this computer's own addresses, which nothing outside
/// it can reach (127.0.0.0/8, ::1)? The only kind this listens on
/// (RFC 5625, 6.2; RFC 5358). Asked before a socket is opened, where
/// the address comes from a person (`main.rs`), and again of the
/// sockets handed to `run`.
pub(crate) fn this_computers_own(address: std::net::SocketAddr) -> bool {
    address.ip().is_loopback()
}

/// Answer questions arriving at these two sockets until `stop` is set.
/// The sockets must be on a loopback address.
///
/// Each socket is waited on by a thread of its own, with no time limit
/// on the wait. The first version looked at each in turn with a
/// receive that gave up after a moment, to see whether it had been told
/// to stop; and about one run of the tests in ten, a question got no
/// answer. Microsoft's documentation of that time limit (SO_RCVTIMEO)
/// says why: "If a send or receive operation times out on a socket,
/// the socket state is indeterminate, and should not be used". A packet
/// arriving as the wait gives up can be lost. So nothing here gives up
/// waiting: to stop, the flag is set and each socket is sent something
/// from this program itself, which wakes its thread to see the flag.
pub(crate) fn run(core: Arc<Core>, udp: UdpSocket, tcp: TcpListener, check: bool, stop: Arc<AtomicBool>, limits: Limits, say: bool) -> Result<Arc<Tally>> {
    let (udp_at, tcp_at) = (udp.local_addr()?, tcp.local_addr()?);
    for (what, address) in [("UDP", udp_at), ("TCP", tcp_at)] {
        if !this_computers_own(address) {
            bail!("{what} socket at {address}: this listens on this computer's own address and no other");
        }
    }
    let udp = Arc::new(udp);
    udp.set_read_timeout(None).context("the UDP socket")?;
    tcp.set_nonblocking(false).context("the TCP socket")?;
    let serving = Arc::new(Serving { core, check, limits, tally: Arc::new(Tally::default()), in_hand: Default::default(), say });

    // The one who watches the flag, and wakes the two that wait.
    let watching = {
        let stop = stop.clone();
        std::thread::spawn(move || {
            while !stop.load(Ordering::SeqCst) {
                std::thread::sleep(limits.tick);
            }
            // (Both are loopback addresses: `run` refused any other.)
            if let Ok(waker) = UdpSocket::bind((udp_at.ip(), 0)) {
                let _ = waker.send_to(&[], udp_at);
            }
            let _ = TcpStream::connect_timeout(&tcp_at, Duration::from_secs(1));
        })
    };

    let by_tcp = {
        let (serving, stop) = (serving.clone(), stop.clone());
        std::thread::spawn(move || {
            let connections = Arc::new(AtomicUsize::new(0));
            let mut threads = Vec::new();
            loop {
                let accepted = tcp.accept();
                if stop.load(Ordering::SeqCst) {
                    break;
                }
                let Ok((stream, _)) = accepted else { continue };
                serving.tally.connections.fetch_add(1, Ordering::SeqCst);
                let Some(held) = Held::one_more(&connections, serving.limits.connections) else {
                    // Too many open: this one is closed at once. The asker
                    // sees a connection that ended, and tries again.
                    serving.tally.turned_away.fetch_add(1, Ordering::SeqCst);
                    continue;
                };
                let serving = serving.clone();
                threads.push(std::thread::spawn(move || {
                    let _held = held;
                    serving.by_tcp(stream);
                }));
                threads.retain(|thread| !thread.is_finished());
            }
            for thread in threads {
                let _ = thread.join();
            }
        })
    };

    // As many threads as there may be questions in hand, so that none
    // waits for a thread while another waits for a resolver.
    let threads = Threads::elastic(limits.in_hand, idle_time(), 1, KEPT_QUIET);
    loop {
        // A question fits in a few hundred bytes; room for the longest
        // name with every option there is.
        let mut packet = [0u8; 4096];
        let received = udp.recv_from(&mut packet);
        if stop.load(Ordering::SeqCst) {
            break;
        }
        // An error here is Windows telling us that something we sent
        // earlier found nobody there (the asker had gone). Nothing of
        // ours to do about it.
        let Ok((n, who)) = received else { continue };
        let asked = packet[..n].to_vec();
        let Some(held) = Held::one_more(&serving.in_hand, limits.in_hand) else {
            // Too many in hand: told so at once, not left waiting.
            serving.tally.turned_away.fetch_add(1, Ordering::SeqCst);
            let reply = match take(&asked) {
                Taken::Question(q) => Some(wire::failed(&asked, &q)),
                Taken::Refused(reply) => Some(reply),
                Taken::Nothing => None,
            };
            if let Some(reply) = reply {
                let _ = udp.send_to(&reply, who);
            }
            continue;
        };
        let (serving, udp) = (serving.clone(), udp.clone());
        threads.give(move || {
            let _held = held;
            if let Some(reply) = serving.reply_to(&asked, false, "udp") {
                let _ = udp.send_to(&reply, who);
                wire::give_back(reply);
            }
        });
    }
    // The last answers out before the caller counts.
    serving.tally.threads_started.store(threads.close(), Ordering::SeqCst);
    let _ = by_tcp.join();
    let _ = watching.join();
    Ok(serving.tally.clone())
}

#[cfg(test)]
mod tests {
    //! The listener as an asker meets it: real sockets on this
    //! computer's own address, resolvers made up for the purpose behind
    //! it. One test for each thing RFC 5625 asks of a proxy, and for
    //! what RFC 1035, 6891, 7766, 9210 and 9619 ask of anything that
    //! answers questions.

    use super::*;
    use crate::ask::Asker;
    use std::net::{Ipv4Addr, SocketAddr};
    use std::sync::Mutex;
    use std::time::Instant;

    type Seen = Arc<Mutex<Vec<Vec<u8>>>>;

    /// An answer to whatever was sent: the question back, and one
    /// record made by `record` (kind, class, data).
    fn answer_with(sent: &[u8], kind: u16, class: u16, data: &[u8]) -> Vec<u8> {
        let q = wire::question(sent).unwrap();
        let mut m = sent[..q.end].to_vec();
        m[2] = 0x81;
        m[3] = 0x80;
        m[6..12].copy_from_slice(&[0, 1, 0, 0, 0, 0]);
        m.extend_from_slice(&[0xC0, 12]);
        m.extend_from_slice(&kind.to_be_bytes());
        m.extend_from_slice(&class.to_be_bytes());
        m.extend_from_slice(&60u32.to_be_bytes());
        m.extend_from_slice(&(data.len() as u16).to_be_bytes());
        m.extend_from_slice(data);
        m
    }

    /// A resolver that answers every question with one record of the
    /// kind and class asked for, `length` bytes of data in it.
    fn echoing(seen: &Seen, slow: Duration, length: usize) -> Asker {
        let seen = seen.clone();
        Box::new(move |sent: &[u8]| {
            seen.lock().unwrap().push(sent.to_vec());
            std::thread::sleep(slow);
            let q = wire::question(sent).unwrap();
            Ok(answer_with(sent, q.kind, q.class, &vec![0xAB; length]))
        })
    }

    /// The listener, running, with two such resolvers behind it.
    struct Lab {
        at: SocketAddr,
        seen: Seen,
        stop: Arc<AtomicBool>,
        running: Option<std::thread::JoinHandle<Arc<Tally>>>,
    }

    impl Lab {
        fn with(limits: Limits, slow: Duration, length: usize) -> Self {
            let seen: Seen = Default::default();
            let core = Core::of(vec![("a", echoing(&seen, slow, length)), ("b", echoing(&seen, slow, length))]);
            Self::over(core, seen, limits)
        }

        fn new() -> Self {
            Self::with(Limits { tick: Duration::from_millis(10), ..Limits::default() }, Duration::ZERO, 4)
        }

        fn over(core: Arc<Core>, seen: Seen, limits: Limits) -> Self {
            // A port that is free for both: asked of the system for
            // UDP, then taken for TCP; again if somebody has that one.
            let (udp, tcp) = (0..50)
                .find_map(|_| {
                    let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).ok()?;
                    let tcp = TcpListener::bind(udp.local_addr().ok()?).ok()?;
                    Some((udp, tcp))
                })
                .expect("a port free for UDP and TCP");
            let at = udp.local_addr().unwrap();
            let stop = Arc::new(AtomicBool::new(false));
            let stopping = stop.clone();
            let running = std::thread::spawn(move || run(core, udp, tcp, false, stopping, limits, false).expect("listening"));
            Self { at, seen, stop, running: Some(running) }
        }

        /// One packet by UDP, and what came back within `wait`.
        fn udp(&self, packet: &[u8], wait: Duration) -> Option<Vec<u8>> {
            let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            socket.set_read_timeout(Some(wait)).unwrap();
            socket.send_to(packet, self.at).unwrap();
            let mut reply = [0u8; 65535];
            let (n, from) = socket.recv_from(&mut reply).ok()?;
            assert_eq!(from, self.at, "an answer from somewhere else");
            Some(reply[..n].to_vec())
        }

        fn asked(&self, packet: &[u8]) -> Vec<u8> {
            match self.udp(packet, Duration::from_secs(3)) {
                Some(reply) => reply,
                None => panic!("no answer in three seconds to packet {:02x}{:02x} ({} bytes): {:02x?}", packet[0], packet[1], packet.len(), &packet[..packet.len().min(48)]),
            }
        }

        fn tcp(&self) -> TcpStream {
            let stream = TcpStream::connect(self.at).unwrap();
            stream.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            stream
        }

        fn stop(mut self) -> Arc<Tally> {
            self.stop.store(true, Ordering::SeqCst);
            self.running.take().unwrap().join().unwrap()
        }
    }

    impl Drop for Lab {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::SeqCst);
        }
    }

    fn over_tcp(stream: &mut TcpStream, packet: &[u8]) -> Option<Vec<u8>> {
        stream.write_all(&(packet.len() as u16).to_be_bytes()).ok()?;
        stream.write_all(packet).ok()?;
        let mut length = [0u8; 2];
        stream.read_exact(&mut length).ok()?;
        let mut reply = vec![0u8; u16::from_be_bytes(length) as usize];
        stream.read_exact(&mut reply).ok()?;
        Some(reply)
    }

    /// A question: its number, flags, name, kind, class, and whatever
    /// follows (with the count of records in it).
    fn question(number: u16, flags: [u8; 2], name: &str, kind: u16, class: u16, after: &[u8], extra: u16) -> Vec<u8> {
        let mut m = number.to_be_bytes().to_vec();
        m.extend_from_slice(&flags);
        m.extend_from_slice(&[0, 1, 0, 0, 0, 0]);
        m.extend_from_slice(&extra.to_be_bytes());
        for label in name.split('.') {
            m.push(label.len() as u8);
            m.extend_from_slice(label.as_bytes());
        }
        m.push(0);
        m.extend_from_slice(&kind.to_be_bytes());
        m.extend_from_slice(&class.to_be_bytes());
        m.extend_from_slice(after);
        m
    }

    /// An EDNS record: the size the asker takes, the version, options.
    fn edns(size: u16, version: u8, options: &[(u16, &[u8])]) -> Vec<u8> {
        let mut data = Vec::new();
        for (code, value) in options {
            data.extend_from_slice(&code.to_be_bytes());
            data.extend_from_slice(&(value.len() as u16).to_be_bytes());
            data.extend_from_slice(value);
        }
        let mut m = vec![0, 0, 41];
        m.extend_from_slice(&size.to_be_bytes());
        m.extend_from_slice(&[0, version, 0, 0]);
        m.extend_from_slice(&(data.len() as u16).to_be_bytes());
        m.extend_from_slice(&data);
        m
    }

    const RD: [u8; 2] = [0x01, 0x00];

    fn code_of(reply: &[u8]) -> u8 {
        reply[3] & 0x0F
    }

    /// RFC 5625, 4.1: "proxies MUST ignore any unknown DNS flags and
    /// proxy those packets as usual."
    #[test]
    fn rfc5625_4_1_flags_of_any_kind_do_not_stop_a_question() {
        let lab = Lab::new();
        // Recursion desired or not; the bit nobody has given a meaning
        // (Z); "authentic data"; "checking disabled"; "truncated" and
        // "authoritative" and "recursion available", which mean nothing
        // in a question; and all of them at once.
        for (i, flags) in [[0x00, 0x00], [0x01, 0x00], [0x01, 0x40], [0x01, 0x20], [0x01, 0x10], [0x03, 0x00], [0x05, 0x00], [0x01, 0x80], [0x07, 0xF0]].into_iter().enumerate() {
            let asked = question(0x1000 + i as u16, flags, &format!("flags{i}.example"), 1, 1, &[], 0);
            let reply = lab.asked(&asked);
            assert_eq!((&reply[..2], code_of(&reply), reply[2] & 0x80), (&asked[..2], 0, 0x80), "flags {flags:02x?}");
            assert_eq!(u16::from_be_bytes([reply[6], reply[7]]), 1, "flags {flags:02x?}: an answer in it");
        }
        let tally = lab.stop();
        assert_eq!((tally.refused.load(Ordering::SeqCst), tally.unanswerable.load(Ordering::SeqCst)), (0, 0));
    }

    /// RFC 5625, 4.3: "All requests and responses MUST be proxied
    /// regardless of the values of the QTYPE and QCLASS fields", and of
    /// the kind and class of any record in an answer; 4.2: whether or
    /// not names in it are written with compression.
    #[test]
    fn rfc5625_4_2_and_4_3_any_kind_and_class_goes_through_and_comes_back_as_it_was() {
        let lab = Lab::new();
        // Kinds: nothing, the common ones, ones with no meaning yet,
        // the ones that are requests in themselves (a zone transfer,
        // "any"), the private range and the last number there is.
        // (249 and 250 are TKEY and TSIG: RFC 5625, 4.5, names them.)
        let kinds = [0u16, 1, 2, 5, 6, 12, 15, 16, 28, 33, 41, 43, 46, 48, 64, 65, 99, 249, 250, 251, 252, 255, 256, 257, 32768, 65280, 65534, 65535];
        // Classes: the internet, Chaos, Hesiod, "none", "any", and
        // numbers with no meaning.
        let classes = [1u16, 3, 4, 254, 255, 2, 0, 65280, 65535];
        let mut number = 0x2000;
        for kind in kinds {
            for class in classes {
                number += 1;
                let name = format!("k{kind}c{class}.example");
                let asked = question(number, RD, &name, kind, class, &[], 0);
                let reply = lab.asked(&asked);
                // The one exception, by design: a service record of the
                // internet's class (SVCB, HTTPS) that cannot be read is
                // refused, as one that might hold an address of this
                // computer or its network (wire.rs, `private_address`).
                // These four bytes are not a service record. (No reason
                // with it: this asker sent no EDNS record to carry one.)
                if matches!(kind, 64 | 65) && class == 1 {
                    assert_eq!((&reply[..2], code_of(&reply)), (&asked[..2], 2), "kind {kind} class {class}");
                    continue;
                }
                assert_eq!((&reply[..2], code_of(&reply)), (&asked[..2], 0), "kind {kind} class {class}");
                // The answer's one record is of that kind and class,
                // its data untouched.
                let record = &reply[asked.len()..];
                assert_eq!(record.len(), 16, "kind {kind} class {class}: {} bytes after the question", record.len());
                assert_eq!(&record[2..6], &[(kind >> 8) as u8, kind as u8, (class >> 8) as u8, class as u8], "kind {kind} class {class}");
                assert_eq!(&record[12..], &[0xAB; 4], "kind {kind} class {class}");
            }
        }
        // And each reached the resolvers as that kind and class.
        let seen = lab.seen.lock().unwrap().clone();
        for kind in kinds {
            for class in classes {
                let name = format!("k{kind}c{class}.example");
                assert!(seen.iter().filter_map(|m| wire::question(m)).any(|q| q.name == name && q.kind == kind && q.class == class), "kind {kind} class {class} did not reach a resolver as itself");
            }
        }
        lab.stop();
    }

    /// The same for the answer: a record of a kind nobody has defined,
    /// its name written out in full where a pointer would do, comes
    /// back byte for byte.
    #[test]
    fn rfc5625_4_2_an_answer_without_compression_and_with_unknown_records_is_not_touched() {
        let seen: Seen = Default::default();
        let odd = |seen: &Seen| -> Asker {
            let seen = seen.clone();
            Box::new(move |sent: &[u8]| {
                seen.lock().unwrap().push(sent.to_vec());
                let q = wire::question(sent).unwrap();
                let mut m = sent[..q.end].to_vec();
                m[2] = 0x81;
                m[3] = 0x80;
                m[6..12].copy_from_slice(&[0, 2, 0, 0, 0, 0]);
                // The owner's name in full, not a pointer; kind 65280.
                m.extend_from_slice(&sent[12..q.end - 4]);
                m.extend_from_slice(&[0xFF, 0x00, 0, 1, 0, 0, 0, 60, 0, 7, 1, 2, 3, 0xC0, 0xFF, 0, 9]);
                // And one with a pointer, kind 99, no data at all.
                m.extend_from_slice(&[0xC0, 12, 0, 99, 0, 1, 0, 0, 0, 60, 0, 0]);
                Ok(m)
            })
        };
        let core = Core::of(vec![("a", odd(&seen)), ("b", odd(&seen))]);
        let lab = Lab::over(core, seen, Limits { tick: Duration::from_millis(10), ..Limits::default() });
        let asked = question(0x2222, RD, "odd.example", 65280, 1, &[], 0);
        let reply = lab.asked(&asked);
        let mut expected = asked.clone();
        expected[2] = 0x81;
        expected[3] = 0x80;
        expected[6..8].copy_from_slice(&[0, 2]);
        expected.extend_from_slice(&asked[12..asked.len() - 4]);
        expected.extend_from_slice(&[0xFF, 0x00, 0, 1, 0, 0, 0, 60, 0, 7, 1, 2, 3, 0xC0, 0xFF, 0, 9]);
        expected.extend_from_slice(&[0xC0, 12, 0, 99, 0, 1, 0, 0, 0, 60, 0, 0]);
        assert_eq!(reply, expected);
        lab.stop();
    }

    /// RFC 5625, 4.4: "If a proxy must unilaterally truncate a
    /// response, then the proxy MUST set the TC bit"; "proxies SHOULD
    /// NOT truncate UDP packets that exceed" 512 bytes; 4.4.3: "SHOULD
    /// be capable of forwarding UDP packets up to a payload size of at
    /// least 4096 octets"; 4.4.1: "MUST therefore be prepared to
    /// receive and forward queries over TCP."
    #[test]
    fn rfc5625_4_4_a_long_answer_is_cut_only_as_far_as_the_asker_needs_and_says_so() {
        let lab = Lab::with(Limits { tick: Duration::from_millis(10), ..Limits::default() }, Duration::ZERO, 3000);
        // The question, one record of 3,000 bytes, an EDNS record.
        let whole = |question_len: usize| question_len + 12 + 3000 + 11;
        // No EDNS record: 512 bytes is all it takes. Cut to the
        // question, marked "truncated", and well formed.
        let asked = question(0x3001, RD, "long.example", 16, 1, &[], 0);
        let reply = lab.asked(&asked);
        assert!(reply.len() <= 512 && reply[2] & 0x02 != 0, "{} bytes, flags {:02x}", reply.len(), reply[2]);
        assert_eq!((&reply[12..], &reply[4..12]), (&asked[12..], &[0u8, 1, 0, 0, 0, 0, 0, 0][..]));
        // It says it takes 1,232: still too long. Cut, and said so.
        let asked = question(0x3002, RD, "long.example", 16, 1, &edns(1232, 0, &[]), 1);
        let reply = lab.asked(&asked);
        assert!(reply.len() <= 1232 && reply[2] & 0x02 != 0);
        // It says it takes 4,096: all of it, by UDP, not marked.
        let asked = question(0x3003, RD, "long.example", 16, 1, &edns(4096, 0, &[]), 1);
        let reply = lab.asked(&asked);
        assert_eq!((reply.len(), reply[2] & 0x02), (whole(asked.len() - 11), 0));
        assert_eq!(&reply[asked.len() - 11 + 12..][..3000], &[0xAB; 3000][..], "the data, all of it");
        // And by TCP, whatever the asker said of sizes: all of it.
        let mut stream = lab.tcp();
        for (number, after, extra) in [(0x3004u16, Vec::new(), 0u16), (0x3005, edns(512, 0, &[]), 1)] {
            let asked = question(number, RD, "long.example", 16, 1, &after, extra);
            let reply = over_tcp(&mut stream, &asked).expect("an answer by TCP");
            assert_eq!((&reply[..2], reply[2] & 0x02), (&asked[..2], 0));
            assert!(reply.len() >= asked.len() - after.len() + 12 + 3000, "{} bytes by TCP", reply.len());
        }
        lab.stop();
    }

    /// RFC 5625, 4.4: "proxies MUST NOT remove the TC bit from
    /// responses." And an answer that says it was cut short is not one
    /// to keep.
    #[test]
    fn rfc5625_4_4_an_answer_that_arrives_cut_short_stays_marked_and_is_not_kept() {
        let seen: Seen = Default::default();
        let cut = |seen: &Seen| -> Asker {
            let seen = seen.clone();
            Box::new(move |sent: &[u8]| {
                seen.lock().unwrap().push(sent.to_vec());
                let q = wire::question(sent).unwrap();
                let mut m = answer_with(sent, q.kind, q.class, &[1, 2, 3, 4]);
                m[2] |= 0x02;
                Ok(m)
            })
        };
        let core = Core::of(vec![("a", cut(&seen)), ("b", cut(&seen))]);
        let lab = Lab::over(core, seen, Limits { tick: Duration::from_millis(10), ..Limits::default() });
        let asked = question(0x3100, RD, "cut.example", 1, 1, &[], 0);
        for _ in 0..2 {
            let reply = lab.asked(&asked);
            assert!(reply[2] & 0x02 != 0, "the mark was taken off");
        }
        assert_eq!(lab.seen.lock().unwrap().len(), 4, "asked for again: it was not kept");
        lab.stop();
    }

    /// RFC 5625, 4.4.2: a proxy "MUST NOT refuse to proxy" a question
    /// with an EDNS record. RFC 6891, 6.1.1: a question with one is
    /// answered with one, and one without is answered without; 6.1.3:
    /// a version that does not exist is answered "bad version".
    #[test]
    fn rfc5625_4_4_2_and_rfc6891_edns_is_answered_in_kind() {
        let lab = Lab::new();
        // One record after the answers, and it is an EDNS record with
        // nothing in it: the root's name, kind 41, no options.
        let has_record = |reply: &[u8]| {
            let record = &reply[reply.len() - 11..];
            wire::answer(reply).is_some_and(|read| read.code == 0) && reply[11] == 1 && record[..3] == [0, 0, 41] && record[9..] == [0, 0]
        };
        // Without: answered, without.
        let asked = question(0x4001, RD, "plain.example", 1, 1, &[], 0);
        let reply = lab.asked(&asked);
        assert_eq!((code_of(&reply), reply[11]), (0, 0));
        // With, and with signatures wanted: answered, with.
        let mut with = edns(1232, 0, &[]);
        with[7] = 0x80;
        let asked = question(0x4002, RD, "edns.example", 1, 1, &with, 1);
        let reply = lab.asked(&asked);
        assert!(has_record(&reply), "{reply:02x?}");
        // With options nobody has defined, a cookie, the asker's
        // network: answered all the same, with a record.
        let cookie = [9u8; 8];
        let options: [(u16, &[u8]); 4] = [(10, &cookie), (8, &[0, 1, 24, 0, 198, 51, 100]), (65001, &[1, 2, 3]), (3, &[])];
        let asked = question(0x4003, RD, "options.example", 1, 1, &edns(1232, 0, &options), 1);
        let reply = lab.asked(&asked);
        assert_eq!((code_of(&reply), reply[11], u16::from_be_bytes([reply[6], reply[7]])), (0, 1, 1));
        // None of which reached a resolver.
        for m in lab.seen.lock().unwrap().iter() {
            assert!(!m.windows(8).any(|w| w == cookie), "the asker's cookie went out");
            assert!(!m.windows(3).any(|w| w == [198, 51, 100]), "the asker's network went out");
        }
        // A version there is not: "bad version" (16: one in the
        // record's part of the code, nothing in the header's), said in
        // version 0, and no resolver asked.
        let before = lab.seen.lock().unwrap().len();
        let asked = question(0x4004, RD, "future.example", 1, 1, &edns(1232, 1, &[]), 1);
        let reply = lab.asked(&asked);
        let read = wire::answer(&reply).expect("an answer we can read");
        assert_eq!((read.code, &reply[..2], reply[11]), (16, &asked[..2], 1));
        assert_eq!(reply[reply.len() - 5], 0, "said in version 0");
        assert_eq!(lab.seen.lock().unwrap().len(), before);
        lab.stop();
    }

    /// RFC 5625, 6.3: for a packet it will not pass on, a proxy "SHOULD
    /// synthesise a suitable DNS error response to the client ...
    /// instead of dropping the packet completely." RFC 1035, 4.1.1: an
    /// operation not supported is answered "not implemented".
    /// RFC 9619: more than one question is a "format error".
    #[test]
    fn rfc5625_6_3_what_is_not_a_question_is_refused_at_once_not_met_with_silence() {
        let lab = Lab::new();
        let good = question(0x5000, RD, "ok.example", 1, 1, &[], 0);
        let began = Instant::now();
        // Operations that are not a question: an inverse query (1), a
        // status request (2), a notification (4), an update (5), DSO
        // (6) and one with no meaning (15).
        for operation in [1u8, 2, 4, 5, 6, 15] {
            let mut asked = good.clone();
            asked[1] = operation;
            asked[2] = (operation << 3) | 0x01;
            let reply = lab.asked(&asked);
            assert_eq!((reply.len(), &reply[..2], code_of(&reply), (reply[2] >> 3) & 0x0F, reply[2] & 0x80), (12, &asked[..2], wire::NOT_IMPLEMENTED, operation, 0x80), "operation {operation}");
        }
        // Not one question: none, two, and a count of 65,535.
        for (i, count) in [0u16, 2, 65535].into_iter().enumerate() {
            let mut asked = good.clone();
            asked[1] = 0x10 + i as u8;
            asked[4..6].copy_from_slice(&count.to_be_bytes());
            let reply = lab.asked(&asked);
            assert_eq!((reply.len(), &reply[..2], code_of(&reply)), (12, &asked[..2], wire::FORMAT_ERROR), "{count} questions");
        }
        // Damaged: cut off in the name; a label that runs off the end;
        // a pointer where the name should be; bytes after the question
        // that the header does not count; answers counted in a question.
        let mut cut = good[..20].to_vec();
        cut[1] = 0x20;
        let mut runs_off = good.clone();
        runs_off[1] = 0x21;
        runs_off[12] = 63;
        let mut pointer = good.clone();
        pointer[1] = 0x22;
        pointer[12] = 0xC0;
        let mut trailing = good.clone();
        trailing[1] = 0x23;
        trailing.extend_from_slice(&[1, 2, 3]);
        let mut answers = good.clone();
        answers[1] = 0x24;
        answers[7] = 1;
        let mut long_name = vec![0x50, 0x25, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        for _ in 0..5 {
            long_name.push(63);
            long_name.extend_from_slice(&[b'a'; 63]);
        }
        long_name.extend_from_slice(&[0, 0, 1, 0, 1]);
        // Two EDNS records (RFC 6891, 6.1.1: "a FORMERR MUST be returned").
        let mut twice = edns(1232, 0, &[]);
        twice.extend_from_slice(&edns(512, 0, &[]));
        let two_records = question(0x5026, RD, "ok.example", 1, 1, &twice, 2);
        for (what, asked) in [("cut off", cut), ("a label past the end", runs_off), ("a pointer for a name", pointer), ("bytes after", trailing), ("answers in a question", answers), ("a name of 320 bytes", long_name), ("two EDNS records", two_records)] {
            let reply = lab.asked(&asked);
            assert_eq!((reply.len(), &reply[..2], code_of(&reply)), (12, &asked[..2], wire::FORMAT_ERROR), "{what}");
        }
        // All of that was answered at once: nobody waited for a retry.
        assert!(began.elapsed() < Duration::from_secs(2), "{:?}", began.elapsed());
        // And none of it reached a resolver.
        assert!(lab.seen.lock().unwrap().is_empty());
        let tally = lab.stop();
        assert_eq!(tally.refused.load(Ordering::SeqCst), 16);
    }

    /// What must never be answered: a packet with no room for a number,
    /// and anything that says it is itself an answer.
    #[test]
    fn an_answer_is_never_answered_nor_a_packet_too_short_to_have_a_number() {
        let lab = Lab::new();
        let wait = Duration::from_millis(250);
        let mut an_answer = question(0x6000, RD, "loop.example", 1, 1, &[], 0);
        an_answer[2] |= 0x80;
        let mut a_refusal = vec![0x60, 0x01, 0x81, 0x84, 0, 0, 0, 0, 0, 0, 0, 0];
        assert!(lab.udp(&an_answer, wait).is_none());
        assert!(lab.udp(&a_refusal, wait).is_none());
        a_refusal[2] = 0xA9;
        assert!(lab.udp(&a_refusal, wait).is_none());
        for short in [&[][..], &[0x60], &[0x60, 0x02, 1, 0, 0, 1, 0, 0, 0, 0, 0]] {
            assert!(lab.udp(short, wait).is_none(), "{} bytes", short.len());
        }
        // It is still there for a question.
        assert_eq!(code_of(&lab.asked(&question(0x6003, RD, "after.example", 1, 1, &[], 0))), 0);
        let tally = lab.stop();
        assert_eq!((tally.unanswerable.load(Ordering::SeqCst), tally.refused.load(Ordering::SeqCst)), (6, 0));
    }

    /// **One asker's spelling never reaches another.** Asker A spells a
    /// name `ExAmPlE.CoM`; asker B then asks `example.COM`, and is
    /// answered from memory. A is given back its own spelling, B its
    /// own, and nothing of A's. The resolvers here write each record's
    /// name out in full, copied from the question they were asked (some
    /// do), so that if A's spelling had gone to them it would be in
    /// what is kept, and so in B's answer. (Case is a channel: a mark
    /// for tracking, or a way to carry bits. The owner, 2026-12-02:
    /// "aren't there case encoded information leaks?")
    #[test]
    fn one_askers_spelling_of_a_name_never_reaches_another() {
        fn reply(sent: &[u8]) -> Result<Vec<u8>> {
            let q = wire::question(sent).unwrap();
            let mut m = sent[..q.end].to_vec();
            m[2] = 0x81;
            m[3] = 0x80;
            m[6..12].copy_from_slice(&[0, 1, 0, 0, 0, 0]);
            m.extend_from_slice(&sent[12..q.end - 4]);
            m.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 9]);
            Ok(m)
        }
        let core = Core::of(vec![("one", Box::new(reply) as Asker), ("two", Box::new(reply) as Asker)]);
        let ask = |name: &str| {
            let asked = wire::make_question(name, 1, false);
            answered(&core, false, &asked, &wire::question(&asked).unwrap())
        };
        let contains = |m: &[u8], text: &[u8]| m.windows(text.len()).any(|w| w == text);
        let (_, first, _, _) = ask("ExAmPlE.CoM");
        assert!(contains(&first, b"ExAmPlE") && contains(&first, b"CoM"));
        let (outcome, second, _, _) = ask("example.COM");
        assert_eq!(outcome.how, crate::ask::How::Memory);
        assert!(contains(&second, b"COM") && !contains(&second, b"ExAmPlE") && !contains(&second, b"CoM"), "{second:x?}");
        assert_eq!(wire::answer(&second).unwrap().addresses, vec![std::net::IpAddr::from([192, 0, 2, 9])]);
    }

    /// RFC 5625, 6.1: answers are "directed to the correct client".
    /// Forty askers at once, each with its own number and its own
    /// socket, some asking the same thing: each gets its own answer.
    #[test]
    fn rfc5625_6_1_each_asker_gets_the_answer_to_its_own_question() {
        let lab = Arc::new(Lab::with(Limits { tick: Duration::from_millis(10), ..Limits::default() }, Duration::from_millis(40), 4));
        let start = Arc::new(std::sync::Barrier::new(40));
        let asking: Vec<_> = (0..40u16)
            .map(|i| {
                let (lab, start) = (lab.clone(), start.clone());
                std::thread::spawn(move || {
                    // Ten names, four askers to each, in their own capitals.
                    let name = if i % 2 == 0 { format!("Host{}.Example", i % 10) } else { format!("host{}.EXAMPLE", i % 10) };
                    let asked = question(0x7000 + i, RD, &name, 1, 1, &[], 0);
                    start.wait();
                    (asked.clone(), lab.asked(&asked))
                })
            })
            .collect();
        for thread in asking {
            let (asked, reply) = thread.join().unwrap();
            assert_eq!(&reply[..2], &asked[..2]);
            assert_eq!(&reply[12..asked.len()], &asked[12..], "its own question, as it spelt it");
            assert_eq!(code_of(&reply), 0);
        }
        // Ten different things were asked for: each resolver ten times.
        assert_eq!(lab.seen.lock().unwrap().len(), 20);
    }

    /// RFC 5625, 6.2: a proxy "SHOULD NOT, by default, be accessible
    /// from the WAN". Ours cannot be made to listen anywhere but on
    /// this computer's own address.
    ///
    /// By the rule alone, with addresses written out: this test used to
    /// open sockets on "every address" to see them refused, and merely
    /// opening one makes Windows' firewall ask the person at the
    /// computer whether to let the program be reached from outside.
    /// It asked the owner three times on 2026-12-01, for three builds
    /// of these tests, and each "yes" left a rule behind. A test must
    /// not do that.
    #[test]
    fn rfc5625_6_2_it_listens_on_this_computers_own_address_and_no_other() {
        let own = |address: &str| this_computers_own(address.parse().unwrap());
        for address in ["127.0.0.1:53", "127.0.0.53:53", "127.255.255.254:5353", "[::1]:53"] {
            assert!(own(address), "{address}");
        }
        // Every address, in both families; a private one; a public one;
        // the link's own; an IPv4 loopback written as IPv6.
        for address in ["0.0.0.0:53", "[::]:53", "192.168.1.10:53", "10.0.0.1:53", "198.51.100.7:53", "169.254.1.1:53", "[fe80::1]:53", "[2001:db8::1]:53", "[::ffff:127.0.0.1]:53"] {
            assert!(!own(address), "{address}");
        }
        // And the two sockets a listener is given are both held to it:
        // the made-up resolvers' own listener is on such an address.
        let lab = Lab::new();
        assert!(this_computers_own(lab.at));
        lab.stop();
    }

    /// RFC 7766: several questions over one connection, each answered;
    /// RFC 9210: a connection that says nothing is closed after a
    /// while, and there is a limit to how many are open at once.
    #[test]
    fn rfc7766_and_rfc9210_tcp_connections_are_served_and_kept_within_limits() {
        let limits = Limits { connections: 3, idle: Duration::from_millis(300), tick: Duration::from_millis(10), ..Limits::default() };
        let lab = Lab::with(limits, Duration::ZERO, 4);
        // Five questions down one connection, answered in turn, each
        // under its own number; a refusal among them does not end it.
        let mut stream = lab.tcp();
        for i in 0..5u16 {
            let asked = question(0x8000 + i, RD, &format!("tcp{i}.example"), 1, 1, &[], 0);
            let reply = over_tcp(&mut stream, &asked).expect("an answer by TCP");
            assert_eq!((&reply[..2], code_of(&reply)), (&asked[..2], 0));
            if i == 2 {
                let mut update = asked.clone();
                update[2] = 5 << 3;
                let reply = over_tcp(&mut stream, &update).expect("a refusal by TCP");
                assert_eq!(code_of(&reply), wire::NOT_IMPLEMENTED);
            }
        }
        // Two more open and idle: that is the limit. A fourth is closed
        // without an answer; the first three are not disturbed.
        let (_second, _third) = (lab.tcp(), lab.tcp());
        std::thread::sleep(Duration::from_millis(60));
        let mut fourth = lab.tcp();
        assert!(over_tcp(&mut fourth, &question(0x8100, RD, "fourth.example", 1, 1, &[], 0)).is_none(), "a connection past the limit was served");
        assert!(over_tcp(&mut stream, &question(0x8101, RD, "still.example", 1, 1, &[], 0)).is_some());
        // Left alone past the idle time, a connection is closed, and
        // its place is free again.
        std::thread::sleep(Duration::from_millis(500));
        assert!(over_tcp(&mut stream, &question(0x8102, RD, "late.example", 1, 1, &[], 0)).is_none(), "an idle connection was kept");
        let mut fresh = lab.tcp();
        assert!(over_tcp(&mut fresh, &question(0x8103, RD, "fresh.example", 1, 1, &[], 0)).is_some());
        // An answer sent to us down a connection: closed, not answered.
        let mut odd = lab.tcp();
        let mut an_answer = question(0x8104, RD, "odd.example", 1, 1, &[], 0);
        an_answer[2] |= 0x80;
        assert!(over_tcp(&mut odd, &an_answer).is_none());
        let tally = lab.stop();
        assert_eq!(tally.turned_away.load(Ordering::SeqCst), 1);
    }

    /// **No address of this computer or its network for a public name**
    /// (DNS rebinding). Whatever the resolvers say, the asker is never
    /// given such an address for a name of the public DNS: not in an
    /// address record, not as one of two addresses, not written as an
    /// IPv6 address, not as a hint in an HTTPS record. It is told why.
    /// Names answered here, and names the owner allows, are given what
    /// there is; with the guard off, so is everything.
    #[test]
    fn an_address_of_this_computer_or_its_network_is_never_given_for_a_public_name() {
        fn reply(sent: &[u8]) -> Result<Vec<u8>> {
            let q = wire::question(sent).unwrap();
            let mut m = sent[..q.end].to_vec();
            m[2] = 0x81;
            m[3] = 0x80;
            let record = |kind: u16, data: &[u8]| {
                let mut r = vec![0xC0, 12];
                r.extend_from_slice(&kind.to_be_bytes());
                r.extend_from_slice(&[0, 1, 0, 0, 0, 60]);
                r.extend_from_slice(&(data.len() as u16).to_be_bytes());
                r.extend_from_slice(data);
                r
            };
            let mapped = |a: [u8; 4]| [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, a[0], a[1], a[2], a[3]];
            let label = q.name.split('.').next().unwrap();
            let records: Vec<Vec<u8>> = match label {
                "router" => vec![record(1, &[192, 168, 1, 1])],
                "self" => vec![record(1, &[127, 0, 0, 1])],
                "zero" => vec![record(1, &[0, 0, 0, 0])],
                "tailnet" => vec![record(1, &[100, 101, 102, 103])],
                "mixed" => vec![record(1, &[192, 0, 2, 9]), record(1, &[10, 0, 0, 9])],
                "ula" => vec![record(28, &[0xFD, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])],
                "mapped" => vec![record(28, &mapped([172, 16, 0, 1]))],
                "hinted" => vec![record(65, &[0, 1, 0, 0, 4, 0, 4, 10, 1, 2, 3])],
                "broken" => vec![record(65, &[0, 1, 0, 0, 4, 0, 4, 10, 1])],
                "plex" | "public" => vec![record(1, &[192, 0, 2, 9])],
                _ => vec![record(65, &[0, 1, 0, 0, 4, 0, 4, 192, 0, 2, 9])],
            };
            let records = if label == "plex" { vec![record(1, &[192, 168, 7, 7])] } else { records };
            m[6..8].copy_from_slice(&(records.len() as u16).to_be_bytes());
            m[8..12].fill(0);
            records.iter().for_each(|r| m.extend_from_slice(r));
            Ok(m)
        }
        let core = Core::of(vec![("one", Box::new(reply) as Asker), ("two", Box::new(reply) as Asker)]);
        core.allow_private(Some(vec!["Plex.Example.".into()]));
        let give = |name: &str, kind: u16| {
            let asked = wire::make_question(name, kind, false);
            answered(&core, false, &asked, &wire::question(&asked).unwrap()).1
        };
        for (name, kind) in [("router.example.com", 1), ("self.example.com", 1), ("zero.example.com", 1), ("tailnet.example.com", 1), ("mixed.example.com", 1), ("ula.example.com", 28), ("mapped.example.com", 28), ("hinted.example.com", 65), ("broken.example.com", 65)] {
            let reply = give(name, kind);
            assert_eq!((reply[3] & 0x0F, wire::reasons(&reply)), (2, vec![wire::BLOCKED]), "{name}");
            assert_eq!(wire::private_address(&reply), Ok(None), "{name}: an address that is not public reached the asker");
        }
        assert_eq!(core.counts.lock().unwrap().rebinding_refused, 9);
        // What is public; a hint that is public; a name allowed (and one
        // under it); a name answered here: given.
        for (name, kind) in [("public.example.com", 1), ("fine.example.com", 65), ("plex.example", 1), ("plex.server.plex.example", 1)] {
            assert_eq!(give(name, kind)[3] & 0x0F, 0, "{name}");
        }
        let local = give("localhost", 1);
        assert_eq!((local[3] & 0x0F, wire::answer(&local).unwrap().addresses), (0, vec![std::net::IpAddr::from([127, 0, 0, 1])]));
        // The guard off: given as it came.
        core.allow_private(None);
        assert_eq!(wire::answer(&give("router.example.com", 1)).unwrap().addresses, vec![std::net::IpAddr::from([192, 168, 1, 1])]);
    }

    /// More questions at once than it will hold: the ones over are told
    /// "could not say" at once, none is left without an answer, and it
    /// goes on serving after.
    #[test]
    fn past_its_limit_it_says_so_at_once_and_leaves_nobody_waiting() {
        let limits = Limits { in_hand: 4, tick: Duration::from_millis(10), ..Limits::default() };
        let lab = Arc::new(Lab::with(limits, Duration::from_millis(400), 4));
        let start = Arc::new(std::sync::Barrier::new(16));
        let asking: Vec<_> = (0..16u16)
            .map(|i| {
                let (lab, start) = (lab.clone(), start.clone());
                std::thread::spawn(move || {
                    let asked = question(0x9000 + i, RD, &format!("busy{i}.example"), 1, 1, &[], 0);
                    start.wait();
                    let began = Instant::now();
                    let reply = lab.udp(&asked, Duration::from_secs(3)).expect("no question may go unanswered");
                    assert_eq!(&reply[..2], &asked[..2]);
                    (code_of(&reply), began.elapsed())
                })
            })
            .collect();
        let results: Vec<_> = asking.into_iter().map(|t| t.join().unwrap()).collect();
        let served = results.iter().filter(|(code, _)| *code == 0).count();
        let turned_away: Vec<_> = results.iter().filter(|(code, _)| *code == 2).collect();
        assert_eq!((served, turned_away.len()), (4, 12), "{results:?}");
        // The ones turned away were told well before the others were served.
        assert!(turned_away.iter().all(|(_, took)| *took < Duration::from_millis(300)), "{results:?}");
        // Afterwards it serves as before.
        assert_eq!(code_of(&lab.asked(&question(0x9100, RD, "after.example", 1, 1, &[], 0))), 0);
    }

    /// RFC 8906 ("failure to communicate"), the points that apply to
    /// anything answering questions. 3.1.3: a flag we do not know the
    /// meaning of "must not" be copied to the answer. 3.2.2: "bad
    /// version" is an answer (it says so). 3.2.4: EDNS flags not
    /// understood are ignored and not sent back. 3.2.5: an answer cut
    /// short still carries an EDNS record, and is no longer than the
    /// asker said. 3.2.6: an EDNS question always gets an EDNS answer,
    /// with "signatures wanted" as the asker set it.
    #[test]
    fn rfc8906_flags_are_not_echoed_and_edns_is_answered_with_edns_whatever_happens() {
        // Resolvers whose own EDNS record is full of things that are
        // theirs to say to us and not ours to pass on: a size, a
        // version, every flag.
        let seen: Seen = Default::default();
        let loud = |seen: &Seen| -> Asker {
            let seen = seen.clone();
            Box::new(move |sent: &[u8]| {
                seen.lock().unwrap().push(sent.to_vec());
                let q = wire::question(sent).unwrap();
                let long = q.name.starts_with("long");
                let mut m = answer_with(sent, q.kind, q.class, &vec![0xAB; if long { 2000 } else { 4 }]);
                m[11] = 1;
                m.extend_from_slice(&[0, 0, 41, 0xFF, 0xFF, 0, 7, 0x7F, 0xFF, 0, 0]);
                Ok(m)
            })
        };
        let core = Core::of(vec![("a", loud(&seen)), ("b", loud(&seen))]);
        let lab = Lab::over(core, seen, Limits { tick: Duration::from_millis(10), ..Limits::default() });
        // The last eleven bytes: an EDNS record with no options.
        let record = |reply: &[u8]| -> [u8; 11] { reply[reply.len() - 11..].try_into().unwrap() };

        // Every flag set in the question, and every EDNS flag but
        // "signatures wanted": answered, and none of them comes back.
        let mut every = edns(1232, 0, &[]);
        every[7..9].copy_from_slice(&[0x7F, 0xFF]);
        let asked = question(0xA001, [0x01, 0x70], "flags.example", 1, 1, &every, 1);
        let reply = lab.asked(&asked);
        assert_eq!((code_of(&reply), reply[3] & 0x60), (0, 0), "the flag with no meaning, or a claim to have checked, came back");
        assert_eq!(record(&reply), [0, 0, 41, 0x04, 0xD0, 0, 0, 0, 0, 0, 0], "our size, version 0, no flags");
        // With "signatures wanted": that one comes back, alone.
        every[7] = 0xFF;
        let asked = question(0xA002, RD, "signed.example", 1, 1, &every, 1);
        assert_eq!(record(&lab.asked(&asked)), [0, 0, 41, 0x04, 0xD0, 0, 0, 0x80, 0, 0, 0]);
        // The same in answers written here: a local name, a refusal.
        let asked = question(0xA003, [0x01, 0x70], "printer.lan", 1, 1, &every, 1);
        let reply = lab.asked(&asked);
        // (Of the three flags it set, one has a meaning that is the
        // asker's to give, "checking disabled", and comes back as set:
        // RFC 4035, 3.2.2. The other two do not.)
        assert_eq!((code_of(&reply), reply[3] & 0x70, record(&reply)), (3, 0x10, [0, 0, 41, 0x04, 0xD0, 0, 0, 0x80, 0, 0, 0]));
        let mut update = question(0xA004, [0x29, 0x70], "flags.example", 1, 1, &[], 0);
        update[2] = 0x29;
        let reply = lab.asked(&update);
        assert_eq!((code_of(&reply), reply[3] & 0x70, reply[2]), (wire::NOT_IMPLEMENTED, 0, 0xA9));

        // An answer too long for what the asker takes: cut, marked, no
        // longer than it said, and still with an EDNS record.
        for size in [512u16, 600, 1232] {
            let asked = question(0xA010 + size, RD, "long.example", 16, 1, &edns(size, 0, &[]), 1);
            let reply = lab.asked(&asked);
            assert!(reply.len() <= size as usize && reply[2] & 0x02 != 0, "{} bytes for an asker that takes {size}", reply.len());
            assert_eq!((reply[11], record(&reply)), (1, [0, 0, 41, 0x04, 0xD0, 0, 0, 0, 0, 0, 0]), "cut short without its EDNS record");
            assert!(wire::answer(&reply).is_some(), "cut short and not well formed");
        }
        // Without EDNS: cut, marked, and no record.
        let reply = lab.asked(&question(0xA020, RD, "long.example", 16, 1, &[], 0));
        assert!(reply.len() <= 512 && reply[2] & 0x02 != 0 && reply[11] == 0);

        // "Bad version" is itself an answer: it says so.
        let reply = lab.asked(&question(0xA030, RD, "future.example", 1, 1, &edns(1232, 3, &[]), 1));
        assert_eq!(reply[2] & 0x80, 0x80);

        // 3.2.1: a plain question, a run of EDNS questions that take
        // 512 bytes, a plain question again: every one answered.
        for i in 0..12u16 {
            let after = if i == 0 || i == 11 { Vec::new() } else { edns(512, 0, &[]) };
            let asked = question(0xA100 + i, RD, &format!("run{i}.example"), 1, 1, &after, if after.is_empty() { 0 } else { 1 });
            assert_eq!(code_of(&lab.asked(&asked)), 0, "question {i} of the run");
        }
        lab.stop();
    }
}

