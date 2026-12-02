//! As much of a DNS message as a pass-through needs to read: the
//! question, what kind of answer came back, how long it may be kept,
//! and where its TTLs are (to count them down when it is served from
//! memory). Answers are otherwise passed on as the bytes they came as.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub(crate) const A: u16 = 1;
pub(crate) const SOA: u16 = 6;
pub(crate) const AAAA: u16 = 28;
pub(crate) const OPT: u16 = 41;
/// The EDNS option that carries padding (RFC 7830).
const PADDING: u16 = 12;
/// A question is padded to a whole number of these (RFC 8467, 4.1).
const QUESTION_BLOCK: usize = 128;
/// What we say we can take by UDP, in answers we write ourselves: what
/// fits one packet on nearly every path (the DNS flag day 2020 figure).
const OUR_SIZE: u16 = 1232;
/// What we tell a resolver we can take. The answer comes over HTTPS,
/// where there is no packet to fit: a small figure here would only
/// have a resolver cut a long answer (a zone's keys with their
/// signatures) to "ask again by TCP", which over HTTPS we cannot do.
const FROM_A_RESOLVER: u16 = 4096;
/// The EDNS option that says why (RFC 8914), and the reasons we give.
const REASON: u16 = 15;
pub(crate) const STALE: u16 = 3;
#[cfg_attr(not(feature = "validate"), allow(dead_code))]
pub(crate) const NOT_SETTLED: u16 = 5;
#[cfg_attr(not(feature = "validate"), allow(dead_code))]
pub(crate) const WRONGLY_SIGNED: u16 = 6;
pub(crate) const STALE_NO_NAME: u16 = 19;
pub(crate) const NOBODY_ANSWERED: u16 = 23;
/// "The requested operation or query is not supported" (RFC 8914, 4.22).
pub(crate) const NOT_SUPPORTED: u16 = 21;
/// "Blocked" (RFC 8914, 4.16): "The server is unable to respond to the
/// request because the domain is on a blocklist due to an internal
/// security policy imposed by the operator of the server resolving or
/// forwarding the query." For an answer refused because of an address in
/// it (`private_address`), the nearest of its codes: the policy is ours,
/// though what it looks at is the answer, not a list of names. (Code 0,
/// "Other Error", would fit as well and tell a client nothing.)
pub(crate) const BLOCKED: u16 = 15;
/// Answer codes (RFC 1035, 4.1.1; RFC 6891, 9).
pub(crate) const FORMAT_ERROR: u8 = 1;
pub(crate) const NOT_IMPLEMENTED: u8 = 4;

fn u16_at(m: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*m.get(at)?, *m.get(at + 1)?]))
}

fn u32_at(m: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes([*m.get(at)?, *m.get(at + 1)?, *m.get(at + 2)?, *m.get(at + 3)?]))
}

/// The soonest end of any signature in a message (the "expiration"
/// of its RRSIG records: RFC 4034, 3.1.5), in seconds since 1970, or
/// nothing if it holds no signature or cannot be read to its end. For
/// keeping a verdict no longer than the signatures it rests on hold
/// (validate.rs); the checking itself is the validator's.
#[cfg_attr(not(feature = "validate"), allow(dead_code))]
pub(crate) fn soonest_signature_end(m: &[u8]) -> Option<u32> {
    const RRSIG: u16 = 46;
    let mut at = 12;
    for _ in 0..u16_at(m, 4)? {
        at = skip_name(m, at)? + 4;
    }
    let records = u16_at(m, 6)? as usize + u16_at(m, 8)? as usize + u16_at(m, 10)? as usize;
    let mut soonest = None;
    for _ in 0..records {
        at = skip_name(m, at)?;
        let (kind, length) = (u16_at(m, at)?, u16_at(m, at + 8)? as usize);
        let data = at + 10;
        if data + length > m.len() {
            return None;
        }
        if kind == RRSIG {
            // Covered kind (2), algorithm (1), labels (1), original
            // TTL (4), then the end and the beginning (4 each).
            let end = if length >= 12 { u32_at(m, data + 8)? } else { return None };
            soonest = Some(soonest.map_or(end, |so_far: u32| so_far.min(end)));
        }
        at = data + length;
    }
    soonest
}

thread_local! {
    /// The buffer this thread wrote the last answer it sent in, given
    /// back once sent (`give_back`), to write the next one in: so that
    /// writing an answer for an asker allocates nothing once the thread
    /// has written one. (Each answer used to be a buffer of its own,
    /// allocated and freed: the owner, 2026-12-02, "add per-thread send
    /// buffers too".)
    static SPARE: std::cell::RefCell<Vec<u8>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// The most a buffer kept for the next answer may hold: the longest DNS
/// message there can be, and a little. One grown past this by
/// something else is let go, not kept.
const SPARE_MOST: usize = 65_535 + 64;

/// A buffer to write an answer in: this thread's spare, empty, or a new
/// one if the thread has none (it is in use, or never was given back).
fn buffer(capacity: usize) -> Vec<u8> {
    let mut out = SPARE.with_borrow_mut(std::mem::take);
    out.clear();
    out.reserve(capacity);
    out
}

/// An answer sent: its buffer, to write this thread's next answer in.
/// Its bytes are cleared first (the owner, 2026-12-02: what is let go
/// is wiped, now), so that nothing of one answer stays in memory to the
/// next beyond the moment it is sent. Of two, the larger is kept.
pub(crate) fn give_back(mut sent: Vec<u8>) {
    if sent.capacity() > SPARE_MOST {
        return;
    }
    wipe(&mut sent);
    sent.clear();
    SPARE.with_borrow_mut(|spare| {
        if spare.capacity() < sent.capacity() {
            *spare = sent;
        }
    });
}

/// Every byte of this, set to nothing, in a way the compiler may not
/// leave out for its never being read again.
pub(crate) fn wipe(bytes: &mut [u8]) {
    for byte in bytes.iter_mut() {
        // SAFETY: a valid, aligned, exclusive reference to one byte.
        unsafe { std::ptr::write_volatile(byte, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

/// An address that is this computer's own, or a network's that is not
/// the public internet: never the address of a public name. 0.0.0.0/8
/// (which some systems take for this computer), 10/8, 100.64/10 (a
/// carrier's network, and a tailnet's), 127/8, 169.254/16, 172.16/12,
/// 192.168/16; ::, ::1, fc00::/7, fe80::/10, and any of the first lot
/// written as an IPv6 address (::ffff:a.b.c.d).
pub(crate) fn not_public(address: &IpAddr) -> bool {
    match address {
        IpAddr::V4(a) => {
            let o = a.octets();
            o[0] == 0 || o[0] == 10 || o[0] == 127 || (o[0] == 100 && o[1] & 0xC0 == 64) || (o[0] == 169 && o[1] == 254) || (o[0] == 172 && o[1] & 0xF0 == 16) || (o[0] == 192 && o[1] == 168)
        }
        IpAddr::V6(a) => {
            let first = a.segments()[0];
            a.is_unspecified() || a.is_loopback() || first & 0xFE00 == 0xFC00 || first & 0xFFC0 == 0xFE80 || a.to_ipv4_mapped().is_some_and(|v4| not_public(&IpAddr::V4(v4)))
        }
    }
}

/// The first address in a message that is not public (`not_public`):
/// in an address record (A, AAAA) of the internet's class in any
/// section, or among the address hints of such a service record (SVCB,
/// HTTPS: "ipv4hint" and "ipv6hint", keys 4 and 6, RFC 9460, 7.3). `Err`
/// if the message cannot be read to its end, or a service record in it
/// is not well formed: then nobody can say there is no such address in
/// it, and a client that reads it more loosely than this (a target
/// written with a pointer, which RFC 9460, 2.2 does not allow) might
/// find one. Records of other classes hold no internet addresses.
pub(crate) fn private_address(m: &[u8]) -> Result<Option<IpAddr>, ()> {
    const SVCB: u16 = 64;
    const HTTPS: u16 = 65;
    let mut at = 12;
    for _ in 0..u16_at(m, 4).ok_or(())? {
        at = skip_name(m, at).ok_or(())? + 4;
    }
    let records = [6, 8, 10].iter().map(|&count| u16_at(m, count).map(usize::from)).sum::<Option<usize>>().ok_or(())?;
    for _ in 0..records {
        at = skip_name(m, at).ok_or(())?;
        let (kind, class, length) = (u16_at(m, at).ok_or(())?, u16_at(m, at + 2).ok_or(())?, u16_at(m, at + 8).ok_or(())? as usize);
        let data = m.get(at + 10..at + 10 + length).ok_or(())?;
        let addresses: Vec<IpAddr> = match kind {
            _ if class != 1 => Vec::new(),
            A if length == 4 => vec![IpAddr::V4(Ipv4Addr::new(data[0], data[1], data[2], data[3]))],
            AAAA if length == 16 => vec![IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(data).map_err(|_| ())?))],
            SVCB | HTTPS => hints(data)?,
            _ => Vec::new(),
        };
        if let Some(found) = addresses.into_iter().find(not_public) {
            return Ok(Some(found));
        }
        at += 10 + length;
    }
    if at != m.len() {
        return Err(());
    }
    Ok(None)
}

/// The address hints of a service record's data (RFC 9460, 2.2): its
/// priority, its target written in full ("uncompressed"), then pairs of
/// key and value to the end. Not well formed: `Err`.
fn hints(data: &[u8]) -> Result<Vec<IpAddr>, ()> {
    let mut at = 2;
    loop {
        let length = *data.get(at).ok_or(())? as usize;
        at += 1;
        if length == 0 {
            break;
        }
        if length & 0xC0 != 0 {
            return Err(());
        }
        at += length;
    }
    let mut found = Vec::new();
    while at < data.len() {
        let (key, length) = (u16_at(data, at).ok_or(())?, u16_at(data, at + 2).ok_or(())? as usize);
        let value = data.get(at + 4..at + 4 + length).ok_or(())?;
        match key {
            4 if length % 4 == 0 => found.extend(value.chunks(4).map(|a| IpAddr::V4(Ipv4Addr::new(a[0], a[1], a[2], a[3])))),
            6 if length % 16 == 0 => found.extend(value.chunks(16).map(|a| IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(a).unwrap_or([0; 16]))))),
            4 | 6 => return Err(()),
            _ => {}
        }
        at += 4 + length;
    }
    Ok(found)
}

/// Past a name, compressed or not. Not followed: only stepped over.
fn skip_name(m: &[u8], mut at: usize) -> Option<usize> {
    loop {
        let length = *m.get(at)? as usize;
        if length == 0 {
            return Some(at + 1);
        }
        if length & 0xC0 == 0xC0 {
            return Some(at + 2);
        }
        if length & 0xC0 != 0 {
            return None;
        }
        at += 1 + length;
    }
}

#[derive(Clone)]
pub(crate) struct Question {
    /// Lower case, dots between, none at the end.
    pub(crate) name: String,
    pub(crate) kind: u16,
    pub(crate) class: u16,
    /// Where the question ends in the message.
    pub(crate) end: usize,
    /// The asker's own EDNS record, if it sent one and nothing else
    /// follows the question: where it starts, and the size of answer it
    /// says it can take.
    pub(crate) edns: Option<(usize, u16)>,
    /// The version of EDNS the asker speaks. There is only 0; anything
    /// else is answered "bad version" (RFC 6891, 6.1.3).
    pub(crate) version: u8,
    /// What the asker can take by UDP: what its EDNS record says, and
    /// 512 bytes without one.
    pub(crate) size: u16,
    /// Something follows the question that is not one EDNS record: a
    /// signature over the whole message (TSIG), for one. Such a message
    /// is passed on exactly as it came but for its number, and so is
    /// its answer: whoever signed it will check every other byte
    /// (RFC 5625, 4.5). Nothing of it is kept.
    pub(crate) verbatim: bool,
    /// The asker wants DNSSEC's records too.
    pub(crate) wants_signatures: bool,
    /// The asker wants the answer whether or not its signatures hold
    /// (the CD flag): what a validator of its own asks with.
    pub(crate) unchecked: bool,
    /// Nothing after the question at all.
    pub(crate) plain: bool,
    /// The answer goes back by a way with room for all of it (TCP, or
    /// straight to a caller in this program): never cut short.
    pub(crate) roomy: bool,
    /// Asked by this program's own validator, on its way down from the
    /// root to a public name it is checking. Only such a question may
    /// ask about a name of one part as a zone (`org`'s keys): the same
    /// from anybody else is a private name of one part being asked
    /// about, and stays here (ask.rs, `resolve`).
    pub(crate) ours: bool,
    /// Asked by this program to judge the answer (validate.rs,
    /// `judged`), not to give it to anybody as it is: the answer keeps
    /// its TTLs as they came (counted down), for the validator to say
    /// how long it is good for. The asker's answer is made from it
    /// afterwards, and that one is held to `Age`.
    pub(crate) judging: bool,
}

/// The one question of an ordinary query; `None` for anything else
/// (an answer, an update, two questions, a name written with
/// compression, something after the last record it counts).
pub(crate) fn question(m: &[u8]) -> Option<Question> {
    if m.len() < 12 || m[2] & 0xF8 != 0 || u16_at(m, 4)? != 1 || u16_at(m, 6)? != 0 || u16_at(m, 8)? != 0 {
        return None;
    }
    let mut name = String::new();
    let mut at = 12;
    loop {
        let length = *m.get(at)? as usize;
        if length == 0 {
            at += 1;
            break;
        }
        if length > 63 {
            return None;
        }
        if !name.is_empty() {
            name.push('.');
        }
        for &b in m.get(at + 1..at + 1 + length)? {
            name.push(b.to_ascii_lowercase() as char);
        }
        at += 1 + length;
    }
    // A name is at most 255 bytes as it is written in a message.
    if at - 12 > 255 {
        return None;
    }
    let (kind, class, end) = (u16_at(m, at)?, u16_at(m, at + 2)?, at + 4);
    // What follows the question: by the header's count, record by record.
    let extra = u16_at(m, 10)?;
    let (mut edns, mut others) = (None, false);
    let (mut wants_signatures, mut version, mut size) = (false, 0u8, 512u16);
    let mut at = end;
    for _ in 0..extra {
        let start = at;
        at = skip_name(m, at)?;
        let (record, length) = (u16_at(m, at)?, u16_at(m, at + 8)? as usize);
        m.get(at + 10..at + 10 + length)?;
        if record == OPT && edns.is_some() {
            // Two EDNS records: "a FORMERR MUST be returned"
            // (RFC 6891, 6.1.1).
            return None;
        }
        if record == OPT && m[start] == 0 {
            // Its class is a size, its TTL a higher part of the answer
            // code, a version and flags.
            size = u16_at(m, at + 2)?.max(512);
            version = m[at + 5];
            wants_signatures = m[at + 6] & 0x80 != 0;
            edns = Some((start, size));
        } else {
            others = true;
        }
        at += 10 + length;
    }
    if at != m.len() {
        return None;
    }
    let verbatim = others;
    if verbatim {
        edns = None;
    }
    Some(Question {
        name,
        kind,
        class,
        end,
        edns,
        version,
        size,
        verbatim,
        wants_signatures,
        unchecked: m[3] & 0x10 != 0,
        plain: extra == 0,
        roomy: false,
        ours: false,
        judging: false,
    })
}

/// A question made here (for `ask`, and the tests).
pub(crate) fn make_question(name: &str, kind: u16, signatures: bool) -> Vec<u8> {
    let mut m = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 1];
    // The root's own name has no parts: nothing before the end mark.
    for label in name.trim_end_matches('.').split('.').filter(|label| !label.is_empty()) {
        m.push(label.len() as u8);
        m.extend_from_slice(label.as_bytes());
    }
    m.push(0);
    m.extend_from_slice(&kind.to_be_bytes());
    m.extend_from_slice(&1u16.to_be_bytes());
    m.push(0);
    m.extend_from_slice(&OPT.to_be_bytes());
    m.extend_from_slice(&OUR_SIZE.to_be_bytes());
    m.extend_from_slice(&[0, 0, if signatures { 0x80 } else { 0 }, 0, 0, 0]);
    m
}

/// The question as it goes to a resolver. Written afresh, not passed
/// on, so that the same question from any asker is the same bytes and
/// carries nothing of the asker's own:
///
/// - its number is nothing (RFC 8484, 4.1);
/// - the name is in lower case (an asker may mix the case as a guard
///   against forged UDP answers; over HTTPS that guards nothing, and
///   the pattern would be the asker's mark);
/// - "tell me whether you checked" is set (RFC 6840, 5.7); "do not
///   check" and "look it up for me" are as the asker set them;
/// - the EDNS record is ours: room for a long answer, signatures
///   wanted if the asker wants them, and no option but padding. The
///   asker's own options stay here: a cookie is between it and us, and
///   its network's address (RFC 7871) is nobody's business upstream;
/// - padded to a whole number of 128 bytes (RFC 8467, 4.1), so that its
///   length says less about the name.
///
/// A message with a signature over it is the exception: passed on as
/// it came but for the number (`Question::verbatim`).
pub(crate) fn outgoing(m: &[u8], q: &Question) -> Vec<u8> {
    if q.verbatim {
        let mut out = m.to_vec();
        out[0] = 0;
        out[1] = 0;
        return out;
    }
    let mut out = Vec::with_capacity(QUESTION_BLOCK);
    out.extend_from_slice(&[0, 0, m[2] & 0x01, 0x20 | (m[3] & 0x10), 0, 1, 0, 0, 0, 0, 0, 1]);
    // The name in lower case. Not the four bytes after it: they are the
    // kind and the class, and some of those are letters too (kind 65,
    // HTTPS, is a capital A).
    out.extend(m[12..q.end - 4].iter().map(u8::to_ascii_lowercase));
    out.extend_from_slice(&m[q.end - 4..q.end]);
    let record = out.len();
    out.push(0);
    out.extend_from_slice(&OPT.to_be_bytes());
    out.extend_from_slice(&FROM_A_RESOLVER.to_be_bytes());
    out.extend_from_slice(&[0, 0, if q.wants_signatures { 0x80 } else { 0 }, 0, 0, 0]);
    let padding = (QUESTION_BLOCK - (out.len() + 4) % QUESTION_BLOCK) % QUESTION_BLOCK;
    out.extend_from_slice(&PADDING.to_be_bytes());
    out.extend_from_slice(&(padding as u16).to_be_bytes());
    out.resize(out.len() + padding, 0);
    let length = (out.len() - record - 11) as u16;
    out[record + 9..record + 11].copy_from_slice(&length.to_be_bytes());
    out
}

/// What kind of answer it is. Two resolvers "agree" when this is the
/// same: the addresses themselves often differ honestly (a large site
/// gives each asker servers near it).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Kind {
    /// The name has what was asked for.
    Found,
    /// The name is there, without what was asked for.
    Nothing,
    /// There is no such name.
    NoName,
    /// The resolver could not or would not say (SERVFAIL, REFUSED...).
    /// A resolver that checks DNSSEC says this of a forged answer.
    Failed,
}

pub(crate) struct Answer {
    pub(crate) kind: Kind,
    /// The answer's code in full: the four bits in the header and the
    /// eight more in the EDNS record (RFC 6891, 6.1.3). "Bad version"
    /// is 16: nothing in the header, one in the record.
    pub(crate) code: u16,
    /// The resolver says it checked DNSSEC and the answer held (AD).
    pub(crate) checked: bool,
    /// "No such name", with records in the answer: the name asked for
    /// is an alias to a name that is not there (RFC 6604, 3).
    pub(crate) through_an_alias: bool,
    /// The addresses in it, in order.
    pub(crate) addresses: Vec<IpAddr>,
    /// For how many seconds it may be kept: the least TTL among the
    /// answers; for "nothing" and "no such name", what the zone's SOA
    /// record allows (RFC 2308, 5). `None`: not to be kept.
    pub(crate) keep: Option<u32>,
    /// Where each TTL is.
    ttls: Vec<usize>,
    /// Where the EDNS record is, if it is the last thing in the message.
    edns: Option<usize>,
    /// Where its copy of the question ends.
    question_end: usize,
}

/// Read an answer. `None` if it is not one, or is cut short, or is not
/// well formed.
pub(crate) fn answer(m: &[u8]) -> Option<Answer> {
    if m.len() < 12 || m[2] & 0x80 == 0 {
        return None;
    }
    let truncated = m[2] & 0x02 != 0;
    let mut code = (m[3] & 0x0F) as u16;
    let counts = [u16_at(m, 6)?, u16_at(m, 8)?, u16_at(m, 10)?];
    let mut at = 12;
    for _ in 0..u16_at(m, 4)? {
        at = skip_name(m, at)? + 4;
    }
    let question_end = at;
    let (mut addresses, mut ttls, mut edns) = (Vec::new(), Vec::new(), None);
    let (mut least, mut negative): (Option<u32>, Option<u32>) = (None, None);
    for (section, &count) in counts.iter().enumerate() {
        for _ in 0..count {
            let start = at;
            at = skip_name(m, at)?;
            let (kind, ttl, length) = (u16_at(m, at)?, u32_at(m, at + 4)?, u16_at(m, at + 8)? as usize);
            // A time with its highest bit set is no time at all: "treat
            // TTL values received with the most significant bit set as
            // if the entire value received was zero" (RFC 2181, 8).
            // Read as it stands it would be 68 years, cut to our hour.
            let time = if ttl > i32::MAX as u32 { 0 } else { ttl };
            let data = m.get(at + 10..at + 10 + length)?;
            if kind == OPT && section == 2 {
                // The EDNS record: only ever among the records at the
                // end. (One of that kind among the answers is a record
                // like any other, to be passed on; a question for kind
                // 41 was answered with one in a test, and it was taken
                // off as if it were ours.) Its "TTL" is not a time: the
                // higher part of the answer's code, a version and flags.
                code |= (ttl >> 24) as u16 * 16;
                if at + 10 + length == m.len() {
                    edns = Some(start);
                }
            } else {
                ttls.push(at + 4);
                if section == 0 {
                    least = Some(least.map_or(time, |l| l.min(time)));
                    match (kind, data.len()) {
                        (A, 4) => addresses.push(IpAddr::V4(Ipv4Addr::new(data[0], data[1], data[2], data[3]))),
                        (AAAA, 16) => addresses.push(IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(data).ok()?))),
                        _ => {}
                    }
                }
                if section == 1 && kind == SOA && length >= 20 {
                    let minimum = u32_at(data, length - 4)?;
                    negative = Some(time.min(if minimum > i32::MAX as u32 { 0 } else { minimum }));
                }
            }
            at += 10 + length;
        }
    }
    // Nothing may follow the records it counted.
    if at != m.len() {
        return None;
    }
    let kind = match (code, counts[0]) {
        (0, 0) => Kind::Nothing,
        (0, _) => Kind::Found,
        (3, _) => Kind::NoName,
        _ => Kind::Failed,
    };
    let keep = match kind {
        _ if truncated => None,
        Kind::Found => least,
        Kind::Nothing | Kind::NoName => negative,
        Kind::Failed => None,
    };
    Some(Answer { kind, code, checked: m[3] & 0x20 != 0, through_an_alias: kind == Kind::NoName && counts[0] > 0, addresses, keep, ttls, edns, question_end })
}

/// Is this an answer to the question that was sent? TLS says who
/// answered, not that they answered what was asked: a resolver that is
/// wrong, or worse, could send a well-formed answer about another name,
/// and it would be kept under this one.
pub(crate) fn answers(reply: &[u8], read: &Answer, sent: &[u8], q: &Question) -> bool {
    u16_at(reply, 4) == Some(1) && reply.get(12..read.question_end).is_some_and(|theirs| sent.get(12..q.end).is_some_and(|ours| theirs.eq_ignore_ascii_case(ours)))
}

/// How long an answer has been kept, and how much longer it is kept as
/// good: an asker is never told to keep it longer than that. Before
/// 2026-12-02 an asker was given the TTLs as they came, counted down,
/// so that what is downstream of this resolver (Windows' own DNS cache,
/// a browser's) could keep for a day what this one keeps for a quarter
/// of an hour, and the owner's cap on how long a lie lives in memory
/// (cache.rs, `LONGEST_UNCHECKED`) would hold here and nowhere after.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Age {
    pub(crate) kept_for: u32,
    pub(crate) left: u32,
}

impl Age {
    /// An answer just come from the resolvers: kept for nothing yet, and
    /// good for as long as the memory keeps a new one of its kind.
    pub(crate) fn fresh(kind: u16, said: Kind) -> Self {
        Self { kept_for: 0, left: crate::cache::longest_unchecked(kind, said) }
    }

    /// For the tests: an answer whose TTLs are only to be counted down.
    #[cfg(test)]
    pub(crate) fn kept(kept_for: u32) -> Self {
        Self { kept_for, left: u32::MAX }
    }
}

/// The answer as it goes back to the asker: under the asker's own
/// number, its TTLs counted down by the seconds it has been kept and
/// never above what is left of its time (`Age`), our EDNS record taken
/// off if the asker sent none, and cut to "ask again by TCP" (TC) if it
/// is longer than the asker can take.
pub(crate) fn incoming(reply: &[u8], read: &Answer, asked: &[u8], q: &Question, age: Age) -> Vec<u8> {
    let mut out = buffer(reply.len() + 64);
    out.extend_from_slice(reply);
    out[0] = asked[0];
    out[1] = asked[1];
    if q.verbatim {
        // Signed by somebody: nothing but the number is ours to touch,
        // short of cutting it to "ask again by TCP".
        if !q.roomy && out.len() > q.size as usize {
            out.truncate(read.question_end.min(out.len()));
            out[2] |= 0x02;
            out[6..12].fill(0);
        }
        return out;
    }
    // The asker's own "recursion desired".
    out[2] = (out[2] & !0x01) | (asked[2] & 0x01);
    // And the asker's own question in the answer it gets back, byte for
    // byte: the name as the asker spelt it (ours went out in lower
    // case, and an asker may check that its capitals come back), and
    // the kind it asked for ("no such name" is kept for the name
    // whatever was asked of it, so the answer in hand may have been to
    // a question for another kind).
    if read.question_end == q.end && q.end <= out.len() && q.end <= asked.len() {
        out[12..q.end].copy_from_slice(&asked[12..q.end]);
    }
    // Our own questions (the validator's, and those whose answers are
    // to be judged) keep their TTLs as they came; an asker's never go
    // past what is left of the answer's time here.
    let most = if q.ours || q.judging { u32::MAX } else { age.left };
    for &at in &read.ttls {
        let ttl = u32_at(&out, at).unwrap_or(0).saturating_sub(age.kept_for).min(most);
        out[at..at + 4].copy_from_slice(&ttl.to_be_bytes());
    }
    if q.edns.is_none() {
        // An asker that sent no EDNS record gets none back.
        if let Some(at) = read.edns {
            out.truncate(at);
            let extra = u16_at(&out, 10).unwrap_or(1).saturating_sub(1);
            out[10..12].copy_from_slice(&extra.to_be_bytes());
        }
    } else if let Some(at) = read.edns {
        // The record is the resolver's, written to us. What it says of
        // sizes, versions and flags is replaced by what we say to the
        // asker: our size, version 0, "signatures wanted" as the asker
        // set it and no other flag (RFC 8906, 3.2.4 and 3.2.6: flags
        // not understood are not passed back, and that one is). The
        // higher part of the answer's code and the options stay.
        if let Some(ours) = out.get_mut(at + 3..at + 9) {
            ours[..2].copy_from_slice(&OUR_SIZE.to_be_bytes());
            ours[3..].copy_from_slice(&[0, if q.wants_signatures { 0x80 } else { 0 }, 0]);
        }
    } else if let Some(extra) = u16_at(&out, 10).and_then(|n| n.checked_add(1)) {
        // The asker sent an EDNS record and the answer in hand has
        // none: it gets ours (RFC 6891, 6.1.1: a question with one is
        // answered with one).
        out[10..12].copy_from_slice(&extra.to_be_bytes());
        out.extend_from_slice(&our_record(q));
    }
    if !q.roomy && out.len() > q.size as usize {
        out.truncate(q.end.min(out.len()));
        out[2] |= 0x02;
        out[6..12].fill(0);
        // Cut short, it still carries an EDNS record for an asker that
        // sent one (RFC 8906, 3.2.5).
        if q.edns.is_some() {
            out[11] = 1;
            out.extend_from_slice(&our_record(q));
        }
    }
    out
}

/// Our own EDNS record with nothing in it: the root's name, the kind,
/// the size we take, no higher part of a code, version 0, "signatures
/// wanted" as the asker set it, no options.
fn our_record(q: &Question) -> [u8; 11] {
    let size = OUR_SIZE.to_be_bytes();
    [0, 0, OPT as u8, size[0], size[1], 0, 0, if q.wants_signatures { 0x80 } else { 0 }, 0, 0, 0]
}

/// The answer without its padding. A resolver pads what it sends so
/// that its length says less to whoever watches the line (to a whole
/// number of 468 bytes: an answer of 70 bytes arrives as 468). That
/// has done its work once the answer is here: kept, it would be six
/// times the memory for nothing, and sent on to the asker on this
/// computer it would be noughts for nobody. (This is the only
/// "compression" worth having here: what is left is a few dozen bytes
/// that DNS has already packed, names written once and pointed to.)
pub(crate) fn without_padding(mut reply: Vec<u8>, read: &Answer) -> Vec<u8> {
    let Some(record) = read.edns else { return reply };
    let (mut at, mut kept) = (record + 11, Vec::new());
    while at + 4 <= reply.len() {
        let length = u16_at(&reply, at + 2).unwrap_or(0) as usize;
        let Some(option) = reply.get(at..at + 4 + length) else { return reply };
        if u16_at(&reply, at) != Some(PADDING) {
            kept.extend_from_slice(option);
        }
        at += 4 + length;
    }
    if at != reply.len() {
        return reply;
    }
    reply.truncate(record + 11);
    reply[record + 9..record + 11].copy_from_slice(&(kept.len() as u16).to_be_bytes());
    reply.extend_from_slice(&kept);
    reply
}

/// Every TTL in an answer set to `seconds`: for one served past its
/// time, which the asker should not keep long (RFC 8767 says thirty
/// seconds).
pub(crate) fn ttls_to(out: &mut [u8], read: &Answer, seconds: u32) {
    for &at in &read.ttls {
        if let Some(ttl) = out.get_mut(at..at + 4) {
            ttl.copy_from_slice(&seconds.to_be_bytes());
        }
    }
}

/// Names that are nobody's business outside this computer or its
/// network, and are never sent to a resolver on the internet: asking
/// would tell that resolver what is on the local network, and whoever
/// answered could send the asker anywhere. They are answered here, as
/// missing. (Seen leaving in this experiment's first runs: the guest
/// asked for `wpad.mshome.net` by itself.)
///
/// - a name of one part (`printer`), asked for as a machine is: never
///   a machine on the internet. (Asked for its name servers or its
///   zone's keys, a name of one part is `org` or `com`, and that is
///   the whole internet's business: a validator asks exactly that.
///   The first version of this rule had no such exception, and every
///   signed name was then judged forged, its top zone "missing".)
/// - `localhost`, `invalid`, `test` (RFC 6761); `local` (6762, which
///   has its own way of asking); `onion` (7686); `home.arpa` (8375);
///   `internal` (set aside by ICANN in 2024); `lan`, `home`, `corp`,
///   `mail` (never to be given out, because so many networks use
///   them); `mshome.net` (Windows' own name for a shared connection);
///   `alt`: names that are not the DNS's at all (RFC 9476). That RFC
///   says a caching resolver should treat them like any other name,
///   which is to ask the root and hear "no such name". Ours says that
///   itself: the same answer, and a name typed into some other naming
///   system does not go to three resolvers. Our choice, against the
///   RFC's advice;
/// - `resolver.arpa` (RFC 9462): what a computer asks the resolver it
///   was given, to learn whether that resolver also speaks an encrypted
///   way. The question is about *us*. Passed on, it was answered by
///   whichever resolver came first with a description of *itself*
///   (seen 2026-12-01: 529 bytes naming that resolver's own HTTPS
///   address), which is an answer to a question nobody asked it. The
///   RFC: a forwarder "SHOULD NOT forward queries for 'resolver.arpa'
///   (or any subdomains) upstream";
/// - `wpad`, wherever it is asked for: the name programs try in order
///   to be told a proxy, which whoever answers gets to be;
/// - the names by which private addresses are looked up backwards
///   (RFC 6303, and 7793 for a carrier's shared range).
///
/// What this leaves undone: on a network that does have such names
/// (an office, a home router that names its machines), they should go
/// to that network's own resolver. Here they simply do not exist.
pub(crate) fn kept_here(name: &str, kind: u16) -> bool {
    // The root, and what is asked of a zone as a zone: name servers,
    // start of authority, the parent's word for its keys, its keys.
    const OF_A_ZONE: [u16; 4] = [2, SOA, 43, 48];
    if name.is_empty() {
        return false;
    }
    let labels: Vec<&str> = name.split('.').collect();
    if (labels.len() < 2 && !OF_A_ZONE.contains(&kind)) || labels[0] == "wpad" {
        return true;
    }
    let ends = |suffix: &str| name == suffix || name.strip_suffix(suffix).is_some_and(|rest| rest.ends_with('.'));
    if ["localhost", "invalid", "test", "local", "onion", "home.arpa", "internal", "lan", "home", "corp", "mail", "mshome.net", "alt", "resolver.arpa"].iter().any(|s| ends(s)) {
        return true;
    }
    if ends("in-addr.arpa") {
        // Written backwards: 10.x.x.x is `x.x.x.10.in-addr.arpa`.
        let mut numbers = labels.iter().rev().skip(2).map(|l| l.parse::<u8>().ok());
        return match (numbers.next().flatten(), numbers.next().flatten()) {
            (Some(10 | 127), _) | (Some(192), Some(168)) | (Some(169), Some(254)) => true,
            (Some(172), Some(second)) => (16..32).contains(&second),
            (Some(100), Some(second)) => (64..128).contains(&second),
            _ => false,
        };
    }
    // fc00::/7 and fe80::/10, a hexadecimal digit to each part, backwards.
    ["c.f.ip6.arpa", "d.f.ip6.arpa", "8.e.f.ip6.arpa", "9.e.f.ip6.arpa", "a.e.f.ip6.arpa", "b.e.f.ip6.arpa"].iter().any(|s| ends(s))
}

/// An answer written here to the asker's question: the question back,
/// an answer code, and (to an asker that sent an EDNS record, which
/// must then get one back: RFC 6891, 6.1.1) our own record, with the
/// reason if there is one to give (RFC 8914).
fn made_here(asked: &[u8], q: &Question, code: u8, reason: Option<u16>, with_record: bool) -> Vec<u8> {
    let mut out = asked[..q.end.min(asked.len())].to_vec();
    out[2] = 0x80 | (asked[2] & 0x01);
    out[3] = 0x80 | (code & 0x0F);
    out[4..6].copy_from_slice(&[0, 1]);
    out[6..12].fill(0);
    if with_record {
        out[11] = 1;
        out.push(0);
        out.extend_from_slice(&OPT.to_be_bytes());
        out.extend_from_slice(&OUR_SIZE.to_be_bytes());
        out.extend_from_slice(&[0, 0, if q.wants_signatures { 0x80 } else { 0 }, 0]);
        match reason {
            Some(reason) => {
                out.extend_from_slice(&[0, 6]);
                out.extend_from_slice(&REASON.to_be_bytes());
                out.extend_from_slice(&[0, 2]);
                out.extend_from_slice(&reason.to_be_bytes());
            }
            None => out.extend_from_slice(&[0, 0]),
        }
    }
    out
}

/// "There is no such name", made here, to the asker's question.
pub(crate) fn no_name(asked: &[u8], q: &Question) -> Vec<u8> {
    made_here(asked, q, 3, None, q.edns.is_some())
}

/// The answer to a question for a name that never leaves
/// (`kept_here`), in the words of the RFC that sets the name aside:
///
/// - `localhost` and names under it: "an immediate positive response
///   giving the IP loopback address" to a question for an address, and
///   "an immediate negative response" to any other (RFC 6761, 6.3);
/// - `resolver.arpa` and names under it: "NODATA", the name is there
///   and has nothing of that kind, which tells the asker that this
///   resolver offers no encrypted way of its own (RFC 9462, 4.1);
/// - every other: there is no such name.
pub(crate) fn here(asked: &[u8], q: &Question) -> (Vec<u8>, Kind) {
    let under = |zone: &str| q.name == zone || q.name.ends_with(&format!(".{zone}"));
    if under("localhost") && q.class == 1 {
        let address: &[u8] = match q.kind {
            A => &[127, 0, 0, 1],
            AAAA => &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            _ => &[],
        };
        if !address.is_empty() {
            // The question, then one record: the same name (a pointer
            // to it), the kind and class asked for, a day, the address.
            let mut out = made_here(asked, q, 0, None, false);
            out[7] = 1;
            out.extend_from_slice(&[0xC0, 12]);
            out.extend_from_slice(&q.kind.to_be_bytes());
            out.extend_from_slice(&[0, 1, 0, 1, 0x51, 0x80]);
            out.extend_from_slice(&(address.len() as u16).to_be_bytes());
            out.extend_from_slice(address);
            if q.edns.is_some() {
                out[11] = 1;
                out.extend_from_slice(&our_record(q));
            }
            return (out, Kind::Found);
        }
    }
    if under("resolver.arpa") || under("localhost") {
        return (made_here(asked, q, 0, None, q.edns.is_some()), Kind::Nothing);
    }
    (no_name(asked, q), Kind::NoName)
}

/// "Could not say", to the asker's question.
pub(crate) fn failed(asked: &[u8], q: &Question) -> Vec<u8> {
    made_here(asked, q, 2, None, q.edns.is_some())
}

/// "Could not say", and why: nobody answered, or the answer was signed
/// and the signatures do not hold. The reason goes only to an asker
/// that can read one.
pub(crate) fn failed_because(asked: &[u8], q: &Question, reason: u16) -> Vec<u8> {
    made_here(asked, q, 2, Some(reason), q.edns.is_some())
}

/// The same, to be kept (cache.rs keeps failures for a while): with
/// the record always, since whoever is given it later may be able to
/// read one. `incoming` takes it off for an asker who cannot.
pub(crate) fn failed_to_keep(asked: &[u8], q: &Question, reason: u16) -> Vec<u8> {
    made_here(asked, q, 2, Some(reason), true)
}

/// Whether a question asks for something that is not a kind of record
/// a zone holds under a name and signs as a set: signatures by
/// themselves (RRSIG, 46), the hashed proofs that a name is absent
/// (NSEC3, 50: they live under names of their own), and the kinds that
/// exist only in questions (249 to 255: the keys and signatures of a
/// message, the transfer of a zone, the two mail kinds, "any").
///
/// No answer to such a question can be held to a signature as the
/// answer to it, and hickory's validator calls whatever comes back
/// wrongly signed. Seen 2026-12-01 beside Unbound, which answered
/// "any kind" for a name that is signed well: ours said "server
/// failure: wrongly signed", which accused somebody of a forgery that
/// was not there.
pub(crate) fn not_a_record(kind: u16) -> bool {
    matches!(kind, 46 | 50 | 249..=255)
}

/// To a question of such a kind while signatures are being checked:
/// "not implemented" (RFC 1035, 4.1.1: "does not support the requested
/// kind of query") and the reason, "not supported", made here. Nobody
/// is asked. RFC 8482, 4.1, lets whoever answers "decline to provide a
/// conventional ANY response". The other honest way, passing on what a
/// resolver said without checking it, would let through the one thing
/// checking is for.
pub(crate) fn not_supported(asked: &[u8], q: &Question) -> Vec<u8> {
    made_here(asked, q, NOT_IMPLEMENTED, Some(NOT_SUPPORTED), q.edns.is_some())
}

/// To a question in a version of EDNS that does not exist: "bad
/// version" (16: nothing in the header's four bits, one in the
/// record's eight), in the version that does (RFC 6891, 6.1.3).
pub(crate) fn bad_version(asked: &[u8], q: &Question) -> Vec<u8> {
    let mut out = made_here(asked, q, 0, None, true);
    let record = out.len() - 11;
    out[record + 5] = 1;
    out
}

/// To a packet that is no question we can read: its number back with
/// an answer code and nothing else. `None` for what must never be
/// answered: a packet too short to have a number, and anything that
/// says it is itself an answer (two programs answering each other's
/// answers would never stop).
pub(crate) fn refusal(packet: &[u8], code: u8) -> Option<Vec<u8>> {
    if packet.len() < 12 || packet[2] & 0x80 != 0 {
        return None;
    }
    // The operation and "recursion desired" as they came.
    Some(vec![packet[0], packet[1], 0x80 | (packet[2] & 0x79), 0x80 | (code & 0x0F), 0, 0, 0, 0, 0, 0, 0, 0])
}

/// The answer with a reason added to its EDNS record (RFC 8914): for
/// one given past its time. Unchanged if it has no such record at its
/// end, or the asker sent none to read it by.
pub(crate) fn with_reason(mut reply: Vec<u8>, q: &Question, reason: u16) -> Vec<u8> {
    let Some(read) = answer(&reply) else { return reply };
    let (Some(record), true) = (read.edns, q.edns.is_some()) else { return reply };
    let Some(length) = u16_at(&reply, record + 9) else { return reply };
    if !q.roomy && reply.len() + 6 > q.size as usize {
        return reply;
    }
    reply.extend_from_slice(&REASON.to_be_bytes());
    reply.extend_from_slice(&[0, 2]);
    reply.extend_from_slice(&reason.to_be_bytes());
    reply[record + 9..record + 11].copy_from_slice(&(length + 6).to_be_bytes());
    reply
}

/// An answer's EDNS record, if it has one at its end: the size its
/// sender takes, the version, "signatures wanted", and the other
/// flags. For `probe`, which writes down what any resolver says.
pub(crate) fn record_of(reply: &[u8]) -> Option<(u16, u8, bool, u16)> {
    let record = answer(reply)?.edns?;
    let flags = u16_at(reply, record + 7)?;
    Some((u16_at(reply, record + 3)?, *reply.get(record + 6)?, flags & 0x8000 != 0, flags & 0x7FFF))
}

/// The reasons an answer gives (RFC 8914), for the tests and the log.
pub(crate) fn reasons(reply: &[u8]) -> Vec<u16> {
    let Some(record) = answer(reply).and_then(|read| read.edns) else { return Vec::new() };
    let (mut at, mut found) = (record + 11, Vec::new());
    while at + 4 <= reply.len() {
        let length = u16_at(reply, at + 2).unwrap_or(0) as usize;
        if u16_at(reply, at) == Some(REASON) {
            found.extend(u16_at(reply, at + 4));
        }
        at += 4 + length;
    }
    found
}

#[cfg(test)]
mod tests {
    /// What counts as an address that is not public, and where it is
    /// looked for: the internet's class only; a service record of that
    /// class that cannot be read is not taken as having none.
    #[test]
    fn an_address_that_is_not_public_is_found_where_it_can_be_used() {
        let message = |class: u16, kind: u16, data: &[u8]| {
            let mut m = make_question("x.example", kind, false);
            let q = question(&m).unwrap();
            m.truncate(q.end);
            m[2] = 0x81;
            m[6..12].copy_from_slice(&[0, 1, 0, 0, 0, 0]);
            m.extend_from_slice(&[0xC0, 12]);
            m.extend_from_slice(&kind.to_be_bytes());
            m.extend_from_slice(&class.to_be_bytes());
            m.extend_from_slice(&[0, 0, 0, 60]);
            m.extend_from_slice(&(data.len() as u16).to_be_bytes());
            m.extend_from_slice(data);
            m
        };
        assert_eq!(private_address(&message(1, A, &[10, 0, 0, 1])), Ok(Some(IpAddr::from([10, 0, 0, 1]))));
        assert_eq!(private_address(&message(1, A, &[100, 64, 0, 1])), Ok(Some(IpAddr::from([100, 64, 0, 1]))));
        assert_eq!(private_address(&message(1, A, &[100, 128, 0, 1])), Ok(None), "100.128 is past 100.64/10");
        assert_eq!(private_address(&message(1, A, &[0, 1, 2, 3])), Ok(Some(IpAddr::from([0, 1, 2, 3]))));
        // Not the internet's class: no internet address in it.
        assert_eq!(private_address(&message(3, A, &[10, 0, 0, 1])), Ok(None));
        assert_eq!(private_address(&message(3, 65, &[0xAB; 4])), Ok(None));
        // A service record that cannot be read: nobody can say.
        assert_eq!(private_address(&message(1, 65, &[0xAB; 4])), Err(()));
        // A target written with a pointer (RFC 9460, 2.2: never), then a
        // private hint: not read past.
        assert_eq!(private_address(&message(1, 65, &[0, 1, 0xC0, 12, 0, 4, 0, 4, 10, 0, 0, 1])), Err(()));
    }

    use super::*;

    /// An answer to `asked`: one A record, with EDNS.
    fn an_answer(asked: &[u8], q: &Question, ttl: u32) -> Vec<u8> {
        let mut m = asked[..q.end].to_vec();
        m[2] = 0x81;
        m[3] = 0xA0;
        m[6..12].copy_from_slice(&[0, 1, 0, 0, 0, 1]);
        m.extend_from_slice(&[0xC0, 12, 0, 1, 0, 1]);
        m.extend_from_slice(&ttl.to_be_bytes());
        m.extend_from_slice(&[0, 4, 192, 0, 2, 7]);
        m.extend_from_slice(&[0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 0]);
        m
    }

    #[test]
    fn the_question_is_read() {
        let m = make_question("WWW.Example.com", A, true);
        let q = question(&m).unwrap();
        assert_eq!((q.name.as_str(), q.kind, q.class), ("www.example.com", A, 1));
        assert!(q.wants_signatures && q.edns.is_some() && !q.plain);
        // An answer is not a question; nor is something cut short.
        let mut not = m.clone();
        not[2] |= 0x80;
        assert!(question(&not).is_none());
        assert!(question(&m[..14]).is_none());
    }

    #[test]
    fn what_goes_out_is_padded_and_numbered_nothing() {
        for name in ["a.io", "www.example.com", "a-rather-longer-name-than-most.of-them.example.org"] {
            let m = make_question(name, A, false);
            let out = outgoing(&m, &question(&m).unwrap());
            assert_eq!(out.len() % 128, 0, "{name}");
            assert_eq!(&out[..2], &[0, 0]);
            assert!(out[3] & 0x20 != 0);
            // Still a question we can read, with the same name; and
            // padding it again changes nothing.
            let q = question(&out).unwrap();
            assert_eq!(q.name, name);
            assert_eq!(outgoing(&out, &q), out);
        }
        // With no EDNS record of the asker's, one is added.
        let m = make_question("example.com", A, false);
        let bare = &m[..m.len() - 11];
        let mut bare = bare.to_vec();
        bare[11] = 0;
        let q = question(&bare).unwrap();
        assert!(q.plain && q.edns.is_none());
        let out = outgoing(&bare, &q);
        assert_eq!(out.len() % 128, 0);
        assert!(question(&out).unwrap().edns.is_some());
    }

    #[test]
    fn an_answer_is_read_and_goes_back_as_the_asker_can_take_it() {
        let asked = make_question("example.com", A, false);
        let q = question(&asked).unwrap();
        let reply = an_answer(&outgoing(&asked, &q), &q, 300);
        let read = answer(&reply).unwrap();
        assert_eq!(read.kind, Kind::Found);
        assert!(read.checked);
        assert_eq!(read.keep, Some(300));
        assert_eq!(read.addresses, vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7))]);
        // Kept for 100 seconds: the asker's number, 200 seconds left.
        let back = incoming(&reply, &read, &asked, &q, Age::kept(100));
        assert_eq!(&back[..2], &asked[..2]);
        assert_eq!(answer(&back).unwrap().keep, Some(200));
        // Kept as good 50 seconds more: told 50, not 200.
        let back = incoming(&reply, &read, &asked, &q, Age { kept_for: 100, left: 50 });
        assert_eq!(answer(&back).unwrap().keep, Some(50));
        // Unless it is for judging, which needs the TTLs as they came.
        let judging = Question { judging: true, ..q.clone() };
        let back = incoming(&reply, &read, &asked, &judging, Age { kept_for: 100, left: 50 });
        assert_eq!(answer(&back).unwrap().keep, Some(200));
        // An asker without EDNS gets none back.
        let mut bare = asked[..asked.len() - 11].to_vec();
        bare[11] = 0;
        let q = question(&bare).unwrap();
        let back = incoming(&reply, &read, &bare, &q, Age::kept(0));
        assert_eq!(u16_at(&back, 10), Some(0));
        assert!(answer(&back).unwrap().edns.is_none());
    }

    #[test]
    fn an_answers_code_is_read_in_full() {
        // "Bad version" from a resolver: nothing in the header's four
        // bits, one in the EDNS record's eight (16 in all), no records.
        // Read by the header alone it is "the name is there, with
        // nothing of that kind", and would be kept as such.
        let asked = make_question("example.com", A, false);
        let q = question(&asked).unwrap();
        let mut reply = bad_version(&asked, &q);
        let read = answer(&reply).unwrap();
        assert_eq!((read.code, read.kind, read.keep), (16, Kind::Failed, None));
        // The same record saying nothing of the kind: an empty answer.
        let record = reply.len() - 11;
        reply[record + 5] = 0;
        assert_eq!(answer(&reply).unwrap().kind, Kind::Nothing);
        // And the header's own codes, with and without the record.
        for (code, kind) in [(0u8, Kind::Nothing), (1, Kind::Failed), (2, Kind::Failed), (3, Kind::NoName), (4, Kind::Failed), (5, Kind::Failed), (9, Kind::Failed)] {
            reply[3] = 0x80 | code;
            assert_eq!(answer(&reply).unwrap().kind, kind, "code {code}");
            assert_eq!(answer(&reply[..record]).is_none(), true, "cut before the record it counts");
        }
    }

    #[test]
    fn a_time_with_its_highest_bit_set_is_no_time() {
        let asked = make_question("example.com", A, false);
        let q = question(&asked).unwrap();
        for (ttl, keep) in [(300u32, Some(300)), (0x7FFF_FFFF, Some(0x7FFF_FFFF)), (0x8000_0000, Some(0)), (0xFFFF_FFFF, Some(0))] {
            let reply = an_answer(&asked, &q, ttl);
            assert_eq!(answer(&reply).unwrap().keep, keep, "{ttl:#x}");
        }
    }

    #[test]
    fn padding_is_taken_off_and_nothing_else() {
        let asked = make_question("example.com", A, false);
        let q = question(&asked).unwrap();
        let plain = an_answer(&asked, &q, 300);
        // The same, padded by its resolver to 468 bytes, after another
        // option that is to stay.
        let mut padded = plain.clone();
        let record = padded.len() - 11;
        let other = [0u8, 15, 0, 2, 0, 9];
        let padding = 468 - padded.len() - other.len() - 4;
        padded.extend_from_slice(&other);
        padded.extend_from_slice(&[0, 12]);
        padded.extend_from_slice(&(padding as u16).to_be_bytes());
        padded.resize(468, 0);
        let length = (padded.len() - record - 11) as u16;
        padded[record + 9..record + 11].copy_from_slice(&length.to_be_bytes());
        let read = answer(&padded).unwrap();
        let bare = without_padding(padded.clone(), &read);
        assert_eq!(bare.len(), plain.len() + other.len());
        let again = answer(&bare).unwrap();
        assert_eq!((again.kind, again.keep, again.addresses.len()), (Kind::Found, Some(300), 1));
        // Nothing to take off: the same bytes back.
        assert_eq!(without_padding(plain.clone(), &answer(&plain).unwrap()), plain);
        // Served past its time: thirty seconds, whatever it said.
        let mut late = bare.clone();
        ttls_to(&mut late, &again, 30);
        assert_eq!(answer(&late).unwrap().keep, Some(30));
    }

    #[test]
    fn names_that_stay_here() {
        for name in [
            "printer", "wpad", "wpad.example.com", "localhost", "foo.localhost", "nas.local", "x.invalid", "a.test", "abc.onion", "tv.home.arpa",
            "db.internal", "pc.lan", "router.home", "intranet.corp", "wpad.mshome.net", "host.mshome.net",
            "example.alt", "_dns.resolver.arpa", "resolver.arpa",
            "1.0.0.10.in-addr.arpa", "5.1.168.192.in-addr.arpa", "1.0.16.172.in-addr.arpa", "9.9.31.172.in-addr.arpa", "1.0.0.127.in-addr.arpa",
            "1.1.254.169.in-addr.arpa", "1.0.64.100.in-addr.arpa", "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.e.f.ip6.arpa", "0.0.d.f.ip6.arpa",
        ] {
            assert!(kept_here(name, A), "{name} should stay here");
        }
        for name in [
            "example.com", "www.example.org", "localhost.example.com", "local.example.com", "test.example.com", "mylan.io", "homes.com", "mail.example.com",
            "8.8.8.8.in-addr.arpa", "1.0.32.172.in-addr.arpa", "1.0.15.172.in-addr.arpa", "1.0.128.100.in-addr.arpa", "1.2.169.192.in-addr.arpa",
            "0.0.0.2.ip6.arpa", "xn--mnchen-3ya.de", "notwpad.example.com", "ipv4only.arpa", "cobalt.io", "myresolver.arpa",
        ] {
            assert!(!kept_here(name, A), "{name} should be asked");
        }
        // A top zone asked about as a zone, and the root, are the
        // internet's own; the same word asked for as a machine is not.
        for kind in [2, 6, 43, 48] {
            assert!(!kept_here("org", kind) && !kept_here("", kind), "kind {kind}");
        }
        assert!(kept_here("org", A) && kept_here("org", AAAA) && !kept_here("", A));
        // A local zone is local whatever is asked of it.
        assert!(kept_here("lan", 48) && kept_here("nas.local", 2));
        let asked = make_question("nas.local", A, false);
        let q = question(&asked).unwrap();
        let reply = no_name(&asked, &q);
        assert_eq!(answer(&reply).unwrap().kind, Kind::NoName);
        assert!(answers(&reply, &answer(&reply).unwrap(), &asked, &q));
        // What each is answered with, in its RFC's words.
        let said = |name: &str, kind: u16| {
            let asked = make_question(name, kind, false);
            let q = question(&asked).unwrap();
            let (reply, told) = here(&asked, &q);
            let read = answer(&reply).expect("an answer we can read");
            assert!(answers(&reply, &read, &asked, &q));
            assert_eq!(read.kind, told);
            (read.kind, read.addresses, read.keep)
        };
        let loopback4 = vec![IpAddr::V4(Ipv4Addr::LOCALHOST)];
        let loopback6 = vec![IpAddr::V6(Ipv6Addr::LOCALHOST)];
        for name in ["localhost", "foo.localhost", "a.b.LOCALHOST"] {
            assert_eq!(said(name, A), (Kind::Found, loopback4.clone(), Some(86_400)), "{name}");
            assert_eq!(said(name, AAAA), (Kind::Found, loopback6.clone(), Some(86_400)), "{name}");
            assert_eq!(said(name, 16).0, Kind::Nothing, "{name}: nothing but addresses");
        }
        for name in ["resolver.arpa", "_dns.resolver.arpa"] {
            assert_eq!(said(name, 64).0, Kind::Nothing, "{name}");
            assert_eq!(said(name, A).0, Kind::Nothing, "{name}");
        }
        for name in ["nas.local", "x.invalid", "a.test", "abc.onion", "tv.home.arpa", "example.alt", "printer", "1.0.0.10.in-addr.arpa", "notlocalhost.lan"] {
            assert_eq!(said(name, A).0, Kind::NoName, "{name}");
        }
    }

    #[test]
    fn an_answer_to_another_question_is_not_ours() {
        let asked = make_question("example.com", A, false);
        let q = question(&asked).unwrap();
        let sent = outgoing(&asked, &q);
        let reply = an_answer(&sent, &q, 300);
        assert!(answers(&reply, &answer(&reply).unwrap(), &sent, &q));
        // The same answer, to a question spelled in capitals: still ours.
        let mut shouted = reply.clone();
        shouted[13..20].make_ascii_uppercase();
        assert!(answers(&shouted, &answer(&shouted).unwrap(), &sent, &q));
        // About another name, or another kind of record: not ours.
        let other = make_question("example.org", A, false);
        let other_reply = an_answer(&other, &question(&other).unwrap(), 300);
        assert!(!answers(&other_reply, &answer(&other_reply).unwrap(), &sent, &q));
        let mut kind = reply.clone();
        kind[q.end - 3] = AAAA as u8;
        assert!(!answers(&kind, &answer(&kind).unwrap(), &sent, &q));
        // With something after the last record: not read at all.
        let mut longer = reply.clone();
        longer.push(0);
        assert!(answer(&longer).is_none());
    }

    /// Whatever arrives, nothing here may panic or read past the end:
    /// answers come from outside. Real messages, damaged at random
    /// (cut, bytes changed, lengths and counts raised), two hundred
    /// thousand times; the same damage every run.
    #[test]
    fn damaged_messages_are_harmless() {
        let mut seed = 0x2545F4914F6CDD1Du64;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let asked = make_question("www.example.com", A, true);
        let q = question(&asked).unwrap();
        let good = [asked.clone(), outgoing(&asked, &q), an_answer(&asked, &q, 300), failed(&asked, &q)];
        let mut read = 0;
        for round in 0..200_000 {
            let mut m = good[round % good.len()].clone();
            for _ in 0..1 + next() % 4 {
                let at = (next() as usize) % m.len();
                match next() % 5 {
                    0 => m.truncate(at),
                    1 => m[at] = next() as u8,
                    2 => m[at] = 0xC0,
                    3 => m[at] = 0xFF,
                    _ => m.insert(at, next() as u8),
                }
                if m.is_empty() {
                    m.push(0);
                }
            }
            // Whatever the packet is, it is refused in twelve bytes or
            // not answered at all, and never if it says it is an answer.
            match refusal(&m, FORMAT_ERROR) {
                Some(no) => assert!(no.len() == 12 && no[2] & 0x80 != 0 && m.len() >= 12 && m[2] & 0x80 == 0),
                None => assert!(m.len() < 12 || m[2] & 0x80 != 0),
            }
            if let Some(q2) = question(&m) {
                let out = outgoing(&m, &q2);
                // What goes out is a question we can read ourselves,
                // for the same name; written afresh it is whole blocks.
                let again = question(&out).expect("what we send is a question");
                assert_eq!((again.name.as_str(), again.kind, again.class), (q2.name.as_str(), q2.kind, q2.class));
                assert!(q2.verbatim || out.len() % 128 == 0);
                // Every answer we write ourselves is one we can read.
                for made in [failed(&m, &q2), no_name(&m, &q2), failed_because(&m, &q2, WRONGLY_SIGNED), failed_to_keep(&m, &q2, NOBODY_ANSWERED), bad_version(&m, &q2)] {
                    let made_read = answer(&made).expect("an answer of our own making");
                    assert!(answers(&made, &made_read, &m, &q2));
                    let _ = reasons(&made);
                }
                let _ = soonest_signature_end(&m);
                let _ = private_address(&m);
                read += 1;
            }
            if let Some(a) = answer(&m) {
                // At most our own EDNS record longer than it came.
                let back = incoming(&m, &a, &asked, &q, Age::kept(7));
                assert!(back.len() <= m.len() + 11);
                let _ = answers(&m, &a, &asked, &q);
                let bare = without_padding(m.clone(), &a);
                assert!(bare.len() <= m.len());
                let _ = with_reason(back, &q, STALE);
                let _ = reasons(&m);
                let mut late = m.clone();
                ttls_to(&mut late, &a, 30);
                read += 1;
            }
        }
        // The damage is not so heavy that nothing is ever read.
        assert!(read > 1000, "{read}");
    }

    #[test]
    fn no_such_name_is_kept_as_long_as_the_zone_says() {
        let asked = make_question("nothing.example.com", A, false);
        let q = question(&asked).unwrap();
        let mut m = asked[..q.end].to_vec();
        m[2] = 0x81;
        m[3] = 0x83;
        m[6..12].copy_from_slice(&[0, 0, 0, 1, 0, 0]);
        // SOA: TTL 3600, minimum 900; the lesser counts.
        m.extend_from_slice(&[0xC0, 12, 0, 6, 0, 1, 0, 0, 14, 16, 0, 22, 0, 0]);
        for value in [1u32, 2, 3, 4, 900] {
            m.extend_from_slice(&value.to_be_bytes());
        }
        let read = answer(&m).unwrap();
        assert_eq!((read.kind, read.keep), (Kind::NoName, Some(900)));
        let f = failed(&asked, &q);
        assert_eq!(answer(&f).unwrap().kind, Kind::Failed);
        assert_eq!(answer(&f).unwrap().keep, None);
    }
    /// The buffer an answer was written in, once sent and given back, is
    /// wiped (every byte the answer had) and used for the next answer,
    /// which then has nothing of the last.
    #[test]
    fn a_buffer_given_back_is_wiped_and_used_again() {
        let mut asked = make_question("secret.example", A, false);
        asked[0] = 0x42;
        let q = question(&asked).unwrap();
        let mut reply = asked[..q.end].to_vec();
        reply[2] |= 0x80;
        reply[10..12].fill(0);
        let read = answer(&reply).unwrap();
        let first = incoming(&reply, &read, &asked, &q, Age::kept(0));
        let (at, length) = (first.as_ptr(), first.len());
        assert!(first.windows(6).any(|w| w == b"secret"));
        give_back(first);
        // SAFETY: the buffer is the thread's spare, alive and not in use;
        // its first `length` bytes were written (by the answer, then by
        // the wiping), so reading them reads initialised memory.
        let after = unsafe { std::slice::from_raw_parts(at, length) }.to_vec();
        assert!(after.iter().all(|&b| b == 0), "{after:x?}");
        let other = make_question("other.example", A, false);
        let q2 = question(&other).unwrap();
        let mut reply2 = other[..q2.end].to_vec();
        reply2[2] |= 0x80;
        reply2[10..12].fill(0);
        let second = incoming(&reply2, &answer(&reply2).unwrap(), &other, &q2, Age::kept(0));
        assert_eq!(second.as_ptr(), at, "the same buffer, used again");
        assert!(!second.windows(6).any(|w| w == b"secret"));
    }

}
