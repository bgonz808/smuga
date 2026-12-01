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
/// What we say we can take back, when the asker said nothing: what
/// fits one packet on nearly every path (the DNS flag day 2020 figure).
const OUR_SIZE: u16 = 1232;

fn u16_at(m: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*m.get(at)?, *m.get(at + 1)?]))
}

fn u32_at(m: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes([*m.get(at)?, *m.get(at + 1)?, *m.get(at + 2)?, *m.get(at + 3)?]))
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
    /// The asker's own EDNS record, if it sent one and it is the last
    /// thing in the message: where it starts, and the size of answer it
    /// says it can take.
    pub(crate) edns: Option<(usize, u16)>,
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
}

/// The one question of an ordinary query; `None` for anything else
/// (an answer, an update, two questions, a name written with
/// compression).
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
    let (kind, class, end) = (u16_at(m, at)?, u16_at(m, at + 2)?, at + 4);
    let extra = u16_at(m, 10)?;
    let mut edns = None;
    let mut wants_signatures = false;
    if extra == 1 && m.get(end) == Some(&0) && u16_at(m, end + 1) == Some(OPT) {
        let length = u16_at(m, end + 9)? as usize;
        if end + 11 + length == m.len() {
            edns = Some((end, u16_at(m, end + 3)?.max(512)));
            wants_signatures = m[end + 7] & 0x80 != 0;
        }
    }
    let plain = extra == 0 && end == m.len();
    Some(Question { name, kind, class, end, edns, wants_signatures, unchecked: m[3] & 0x10 != 0, plain, roomy: false, ours: false })
}

/// A question made here (for `ask`, and the tests).
pub(crate) fn make_question(name: &str, kind: u16, signatures: bool) -> Vec<u8> {
    let mut m = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 1];
    for label in name.trim_end_matches('.').split('.') {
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

/// The question as it goes to a resolver: its number set to nothing
/// (RFC 8484, 4.1: so that the same question is the same bytes), the
/// "tell me whether you checked" flag set (RFC 6840, 5.7), and padded
/// to a whole number of 128 bytes so that its length says less about
/// the name. A message with things in it we do not know is sent as it
/// came, but for the number.
pub(crate) fn outgoing(m: &[u8], q: &Question) -> Vec<u8> {
    let mut out = m.to_vec();
    out[0] = 0;
    out[1] = 0;
    if !(q.plain || q.edns.is_some()) {
        return out;
    }
    out[3] |= 0x20;
    let record = match q.edns {
        Some((at, _)) => at,
        None => {
            // No EDNS record of the asker's: one of ours, taken off the
            // answer again before it goes back (`incoming`).
            let at = out.len();
            out.push(0);
            out.extend_from_slice(&OPT.to_be_bytes());
            out.extend_from_slice(&OUR_SIZE.to_be_bytes());
            out.extend_from_slice(&[0; 6]);
            out[11] = 1;
            at
        }
    };
    // Padded already (by the asker)? Then it is left alone.
    let mut option = record + 11;
    while option + 4 <= out.len() {
        if u16_at(&out, option) == Some(PADDING) {
            return out;
        }
        option += 4 + u16_at(&out, option + 2).unwrap_or(0) as usize;
    }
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
    /// The resolver says it checked DNSSEC and the answer held (AD).
    pub(crate) checked: bool,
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
    let code = m[3] & 0x0F;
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
            let data = m.get(at + 10..at + 10 + length)?;
            if kind == OPT {
                // Its "TTL" is flags, not a time.
                if at + 10 + length == m.len() {
                    edns = Some(start);
                }
            } else {
                ttls.push(at + 4);
                if section == 0 {
                    least = Some(least.map_or(ttl, |l| l.min(ttl)));
                    match (kind, data.len()) {
                        (A, 4) => addresses.push(IpAddr::V4(Ipv4Addr::new(data[0], data[1], data[2], data[3]))),
                        (AAAA, 16) => addresses.push(IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(data).ok()?))),
                        _ => {}
                    }
                }
                if section == 1 && kind == SOA && length >= 20 {
                    let minimum = u32_at(data, length - 4)?;
                    negative = Some(ttl.min(minimum));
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
    Some(Answer { kind, checked: m[3] & 0x20 != 0, addresses, keep, ttls, edns, question_end })
}

/// Is this an answer to the question that was sent? TLS says who
/// answered, not that they answered what was asked: a resolver that is
/// wrong, or worse, could send a well-formed answer about another name,
/// and it would be kept under this one.
pub(crate) fn answers(reply: &[u8], read: &Answer, sent: &[u8], q: &Question) -> bool {
    u16_at(reply, 4) == Some(1) && reply.get(12..read.question_end).is_some_and(|theirs| sent.get(12..q.end).is_some_and(|ours| theirs.eq_ignore_ascii_case(ours)))
}

/// The answer as it goes back to the asker: under the asker's own
/// number, its TTLs counted down by the seconds it has been kept, our
/// EDNS record taken off if the asker sent none, and cut to "ask again
/// by TCP" (TC) if it is longer than the asker can take.
pub(crate) fn incoming(reply: &[u8], read: &Answer, asked: &[u8], q: &Question, kept_for: u32) -> Vec<u8> {
    let mut out = reply.to_vec();
    out[0] = asked[0];
    out[1] = asked[1];
    // The asker's own "recursion desired" and "checking disabled".
    out[2] = (out[2] & !0x01) | (asked[2] & 0x01);
    // And the asker's own kind of record in the question it gets back:
    // "no such name" is kept for the name whatever was asked of it, so
    // the answer in hand may have been to a question for another kind.
    if q.end <= out.len() && q.end <= asked.len() && q.end >= 16 {
        out[q.end - 4..q.end].copy_from_slice(&asked[q.end - 4..q.end]);
    }
    for &at in &read.ttls {
        let ttl = u32_at(&out, at).unwrap_or(0).saturating_sub(kept_for);
        out[at..at + 4].copy_from_slice(&ttl.to_be_bytes());
    }
    let most = match q.edns {
        Some((_, size)) => size as usize,
        None => {
            if let Some(at) = read.edns {
                out.truncate(at);
                let extra = u16_at(&out, 10).unwrap_or(1).saturating_sub(1);
                out[10..12].copy_from_slice(&extra.to_be_bytes());
            }
            512
        }
    };
    if !q.roomy && out.len() > most {
        out.truncate(q.end.min(out.len()));
        out[2] |= 0x02;
        out[6..12].fill(0);
    }
    out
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
///   `alt` (9476: names that are not the DNS's at all);
/// - `resolver.arpa` (RFC 9462): what a computer asks the resolver it
///   was given, to learn whether that resolver also speaks an encrypted
///   way. The question is about *us*. Passed on, it was answered by
///   whichever resolver came first with a description of *itself*
///   (seen 2026-12-01: 529 bytes naming that resolver's own HTTPS
///   address), which is an answer to a question nobody asked it;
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

/// "There is no such name", made here, to the asker's question.
pub(crate) fn no_name(asked: &[u8], q: &Question) -> Vec<u8> {
    let mut out = failed(asked, q);
    out[3] = 0x80 | 3;
    out
}

/// "Could not say", to the asker's question: what is sent when no
/// resolver answered, or when they did not agree.
pub(crate) fn failed(asked: &[u8], q: &Question) -> Vec<u8> {
    let mut out = asked[..q.end.min(asked.len())].to_vec();
    out[2] = 0x80 | (asked[2] & 0x01);
    out[3] = 0x80 | 2;
    out[6..12].fill(0);
    out
}

#[cfg(test)]
mod tests {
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
        let back = incoming(&reply, &read, &asked, &q, 100);
        assert_eq!(&back[..2], &asked[..2]);
        assert_eq!(answer(&back).unwrap().keep, Some(200));
        // An asker without EDNS gets none back.
        let mut bare = asked[..asked.len() - 11].to_vec();
        bare[11] = 0;
        let q = question(&bare).unwrap();
        let back = incoming(&reply, &read, &bare, &q, 0);
        assert_eq!(u16_at(&back, 10), Some(0));
        assert!(answer(&back).unwrap().edns.is_none());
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
            if let Some(q2) = question(&m) {
                let out = outgoing(&m, &q2);
                assert!(out.len() >= m.len());
                let _ = failed(&m, &q2);
                read += 1;
            }
            if let Some(a) = answer(&m) {
                let back = incoming(&m, &a, &asked, &q, 7);
                assert!(back.len() <= m.len());
                let _ = answers(&m, &a, &asked, &q);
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
}
