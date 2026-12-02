//! `resolvelab probe <address:port>`: put the same questions to any
//! resolver and write down what comes back, one line to a question.
//!
//! For comparing this resolver with others (Unbound, dnscrypt-proxy)
//! on what the RFCs in `RFCS.md` ask: the questions are those of the
//! tests in `serve.rs`, sent from outside to whatever listens at the
//! address. It judges nothing: each line says what was sent and what
//! came back, in the same words for every resolver, to be laid side by
//! side.
//!
//! Then twenty names, twice, timed by the clock that only goes forward:
//! once from nothing and once again.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};

use crate::{hist::Hist, show, wire};

const WAIT: Duration = Duration::from_secs(4);

/// A question: its number, flags, name, kind, class, and whatever
/// follows (with the count of records in it).
fn question(number: u16, flags: [u8; 2], counts: [u16; 3], name: &str, kind: u16, class: u16, after: &[u8], extra: u16) -> Vec<u8> {
    let mut m = number.to_be_bytes().to_vec();
    m.extend_from_slice(&flags);
    for count in counts {
        m.extend_from_slice(&count.to_be_bytes());
    }
    m.extend_from_slice(&extra.to_be_bytes());
    for label in name.split('.').filter(|l| !l.is_empty()) {
        m.push(label.len() as u8);
        m.extend_from_slice(label.as_bytes());
    }
    m.push(0);
    m.extend_from_slice(&kind.to_be_bytes());
    m.extend_from_slice(&class.to_be_bytes());
    m.extend_from_slice(after);
    m
}

/// An EDNS record: size, version, flags, options.
fn edns(size: u16, version: u8, flags: [u8; 2], options: &[(u16, &[u8])]) -> Vec<u8> {
    let mut data = Vec::new();
    for (code, value) in options {
        data.extend_from_slice(&code.to_be_bytes());
        data.extend_from_slice(&(value.len() as u16).to_be_bytes());
        data.extend_from_slice(value);
    }
    let mut m = vec![0, 0, 41];
    m.extend_from_slice(&size.to_be_bytes());
    m.extend_from_slice(&[0, version]);
    m.extend_from_slice(&flags);
    m.extend_from_slice(&(data.len() as u16).to_be_bytes());
    m.extend_from_slice(&data);
    m
}

fn by_udp(at: SocketAddr, packet: &[u8]) -> Option<Vec<u8>> {
    let socket = UdpSocket::bind(if at.is_ipv4() { "127.0.0.1:0" } else { "[::1]:0" }).ok()?;
    socket.set_read_timeout(Some(WAIT)).ok()?;
    socket.send_to(packet, at).ok()?;
    let mut reply = vec![0u8; 65535];
    let (n, _) = socket.recv_from(&mut reply).ok()?;
    reply.truncate(n);
    Some(reply)
}

fn by_tcp(at: SocketAddr, packet: &[u8]) -> Option<Vec<u8>> {
    let mut stream = TcpStream::connect_timeout(&at, WAIT).ok()?;
    stream.set_read_timeout(Some(WAIT)).ok()?;
    stream.write_all(&(packet.len() as u16).to_be_bytes()).ok()?;
    stream.write_all(packet).ok()?;
    let mut length = [0u8; 2];
    stream.read_exact(&mut length).ok()?;
    let mut reply = vec![0u8; u16::from_be_bytes(length) as usize];
    stream.read_exact(&mut reply).ok()?;
    Some(reply)
}

/// What came back, in words that are the same whoever answered.
fn said(asked: &[u8], reply: Option<Vec<u8>>) -> String {
    let Some(reply) = reply else { return "no answer".into() };
    if reply.len() < 12 {
        return format!("{} bytes, too few to be an answer", reply.len());
    }
    let read = wire::answer(&reply);
    let code = read.as_ref().map_or((reply[3] & 15) as u16, |r| r.code);
    let word = match code {
        0 => "no error",
        1 => "format error",
        2 => "server failure",
        3 => "no such name",
        4 => "not implemented",
        5 => "refused",
        16 => "bad version",
        _ => "another code",
    };
    let mut parts = vec![format!("{word} ({code})"), format!("{} answers", u16::from_be_bytes([reply[6], reply[7]]))];
    let mut flags = Vec::new();
    for (bit, name) in [(0x02u8, "cut short")] {
        if reply[2] & bit != 0 {
            flags.push(name);
        }
    }
    for (bit, name) in [(0x20u8, "says checked"), (0x10, "checking disabled"), (0x40, "the flag with no meaning")] {
        if reply[3] & bit != 0 {
            flags.push(name);
        }
    }
    if !flags.is_empty() {
        parts.push(flags.join(", "));
    }
    if reply[..2] != asked[..2] {
        parts.push("ANOTHER NUMBER".into());
    }
    match wire::record_of(&reply) {
        Some((size, version, wanted, flags)) => {
            let mut record = format!("EDNS record: takes {size}, version {version}");
            if wanted {
                record.push_str(", signatures wanted");
            }
            if flags != 0 {
                record.push_str(&format!(", other flags {flags:#06x}"));
            }
            let reasons = wire::reasons(&reply);
            if !reasons.is_empty() {
                record.push_str(&format!(", reasons {reasons:?}"));
            }
            parts.push(record);
        }
        None => parts.push("no EDNS record".into()),
    }
    if read.is_none() {
        parts.push("not well formed as we read it".into());
    }
    parts.push(format!("{} bytes", reply.len()));
    // Signatures in it, and the addresses of an answer for one.
    let signatures = count_of_kind(&reply, 46);
    if signatures > 0 {
        parts.push(format!("{signatures} signature records"));
    }
    if let Some(read) = read {
        if !read.addresses.is_empty() && read.addresses.iter().all(|a| a.is_loopback()) {
            parts.push("the loopback address".into());
        }
    }
    parts.join("; ")
}

/// How many records of a kind are in an answer, by walking it.
fn count_of_kind(m: &[u8], wanted: u16) -> usize {
    let at16 = |at: usize| m.get(at..at + 2).map(|b| u16::from_be_bytes([b[0], b[1]]));
    let skip = |mut at: usize| -> Option<usize> {
        loop {
            let length = *m.get(at)? as usize;
            if length == 0 {
                return Some(at + 1);
            }
            if length & 0xC0 == 0xC0 {
                return Some(at + 2);
            }
            at += 1 + length;
        }
    };
    let walk = || -> Option<usize> {
        let mut at = 12;
        for _ in 0..at16(4)? {
            at = skip(at)? + 4;
        }
        let mut found = 0;
        for _ in 0..(at16(6)? as usize + at16(8)? as usize + at16(10)? as usize) {
            at = skip(at)?;
            found += (at16(at)? == wanted) as usize;
            at += 10 + at16(at + 8)? as usize;
        }
        Some(found)
    };
    walk().unwrap_or(0)
}

pub(crate) fn run(at: &str) -> Result<()> {
    let at: SocketAddr = at.parse().with_context(|| format!("{at}: an address and a port, as 127.0.0.1:53"))?;
    const RD: [u8; 2] = [0x01, 0x00];
    const ONE: [u16; 3] = [1, 0, 0];
    let plain = |number: u16, flags: [u8; 2], name: &str, kind: u16| question(number, flags, ONE, name, kind, 1, &[], 0);
    let with = |number: u16, flags: [u8; 2], name: &str, kind: u16, record: Vec<u8>| question(number, flags, ONE, name, kind, 1, &record, 1);
    let cookie = [7u8; 8];
    let mut twice = edns(1232, 0, [0, 0], &[]);
    twice.extend_from_slice(&edns(512, 0, [0, 0], &[]));
    let mut an_answer = plain(0x0114, RD, "example.com", 1);
    an_answer[2] |= 0x80;

    // What is asked, and the packet. `true`: by TCP.
    let probes: Vec<(&str, Vec<u8>, bool)> = vec![
        ("01 a plain question (A example.com)", plain(0x0101, RD, "example.com", 1), false),
        ("02 the same, with the flag that has no meaning set", plain(0x0102, [0x01, 0x40], "example.com", 1), false),
        ("03 the same, asking to be told if it was checked (AD)", plain(0x0103, [0x01, 0x20], "example.com", 1), false),
        ("04 the same, with checking disabled (CD)", plain(0x0104, [0x01, 0x10], "example.com", 1), false),
        ("05 the same, spelt ExAmPlE.CoM", plain(0x0105, RD, "ExAmPlE.CoM", 1), false),
        ("06 an operation that is not a question (status, 2)", plain(0x0106, [0x11, 0x00], "example.com", 1), false),
        ("07 an operation that is not a question (update, 5)", plain(0x0107, [0x29, 0x00], "example.com", 1), false),
        ("08 no question in it", question(0x0108, RD, [0, 0, 0], "example.com", 1, 1, &[], 0), false),
        ("09 two questions counted, one there", question(0x0109, RD, [2, 0, 0], "example.com", 1, 1, &[], 0), false),
        ("10 EDNS in a version that does not exist (1)", with(0x010A, RD, "example.com", 1, edns(1232, 1, [0, 0], &[])), false),
        ("11 EDNS with an option nobody has defined, and a cookie", with(0x010B, RD, "example.com", 1, edns(1232, 0, [0, 0], &[(65001, &[1, 2, 3]), (10, &cookie)])), false),
        ("12 EDNS with every flag set but 'signatures wanted'", with(0x010C, RD, "example.com", 1, edns(1232, 0, [0x7F, 0xFF], &[])), false),
        ("13 two EDNS records", question(0x010D, RD, ONE, "example.com", 1, 1, &twice, 2), false),
        ("14 a signed name, signatures wanted (A ietf.org)", with(0x010E, RD, "ietf.org", 1, edns(1232, 0, [0x80, 0], &[])), false),
        ("15 a signed name, asking to be told if checked, no signatures wanted", plain(0x010F, [0x01, 0x20], "ietf.org", 1), false),
        ("16 a kind of record nobody has defined (65280)", plain(0x0110, RD, "example.com", 65280), false),
        ("17 the class Chaos (TXT version.bind)", question(0x0111, RD, ONE, "version.bind", 16, 3, &[], 0), false),
        ("18 any kind (255)", plain(0x0112, RD, "example.com", 255), false),
        ("19 a long answer, asker takes 512 (TXT google.com, no EDNS)", plain(0x0113, RD, "google.com", 16), false),
        ("20 the same, asker takes 4096", with(0x0115, RD, "google.com", 16, edns(4096, 0, [0, 0], &[])), false),
        ("21 the same, by TCP", plain(0x0116, RD, "google.com", 16), true),
        ("22 an answer sent as if it were a question", an_answer, false),
        ("23 a name signed wrongly on purpose (A dnssec-failed.org)", with(0x0117, RD, "dnssec-failed.org", 1, edns(1232, 0, [0, 0], &[])), false),
        ("24 the same, with checking disabled", with(0x0118, [0x01, 0x10], "dnssec-failed.org", 1, edns(1232, 0, [0, 0], &[])), false),
        ("25 a name that is not there (A no-such-name-zz9.ietf.org)", plain(0x0119, RD, "no-such-name-zz9.ietf.org", 1), false),
        ("26 A localhost", plain(0x011A, RD, "localhost", 1), false),
        ("27 A probe.invalid", plain(0x011B, RD, "probe.invalid", 1), false),
        ("28 A probe.onion", plain(0x011C, RD, "probe.onion", 1), false),
        ("29 A probe.local", plain(0x011D, RD, "probe.local", 1), false),
        ("30 A probe.alt", plain(0x011E, RD, "probe.alt", 1), false),
        ("31 A probe.home.arpa", plain(0x011F, RD, "probe.home.arpa", 1), false),
        ("32 SVCB _dns.resolver.arpa", plain(0x0120, RD, "_dns.resolver.arpa", 64), false),
        ("33 PTR for a private address (10.77.66.55)", plain(0x0121, RD, "55.66.77.10.in-addr.arpa", 12), false),
        ("34 A for a name of one part (probe-zz9)", plain(0x0122, RD, "probe-zz9", 1), false),
        ("35 the keys of a top zone (DNSKEY org), signatures wanted, by TCP", with(0x0123, RD, "org", 48, edns(4096, 0, [0x80, 0], &[])), true),
        ("36 HTTPS (kind 65) www.cloudflare.com", plain(0x0124, RD, "www.cloudflare.com", 65), false),
    ];
    println!("probing {at}");
    for (what, packet, tcp) in &probes {
        let reply = if *tcp { by_tcp(at, packet) } else { by_udp(at, packet) };
        let mut line = said(packet, reply.clone());
        // Was the name given back as it was spelt?
        if what.starts_with("05") {
            let same = reply.as_ref().is_some_and(|r| r.len() >= packet.len() && r[12..packet.len()] == packet[12..]);
            line.push_str(if same { "; spelling given back as sent" } else { "; SPELLING NOT GIVEN BACK" });
        }
        println!("{what}: {line}");
    }

    // Twenty names, from nothing and again.
    let names = [
        "www.wikipedia.org", "www.microsoft.com", "github.com", "www.cloudflare.com", "nlnetlabs.nl", "www.bbc.co.uk", "www.debian.org", "www.rust-lang.org",
        "crates.io", "www.eff.org", "www.isc.org", "www.icann.org", "www.apple.com", "www.amazon.com", "www.netflix.com", "en.wikipedia.org", "www.mozilla.org",
        "www.kernel.org", "www.python.org", "www.iana.org",
    ];
    for round in ["from nothing", "again"] {
        let (mut times, mut unanswered) = (Hist::default(), 0);
        for (i, name) in names.iter().enumerate() {
            let packet = with(0x0200 + i as u16, RD, name, 1, edns(1232, 0, [0, 0], &[]));
            let began = Instant::now();
            match by_udp(at, &packet) {
                Some(_) => times.note(began.elapsed().as_nanos() as u64),
                None => unanswered += 1,
            }
        }
        match (times.at(500), times.at(900)) {
            (Some(middle), Some(most)) => println!("twenty names, {round}: middle {}, nine in ten within {}, slowest {}; {unanswered} unanswered", show::time(middle), show::time(most), show::time(times.most)),
            _ => println!("twenty names, {round}: none answered"),
        }
    }

    // The same twenty, remembered by now, two thousand times more down
    // one socket, every time kept as it was. The two lines above are
    // too coarse to lay one resolver beside another below a
    // millisecond: twenty samples, a socket opened for each, and read
    // out of a histogram whose steps there are a quarter of a
    // millisecond wide (2026-12-01: "0.79 ms against 0.33" was three
    // steps against one, and said nothing of why).
    let socket = UdpSocket::bind(if at.is_ipv4() { "127.0.0.1:0" } else { "[::1]:0" })?;
    socket.set_read_timeout(Some(WAIT))?;
    socket.connect(at)?;
    let (mut took, mut unanswered, mut reply) = (Vec::new(), 0, vec![0u8; 65535]);
    for i in 0..2000usize {
        let packet = with(0x1000 + i as u16, RD, names[i % names.len()], 1, edns(1232, 0, [0, 0], &[]));
        let began = Instant::now();
        if socket.send(&packet).is_err() {
            unanswered += 1;
            continue;
        }
        // The answer to this question: one that comes late to an
        // earlier question is passed over.
        loop {
            match socket.recv(&mut reply) {
                Ok(n) if n >= 2 && reply[..2] == packet[..2] => break took.push(began.elapsed().as_nanos() as u64),
                Ok(_) => continue,
                Err(_) => break unanswered += 1,
            }
        }
    }
    took.sort_unstable();
    if let (Some(least), false) = (took.first(), took.is_empty()) {
        let at = |per: usize| took[(took.len() * per / 1000).min(took.len() - 1)];
        println!("remembered, 2,000 more down one socket: middle {}, nine in ten within {}, 99 in 100 within {}, least {}; {unanswered} unanswered", show::time(at(500)), show::time(at(900)), show::time(at(990)), show::time(*least));
    }
    Ok(())
}
