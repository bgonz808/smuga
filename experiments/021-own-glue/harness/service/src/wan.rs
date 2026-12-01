//! The address the internet sees this computer by, as a sign that it
//! has moved.
//!
//! A network is told by its router's hardware address (`position.rs`).
//! A router that travels (a phone sharing its connection, a travel
//! router) keeps that address wherever it is; so far only the delay
//! through the tunnel, once connected, said so. The address we are seen
//! by says so before connecting (owner, 2026-11-30).
//!
//! It is a sign and no more. Where it has changed since this network's
//! city was learnt, what is kept for the network is put in doubt: with
//! `find_city=timing` the earlier search is checked (four cities timed
//! again, `locate::check`), otherwise Nord is asked. Many home lines
//! change address every few days; the cost of that is one such check.
//!
//! **Who is asked.** Cloudflare's page that says who is asking, by
//! HTTPS, at the two addresses we already ask our own DNS questions of:
//! no name to look up, and the answer vouched for as any page is. If
//! neither answers, STUN (one small UDP packet each way) to Cloudflare's
//! server and to Google's, and only an address both say: nothing
//! vouches for a STUN answer, and whoever carries the packets could
//! write another. Measured 2026-11-30: fourteen sources agreed; the
//! page takes 40 ms, the STUN servers 5 and 12.
//!
//! **What is kept**: never the address. A mark made from its first
//! three numbers (so that a new address in the same block is the same
//! mark) and the salt this computer keeps for networks' names, beside
//! the network's name, in `data\secret\seen-from`.
//!
//! **What Windows' own guard thinks of it.** On the development
//! machine a shell script asking fifteen such servers was stopped by
//! Defender as an attack. In the virtual machine, with Defender on and
//! up to date, a program started by Windows as SYSTEM that asked these
//! four, once and five times over, drew nothing; but neither did the
//! script there, so that proves less than it might (experiment 022).
//! `wan_check=0` in `data\options` turns the asking off.

use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::time::Duration;

/// Cloudflare's resolver addresses, which also serve the page.
const PAGES: [Ipv4Addr; 2] = [Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(1, 0, 0, 1)];
/// Cloudflare's STUN server and Google's, as their names resolved on
/// 2026-11-30. If either has moved, STUN gives nothing, which is safe.
const STUN: [(Ipv4Addr, u16); 2] = [(Ipv4Addr::new(162, 159, 207, 0), 3478), (Ipv4Addr::new(74, 125, 250, 129), 19302)];
const COOKIE: [u8; 4] = [0x21, 0x12, 0xA4, 0x42];
/// Networks whose mark is kept.
const NETWORKS: usize = 12;

fn path() -> std::path::PathBuf {
    crate::data_dir().join("secret").join("seen-from")
}

/// The line of the page that says who is asking.
#[cfg_attr(not(feature = "winhttp"), allow(dead_code))]
fn in_page(body: &[u8]) -> Option<Ipv4Addr> {
    if body.len() > 4096 {
        return None;
    }
    String::from_utf8_lossy(body).lines().find_map(|line| line.strip_prefix("ip=")?.trim().parse().ok())
}

#[cfg(feature = "winhttp")]
fn page(server: Ipv4Addr) -> Option<Ipv4Addr> {
    let host = server.to_string();
    let reply = crate::http::get(&crate::http::Ask { host: &host, path: "/cdn-cgi/trace", address: None, timeout_ms: 1500, user_proxy: false, authorities: &[], accept: None, body: None }).ok()?;
    in_page(&reply.body)
}

/// The build with its own TLS has no such request to make: STUN only.
#[cfg(not(feature = "winhttp"))]
fn page(_server: Ipv4Addr) -> Option<Ipv4Addr> {
    None
}

/// "Tell me where this came from", with twelve bytes to know the
/// answer by.
fn stun_question(id: [u8; 12]) -> [u8; 20] {
    let mut asked = [0u8; 20];
    asked[1] = 1;
    asked[4..8].copy_from_slice(&COOKIE);
    asked[8..].copy_from_slice(&id);
    asked
}

/// The IPv4 address in a STUN answer to the question with this id.
/// Anything else, or anything that stops short, gives None.
fn in_stun(reply: &[u8], id: [u8; 12]) -> Option<Ipv4Addr> {
    if reply.len() < 20 || reply[..2] != [1, 1] || reply[4..8] != COOKIE || reply[8..20] != id {
        return None;
    }
    let mut at = 20;
    while let Some(head) = reply.get(at..at + 4) {
        let (kind, size) = (u16::from_be_bytes([head[0], head[1]]), u16::from_be_bytes([head[2], head[3]]) as usize);
        let value = reply.get(at + 4..at + 4 + size)?;
        // Hidden under the cookie (0x0020), or plain as older servers give it (0x0001).
        if (kind == 0x0020 || kind == 0x0001) && size >= 8 && value[1] == 1 {
            let mut a = [value[4], value[5], value[6], value[7]];
            if kind == 0x0020 {
                a.iter_mut().zip(COOKIE).for_each(|(byte, mask)| *byte ^= mask);
            }
            return Some(Ipv4Addr::from(a));
        }
        at += 4 + size + (4 - size % 4) % 4;
    }
    None
}

fn stun((server, port): (Ipv4Addr, u16)) -> Option<Ipv4Addr> {
    use windows_sys::Win32::Security::Cryptography::{BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG};
    let mut id = [0u8; 12];
    // SAFETY: the buffer is the size given.
    if unsafe { BCryptGenRandom(std::ptr::null_mut(), id.as_mut_ptr(), 12, BCRYPT_USE_SYSTEM_PREFERRED_RNG) } != 0 {
        return None;
    }
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.set_read_timeout(Some(Duration::from_millis(1000))).ok()?;
    socket.send_to(&stun_question(id), SocketAddr::new(server.into(), port)).ok()?;
    let mut reply = [0u8; 600];
    let (length, from) = socket.recv_from(&mut reply).ok()?;
    (from.ip() == std::net::IpAddr::V4(server)).then(|| in_stun(&reply[..length], id)).flatten()
}

/// What the sources come to: the first page that answers; failing
/// that, what both STUN servers say, if they say the same.
fn agreed(pages: &[Option<Ipv4Addr>], stuns: &[Option<Ipv4Addr>]) -> Option<Ipv4Addr> {
    pages.iter().flatten().next().copied().or_else(|| match stuns {
        [Some(a), Some(b)] if a == b => Some(*a),
        _ => None,
    })
}

/// The address this computer is seen by, if it can be learnt. Never
/// one that is not an address on the internet.
fn address() -> Option<Ipv4Addr> {
    // The second page only if the first is silent; STUN only if both are.
    let from_page = PAGES.iter().find_map(|server| page(*server));
    let learnt = match from_page {
        Some(_) => agreed(&[from_page], &[]),
        None => agreed(&[], &STUN.map(stun)),
    };
    learnt.filter(|a| crate::net::public_address(*a))
}

/// The mark kept of an address: of its first three numbers, salted.
fn mark(address: Ipv4Addr) -> Option<String> {
    crate::position::salted(&address.octets()[..3])
}

fn mark_in<'a>(text: &'a str, network: &str) -> Option<&'a str> {
    text.lines().find_map(|line| line.split_once('\t').filter(|(name, _)| *name == network).map(|(_, mark)| mark))
}

fn with_mark(text: &str, network: &str, mark: &str) -> String {
    let mut lines = vec![format!("{network}\t{mark}")];
    lines.extend(text.lines().filter(|line| line.split_once('\t').is_some_and(|(name, _)| name != network)).take(NETWORKS - 1).map(str::to_owned));
    lines.join("\n") + "\n"
}

#[derive(Debug, PartialEq)]
pub(crate) enum Seen {
    /// From the address this network was last seen from, or one in the
    /// same block.
    Same,
    /// From another: the computer may have moved with its router.
    Changed,
    /// Nothing was kept for the network to compare with.
    First,
    /// The address could not be learnt.
    Unknown,
}

/// What the mark kept for the network and the mark now come to, and
/// the file's text after.
fn judged(text: &str, network: &str, now: Option<&str>) -> (Seen, String) {
    let Some(now) = now else { return (Seen::Unknown, text.to_owned()) };
    match mark_in(text, network) {
        Some(kept) if kept == now => (Seen::Same, text.to_owned()),
        Some(_) => (Seen::Changed, with_mark(text, network, now)),
        None => (Seen::First, with_mark(text, network, now)),
    }
}

/// Ask where we are seen from, and say whether that is where this
/// network was seen from before. What is learnt is kept for next time.
pub(crate) fn seen(network: &str) -> Seen {
    let now = address().and_then(mark);
    let text = std::fs::read_to_string(path()).unwrap_or_default();
    let (seen, after) = judged(&text, network, now.as_deref());
    if after != text {
        let _ = std::fs::write(path(), after);
    }
    seen
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stun_answer_gives_the_address_or_nothing() {
        let id = [7u8; 12];
        let asked = stun_question(id);
        assert_eq!(asked[..8], [0, 1, 0, 0, 0x21, 0x12, 0xA4, 0x42]);
        // An answer as servers give it: the address under the cookie.
        let hidden = |address: [u8; 4]| -> Vec<u8> {
            let mut reply = vec![1, 1, 0, 12];
            reply.extend_from_slice(&asked[4..]);
            reply.extend_from_slice(&[0, 0x20, 0, 8, 0, 1, 0x12, 0x34]);
            reply.extend(address.iter().zip(COOKIE).map(|(a, c)| a ^ c));
            reply
        };
        assert_eq!(in_stun(&hidden([203, 0, 113, 9]), id), Some(Ipv4Addr::new(203, 0, 113, 9)));
        // After another attribute, padded to four bytes; and plain, as older servers give it.
        let mut later = vec![1, 1, 0, 20];
        later.extend_from_slice(&asked[4..]);
        later.extend_from_slice(&[0x80, 0x22, 0, 3, b'a', b'b', b'c', 0]);
        later.extend_from_slice(&[0, 1, 0, 8, 0, 1, 0x12, 0x34, 198, 51, 100, 7]);
        assert_eq!(in_stun(&later, id), Some(Ipv4Addr::new(198, 51, 100, 7)));
        // Somebody else's answer, a question, an error, an IPv6 address, and every way of stopping short.
        assert_eq!(in_stun(&hidden([203, 0, 113, 9]), [8u8; 12]), None);
        assert_eq!(in_stun(&asked, id), None);
        let mut error = hidden([203, 0, 113, 9]);
        error[1] = 0x11;
        assert_eq!(in_stun(&error, id), None);
        let mut six = hidden([203, 0, 113, 9]);
        six[25] = 2;
        assert_eq!(in_stun(&six, id), None);
        for cut in 0..hidden([1, 2, 3, 4]).len() {
            assert_eq!(in_stun(&hidden([1, 2, 3, 4])[..cut], id), None, "cut at {cut}");
        }
    }

    #[test]
    fn the_page_and_who_is_believed() {
        assert_eq!(in_page(b"fl=4f890\nh=1.1.1.1\nip=203.0.113.9\nts=1796095878.000\n"), Some(Ipv4Addr::new(203, 0, 113, 9)));
        assert_eq!(in_page(b"ip=2001:db8::1\n"), None);
        assert_eq!(in_page(b"<html>sign in to the hotel's network</html>"), None);
        assert_eq!(in_page(&vec![b'x'; 5000]), None);
        let (a, b) = (Ipv4Addr::new(203, 0, 113, 9), Ipv4Addr::new(198, 51, 100, 7));
        // A page is believed alone; STUN only when two say the same.
        assert_eq!(agreed(&[None, Some(a)], &[Some(b), Some(b)]), Some(a));
        assert_eq!(agreed(&[None, None], &[Some(b), Some(b)]), Some(b));
        assert_eq!(agreed(&[None, None], &[Some(a), Some(b)]), None);
        assert_eq!(agreed(&[None, None], &[Some(a), None]), None);
        assert_eq!(agreed(&[], &[None, None]), None);
    }

    #[test]
    fn a_network_seen_from_elsewhere_is_said_once() {
        let (seen, text) = judged("", "aaaa", Some("m1"));
        assert_eq!((seen, text.as_str()), (Seen::First, "aaaa\tm1\n"));
        assert_eq!(judged(&text, "aaaa", Some("m1")), (Seen::Same, text.clone()));
        // Nothing learnt: nothing said, nothing forgotten.
        assert_eq!(judged(&text, "aaaa", None), (Seen::Unknown, text.clone()));
        let (seen, text) = judged(&text, "aaaa", Some("m2"));
        assert_eq!((seen, text.as_str()), (Seen::Changed, "aaaa\tm2\n"));
        assert_eq!(judged(&text, "aaaa", Some("m2")).0, Seen::Same);
        // Another network has its own; the most lately seen are the ones kept.
        let mut text = judged(&text, "", Some("m3")).1;
        assert_eq!((mark_in(&text, ""), mark_in(&text, "aaaa")), (Some("m3"), Some("m2")));
        for n in 0..20 {
            text = judged(&text, &format!("net{n}"), Some("m")).1;
        }
        assert_eq!(text.lines().count(), NETWORKS);
    }
}
