//! The address the internet sees this computer by, as a sign that it
//! has moved.
//!
//! A network is told by its router's hardware address (`position.rs`).
//! A router that travels (a phone sharing its connection, a travel
//! router) keeps that address wherever it is; so far only the delay
//! through the tunnel, once connected, said so. The address we are seen
//! by says so before connecting (decided 2026-11-30).
//!
//! It is a sign and no more. Where it has changed since this network's
//! city was learnt, what is kept for the network is put in doubt: with
//! `find_city=timing` the earlier search is checked (four cities timed
//! again, `locate::check`), otherwise Nord is asked. Many home lines
//! change address every few days; the cost of that is one such check.
//!
//! **Who is asked.** First, nobody outside: the routers on the way out
//! are asked which of them is the first with a public address, and that
//! is compared with what they said before (below, "The first public
//! router"; asked 2026-11-30: "can you make a detection primitive from
//! that"). Only where they say nothing: Cloudflare's page that says who is asking, by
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
//! `wan_check=0` in `data\options` turns all of it off;
//! `wan_check=routers` keeps the routers and never asks anyone outside.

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

// ---- The first public router on the way out ----
//
// A packet made to die after 1, 2, 3... routers is answered by the
// router it died at, from that router's own address (how `tracert`
// works, by the same call). The first of those addresses that is a
// public one belongs to the provider this network reaches the internet
// through. It is not our address; but a network that has moved with its
// router (the case a changed address is a sign of) reaches the internet
// through another provider's router, or another of the same provider's.
//
// Who learns what: the routers on the way, which carry everything this
// computer sends anyway. Nobody is asked who is not already on the
// path, nothing vouches for the answer, and nothing needs to: it is
// compared only with what the same routers said before. Measured
// 2026-11-30 (experiment 023): the same router every time, in 3 to 5
// ms. A router may keep silent (a home router did, two times in
// three); silence is "not known", never "changed".

/// Where the packets are sent toward. They die on the way.
const TOWARD: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 1);
/// How many routers out are tried.
const STEPS: u8 = 5;
/// How long a router is waited for.
const STEP_WAIT_MS: u32 = 300;
/// Once a public router has answered, how long nearer ones that have
/// not are still waited for: one of them may be public too.
const GRACE: Duration = Duration::from_millis(60);
/// Marks of such routers kept for a network: a provider may answer from
/// one of several.
const HOPS: usize = 4;

/// The router `steps` away, if it says so.
fn router_at(steps: u8) -> Option<Ipv4Addr> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho, ICMP_ECHO_REPLY, IP_OPTION_INFORMATION};
    // "Time to live exceeded in transit": the router's own answer.
    const EXPIRED: u32 = 11013;
    // SAFETY: the handle is ours from creation to close; the buffers are
    // locals that outlive the call, and their sizes are given with them.
    unsafe {
        let handle = IcmpCreateFile();
        if handle.is_null() || handle as isize == -1 {
            return None;
        }
        let options = IP_OPTION_INFORMATION { Ttl: steps, Tos: 0, Flags: 0, OptionsSize: 0, OptionsData: std::ptr::null_mut() };
        let data = [0u8; 8];
        let mut reply = [0u8; std::mem::size_of::<ICMP_ECHO_REPLY>() + 8 + 64];
        let got = IcmpSendEcho(handle, u32::from_ne_bytes(TOWARD.octets()), data.as_ptr().cast(), 8, &options, reply.as_mut_ptr().cast(), reply.len() as u32, STEP_WAIT_MS);
        IcmpCloseHandle(handle);
        let read = std::ptr::read_unaligned(reply.as_ptr().cast::<ICMP_ECHO_REPLY>());
        // Only a router's "it died here": if the packet arrived (the far
        // end is nearer than `steps`), that is the far end, not a router.
        (got > 0 && read.Status == EXPIRED).then(|| Ipv4Addr::from(read.Address.to_ne_bytes()))
    }
}

/// Of the routers that answered (in any order, each with how many
/// steps away it is), the nearest with a public address; once every
/// nearer step has been heard from, or `waited_out` says the wait for
/// those is over. `None`: not yet, or there is none.
fn first_public(heard: &[(u8, Option<Ipv4Addr>)], waited_out: bool) -> Option<Ipv4Addr> {
    let (steps, address) = heard.iter().filter_map(|(steps, a)| a.filter(|a| crate::net::public_address(*a)).map(|a| (*steps, a))).min_by_key(|(steps, _)| *steps)?;
    let nearer_heard = (1..steps).all(|nearer| heard.iter().any(|(s, _)| *s == nearer));
    (nearer_heard || waited_out).then_some(address)
}

/// The first public router on the way out, if one says so. Every step
/// is tried at once; this takes a few milliseconds where routers
/// answer and at most `STEP_WAIT_MS` where none does.
fn router() -> Option<Ipv4Addr> {
    let (tell, told) = std::sync::mpsc::channel();
    for steps in 1..=STEPS {
        let tell = tell.clone();
        std::thread::spawn(move || {
            let _ = tell.send((steps, router_at(steps)));
        });
    }
    drop(tell);
    let mut heard = Vec::new();
    let mut public_since: Option<std::time::Instant> = None;
    loop {
        let wait = match public_since {
            Some(since) => GRACE.saturating_sub(since.elapsed()),
            None => Duration::from_millis(STEP_WAIT_MS as u64 + 200),
        };
        match told.recv_timeout(wait) {
            Ok(one) => {
                if one.1.is_some_and(crate::net::public_address) && public_since.is_none() {
                    public_since = Some(std::time::Instant::now());
                }
                heard.push(one);
                if let Some(found) = first_public(&heard, false) {
                    return Some(found);
                }
            }
            // Everyone has reported, or the wait is over.
            Err(_) => return first_public(&heard, true),
        }
    }
}

/// What is kept of a network: the mark of the address it was seen from,
/// if that was ever asked, and the marks of the first public routers
/// on its way out, newest first. A line of the file: the network's
/// name, the address's mark or `-`, the routers' marks with commas.
#[derive(Clone, Debug, Default, PartialEq)]
struct Kept {
    address: Option<String>,
    routers: Vec<String>,
}

fn kept_in(text: &str, network: &str) -> Option<Kept> {
    let line = text.lines().find(|line| line.split('\t').next() == Some(network) && line.contains('\t'))?;
    let mut fields = line.split('\t').skip(1);
    let address = fields.next().filter(|a| !a.is_empty() && *a != "-").map(str::to_owned);
    let routers = fields.next().map(|r| r.split(',').filter(|m| !m.is_empty()).map(str::to_owned).collect()).unwrap_or_default();
    Some(Kept { address, routers })
}

fn without<'a>(text: &'a str, network: &str) -> Vec<&'a str> {
    text.lines().filter(|line| line.contains('\t') && line.split('\t').next() != Some(network)).collect()
}

fn with_kept(text: &str, network: &str, kept: &Kept) -> String {
    let mut lines = vec![format!("{network}\t{}\t{}", kept.address.as_deref().unwrap_or("-"), kept.routers.join(","))];
    lines.extend(without(text, network).into_iter().take(NETWORKS - 1).map(str::to_owned));
    lines.join("\n") + "\n"
}

#[derive(Debug, PartialEq)]
pub(crate) enum Seen {
    /// As this network was when last looked at.
    Same,
    /// Otherwise: the computer may have moved with its router.
    Changed,
    /// Nothing was kept for the network to compare with.
    First,
    /// Nothing could be learnt.
    Unknown,
}

/// What it was told by.
#[derive(Debug, PartialEq, Clone, Copy)]
pub(crate) enum By {
    /// The first public router on the way out.
    Router,
    /// The address the internet sees us by, which somebody outside was
    /// asked for.
    Address,
}

impl By {
    /// For the log, of a change.
    pub(crate) fn changed(self) -> &'static str {
        match self {
            By::Router => "this network now reaches the internet through another first public router than when its city was learnt",
            By::Address => "this network is now seen by the internet from another address than when its city was learnt",
        }
    }
}

/// What is kept and what is found now come to; and what is kept after.
/// `router`: the mark of the first public router, if one answered.
/// `address`: asks somebody outside for our address and gives its mark;
/// called only when the routers cannot settle it.
fn judged(kept: Option<&Kept>, router: Option<&str>, address: &mut dyn FnMut() -> Option<String>) -> (Seen, By, Option<Kept>) {
    if let Some(now) = router {
        match kept {
            // A router this network was seen through before.
            Some(k) if k.routers.iter().any(|m| m == now) => return (Seen::Same, By::Router, None),
            // Another. It is kept beside the others: a provider may
            // answer from one of several, and each is doubted once. If
            // the doubt proves right, the caller forgets the network
            // (`forget`) and with it the routers of where it was.
            Some(k) if !k.routers.is_empty() => {
                let mut routers = vec![now.to_owned()];
                routers.extend(k.routers.iter().take(HOPS - 1).cloned());
                return (Seen::Changed, By::Router, Some(Kept { address: k.address.clone(), routers }));
            }
            // Never seen at all: nothing to compare, and nobody asked.
            None => return (Seen::First, By::Router, Some(Kept { address: None, routers: vec![now.to_owned()] })),
            // Known by its address only (kept before routers were
            // looked at): settled by the address this once, below, and
            // by the router from now on.
            Some(_) => {}
        }
    }
    let routers = router.map(|now| vec![now.to_owned()]).or_else(|| kept.map(|k| k.routers.clone())).unwrap_or_default();
    let was = kept.and_then(|k| k.address.as_deref());
    match (was, address()) {
        (_, None) if router.is_some() => (Seen::Unknown, By::Address, Some(Kept { address: was.map(str::to_owned), routers })),
        (_, None) => (Seen::Unknown, By::Address, None),
        (Some(was), Some(now)) if was == now => (Seen::Same, By::Address, router.is_some().then(|| Kept { address: Some(now), routers })),
        (Some(_), Some(now)) => (Seen::Changed, By::Address, Some(Kept { address: Some(now), routers })),
        (None, Some(now)) => (Seen::First, By::Address, Some(Kept { address: Some(now), routers })),
    }
}

/// Is this network where it was when last looked at? First by the
/// routers on the way out; if they say nothing, by asking what address
/// we are seen by, unless `wan_check=routers` in `data\options` says
/// never to ask anyone outside. What is learnt is kept for next time.
pub(crate) fn seen(network: &str) -> (Seen, By) {
    let text = std::fs::read_to_string(path()).unwrap_or_default();
    let kept = kept_in(&text, network);
    let router = router().and_then(|a| crate::position::salted(&a.octets()));
    let outside = crate::net::setting("wan_check").as_deref() != Some("routers");
    let (seen, by, after) = judged(kept.as_ref(), router.as_deref(), &mut || if outside { address().and_then(mark) } else { None });
    if let Some(after) = after {
        let _ = std::fs::write(path(), with_kept(&text, network, &after));
    }
    (seen, by)
}

/// The network's place has been found to have changed, or is no longer
/// known: what it was known by goes too, so that the routers of where
/// it was are not taken for where it is.
pub(crate) fn forget(network: &str) {
    let Ok(text) = std::fs::read_to_string(path()) else { return };
    if kept_in(&text, network).is_some() {
        let lines = without(&text, network);
        let _ = std::fs::write(path(), if lines.is_empty() { String::new() } else { lines.join("\n") + "\n" });
    }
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

    fn kept(address: Option<&str>, routers: &[&str]) -> Kept {
        Kept { address: address.map(str::to_owned), routers: routers.iter().map(|r| r.to_string()).collect() }
    }

    #[test]
    fn the_routers_settle_it_and_nobody_outside_is_asked() {
        let mut asked = 0;
        let mut never = || {
            asked += 1;
            Some("address".to_owned())
        };
        // Never seen: kept, and no doubt cast.
        let (seen, by, after) = judged(None, Some("r1"), &mut never);
        assert_eq!((seen, by, after.clone()), (Seen::First, By::Router, Some(kept(None, &["r1"]))));
        let k = after.unwrap();
        // The same router: the same, and nothing to write.
        assert_eq!(judged(Some(&k), Some("r1"), &mut never), (Seen::Same, By::Router, None));
        // Another: doubted, once, and kept beside the first.
        let (seen, _, after) = judged(Some(&k), Some("r2"), &mut never);
        assert_eq!((seen, after.clone()), (Seen::Changed, Some(kept(None, &["r2", "r1"]))));
        let k = after.unwrap();
        assert_eq!(judged(Some(&k), Some("r1"), &mut never).0, Seen::Same);
        assert_eq!(judged(Some(&k), Some("r2"), &mut never).0, Seen::Same);
        // No more than four are kept; the oldest goes.
        let mut k = k;
        for r in ["r3", "r4", "r5"] {
            k = judged(Some(&k), Some(r), &mut never).2.unwrap();
        }
        assert_eq!(k.routers, ["r5", "r4", "r3", "r2"]);
        assert_eq!(asked, 0, "the routers settled every one of these");
    }

    #[test]
    fn silent_routers_leave_it_to_the_address() {
        let mut m1 = || Some("m1".to_owned());
        let mut m2 = || Some("m2".to_owned());
        let mut nothing = || None;
        // As before routers were looked at.
        assert_eq!(judged(None, None, &mut m1), (Seen::First, By::Address, Some(kept(Some("m1"), &[]))));
        let k = kept(Some("m1"), &[]);
        assert_eq!(judged(Some(&k), None, &mut m1), (Seen::Same, By::Address, None));
        assert_eq!(judged(Some(&k), None, &mut m2), (Seen::Changed, By::Address, Some(kept(Some("m2"), &[]))));
        // Nothing learnt: nothing said, nothing forgotten.
        assert_eq!(judged(Some(&k), None, &mut nothing), (Seen::Unknown, By::Address, None));
        assert_eq!(judged(None, None, &mut nothing), (Seen::Unknown, By::Address, None));
        // A network known by its address only, the first time a router
        // answers: the address settles it this once, the router is kept.
        assert_eq!(judged(Some(&k), Some("r1"), &mut m1), (Seen::Same, By::Address, Some(kept(Some("m1"), &["r1"]))));
        assert_eq!(judged(Some(&k), Some("r1"), &mut m2), (Seen::Changed, By::Address, Some(kept(Some("m2"), &["r1"]))));
        assert_eq!(judged(Some(&k), Some("r1"), &mut nothing), (Seen::Unknown, By::Address, Some(kept(Some("m1"), &["r1"]))));
        // Known by routers, which are silent today: the address, kept
        // from now on beside them.
        let k = kept(None, &["r1"]);
        assert_eq!(judged(Some(&k), None, &mut m1), (Seen::First, By::Address, Some(kept(Some("m1"), &["r1"]))));
    }

    #[test]
    fn the_nearest_public_router_once_the_nearer_are_heard() {
        // (Addresses set aside for examples do not count as public here, so
        // two well-known public ones stand in for a provider's routers.)
        let (home, provider, further) = (Ipv4Addr::new(192, 168, 1, 1), Ipv4Addr::new(9, 9, 9, 9), Ipv4Addr::new(8, 8, 8, 8));
        // Heard out of order: not before the nearer step has reported.
        assert_eq!(first_public(&[(2, Some(provider))], false), None);
        assert_eq!(first_public(&[(2, Some(provider)), (1, Some(home))], false), Some(provider));
        // A nearer step that keeps silent: after the wait, without it.
        assert_eq!(first_public(&[(3, Some(further)), (1, Some(home))], false), None);
        assert_eq!(first_public(&[(3, Some(further)), (1, Some(home))], true), Some(further));
        assert_eq!(first_public(&[(3, Some(further)), (1, Some(home)), (2, None)], false), Some(further));
        assert_eq!(first_public(&[(3, Some(further)), (2, Some(provider)), (1, Some(home))], false), Some(provider));
        // A carrier's shared range is not public; nor is nothing at all.
        assert_eq!(first_public(&[(1, Some(home)), (2, Some(Ipv4Addr::new(100, 64, 0, 1)))], true), None);
        assert_eq!(first_public(&[], true), None);
    }

    #[test]
    fn the_file_keeps_each_network_and_reads_what_older_versions_wrote() {
        // As written before routers were kept: a name and one mark.
        assert_eq!(kept_in("aaaa\tm1\n", "aaaa"), Some(kept(Some("m1"), &[])));
        let text = with_kept("aaaa\tm1\n", "bbbb", &kept(None, &["r2", "r1"]));
        assert_eq!(text, "bbbb\t-\tr2,r1\naaaa\tm1\n");
        assert_eq!(kept_in(&text, "bbbb"), Some(kept(None, &["r2", "r1"])));
        assert_eq!(kept_in(&text, "aaaa"), Some(kept(Some("m1"), &[])));
        assert_eq!(kept_in(&text, "cccc"), None);
        // The network with no name (no router's hardware address known).
        let text = with_kept(&text, "", &kept(Some("m3"), &["r3"]));
        assert_eq!(kept_in(&text, ""), Some(kept(Some("m3"), &["r3"])));
        assert_eq!(without(&text, "bbbb"), ["\tm3\tr3", "aaaa\tm1"]);
        // The most lately seen are the ones kept.
        let mut text = text;
        for n in 0..20 {
            text = with_kept(&text, &format!("net{n}"), &kept(None, &["r"]));
        }
        assert_eq!(text.lines().count(), NETWORKS);
    }

    /// Run by hand: `scripts/build.sh test live_the_first_public_router -- --ignored`.
    /// Prints how long it took and whether one answered, never the address.
    #[test]
    #[ignore]
    fn live_the_first_public_router_answers() {
        for round in 1..=3 {
            let began = std::time::Instant::now();
            let found = router();
            println!("walk {round}: {} in {} us", if found.is_some() { "a public router answered" } else { "none answered" }, began.elapsed().as_micros());
            if round > 1 {
                assert_eq!(found.is_some(), router().is_some());
            }
        }
        let (first, second) = (router(), router());
        println!("the same router twice running: {}", first.is_some() && first == second);
    }
}
