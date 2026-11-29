//! One HTTPS GET through Windows' own client (WinHTTP), which uses the
//! system's TLS and certificate store. Used by the tray, which asks
//! Nord for the country list and so carries no HTTP or TLS library, and
//! by the service when built with the `winhttp` feature.
//!
//! A request can be sent to a given address (`Ask::address`), with the
//! name in the URL still what TLS announces and checks. Whether that
//! holds while Windows cannot look names up (the kill switch holding, no
//! tunnel) is what the `winhttp` build of the service is for testing;
//! see experiment 020's README.

use std::{ffi::c_void, net::Ipv4Addr};

use anyhow::{bail, Result};
use windows_sys::Win32::Foundation::{GetLastError, LocalFree};
use windows_sys::Win32::Networking::WinHttp::{
    WinHttpCloseHandle, WinHttpConnect, WinHttpOpen, WinHttpOpenRequest, WinHttpQueryHeaders, WinHttpQueryOption, WinHttpReadData,
    WinHttpReceiveResponse, WinHttpSendRequest, WinHttpSetOption, WinHttpSetTimeouts, WINHTTP_OPTION_SERVER_CERT_CHAIN_CONTEXT,
};
use windows_sys::Win32::Security::Cryptography::{
    BCryptHash, CertFreeCertificateChain, CertVerifyCertificateChainPolicy, CryptEncodeObjectEx, BCRYPT_SHA256_ALG_HANDLE,
    CERT_CHAIN_CONTEXT, CERT_CHAIN_POLICY_PARA, CERT_CHAIN_POLICY_STATUS, CERT_CHAIN_POLICY_THIRD_PARTY_ROOT, CRYPT_ENCODE_ALLOC_FLAG,
    X509_ASN_ENCODING, X509_PUBLIC_KEY_INFO,
};

// Declared here so the meaning of each number is on the page.
const ACCESS_NO_PROXY: u32 = 1;
const ACCESS_AUTOMATIC_PROXY: u32 = 4;
const FLAG_SECURE: u32 = 0x0080_0000;
const OPTION_SECURE_PROTOCOLS: u32 = 84;
const TLS_1_3: u32 = 0x2000;
const OPTION_REDIRECT_POLICY: u32 = 88;
const REDIRECT_NEVER: u32 = 0;
const OPTION_DECOMPRESSION: u32 = 118;
const DECOMPRESS_GZIP_AND_DEFLATE: u32 = 3;
/// The name WinHTTP looks up, in place of the one in the URL. An address
/// is accepted and is then simply connected to.
const OPTION_RESOLUTION_HOSTNAME: u32 = 165;
const QUERY_STATUS_NUMBER: u32 = 19 | 0x2000_0000;
const QUERY_DATE: u32 = 9;
/// Longest reply accepted. Nord's country list is about 56 KB.
const MAX_REPLY: usize = 1024 * 1024;

pub(crate) struct Ask<'a> {
    pub(crate) host: &'a str,
    /// Path and query, already escaped (see `query`).
    pub(crate) path: &'a str,
    /// Connect to this address instead of looking the host up.
    pub(crate) address: Option<Ipv4Addr>,
    /// For each of: connecting, sending, receiving.
    pub(crate) timeout_ms: i32,
    /// Use the signed-in user's proxy settings. Not for the service: it
    /// is not a user, and the kill switch lets it out directly.
    pub(crate) user_proxy: bool,
    /// The certificate authorities known to vouch for this host (see
    /// `NORD_API_AUTHORITIES`). With none listed the verdict is never
    /// `Pinned`; a chain to a root of this computer's own is refused
    /// all the same.
    pub(crate) authorities: &'a [[u8; 32]],
    /// An `Accept` header, if the server needs telling what to send.
    pub(crate) accept: Option<&'a str>,
}

pub(crate) struct Reply {
    /// The server's Date header, if it sent one.
    #[allow(dead_code)]
    pub(crate) date: Option<String>,
    pub(crate) body: Vec<u8>,
    /// Who vouched for the server. Never `Trust::Local`: such a reply is
    /// refused before it is read.
    #[allow(dead_code)]
    pub(crate) trust: Trust,
}

// ---- Who may vouch for Nord's API ----
//
// Windows accepts a server's certificate if any authority it trusts
// signed it. That list has well over a hundred public authorities, and
// anything an administrator, an employer's management software, a
// security product or malware has added to this computer. For Nord's
// API that is too wide: its reply names the server our traffic goes to
// and that server's key. Whoever can answer in Nord's name chooses
// where the tunnel leads.
//
// So, on top of Windows' own check (name, dates, a trusted root), the
// chain is looked at here before a reply is read:
//
//   Pinned   one of its certificates carries a key listed below: the
//            authority Nord uses. The ordinary case.
//   Public   none does, but the chain ends in a root of Microsoft's
//            public programme. Nord has probably changed authority. The
//            reply is used, and the caller is told so that it can say so
//            loudly: this program wants updating.
//   Local    the chain ends in a root that is on this computer but not
//            in the public programme: someone here is able to read and
//            answer HTTPS. Refused, always.
//
// Why not refuse `Public` too: Nord may change authority any day
// without telling us, and every copy of this program would then lose
// the API until updated. `Local` is the interception that happens in
// practice, and it is refused either way. Why keys and not whole
// certificates: an authority re-issues its certificates (new dates, a
// cross-signature) over the same key.
//
// The keys are of authorities, not of Nord's own certificate, which is
// replaced about twice a year. Read from the live chain on 2026-11-29
// (SHA-256 of each certificate's SubjectPublicKeyInfo):
//   *.nordvpn.com, to 2027-05-05, issued by
//   Sectigo Public Server Authentication CA DV R36, to 2036-03-21, by
//   Sectigo Public Server Authentication Root R46, to 2046-03-21.
// To maintain: when a `Public` warning appears in the field, read the
// new chain the same way and add its authority here.
/// Addresses of Nord's API when this was written, for when nothing
/// better is known: the service keeps the ones that last answered, and
/// both programs try these after those. A wrong or stale address cannot
/// mislead: the name is still checked by TLS, and the authority above.
#[allow(dead_code)]
pub(crate) const NORD_API_BOOTSTRAP: [Ipv4Addr; 2] = [Ipv4Addr::new(104, 16, 208, 203), Ipv4Addr::new(104, 19, 159, 190)];

pub(crate) const NORD_API_AUTHORITIES: [[u8; 32]; 2] = [
    // Sectigo Public Server Authentication CA DV R36
    hex32("6bd9212ce649c659c9cabc6cb60fcffac7a20c29be61fdceb2b5f2168701688d"),
    // Sectigo Public Server Authentication Root R46
    hex32("0e8bb18bbeefb381be21bfc1a206d317298462ad104855f04a0542699708d3d4"),
];

const fn hex32(text: &str) -> [u8; 32] {
    const fn digit(c: u8) -> u8 {
        match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            _ => panic!("not lowercase hex"),
        }
    }
    let bytes = text.as_bytes();
    assert!(bytes.len() == 64);
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        out[i] = digit(bytes[2 * i]) << 4 | digit(bytes[2 * i + 1]);
        i += 1;
    }
    out
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Trust {
    Pinned,
    Public,
    Local,
}

/// The verdict on a chain: the keys of its certificates (SHA-256 of
/// each SubjectPublicKeyInfo) and whether Windows says its root is one
/// of the public programme's.
pub(crate) fn judge(keys: &[[u8; 32]], public_root: bool, pinned: &[[u8; 32]]) -> Trust {
    if !public_root {
        // Even with a pinned key in it: a chain that ends in a root of
        // this computer's own is not the one Nord's server presents.
        Trust::Local
    } else if keys.iter().any(|key| pinned.contains(key)) {
        Trust::Pinned
    } else {
        Trust::Public
    }
}

/// Look at the chain Windows built for this request's server.
///
/// SAFETY: `request` is a WinHTTP request whose reply has been received.
unsafe fn trust_of(request: *mut c_void, authorities: &[[u8; 32]]) -> Result<Trust> {
    let mut chain: *const CERT_CHAIN_CONTEXT = std::ptr::null();
    let mut size = std::mem::size_of::<*const CERT_CHAIN_CONTEXT>() as u32;
    check(WinHttpQueryOption(request, WINHTTP_OPTION_SERVER_CERT_CHAIN_CONTEXT, (&mut chain as *mut *const CERT_CHAIN_CONTEXT).cast(), &mut size), "reading the server's certificates")?;
    if chain.is_null() {
        bail!("Windows gave no certificate chain for the server");
    }
    // From here every way out frees the chain.
    let verdict = (|| {
        let mut keys = Vec::new();
        // The first of the chains Windows found is the one it judged by.
        if (*chain).cChain == 0 {
            bail!("the server's certificate chain is empty");
        }
        let simple = *(*chain).rgpChain;
        for i in 0..(*simple).cElement as usize {
            let certificate = (**(*simple).rgpElement.add(i)).pCertContext;
            let key_info = &(*(*certificate).pCertInfo).SubjectPublicKeyInfo;
            let (mut encoded, mut length) = (std::ptr::null_mut::<u8>(), 0u32);
            if CryptEncodeObjectEx(X509_ASN_ENCODING, X509_PUBLIC_KEY_INFO, (key_info as *const _ as *const c_void).cast(), CRYPT_ENCODE_ALLOC_FLAG, std::ptr::null(), (&mut encoded as *mut *mut u8).cast(), &mut length) == 0 {
                bail!("a certificate's key could not be read: error {}", GetLastError());
            }
            let mut digest = [0u8; 32];
            let status = BCryptHash(BCRYPT_SHA256_ALG_HANDLE, std::ptr::null(), 0, encoded, length, digest.as_mut_ptr(), 32);
            LocalFree(encoded.cast());
            if status != 0 {
                bail!("Windows could not compute SHA-256 (status {status:#x})");
            }
            keys.push(digest);
        }
        let mut para: CERT_CHAIN_POLICY_PARA = std::mem::zeroed();
        para.cbSize = std::mem::size_of::<CERT_CHAIN_POLICY_PARA>() as u32;
        let mut status: CERT_CHAIN_POLICY_STATUS = std::mem::zeroed();
        status.cbSize = std::mem::size_of::<CERT_CHAIN_POLICY_STATUS>() as u32;
        if CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_THIRD_PARTY_ROOT, chain, &para, &mut status) == 0 {
            bail!("Windows could not say whether the root is a public one: error {}", GetLastError());
        }
        Ok(judge(&keys, status.dwError == 0, authorities))
    })();
    CertFreeCertificateChain(chain);
    verdict
}

/// "?a=1&b=2" with names and values escaped (Nord's names have brackets).
#[allow(dead_code)]
pub(crate) fn query(pairs: &[(&str, String)]) -> String {
    let escape = |text: &str| -> String {
        text.bytes()
            .map(|b| match b {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => (b as char).to_string(),
                _ => format!("%{b:02X}"),
            })
            .collect()
    };
    let mut out = String::new();
    for (name, value) in pairs {
        out.push(if out.is_empty() { '?' } else { '&' });
        out.push_str(&escape(name));
        out.push('=');
        out.push_str(&escape(value));
    }
    out
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(Some(0)).collect()
}

/// Closes a WinHTTP handle when dropped.
struct Handle(*mut c_void);

impl Handle {
    fn new(handle: *mut c_void, what: &str) -> Result<Self> {
        if handle.is_null() {
            bail!("{what}: error {}", unsafe { GetLastError() });
        }
        Ok(Self(handle))
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        unsafe { WinHttpCloseHandle(self.0) };
    }
}

fn check(ok: i32, what: &str) -> Result<()> {
    if ok == 0 {
        // 12002 timed out, 12007 name not found, 12029 cannot connect,
        // 12175 the certificate or TLS was refused.
        bail!("{what}: error {}", unsafe { GetLastError() });
    }
    Ok(())
}

/// GET `https://host/path` and return the body. Certificates are checked
/// by Windows against `host`; redirects are not followed; anything but
/// 200 is an error. A new session each time, so no connection outlives a
/// change of routes.
pub(crate) fn get(ask: &Ask) -> Result<Reply> {
    unsafe {
        let access = if ask.user_proxy { ACCESS_AUTOMATIC_PROXY } else { ACCESS_NO_PROXY };
        let session = Handle::new(
            WinHttpOpen(wide("smuga").as_ptr(), access, std::ptr::null(), std::ptr::null(), 0),
            "starting a web session",
        )?;
        let t = ask.timeout_ms;
        check(WinHttpSetTimeouts(session.0, t, t, t, t), "setting time limits")?;
        // TLS 1.3 and nothing else (owner, 2026-11-29). 1.3 encrypts the
        // server's certificate and most of the handshake, has no cipher
        // without forward secrecy, and cannot be talked down to an older
        // version. Nord's API speaks it. If Windows will not take the
        // setting (a Windows without 1.3), there is no request: failing
        // is the point, not falling back.
        check(WinHttpSetOption(session.0, OPTION_SECURE_PROTOCOLS, (&TLS_1_3 as *const u32).cast(), 4), "requiring TLS 1.3")?;
        let connection = Handle::new(WinHttpConnect(session.0, wide(ask.host).as_ptr(), 443, 0), "naming the server")?;
        let request = Handle::new(
            WinHttpOpenRequest(
                connection.0,
                wide("GET").as_ptr(),
                wide(ask.path).as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                FLAG_SECURE,
            ),
            "preparing the request",
        )?;
        let set = |option: u32, value: u32| WinHttpSetOption(request.0, option, (&value as *const u32).cast(), 4);
        check(set(OPTION_REDIRECT_POLICY, REDIRECT_NEVER), "refusing redirects")?;
        // Smaller transfer when it works; harmless when it does not.
        let _ = set(OPTION_DECOMPRESSION, DECOMPRESS_GZIP_AND_DEFLATE);
        if let Some(address) = ask.address {
            // Must not fail quietly: without it WinHTTP would look the
            // name up, which is the thing being avoided.
            //
            // The text MUST end in a NUL. WinHTTP is given a length and
            // ignores it: it reads on to the first NUL, and whatever
            // followed in memory became part of the name ("name not
            // resolved", some of the time). Measured: experiment 019,
            // `winhttp_terminator.py`.
            let text = wide(&address.to_string());
            check(
                WinHttpSetOption(request.0, OPTION_RESOLUTION_HOSTNAME, text.as_ptr().cast(), text.len() as u32 - 1),
                "choosing the address",
            )?;
        }

        // NUL-terminated, and the length given as "to the NUL".
        let headers = ask.accept.map(|kind| wide(&format!("Accept: {kind}\r\n")));
        let (headers, length) = headers.as_ref().map_or((std::ptr::null(), 0), |h| (h.as_ptr(), u32::MAX));
        check(WinHttpSendRequest(request.0, headers, length, std::ptr::null(), 0, 0, 0), "sending the request")?;
        check(WinHttpReceiveResponse(request.0, std::ptr::null_mut()), "waiting for the reply")?;
        // Before anything of the reply is read.
        let trust = trust_of(request.0, ask.authorities)?;
        if trust == Trust::Local {
            bail!("HTTPS to {} is being intercepted on this computer (its certificate comes from a local authority, not a public one); reply refused", ask.host);
        }

        let (mut status, mut size) = (0u32, 4u32);
        check(
            WinHttpQueryHeaders(
                request.0,
                QUERY_STATUS_NUMBER,
                std::ptr::null(),
                (&mut status as *mut u32).cast(),
                &mut size,
                std::ptr::null_mut(),
            ),
            "reading the status",
        )?;
        if status != 200 {
            bail!("the server answered {status}");
        }
        let mut text = [0u16; 64];
        let mut bytes = (text.len() * 2) as u32;
        let date = (WinHttpQueryHeaders(request.0, QUERY_DATE, std::ptr::null(), text.as_mut_ptr().cast(), &mut bytes, std::ptr::null_mut()) != 0)
            .then(|| String::from_utf16_lossy(&text[..(bytes as usize / 2).min(text.len())]));

        let mut body = Vec::new();
        let mut chunk = [0u8; 16 * 1024];
        loop {
            let mut read = 0u32;
            check(WinHttpReadData(request.0, chunk.as_mut_ptr().cast(), chunk.len() as u32, &mut read), "reading the reply")?;
            if read == 0 {
                return Ok(Reply { date, body, trust });
            }
            body.extend_from_slice(&chunk[..read as usize]);
            if body.len() > MAX_REPLY {
                bail!("the reply was longer than {MAX_REPLY} bytes");
            }
        }
    }
}

// ---- Finding an address without asking the network's resolver ----
//
// The last resort but one for finding Nord's API, after the addresses
// that answered before and the ones compiled in: ask a public resolver
// over HTTPS, at an address written here, so that nothing is looked up
// to do the looking up. The network's own resolver (which is asked in
// the clear, and can lie) comes only after this.
//
// It is one more GET through the code above, to the resolvers' JSON
// form of DNS over HTTPS (what a browser's address bar can fetch), so
// that the reply is read by the JSON library both programs already use
// for Nord's replies, and no reader of DNS messages had to be written.
//
// The reply is not trusted for anything: it is a list of addresses to
// try, each of which must then present Nord's name and Nord's
// certificate authority. So the resolvers themselves are not pinned,
// only refused if their certificate comes from a root of this
// computer's own. Who learns what: the resolver's operator sees this
// computer's address and the name asked for.

/// (name for TLS, address, path of its JSON interface). Each was asked
/// on 2026-11-29, at this address and by this name, and answered in the
/// JSON form. In the order tried: the two largest first; then two run
/// from the European Union; and one in China last, for a network where
/// the others are shut out. Different operators under different laws,
/// so that no one of them being blocked, or leaned on, stops us. Left
/// out because they answer only in DNS's own binary form, which we do
/// not read: Quad9, Mullvad, CIRA, Digitale Gesellschaft.
const RESOLVERS: [(&str, Ipv4Addr, &str); 5] = [
    ("cloudflare-dns.com", Ipv4Addr::new(1, 1, 1, 1), "/dns-query"),       // Cloudflare, United States
    ("dns.google", Ipv4Addr::new(8, 8, 8, 8), "/resolve"),                  // Google, United States
    ("doh.dns.sb", Ipv4Addr::new(185, 222, 222, 222), "/dns-query"),        // DNS.SB, Germany
    ("dns.adguard-dns.com", Ipv4Addr::new(94, 140, 14, 14), "/resolve"),    // AdGuard, Cyprus
    ("dns.alidns.com", Ipv4Addr::new(223, 5, 5, 5), "/resolve"),            // Alibaba, China
];
/// A resolver is asked this long after the one before it, unless an
/// answer has come by then. So when the first answers promptly, as it
/// nearly always will, the others are never told what we asked.
const RESOLVER_STAGGER: std::time::Duration = std::time::Duration::from_millis(1200);

/// Several ways of getting the same thing, tried overlapping instead of
/// one after the other: each is started `stagger` after the one before
/// (at once, if that one has already failed), and the first to succeed
/// is the answer. The rest are left to finish or time out on their own
/// and what they bring is dropped.
///
/// What this buys: a dead address costs `stagger`, not its whole time
/// limit, before the next is tried. What it costs: when the first is
/// only slow, a second request is made that turns out not to have been
/// needed.
pub(crate) fn first_of<T: Send + 'static>(tries: Vec<Box<dyn FnOnce() -> Result<T> + Send>>, stagger: std::time::Duration) -> Result<T> {
    let (done, results) = std::sync::mpsc::channel();
    let mut last = anyhow::anyhow!("nothing to try");
    let mut running = 0usize;
    for attempt in tries {
        let done = done.clone();
        std::thread::spawn(move || {
            let _ = done.send(attempt());
        });
        running += 1;
        // Until the next is due: an answer ends it, a failure brings the
        // next forward.
        match results.recv_timeout(stagger) {
            Ok(Ok(found)) => return Ok(found),
            Ok(Err(e)) => {
                running -= 1;
                last = e;
            }
            Err(_) => {}
        }
    }
    drop(done);
    while running > 0 {
        match results.recv() {
            Ok(Ok(found)) => return Ok(found),
            Ok(Err(e)) => last = e,
            Err(_) => break,
        }
        running -= 1;
    }
    Err(last)
}

/// The IPv4 addresses a public resolver gives for `name`, or none.
#[allow(dead_code)]
pub(crate) fn lookup(name: &str, user_proxy: bool) -> Vec<Ipv4Addr> {
    // Only ever called with a name of ours; a name is also all that may
    // go into the request.
    if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-') {
        return Vec::new();
    }
    let name = name.to_owned();
    let tries = RESOLVERS
        .into_iter()
        .map(|(host, address, path)| {
            let name = name.clone();
            Box::new(move || {
                let path = format!("{path}?name={name}&type=A");
                let ask = Ask { host, path: &path, address: Some(address), timeout_ms: 5_000, user_proxy, authorities: &[], accept: Some("application/dns-json") };
                let found = addresses_in(&get(&ask)?.body);
                if found.is_empty() {
                    bail!("{host} gave no address");
                }
                Ok(found)
            }) as Box<dyn FnOnce() -> Result<Vec<Ipv4Addr>> + Send>
        })
        .collect();
    first_of(tries, RESOLVER_STAGGER).unwrap_or_default()
}

/// The A records in a resolver's JSON reply that could be a server on
/// the internet. Anything else in it is ignored, and anything that is
/// not such a reply gives nothing.
pub(crate) fn addresses_in(reply: &[u8]) -> Vec<Ipv4Addr> {
    #[derive(serde::Deserialize)]
    struct Reply {
        // One of the five leaves it out when all is well.
        #[serde(rename = "Status", default)]
        status: u32,
        #[serde(rename = "Answer", default)]
        answer: Vec<Record>,
    }
    #[derive(serde::Deserialize)]
    struct Record {
        #[serde(rename = "type")]
        kind: u32,
        data: String,
    }
    // Longer than any honest answer to one question.
    if reply.len() > 16 * 1024 {
        return Vec::new();
    }
    let Ok(reply) = serde_json::from_slice::<Reply>(reply) else { return Vec::new() };
    if reply.status != 0 {
        return Vec::new();
    }
    reply
        .answer
        .iter()
        .filter(|record| record.kind == 1)
        .filter_map(|record| record.data.parse::<Ipv4Addr>().ok())
        .filter(|ip| !(ip.is_private() || ip.is_loopback() || ip.is_link_local() || ip.is_multicast() || ip.is_broadcast() || ip.is_unspecified() || ip.is_documentation()))
        .take(8)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_resolvers_reply_gives_only_usable_addresses() {
        let reply = br#"{"Status":0,"TC":false,"Question":[{"name":"api.nordvpn.com","type":1}],"Answer":[{"name":"api.nordvpn.com","type":5,"TTL":60,"data":"elsewhere.example."},{"name":"x","type":1,"TTL":300,"data":"104.16.208.203"},{"name":"x","type":1,"TTL":300,"data":"10.0.0.1"},{"name":"x","type":1,"TTL":300,"data":"127.0.0.1"},{"name":"x","type":28,"TTL":300,"data":"2606:4700::1"},{"name":"x","type":1,"TTL":300,"data":"not an address"}]}"#;
        assert_eq!(addresses_in(reply), [Ipv4Addr::new(104, 16, 208, 203)]);
        // The name does not exist, or the reply is something else.
        assert!(addresses_in(br#"{"Status":3,"Answer":[{"type":1,"data":"104.16.208.203"}]}"#).is_empty());
        // The forms the five resolvers were seen to use: "Question" as a
        // list or as one object, "Status" present or left out.
        assert_eq!(addresses_in(br#"{"Status":0,"Question":{"name":"n.","type":1},"Answer":[{"name":"n.","TTL":1,"type":1,"data":"104.19.159.190"}]}"#).len(), 1);
        assert_eq!(addresses_in(br#"{"Question":[{"name":"n.","type":1}],"Answer":[{"name":"n.","data":"104.16.208.203","TTL":300,"type":1,"class":1}]}"#).len(), 1);
        assert!(addresses_in(br#"{"Status":0}"#).is_empty());
        assert!(addresses_in(b"<html>blocked</html>").is_empty());
        assert!(addresses_in(&vec![b' '; 20_000]).is_empty());
        // A name that is not a name asks nobody.
        assert!(lookup("api.nordvpn.com/?x=1", false).is_empty());
        assert!(lookup("", false).is_empty());
    }

    #[test]
    fn the_first_to_succeed_wins_and_a_failure_brings_the_next_forward() {
        use std::time::{Duration, Instant};
        type Try = Box<dyn FnOnce() -> Result<u32> + Send>;
        let slow = |ms: u64, value: u32| -> Try {
            Box::new(move || {
                std::thread::sleep(Duration::from_millis(ms));
                Ok(value)
            })
        };
        let fails = |ms: u64| -> Try {
            Box::new(move || {
                std::thread::sleep(Duration::from_millis(ms));
                bail!("no")
            })
        };
        let stagger = Duration::from_millis(300);
        // The first answers before the second is due: it is the answer.
        assert_eq!(first_of(vec![slow(20, 1), slow(0, 2)], stagger).unwrap(), 1);
        // The first is slow: the second, started later, comes in first.
        assert_eq!(first_of(vec![slow(2000, 1), slow(20, 2)], stagger).unwrap(), 2);
        // The first fails at once: the second is not kept waiting.
        let started = Instant::now();
        assert_eq!(first_of(vec![fails(0), slow(20, 2)], stagger).unwrap(), 2);
        assert!(started.elapsed() < Duration::from_millis(250), "{:?}", started.elapsed());
        // All fail, or there is nothing to try.
        assert!(first_of(vec![fails(0), fails(50)], stagger).is_err());
        assert!(first_of(Vec::<Try>::new(), stagger).is_err());
    }

    /// Each of the five, one at a time, at its own address.
    #[test]
    #[ignore]
    fn live_each_resolver_answers() {
        for (host, address, path) in RESOLVERS {
            let path = format!("{path}?name=api.nordvpn.com&type=A");
            let ask = Ask { host, path: &path, address: Some(address), timeout_ms: 8_000, user_proxy: false, authorities: &[], accept: Some("application/dns-json") };
            let found = get(&ask).map(|reply| (addresses_in(&reply.body).len(), reply.trust));
            println!("{host}: {found:?}");
            assert!(matches!(found, Ok((n, _)) if n > 0), "{host}");
        }
    }

    /// Against the real resolvers, so not part of the ordinary run.
    #[test]
    #[ignore]
    fn live_a_public_resolver_finds_nords_api() {
        let found = lookup("api.nordvpn.com", false);
        println!("found {} address(es)", found.len());
        assert!(!found.is_empty());
    }

    #[test]
    fn the_three_verdicts() {
        let (nord, sectigo, other) = ([1u8; 32], NORD_API_AUTHORITIES[0], [2u8; 32]);
        assert_eq!(judge(&[nord, sectigo, NORD_API_AUTHORITIES[1]], true, &NORD_API_AUTHORITIES), Trust::Pinned);
        // Only the root in common (another intermediate of the same authority).
        assert_eq!(judge(&[nord, other, NORD_API_AUTHORITIES[1]], true, &NORD_API_AUTHORITIES), Trust::Pinned);
        // Another public authority altogether.
        assert_eq!(judge(&[nord, other, [3u8; 32]], true, &NORD_API_AUTHORITIES), Trust::Public);
        // A root of this computer's own, whatever else is in the chain.
        assert_eq!(judge(&[nord, other, [3u8; 32]], false, &NORD_API_AUTHORITIES), Trust::Local);
        assert_eq!(judge(&[nord, sectigo], false, &NORD_API_AUTHORITIES), Trust::Local);
        assert_eq!(judge(&[], true, &NORD_API_AUTHORITIES), Trust::Public);
        assert_eq!(NORD_API_AUTHORITIES[0][0], 0x6b);
        assert_eq!(NORD_API_AUTHORITIES[1][31], 0xd4);
    }

    /// Against the real services, so not part of the ordinary run:
    ///     ./build.sh test live_ -- --ignored
    /// Nord's API must come out pinned (which also shows that the keys
    /// above are computed here as they were when read), and a site of
    /// another authority public but not pinned.
    #[test]
    #[ignore]
    fn live_nord_is_pinned_and_another_site_is_only_public() {
        let ask = |host: &'static str, path: &'static str| get(&Ask { host, path, address: None, timeout_ms: 15_000, user_proxy: false, authorities: &NORD_API_AUTHORITIES, accept: None });
        assert_eq!(ask("api.nordvpn.com", "/v1/servers/count").unwrap().trust, Trust::Pinned);
        // Any answer but 200 is an error here, so ask for a page that exists.
        assert_eq!(ask("example.com", "/").unwrap().trust, Trust::Public);
    }
}
