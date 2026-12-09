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
    WinHttpAddRequestHeaders, WinHttpCloseHandle, WinHttpConnect, WinHttpOpen, WinHttpOpenRequest, WinHttpQueryHeaders, WinHttpQueryOption, WinHttpReadData,
    WinHttpReceiveResponse, WinHttpSendRequest, WinHttpSetOption, WinHttpSetStatusCallback, WinHttpSetTimeouts, WinHttpWriteData, WINHTTP_HTTP2_RECEIVE_WINDOW, WINHTTP_OPTION_ENABLE_HTTP_PROTOCOL,
    WINHTTP_OPTION_HTTP2_RECEIVE_WINDOW, WINHTTP_OPTION_HTTP_PROTOCOL_REQUIRED, WINHTTP_OPTION_HTTP_PROTOCOL_USED, WINHTTP_OPTION_MAX_CONNS_PER_SERVER,
    WINHTTP_OPTION_MAX_RESPONSE_HEADER_SIZE, WINHTTP_OPTION_SERVER_CERT_CHAIN_CONTEXT, WINHTTP_PROTOCOL_FLAG_HTTP2, WINHTTP_PROTOCOL_FLAG_HTTP3,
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
/// WINHTTP_OPTION_HTTP3_HANDSHAKE_TIMEOUT: milliseconds, on a session
/// (Windows refuses it on a request: error 12018).
const OPTION_HTTP3_HANDSHAKE_TIMEOUT: u32 = 189;
const QUERY_STATUS_NUMBER: u32 = 19 | 0x2000_0000;
const QUERY_DATE: u32 = 9;
/// WINHTTP_CALLBACK_STATUS_SENDING_REQUEST: the connection is made, its
/// TLS done, and Windows is about to send the request.
const STATUS_SENDING_REQUEST: u32 = 0x10;
/// WINHTTP_CALLBACK_FLAG_SEND_REQUEST: tell of that step and of
/// "request sent", and of no other.
const TELL_OF_SENDING: u32 = 0x10 | 0x20;
/// WINHTTP_ADDREQ_FLAG_ADD.
const ADD_HEADER: u32 = 0x2000_0000;
/// Longest reply accepted. Nord's country list is about 56 KB.
const MAX_REPLY: usize = 1024 * 1024;

pub(crate) struct Ask<'a> {
    pub(crate) host: &'a str,
    /// Path and query, already escaped (see `query`).
    pub(crate) path: &'a str,
    /// Connect to this address instead of looking the host up.
    pub(crate) address: Option<Ipv4Addr>,
    /// For each of: connecting, sending, receiving. `get` takes it from
    /// here; in a session that is kept (`Session`) it is the session's.
    pub(crate) timeout_ms: i32,
    /// Use the signed-in user's proxy settings. Not for the service: it
    /// is not a user, and the kill switch lets it out directly. The
    /// session's, as the time limit is.
    pub(crate) user_proxy: bool,
    /// The certificate authorities known to vouch for this host (see
    /// `NORD_API_AUTHORITIES`). With none listed the verdict is never
    /// `Pinned`; a chain to a root of this computer's own is refused
    /// all the same.
    pub(crate) authorities: &'a [[u8; 32]],
    /// An `Accept` header, if the server needs telling what to send.
    pub(crate) accept: Option<&'a str>,
    /// Something to send: its kind and its bytes. With this the request
    /// is a POST; without, a GET.
    pub(crate) body: Option<(&'a str, &'a [u8])>,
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
    /// The HTTP the exchange was in: 1 (1.1), 2 or 3. What is offered
    /// is the session's choice; among that the server chooses.
    #[allow(dead_code)]
    pub(crate) http: u8,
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
    if !public_root && !hostile_lab(keys) {
        // Even with a pinned key in it: a chain that ends in a root of
        // this computer's own is not the one Nord's server presents.
        Trust::Local
    } else if keys.iter().any(|key| pinned.contains(key)) {
        Trust::Pinned
    } else {
        Trust::Public
    }
}

/// Experiment 023's test of a hostile resolver, and nothing else (asked
/// 2026-12-03: "lab-only switch"). A chain to a root of this
/// computer's own is refused as interception; that test needs a server
/// of ours, under a test authority installed in a virtual machine, to
/// be let through. True only when both hold: the Cargo feature
/// `hostile-lab` is on, which only experiment 023's manifest declares
/// (its `./build.sh hostile`), and the test authority's key (SHA-256 of
/// its SubjectPublicKeyInfo) was given when it was built, as
/// `RESOLVELAB_HOSTILE_KEY`; and then only for a chain holding that
/// key. In every other build it is `false`, whatever the environment:
/// no manifest of the product declares the feature (`check.sh deps`
/// says so), and a test below holds it off.
#[allow(unexpected_cfgs)]
fn hostile_lab(keys: &[[u8; 32]]) -> bool {
    match option_env!("RESOLVELAB_HOSTILE_KEY") {
        Some(key) if cfg!(feature = "hostile-lab") && key.len() == 64 => keys.contains(&hex32(key)),
        _ => false,
    }
}

/// What is held back from a request until its server has been judged:
/// one header line, and the authorities known for the server.
struct Held<'a> {
    /// The line, NUL-terminated, as Windows takes it. Wiped by `send`.
    line: Vec<u16>,
    authorities: &'a [[u8; 32]],
    /// What the server's chain was judged to be, each time Windows told
    /// of the sending; the last of them.
    verdict: Option<Result<Trust>>,
    /// The line was added to the request.
    released: bool,
    /// The request was closed instead.
    closed: bool,
}

/// May what is held go to a server judged so? Only to one vouched for
/// by the authority known for it. Not to one under another public
/// authority (`Public`): the reply of such a one is used elsewhere with
/// a warning, but a secret is not for it.
fn may_release(verdict: &Result<Trust>) -> bool {
    matches!(verdict, Ok(Trust::Pinned))
}

/// Windows calls this when it is about to send a request for which
/// something is held. By then the connection is made and its TLS done,
/// so the server's chain can be read; and nothing of the request has
/// gone yet. Both seen in experiment 036, as was the rest: a line added
/// here leaves with the request, and a request closed here leaves not
/// one byte.
///
/// Each time it is told (Windows may send a request again, on another
/// connection): the chain is judged; the line is added if it is not in
/// the request yet and the judgment allows; with any other judgment the
/// request is closed.
///
/// SAFETY: registered by `send` alone, for the steps around the sending
/// alone, with a `Held` that outlives the call in which Windows sends.
unsafe extern "system" fn at_sending(request: *mut c_void, context: usize, status: u32, _: *mut c_void, _: u32) {
    if status != STATUS_SENDING_REQUEST || context == 0 {
        return;
    }
    // SAFETY: as the function's own, above.
    unsafe {
        let held = &mut *(context as *mut Held);
        let verdict = trust_of(request, held.authorities);
        if !may_release(&verdict) {
            WinHttpCloseHandle(request);
            held.closed = true;
        } else if !held.released {
            held.released = WinHttpAddRequestHeaders(request, held.line.as_ptr(), u32::MAX, ADD_HEADER) != 0;
        }
        held.verdict = Some(verdict);
    }
}

/// Look at the chain Windows built for this request's server.
///
/// SAFETY: `request` is a WinHTTP request whose connection is made: one
/// whose reply has been received, or one Windows is about to send
/// (`at_sending`).
unsafe fn trust_of(request: *mut c_void, authorities: &[[u8; 32]]) -> Result<Trust> {
    // SAFETY: as the function's own, above; every pointer read below
    // was handed out by Windows for this request and is checked for
    // null before it is followed.
    unsafe {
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
    Session::open(ask.user_proxy, ask.timeout_ms, WINHTTP_PROTOCOL_FLAG_HTTP2, false)?.get(ask)
}

/// As `get`, with one header line more that does not go with the rest:
/// `held` (ended by CR LF) is kept out of the request until the
/// connection is made and the server's chain has been judged, and is
/// added only if the server is vouched for by an authority in
/// `ask.authorities`. With any other judgment the request is closed
/// before Windows sends it: not the held line, not the path, nothing.
/// For a secret that must go in a header (Nord's API takes the access
/// token so).
///
/// An ordinary request's headers are gone before its server is judged
/// (`send`); that is why this exists.
///
/// In HTTP/1.1, the form in which a line added at that step was seen to
/// arrive (experiment 036). Whoever calls wipes `held`.
#[allow(dead_code)]
pub(crate) fn get_holding(ask: &Ask, held: &str) -> Result<Reply> {
    Session::open(ask.user_proxy, ask.timeout_ms, 0, false)?.send(ask, Some(held))
}

/// What requests are made in. Windows keeps a session's connections
/// when a request is done, and a later request in the same session to
/// the same server goes over one that is still open: no new TCP and TLS
/// (or QUIC) to set up. Nothing but the tests keeps one yet (measured
/// 2026-11-30, see the README: what a kept connection saves).
///
/// With it, the longest reply it will take: `MAX_REPLY` unless told
/// less (`taking_no_more_than`).
pub(crate) struct Session(Handle, usize);

impl Session {
    /// `protocols`: the HTTP versions offered besides 1.1
    /// (`WINHTTP_PROTOCOL_FLAG_HTTP2`, `..._HTTP3`). `only`: a server
    /// that takes none of them is not talked to at all.
    pub(crate) fn open(user_proxy: bool, timeout_ms: i32, protocols: u32, only: bool) -> Result<Self> {
        unsafe {
            let access = if user_proxy { ACCESS_AUTOMATIC_PROXY } else { ACCESS_NO_PROXY };
            let session = Handle::new(
                // No name for the session: Windows would send it as the
                // `User-Agent` of every request made in it. Who is told
                // our name is decided for each request (`get`).
                WinHttpOpen(std::ptr::null(), access, std::ptr::null(), std::ptr::null(), 0),
                "starting a web session",
            )?;
            let t = timeout_ms;
            check(WinHttpSetTimeouts(session.0, t, t, t, t), "setting time limits")?;
            // TLS 1.3 and nothing else (decided 2026-11-29). 1.3 encrypts the
            // server's certificate and most of the handshake, has no cipher
            // without forward secrecy, and cannot be talked down to an older
            // version. Nord's API speaks it. If Windows will not take the
            // setting (a Windows without 1.3), there is no request: failing
            // is the point, not falling back.
            check(WinHttpSetOption(session.0, OPTION_SECURE_PROTOCOLS, (&TLS_1_3 as *const u32).cast(), 4), "requiring TLS 1.3")?;
            // Offer HTTP/2 (decided 2026-11-29). Windows offers only HTTP/1.1
            // unless told; some servers accept nothing older than 2. Not
            // fatal if this Windows will not take the setting: the request
            // is then made the old way, and `Reply::http` says which it was.
            let offered = WinHttpSetOption(session.0, WINHTTP_OPTION_ENABLE_HTTP_PROTOCOL, (&protocols as *const u32).cast(), 4);
            if only {
                check(offered, "offering the HTTP versions")?;
                check(WinHttpSetOption(session.0, WINHTTP_OPTION_HTTP_PROTOCOL_REQUIRED, (&1u32 as *const u32).cast(), 4), "refusing other HTTP versions")?;
            }
            Ok(Self(session, MAX_REPLY))
        }
    }

    /// The same session, taking replies no longer than this (and never
    /// longer than `MAX_REPLY`). For talk whose replies have a longest
    /// length of their own: a DNS message is at most 65,535 bytes, by
    /// the two bytes its length is written in, so a resolver's reply
    /// that goes on past that is not one, and reading stops there.
    #[allow(dead_code)]
    pub(crate) fn taking_no_more_than(mut self, bytes: usize) -> Self {
        self.1 = bytes.min(MAX_REPLY);
        self
    }

    /// Tell Windows what this session will never need, so that it need
    /// not provide for more: so many connections to one server at the
    /// most (unsaid: any number), so many bytes of headers in a reply
    /// (unsaid: 64 KB), and so many bytes for one HTTP/2 stream to send
    /// before it must be told to go on. Each is a wish: an older
    /// Windows may not know one, and then it is as if nothing was said.
    /// Gives back which were taken. A limit of nothing is not said at
    /// all (and is given back as taken).
    #[allow(dead_code)]
    pub(crate) fn told_its_limits(&self, connections: u32, header_bytes: u32, stream_bytes: u32) -> [(&'static str, bool); 3] {
        let window = WINHTTP_HTTP2_RECEIVE_WINDOW { ulStreamWindow: stream_bytes, ulStreamWindowUpdateDelta: stream_bytes / 2 };
        // SAFETY: the session handle is open for as long as `self`
        // lives; each pointer is to a value on this stack, of the
        // length given with it, read by Windows during the call.
        unsafe {
            [
                ("connections to one server", connections == 0 || WinHttpSetOption(self.0 .0, WINHTTP_OPTION_MAX_CONNS_PER_SERVER, (&connections as *const u32).cast(), 4) != 0),
                ("bytes of headers", header_bytes == 0 || WinHttpSetOption(self.0 .0, WINHTTP_OPTION_MAX_RESPONSE_HEADER_SIZE, (&header_bytes as *const u32).cast(), 4) != 0),
                (
                    "bytes for an HTTP/2 stream",
                    stream_bytes == 0 || WinHttpSetOption(self.0 .0, WINHTTP_OPTION_HTTP2_RECEIVE_WINDOW, (&window as *const WINHTTP_HTTP2_RECEIVE_WINDOW).cast(), std::mem::size_of::<WINHTTP_HTTP2_RECEIVE_WINDOW>() as u32) != 0,
                ),
            ]
        }
    }

    /// How long an HTTP/3 handshake may take before WinHTTP gives up on
    /// it. Left as Windows has it, a server without HTTP/3 (or a network
    /// that drops UDP 443) cost 10 s on every request before WinHTTP fell
    /// back to HTTP/2; at 300 ms, 0.3 s (experiment 026, 2026-12-04,
    /// `scripts/winhttp_h3_probe.py`). It still pays that on every
    /// request: WinHTTP does not remember. False if this Windows will
    /// not take it. Used by experiment 023's resolver (026's builds).
    #[allow(dead_code)]
    pub(crate) fn http3_handshake_within(&self, ms: u32) -> bool {
        // SAFETY: the session handle is open for as long as `self` lives;
        // the pointer is to a value on this stack, read during the call.
        unsafe { WinHttpSetOption(self.0 .0, OPTION_HTTP3_HANDSHAKE_TIMEOUT, (&ms as *const u32).cast(), 4) != 0 }
    }

    /// As `get`, in this session. The time limit and the proxy are the
    /// session's; `ask`'s are not looked at.
    pub(crate) fn get(&self, ask: &Ask) -> Result<Reply> {
        self.send(ask, None)
    }

    /// One request and its reply. `held`: see `get_holding`.
    fn send(&self, ask: &Ask, held: Option<&str>) -> Result<Reply> {
        if held.is_some() && ask.authorities.is_empty() {
            bail!("a header can be held only for a server whose authority is known");
        }
        let session = &self.0;
        unsafe {
            let connection = Handle::new(WinHttpConnect(session.0, wide(ask.host).as_ptr(), 443, 0), "naming the server")?;
            let request = Handle::new(
                WinHttpOpenRequest(
                    connection.0,
                    wide(if ask.body.is_some() { "POST" } else { "GET" }).as_ptr(),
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
            let mut lines = String::new();
            // Our name goes to Nord's API and to nobody else (asked
            // 2026-11-30: "keep as is unless you believe it should
            // change"). Nord's API is the request with authorities
            // pinned; it has always been told, and a request with no
            // name at all might be turned away there. A resolver, or
            // the page that says what address we are seen by, has no
            // use for knowing which program asks.
            if !ask.authorities.is_empty() {
                lines.push_str("User-Agent: smuga\r\n");
            }
            if let Some(kind) = ask.accept {
                lines.push_str(&format!("Accept: {kind}\r\n"));
            }
            if let Some((kind, _)) = ask.body {
                lines.push_str(&format!("Content-Type: {kind}\r\n"));
            }
            let headers = (!lines.is_empty()).then(|| wide(&lines));
            let (headers, length) = headers.as_ref().map_or((std::ptr::null(), 0), |h| (h.as_ptr(), u32::MAX));
            let (body, size) = ask.body.map_or((std::ptr::null(), 0), |(_, bytes)| (bytes.as_ptr().cast::<c_void>(), bytes.len() as u32));
            // The headers first, the body's length given and the body
            // held back: the connection is then made (its TLS handshake
            // done) and the server's chain can be judged before what is
            // asked (for a resolver, the question itself) is sent. Until
            // 2026-12-03 the whole request went first and the chain was
            // judged at the reply, so a server under a root of this
            // computer's own (one that intercepts HTTPS) was refused only
            // after it had read the question (experiment 023, the hostile
            // resolver in the virtual machine). What still goes before the
            // judging: the request line and headers, that is a GET's path
            // and query.
            let mut holding = held.map(|line| Held { line: wide(line), authorities: ask.authorities, verdict: None, released: false, closed: false });
            let context = match holding.as_mut() {
                Some(holding) => {
                    // What Windows gives back for "could not" is all ones.
                    let before = WinHttpSetStatusCallback(request.0, Some(at_sending), TELL_OF_SENDING, 0);
                    if before.is_some_and(|function| function as usize == usize::MAX) {
                        bail!("Windows would not tell of the sending: error {}", GetLastError());
                    }
                    holding as *mut Held as usize
                }
                None => 0,
            };
            let sent = WinHttpSendRequest(request.0, headers, length, std::ptr::null(), 0, size, context);
            let error = GetLastError();
            if let Some(mut holding) = holding {
                holding.line.fill(0);
                if holding.closed {
                    // Closed where Windows told of the sending: not a
                    // second time when `request` goes.
                    std::mem::forget(request);
                    let judged = match holding.verdict {
                        Some(Ok(trust)) => format!("its certificate chain was judged {trust:?}, which is not the authority known for it"),
                        Some(Err(why)) => format!("its certificate chain could not be judged: {why}"),
                        None => "it was not judged".to_owned(),
                    };
                    bail!("{}: {judged}. The request was closed before anything of it was sent", ask.host);
                }
                if !holding.released {
                    bail!("what was held for {} was never added to the request (Windows did not tell of the sending, or would not take the line); it did not leave this program (sending: {})", ask.host, if sent == 0 { format!("error {error}") } else { "done, without it".to_owned() });
                }
            }
            if sent == 0 {
                bail!("sending the request: error {error}");
            }
            let trust = trust_of(request.0, ask.authorities)?;
            if trust == Trust::Local {
                bail!("HTTPS to {} is being intercepted on this computer (its certificate comes from a local authority, not a public one); nothing more sent, reply refused", ask.host);
            }
            if size > 0 {
                let mut written = 0u32;
                check(WinHttpWriteData(request.0, body, size, &mut written), "sending the body")?;
                if written != size {
                    bail!("sent {written} bytes of {size}");
                }
            }
            check(WinHttpReceiveResponse(request.0, std::ptr::null_mut()), "waiting for the reply")?;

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
            let (mut used, mut size) = (0u32, 4u32);
            if WinHttpQueryOption(request.0, WINHTTP_OPTION_HTTP_PROTOCOL_USED, (&mut used as *mut u32).cast(), &mut size) == 0 {
                used = 0;
            }
            let http = if used & WINHTTP_PROTOCOL_FLAG_HTTP3 != 0 { 3 } else if used & WINHTTP_PROTOCOL_FLAG_HTTP2 != 0 { 2 } else { 1 };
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
                    if held.is_some() {
                        // The reply to a request that carried a secret
                        // may hold one: no second copy is left here.
                        chunk.fill(0);
                    }
                    return Ok(Reply { date, body, trust, http });
                }
                body.extend_from_slice(&chunk[..read as usize]);
                if body.len() > self.1 {
                    bail!("the reply was longer than {} bytes", self.1);
                }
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

/// The two forms a resolver's answer comes in.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Form {
    /// JSON, asked for with a GET (`?name=...&type=A`): an extra that
    /// the larger resolvers offer.
    Json,
    /// DNS's own binary message, sent and received as it would be over
    /// UDP (RFC 8484): what every DNS-over-HTTPS resolver must speak.
    Message,
}

/// (name for TLS, address, path, form). Each was asked on 2026-11-29, at
/// this address and by this name, and answered. In the order tried: the
/// two largest; then a non-profit in Switzerland, two run from the
/// European Union, a second non-profit in Sweden; and one in China last,
/// for a network where the others are shut out. Different operators
/// under different laws, so that no one of them being blocked, or leaned
/// on, stops us.
const RESOLVERS: [(&str, Ipv4Addr, &str, Form); 7] = [
    ("cloudflare-dns.com", Ipv4Addr::new(1, 1, 1, 1), "/dns-query", Form::Json),       // Cloudflare, United States
    ("dns.google", Ipv4Addr::new(8, 8, 8, 8), "/resolve", Form::Json),                  // Google, United States
    ("dns.quad9.net", Ipv4Addr::new(9, 9, 9, 9), "/dns-query", Form::Message),          // Quad9, Switzerland
    ("doh.dns.sb", Ipv4Addr::new(185, 222, 222, 222), "/dns-query", Form::Json),        // DNS.SB, Germany
    ("dns.adguard-dns.com", Ipv4Addr::new(94, 140, 14, 14), "/resolve", Form::Json),    // AdGuard, Cyprus
    ("dns.mullvad.net", Ipv4Addr::new(194, 242, 2, 2), "/dns-query", Form::Message),    // Mullvad, Sweden
    ("dns.alidns.com", Ipv4Addr::new(223, 5, 5, 5), "/resolve", Form::Json),            // Alibaba, China
];
/// The addresses of the resolvers `lookup` asks: the hold lets the
/// service reach them (by TCP to port 443), to find Nord's API.
#[allow(dead_code)]
pub(crate) fn lookup_resolvers() -> Vec<Ipv4Addr> {
    RESOLVERS.iter().map(|r| r.1).collect()
}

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
// (The tray's; the service, which shares this file, uses the form below
// that can be given up.)
#[allow(dead_code)]
pub(crate) fn first_of<T: Send + 'static>(tries: Vec<Box<dyn FnOnce() -> Result<T> + Send>>, stagger: std::time::Duration) -> Result<T> {
    first_of_unless(tries, stagger, &|| false)
}

/// What `first_of_unless` says when it was given up.
pub(crate) const GIVEN_UP: &str = "no longer waited for: asked to stop";

/// How often a wait that can be given up looks whether it is to be.
const LOOK: std::time::Duration = std::time::Duration::from_millis(25);

/// As `first_of`, and given up as soon as `stop` says so: no further try
/// is begun and none is waited for. Those already begun are left to
/// finish or time out on their own, like the ones that lose, and what
/// they bring is dropped. So whoever waits is free at once, and nothing
/// of Windows' is closed under a request that is still using it.
pub(crate) fn first_of_unless<T: Send + 'static>(tries: Vec<Box<dyn FnOnce() -> Result<T> + Send>>, stagger: std::time::Duration, stop: &dyn Fn() -> bool) -> Result<T> {
    enum Waited<T> {
        Got(Result<T>),
        NotYet,
        Stopped,
        NoneLeft,
    }
    let (done, results) = std::sync::mpsc::channel();
    // One result: waited for until `until` (or for as long as it takes),
    // with a look at `stop` every `LOOK`.
    let wait = |until: Option<std::time::Instant>| loop {
        if stop() {
            return Waited::Stopped;
        }
        let slice = match until {
            Some(until) => {
                let left = until.saturating_duration_since(std::time::Instant::now());
                if left.is_zero() {
                    return Waited::NotYet;
                }
                left.min(LOOK)
            }
            None => LOOK,
        };
        match results.recv_timeout(slice) {
            Ok(result) => return Waited::Got(result),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return Waited::NoneLeft,
        }
    };
    let mut last = anyhow::anyhow!("nothing to try");
    let mut running = 0usize;
    for attempt in tries {
        if stop() {
            bail!("{GIVEN_UP}");
        }
        let done = done.clone();
        std::thread::spawn(move || {
            let _ = done.send(attempt());
        });
        running += 1;
        // Until the next is due: an answer ends it, a failure brings the
        // next forward.
        match wait(Some(std::time::Instant::now() + stagger)) {
            Waited::Got(Ok(found)) => return Ok(found),
            Waited::Got(Err(e)) => {
                running -= 1;
                last = e;
            }
            Waited::Stopped => bail!("{GIVEN_UP}"),
            Waited::NotYet | Waited::NoneLeft => {}
        }
    }
    drop(done);
    while running > 0 {
        match wait(None) {
            Waited::Got(Ok(found)) => return Ok(found),
            Waited::Got(Err(e)) => last = e,
            Waited::Stopped => bail!("{GIVEN_UP}"),
            Waited::NotYet | Waited::NoneLeft => break,
        }
        running -= 1;
    }
    Err(last)
}

/// The IPv4 addresses a public resolver gives for `name`, or none.
#[allow(dead_code)]
pub(crate) fn lookup(name: &str, user_proxy: bool) -> Vec<Ipv4Addr> {
    lookup_unless(name, user_proxy, &|| false)
}

/// As `lookup`, and given up (with none) as soon as `stop` says so.
#[allow(dead_code)]
pub(crate) fn lookup_unless(name: &str, user_proxy: bool, stop: &dyn Fn() -> bool) -> Vec<Ipv4Addr> {
    // Only ever called with a name of ours; a name is also all that may
    // go into the request.
    if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-') {
        return Vec::new();
    }
    let name = name.to_owned();
    let tries = RESOLVERS
        .into_iter()
        .map(|(host, address, path, form)| {
            let name = name.clone();
            Box::new(move || {
                let found = ask_resolver(host, address, path, form, &name, user_proxy, 5_000)?.0;
                if found.is_empty() {
                    bail!("{host} gave no address");
                }
                Ok(found)
            }) as Box<dyn FnOnce() -> Result<Vec<Ipv4Addr>> + Send>
        })
        .collect();
    first_of_unless(tries, RESOLVER_STAGGER, stop).unwrap_or_default()
}

/// One resolver asked once: the addresses it gave, and how the exchange
/// went (for the tests).
fn ask_resolver(host: &str, address: Ipv4Addr, path: &str, form: Form, name: &str, user_proxy: bool, timeout_ms: i32) -> Result<(Vec<Ipv4Addr>, Trust, u8)> {
    let reply = match form {
        Form::Json => {
            let path = format!("{path}?name={name}&type=A");
            get(&Ask { host, path: &path, address: Some(address), timeout_ms, user_proxy, authorities: &[], accept: Some("application/dns-json"), body: None })?
        }
        Form::Message => {
            let question = question(name).ok_or_else(|| anyhow::anyhow!("not a name that can be asked for"))?;
            let kind = "application/dns-message";
            get(&Ask { host, path, address: Some(address), timeout_ms, user_proxy, authorities: &[], accept: Some(kind), body: Some((kind, &question)) })?
        }
    };
    let found = if form == Form::Json { addresses_in(&reply.body) } else { addresses_in_message(&reply.body) };
    Ok((found, reply.trust, reply.http))
}

/// For a test of the resolvers the service offers: ask one, at one
/// address, by DNS's own message form over HTTPS; how many addresses
/// it gave.
#[cfg(test)]
#[allow(dead_code)]
pub(crate) fn answers_over_https(host: &str, address: Ipv4Addr, path: &str, name: &str) -> Result<usize> {
    Ok(ask_resolver(host, address, path, Form::Message, name, false, 8_000)?.0.len())
}

/// An address that could be a server on the internet.
fn usable(ip: &Ipv4Addr) -> bool {
    !(ip.is_private() || ip.is_loopback() || ip.is_link_local() || ip.is_multicast() || ip.is_broadcast() || ip.is_unspecified() || ip.is_documentation())
}

// ---- DNS's own message form, as little of it as serves ----
//
// One question out (the IPv4 addresses of one name) and the address
// records out of what comes back. Nothing else of DNS: no other record
// kinds, no following of aliases (resolvers put the addresses in the
// same answer), no caching, no checking of signatures. As everywhere
// here, what is read is only a list of addresses to try against Nord's
// certificate.

/// "What are the IPv4 addresses of `name`?", as a DNS message: 12 bytes
/// of header (one question, "do the looking up for me"), the name as
/// length-prefixed labels, then kind 1 (address) and class 1 (internet).
/// The message's id is 0, as RFC 8484 asks, so that equal questions are
/// equal bytes.
fn question(name: &str) -> Option<Vec<u8>> {
    let mut out = vec![0, 0, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    if out.len() > 12 + 253 {
        return None;
    }
    out.extend_from_slice(&[0, 0, 1, 0, 1]);
    Some(out)
}

/// The usable IPv4 addresses in a DNS message that answers. Anything
/// that is not such a message, or stops short, gives what was read up
/// to there, which is usually nothing.
pub(crate) fn addresses_in_message(reply: &[u8]) -> Vec<Ipv4Addr> {
    let mut found = Vec::new();
    let u16_at = |at: usize| reply.get(at..at + 2).map(|b| u16::from_be_bytes([b[0], b[1]]) as usize);
    // The end of the name that starts at `at`. A name is labels, each
    // with its length in front, ended by a zero; or, to save room, it
    // ends early in a two-byte pointer to the rest elsewhere in the
    // message ("compression"). We never need the name itself, so a
    // pointer is stepped over, not followed: nothing here can loop.
    let after_name = |mut at: usize| -> Option<usize> {
        loop {
            let length = *reply.get(at)? as usize;
            if length == 0 {
                return Some(at + 1);
            }
            if length & 0xC0 == 0xC0 {
                return Some(at + 2);
            }
            if length > 63 {
                return None;
            }
            at += 1 + length;
        }
    };
    let mut read = || -> Option<()> {
        // An answer (top bit of the flags) saying "no error" (low four bits).
        let flags = u16_at(2)?;
        if flags & 0x8000 == 0 || flags & 0x000F != 0 {
            return None;
        }
        let (questions, answers) = (u16_at(4)?, u16_at(6)?);
        let mut at = 12;
        for _ in 0..questions {
            at = after_name(at)? + 4;
        }
        for _ in 0..answers.min(32) {
            at = after_name(at)?;
            let (kind, class, length) = (u16_at(at)?, u16_at(at + 2)?, u16_at(at + 8)?);
            let data = reply.get(at + 10..at + 10 + length)?;
            if kind == 1 && class == 1 && length == 4 {
                let ip = Ipv4Addr::new(data[0], data[1], data[2], data[3]);
                if usable(&ip) && found.len() < 8 {
                    found.push(ip);
                }
            }
            at += 10 + length;
        }
        Some(())
    };
    // Shorter than a header, or longer than any honest answer.
    if reply.len() >= 12 && reply.len() <= 16 * 1024 {
        read();
    }
    found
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
        .filter(usable)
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
        // Where the wait between tries must NOT run out, it is made
        // long (ten seconds) and the limit half of it, so that a busy
        // computer is not taken for a fault: on a shared runner the
        // third case below once took 387 ms, with the wait at 300 ms
        // and the limit at 250 (2026-12-06).
        let long = Duration::from_secs(10);
        // The first answers before the second is due: it is the answer.
        assert_eq!(first_of(vec![slow(20, 1), slow(0, 2)], long).unwrap(), 1);
        // The first is slow: the second, started later, comes in first.
        assert_eq!(first_of(vec![slow(10_000, 1), slow(20, 2)], stagger).unwrap(), 2);
        // The first fails at once: the second is not kept waiting.
        let started = Instant::now();
        assert_eq!(first_of(vec![fails(0), slow(20, 2)], long).unwrap(), 2);
        assert!(started.elapsed() < long / 2, "{:?}", started.elapsed());
        // All fail, or there is nothing to try.
        assert!(first_of(vec![fails(0), fails(50)], stagger).is_err());
        assert!(first_of(Vec::<Try>::new(), stagger).is_err());

        // Asked to stop 200 ms in, with two tries that would take ten
        // seconds: given up at once, and said to be so.
        let started = Instant::now();
        let e = first_of_unless(vec![slow(10_000, 1), slow(10_000, 2)], stagger, &|| started.elapsed() >= Duration::from_millis(200)).unwrap_err();
        assert!(started.elapsed() < Duration::from_secs(3), "still waited {:?}", started.elapsed());
        assert!(format!("{e:#}").contains(GIVEN_UP), "{e:#}");
        // Asked before anything began: nothing is begun.
        let begun = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mark = begun.clone();
        let tries: Vec<Try> = vec![Box::new(move || {
            mark.store(true, std::sync::atomic::Ordering::SeqCst);
            Ok(1)
        })];
        assert!(first_of_unless(tries, stagger, &|| true).is_err());
        std::thread::sleep(Duration::from_millis(100));
        assert!(!begun.load(std::sync::atomic::Ordering::SeqCst), "a try was begun though asked to stop");
        // The same two slow tries without the asking: still waiting well
        // after the moment the other gave up (the second answers at 900 ms).
        let started = Instant::now();
        assert_eq!(first_of_unless(vec![slow(10_000, 1), slow(600, 2)], stagger, &|| false).unwrap(), 2);
        assert!(started.elapsed() >= Duration::from_millis(600), "{:?}", started.elapsed());
    }

    /// A real answer's shape: a question, an alias whose name is a
    /// pointer, then two addresses whose names are pointers.
    fn message() -> Vec<u8> {
        let mut m = vec![0, 0, 0x81, 0x80, 0, 1, 0, 3, 0, 0, 0, 0];
        m.extend_from_slice(b"\x03api\x07nordvpn\x03com\x00\x00\x01\x00\x01");
        m.extend_from_slice(b"\xC0\x0C\x00\x05\x00\x01\x00\x00\x00\x3C\x00\x06\x03cdn\xC0\x10");
        m.extend_from_slice(b"\xC0\x0C\x00\x01\x00\x01\x00\x00\x01\x2C\x00\x04\x68\x10\xD0\xCB");
        m.extend_from_slice(b"\xC0\x0C\x00\x01\x00\x01\x00\x00\x01\x2C\x00\x04\x0A\x00\x00\x01");
        m
    }

    #[test]
    fn a_dns_message_gives_only_usable_addresses() {
        assert_eq!(question("api.nordvpn.com").unwrap(), b"\x00\x00\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03api\x07nordvpn\x03com\x00\x00\x01\x00\x01");
        assert!(question("a..b").is_none() && question(&"x".repeat(64)).is_none() && question(&format!("{}.com", "abcdefgh.".repeat(40))).is_none());
        // The public one of the two; the private one is left out.
        assert_eq!(addresses_in_message(&message()), [Ipv4Addr::new(104, 16, 208, 203)]);
        // A question is not an answer; an answer that says "no such name" gives nothing.
        assert!(addresses_in_message(&question("api.nordvpn.com").unwrap()).is_empty());
        let mut refused = message();
        refused[3] = 0x83;
        assert!(addresses_in_message(&refused).is_empty());
        // Cut short anywhere, it stops and does not read past the end.
        for cut in 0..message().len() {
            let _ = addresses_in_message(&message()[..cut]);
        }
        assert!(addresses_in_message(b"<html>blocked</html>").is_empty());
    }

    /// Damaged at random, a message never brings the reader down and
    /// never yields an address that is not usable.
    #[test]
    fn damaged_dns_messages_are_harmless() {
        let (mut state, valid) = (0x5eed_0f_5a17_u64, message());
        let mut next = move |below: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state % below as u64) as usize
        };
        let (mut gave, cases) = (0u32, 200_000);
        for _ in 0..cases {
            let mut m = valid.clone();
            for _ in 0..1 + next(4) {
                match next(4) {
                    0 => {
                        let at = next(m.len());
                        m[at] = next(256) as u8;
                    }
                    1 => {
                        let at = next(m.len());
                        m.truncate(at.max(1));
                    }
                    2 => {
                        let at = next(m.len());
                        m.insert(at, next(256) as u8);
                    }
                    _ => {
                        let (from, to) = (next(m.len()), next(m.len()));
                        m[to] = m[from];
                    }
                }
            }
            let found = addresses_in_message(&m);
            assert!(found.len() <= 8 && found.iter().all(usable), "{found:?}");
            gave += !found.is_empty() as u32;
        }
        println!("{cases} damaged messages: {gave} still gave an address");
        assert!(gave > 0 && gave < cases);
    }

    /// Each resolver, one at a time, at its own address.
    #[test]
    #[ignore]
    fn live_each_resolver_answers() {
        for (host, address, path, form) in RESOLVERS {
            let found = ask_resolver(host, address, path, form, "api.nordvpn.com", false, 8_000);
            println!("{host} ({form:?}): {:?}", found.as_ref().map(|(ips, trust, http)| (ips.len(), trust, format!("HTTP/{http}"))));
            assert!(matches!(found, Ok((ips, _, _)) if !ips.is_empty()), "{host}");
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

    // ---- What a kept connection saves, and what HTTP/3 adds ----
    //
    // Two measurements, for deciding how a resolver of our own would
    // talk to the public ones (README, 2026-11-30). Neither is a test of
    // this program: nothing is asserted but that somebody answered.

    /// The resolvers measured: all speak DNS's own message form at
    /// `/dns-query`, which is what a resolver of ours would send.
    const MEASURED: [(&str, Ipv4Addr); 5] = [
        ("cloudflare-dns.com", Ipv4Addr::new(1, 1, 1, 1)),
        ("dns.google", Ipv4Addr::new(8, 8, 8, 8)),
        ("dns.quad9.net", Ipv4Addr::new(9, 9, 9, 9)),
        ("dns.adguard-dns.com", Ipv4Addr::new(94, 140, 14, 14)),
        ("doh.dns.sb", Ipv4Addr::new(185, 222, 222, 222)),
    ];
    /// (what it is called, the versions offered, no other accepted, the
    /// question in the URL and not in a body)
    const WAYS: [(&str, u32, bool, bool); 4] = [
        ("HTTP/2", WINHTTP_PROTOCOL_FLAG_HTTP2, false, false),
        ("HTTP/3 or 2", WINHTTP_PROTOCOL_FLAG_HTTP2 | WINHTTP_PROTOCOL_FLAG_HTTP3, false, false),
        ("HTTP/3 only", WINHTTP_PROTOCOL_FLAG_HTTP3, true, false),
        ("HTTP/2, in the URL", WINHTTP_PROTOCOL_FLAG_HTTP2, false, true),
    ];

    /// Base64 in the alphabet for URLs, with no padding: how RFC 8484
    /// puts a question into a GET.
    fn base64url(bytes: &[u8]) -> String {
        const LETTERS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut out = String::new();
        for chunk in bytes.chunks(3) {
            let n = chunk.iter().enumerate().fold(0u32, |n, (i, b)| n | (*b as u32) << (16 - 8 * i));
            for i in 0..chunk.len() + 1 {
                out.push(LETTERS[(n >> (18 - 6 * i)) as usize & 63] as char);
            }
        }
        out
    }

    #[test]
    fn a_question_goes_into_a_url() {
        // RFC 8484's own example: www.example.com.
        let asked = question("www.example.com").unwrap();
        assert_eq!(base64url(&asked), "AAABAAABAAAAAAAAA3d3dwdleGFtcGxlA2NvbQAAAQAB");
        assert_eq!((base64url(b"f"), base64url(b"fo"), base64url(b"foo")), ("Zg".into(), "Zm8".into(), "Zm9v".into()));
    }

    /// One question in a session: how long it took in ms, and the HTTP
    /// it went by (0: no answer).
    fn timed(session: &Session, host: &str, address: Ipv4Addr, in_url: bool) -> (u128, u8) {
        let asked = question("example.com").unwrap();
        let kind = "application/dns-message";
        let path = if in_url { format!("/dns-query?dns={}", base64url(&asked)) } else { "/dns-query".to_owned() };
        let started = std::time::Instant::now();
        let reply = session.get(&Ask { host, path: &path, address: Some(address), timeout_ms: 0, user_proxy: false, authorities: &[], accept: Some(kind), body: (!in_url).then_some((kind, &asked[..])) });
        let took = started.elapsed().as_millis();
        match reply {
            Ok(reply) if !addresses_in_message(&reply.body).is_empty() => (took, reply.http),
            Ok(_) => (took, 0),
            Err(e) => {
                println!("    {host}: {e}");
                (took, 0)
            }
        }
    }

    /// The same question the old way, for comparison: one packet out,
    /// one back, nothing to set up. None when nothing came (the kill
    /// switch, when it holds, lets no port 53 out).
    fn timed_plain(address: Ipv4Addr) -> Option<u128> {
        let socket = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
        socket.set_read_timeout(Some(std::time::Duration::from_secs(3))).ok()?;
        let started = std::time::Instant::now();
        socket.send_to(&question("example.com")?, (address, 53)).ok()?;
        let mut reply = [0u8; 1500];
        let (length, _) = socket.recv_from(&mut reply).ok()?;
        (!addresses_in_message(&reply[..length]).is_empty()).then(|| started.elapsed().as_millis())
    }

    fn lowest_and_middle(times: &[u128]) -> String {
        let mut sorted = times.to_vec();
        sorted.sort();
        match sorted.as_slice() {
            [] => "none".into(),
            [.., _] => format!("{} / {}", sorted[0], sorted[sorted.len() / 2]),
        }
    }

    /// The first question in a session (a connection to set up) against
    /// the ten after it (the connection kept), by each HTTP, and against
    /// plain DNS:
    ///     scripts/build.sh test-one smuga-tray live_what_a_kept -- --ignored
    #[test]
    #[ignore]
    fn live_what_a_kept_connection_saves() {
        let mut answered = 0;
        for (host, address) in MEASURED {
            let plain: Vec<u128> = (0..6).filter_map(|_| timed_plain(address)).collect();
            println!("{host}: plain DNS, lowest / middle of {}: {} ms", plain.len(), lowest_and_middle(&plain));
            for (way, protocols, only, in_url) in WAYS {
                let session = match Session::open(false, 8_000, protocols, only) {
                    Ok(session) => session,
                    Err(e) => {
                        println!("  {way}: {e}");
                        continue;
                    }
                };
                let (first, http) = timed(&session, host, address, in_url);
                let later: Vec<(u128, u8)> = (0..10).map(|_| timed(&session, host, address, in_url)).collect();
                let times: Vec<u128> = later.iter().filter(|(_, http)| *http != 0).map(|(ms, _)| *ms).collect();
                let by: String = later.iter().map(|(_, http)| char::from(b'0' + http)).collect();
                println!("  {way}: first {first} ms by HTTP/{http}; the ten after, lowest / middle: {} ms, by {by}", lowest_and_middle(&times));
                answered += times.len();
            }
        }
        assert!(answered > 0);
    }

    /// HTTP/3 with nothing learnt beforehand. A server says it speaks
    /// HTTP/3 in its replies by HTTP/2, and a client usually has to hear
    /// that first. Does Windows, in a program that has asked nothing yet?
    /// Each is to be run by itself, so that it is the first in its process.
    #[test]
    #[ignore]
    fn live_http3_only_at_the_very_first_request() {
        from_nothing(WAYS[2]);
    }

    #[test]
    #[ignore]
    fn live_http3_or_2_at_the_very_first_request() {
        from_nothing(WAYS[1]);
    }

    fn from_nothing((way, protocols, only, in_url): (&str, u32, bool, bool)) {
        let mut answered = 0;
        for (host, address) in MEASURED {
            let session = Session::open(false, 8_000, protocols, only).unwrap();
            let by: Vec<(u128, u8)> = (0..3).map(|_| timed(&session, host, address, in_url)).collect();
            println!("{host}, {way}, nothing asked before: {by:?} (ms, HTTP)");
            answered += by.iter().filter(|(_, http)| *http != 0).count();
        }
        assert!(answered > 0);
    }

    /// A connection left idle: after each wait, is the next question as
    /// quick as on a kept connection, or as slow as the first? All the
    /// resolvers at once; about nine minutes.
    ///     scripts/build.sh test-one smuga-tray live_how_long_an_idle -- --ignored
    #[test]
    #[ignore]
    fn live_how_long_an_idle_connection_is_kept() {
        const WAITS: [u64; 6] = [5, 15, 30, 60, 120, 300];
        let runs: Vec<_> = MEASURED
            .into_iter()
            .flat_map(|resolver| WAYS.into_iter().take(2).map(move |way| (resolver, way)))
            .map(|((host, address), (way, protocols, only, in_url))| {
                std::thread::spawn(move || {
                    let Ok(session) = Session::open(false, 8_000, protocols, only) else { return format!("{host}, {way}: no session") };
                    let (first, _) = timed(&session, host, address, in_url);
                    let (second, _) = timed(&session, host, address, in_url);
                    let mut line = format!("{host}, {way}: first {first} ms, straight after {second} ms");
                    for wait in WAITS {
                        std::thread::sleep(std::time::Duration::from_secs(wait));
                        let (took, http) = timed(&session, host, address, in_url);
                        line.push_str(&format!("; idle {wait} s: {took} ms by {http}"));
                    }
                    line
                })
            })
            .collect();
        let lines: Vec<String> = runs.into_iter().filter_map(|run| run.join().ok()).collect();
        for line in &lines {
            println!("{line}");
        }
        assert!(!lines.is_empty());
    }

    /// Left alone, an idle connection was gone somewhere between 60 and
    /// 120 s, whoever the resolver (the test above, 2026-11-30). Windows
    /// can be told to send a ping on an idle one. Does a ping each 30 s
    /// keep it for 150 s? All at once; under three minutes.
    ///     scripts/build.sh test-one smuga-tray live_a_ping_keeps -- --ignored
    #[test]
    #[ignore]
    fn live_a_ping_keeps_an_idle_connection() {
        use windows_sys::Win32::Networking::WinHttp::{WINHTTP_OPTION_HTTP2_KEEPALIVE, WINHTTP_OPTION_HTTP3_KEEPALIVE};
        let runs: Vec<_> = MEASURED
            .into_iter()
            .flat_map(|resolver| WAYS.into_iter().take(2).map(move |way| (resolver, way)))
            .map(|((host, address), (way, protocols, only, in_url))| {
                std::thread::spawn(move || {
                    let Ok(session) = Session::open(false, 8_000, protocols, only) else { return format!("{host}, {way}: no session") };
                    let every_ms = 30_000u32;
                    let set: Vec<bool> = [WINHTTP_OPTION_HTTP2_KEEPALIVE, WINHTTP_OPTION_HTTP3_KEEPALIVE]
                        .into_iter()
                        .map(|option| unsafe { WinHttpSetOption(session.0 .0, option, (&every_ms as *const u32).cast(), 4) != 0 })
                        .collect();
                    let (first, _) = timed(&session, host, address, in_url);
                    let (second, _) = timed(&session, host, address, in_url);
                    std::thread::sleep(std::time::Duration::from_secs(150));
                    let (took, http) = timed(&session, host, address, in_url);
                    format!("{host}, {way}: ping set for HTTP/2 {}, for HTTP/3 {}; first {first} ms, straight after {second} ms, idle 150 s: {took} ms by {http}", set[0], set[1])
                })
            })
            .collect();
        let lines: Vec<String> = runs.into_iter().filter_map(|run| run.join().ok()).collect();
        for line in &lines {
            println!("{line}");
        }
        assert!(!lines.is_empty());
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

    /// **The hostile-resolver test's switch is off** in every build but
    /// the one made for it (experiment 023, `./build.sh hostile`): a
    /// chain to a root of this computer's own is refused, whatever keys
    /// it holds, the key that build is given among them.
    #[test]
    #[allow(unexpected_cfgs)]
    fn the_hostile_lab_switch_is_off_unless_built_for_it() {
        if cfg!(feature = "hostile-lab") {
            return;
        }
        let any_key = [7u8; 32];
        let given = option_env!("RESOLVELAB_HOSTILE_KEY").filter(|k| k.len() == 64).map(hex32);
        for keys in [vec![any_key], given.into_iter().collect()] {
            assert!(!hostile_lab(&keys));
            assert_eq!(judge(&keys, false, &[]), Trust::Local);
        }
    }

    /// Against the real services, so not part of the ordinary run:
    ///     scripts/build.sh test live_ -- --ignored
    /// Nord's API must come out pinned (which also shows that the keys
    /// above are computed here as they were when read), and a site of
    /// another authority public but not pinned.
    #[test]
    #[ignore]
    fn live_nord_is_pinned_and_another_site_is_only_public() {
        let ask = |host: &'static str, path: &'static str| get(&Ask { host, path, address: None, timeout_ms: 15_000, user_proxy: false, authorities: &NORD_API_AUTHORITIES, accept: None, body: None });
        let nord = ask("api.nordvpn.com", "/v1/servers/count").unwrap();
        println!("Nord's API: {:?}, HTTP/{}", nord.trust, nord.http);
        assert_eq!(nord.trust, Trust::Pinned);
        assert_eq!(nord.http, 2, "Nord's API speaks HTTP/2 and we offered it");
        // Any answer but 200 is an error here, so ask for a page that exists.
        assert_eq!(ask("example.com", "/").unwrap().trust, Trust::Public);
    }

    /// **What is held goes to the authority known for the server and to
    /// no other.** Not to a server under another public authority, whose
    /// reply an ordinary request would use; not to one under a root of
    /// this computer's own; not when the chain could not be read.
    #[test]
    fn what_is_held_goes_only_to_the_known_authority() {
        assert!(may_release(&Ok(Trust::Pinned)));
        assert!(!may_release(&Ok(Trust::Public)));
        assert!(!may_release(&Ok(Trust::Local)));
        assert!(!may_release(&Err(anyhow::anyhow!("no chain"))));
    }

    /// **A header cannot be held for a server with no authority named**:
    /// there would be nothing to judge it by. Refused before any
    /// connection.
    #[test]
    fn nothing_is_held_for_a_server_without_a_known_authority() {
        let ask = Ask { host: "example.com", path: "/", address: None, timeout_ms: 1_000, user_proxy: false, authorities: &[], accept: None, body: None };
        let refused = get_holding(&ask, "X-Held: never\r\n").err().expect("refused").to_string();
        assert!(refused.contains("only for a server whose authority is known"), "{refused}");
    }

    /// Against the real services, so not part of the ordinary run.
    /// A server that Windows accepts and an ordinary request gets an
    /// answer from, but which is not under Nord's authority: with a
    /// header held for it, the request is closed where Windows tells of
    /// the sending. (That nothing leaves a request closed there was
    /// seen at a listener of our own: experiment 036.)
    #[test]
    #[ignore]
    fn live_a_held_header_is_not_sent_to_a_server_under_another_authority() {
        // Cloudflare's resolver's own page, at its address: no name is
        // looked up. (example.com, which the test above asks by name,
        // did not answer Windows' client from the development computer
        // on 2026-12-07, though it answered curl.)
        let ask = Ask { host: "one.one.one.one", path: "/", address: Some(Ipv4Addr::new(1, 1, 1, 1)), timeout_ms: 15_000, user_proxy: false, authorities: &NORD_API_AUTHORITIES, accept: None, body: None };
        assert_eq!(get(&ask).unwrap().trust, Trust::Public, "the server answers an ordinary request, under another authority");
        let refused = get_holding(&ask, "X-Held: never\r\n").err().expect("refused").to_string();
        println!("{refused}");
        assert!(refused.contains("judged Public") && refused.contains("closed before anything of it was sent"), "{refused}");
    }

    /// And to Nord's API, which is under it, the request goes, the held
    /// line with it (that a line added at that step arrives was seen at
    /// a listener of our own: experiment 036), in HTTP/1.1.
    #[test]
    #[ignore]
    fn live_a_held_header_goes_to_nords_api() {
        let ask = Ask { host: "api.nordvpn.com", path: "/v1/servers/count", address: Some(NORD_API_BOOTSTRAP[0]), timeout_ms: 15_000, user_proxy: false, authorities: &NORD_API_AUTHORITIES, accept: None, body: None };
        let reply = get_holding(&ask, "X-Held: let-go\r\n").unwrap();
        assert_eq!((reply.trust, reply.http), (Trust::Pinned, 1));
    }
}
