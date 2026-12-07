//! Experiment 036: can Windows' HTTP client hold a header back until
//! the server's certificates have been looked at?
//!
//! Nord's API takes the access token in a header. The product's HTTP
//! code (crates/shared/http.rs) judges the server's chain after the
//! request line and headers have gone. For a token that is too late.
//!
//! Windows' HTTP client tells a program, if asked, each step it takes
//! ("connected", "sending the request", "request sent"). Two things are
//! tried at "sending the request": adding a header there, and closing
//! the request there. And over TLS: can the server's chain be read
//! there?
//!
//! What leaves is seen by a listener of our own on 127.0.0.1, without
//! TLS (Windows' client will not take our certificate for a real name,
//! and should not). The steps over TLS are seen against Nord's API, one
//! request for its country list, as the tray makes: by address, so no
//! name is asked of anyone.
//!
//!   heldlab          every run, in turn

use std::{
    ffi::c_void,
    io::{Read as _, Write as _},
    net::TcpListener,
    ptr::{null, null_mut},
    time::{Duration, Instant},
};

use windows_sys::Win32::{
    Foundation::GetLastError,
    Networking::WinHttp::{
        WinHttpAddRequestHeaders, WinHttpCloseHandle, WinHttpConnect, WinHttpOpen, WinHttpOpenRequest, WinHttpQueryHeaders, WinHttpQueryOption,
        WinHttpReceiveResponse, WinHttpSendRequest, WinHttpSetOption, WinHttpSetStatusCallback, WinHttpSetTimeouts, WINHTTP_ACCESS_TYPE_NO_PROXY,
        WINHTTP_ADDREQ_FLAG_ADD, WINHTTP_CALLBACK_FLAG_ALL_NOTIFICATIONS, WINHTTP_CALLBACK_STATUS_SENDING_REQUEST, WINHTTP_FLAG_SECURE,
        WINHTTP_OPTION_ENABLE_HTTP_PROTOCOL, WINHTTP_OPTION_HTTP_PROTOCOL_USED, WINHTTP_OPTION_SERVER_CERT_CHAIN_CONTEXT, WINHTTP_PROTOCOL_FLAG_HTTP2,
    },
    Security::Cryptography::{CertFreeCertificateChain, CERT_CHAIN_CONTEXT},
};

// Declared here so the meaning of each number is on the page.
const OPTION_RESOLUTION_HOSTNAME: u32 = 165;
const OPTION_REDIRECT_POLICY: u32 = 88;
const REDIRECT_NEVER: u32 = 0;
const QUERY_STATUS_NUMBER: u32 = 19 | 0x2000_0000;
/// One of the two addresses of Nord's API the product carries.
const NORD_API_ADDRESS: &str = "104.16.208.203";

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(Some(0)).collect()
}

#[derive(Clone, Copy, PartialEq)]
enum At {
    /// Nothing is done at "sending the request".
    Nothing,
    /// A header is added there.
    AddHeader,
    /// The request is closed there.
    Close,
}

/// What the steps were, and what was done and found at "sending the
/// request".
#[derive(Clone)]
struct Seen {
    at: At,
    tls: bool,
    steps: Vec<u32>,
    did: String,
    chain: String,
}

fn step(status: u32) -> String {
    match status {
        0x1 => "looking the name up".into(),
        0x2 => "name found".into(),
        0x4 => "connecting".into(),
        0x8 => "connected".into(),
        0x10 => "SENDING THE REQUEST".into(),
        0x20 => "request sent".into(),
        0x40 => "waiting for the reply".into(),
        0x80 => "reply received".into(),
        0x100 => "closing the connection".into(),
        0x200 => "connection closed".into(),
        0x400 => "handle made".into(),
        0x800 => "handle closing".into(),
        0x4000 => "redirect".into(),
        0x8000 => "intermediate reply".into(),
        0x10000 => "SECURE FAILURE".into(),
        0x20000 => "headers available".into(),
        0x200000 => "request error".into(),
        other => format!("{other:#x}"),
    }
}

unsafe extern "system" fn told(handle: *mut c_void, context: usize, status: u32, _: *mut c_void, _: u32) {
    if context == 0 {
        return;
    }
    // SAFETY: the context is the `Seen` the request was sent with, which
    // outlives every call Windows makes about that request.
    let seen = unsafe { &mut *(context as *mut Seen) };
    seen.steps.push(status);
    if status != WINHTTP_CALLBACK_STATUS_SENDING_REQUEST || !seen.did.is_empty() {
        return;
    }
    // SAFETY: `handle` is the request this is about; buffers are of the
    // sizes named; the chain, if one is given, is freed.
    unsafe {
        if seen.tls {
            let mut chain: *const CERT_CHAIN_CONTEXT = null();
            let mut size = size_of::<*const CERT_CHAIN_CONTEXT>() as u32;
            let ok = WinHttpQueryOption(handle, WINHTTP_OPTION_SERVER_CERT_CHAIN_CONTEXT, (&mut chain as *mut *const CERT_CHAIN_CONTEXT).cast(), &mut size);
            seen.chain = if ok != 0 && !chain.is_null() {
                let certificates = if (*chain).cChain == 0 { 0 } else { (**(*chain).rgpChain).cElement };
                CertFreeCertificateChain(chain);
                format!("READ: {certificates} certificates")
            } else {
                format!("not to be had: error {}", GetLastError())
            };
        }
        seen.did = match seen.at {
            At::Nothing => "nothing".to_string(),
            At::AddHeader => {
                let line = wide("X-Held: added-at-sending\r\n");
                if WinHttpAddRequestHeaders(handle, line.as_ptr(), u32::MAX, WINHTTP_ADDREQ_FLAG_ADD) != 0 {
                    "a header was added: Windows took it".to_string()
                } else {
                    format!("a header was added: Windows refused it, error {}", GetLastError())
                }
            }
            At::Close => {
                if WinHttpCloseHandle(handle) != 0 {
                    "the request was closed: Windows took that".to_string()
                } else {
                    format!("the request was closed: Windows refused, error {}", GetLastError())
                }
            }
        };
    }
}

/// One GET. `address`: connect there whatever the name. Says how the
/// sending went, the reply's status, and the HTTP it was in.
fn request(tls: bool, host: &str, address: Option<&str>, port: u16, path: &str, http2: bool, at: At) -> (String, Seen) {
    // Never freed: Windows may tell of a handle's closing after this
    // function has returned, and must still find it there.
    let seen: *mut Seen = Box::leak(Box::new(Seen { at, tls, steps: Vec::new(), did: String::new(), chain: String::new() }));
    // SAFETY: NUL-terminated strings that outlive the calls; handles are
    // closed below (the request's not twice, if the callback closed it).
    let outcome = unsafe {
        let session = WinHttpOpen(null(), WINHTTP_ACCESS_TYPE_NO_PROXY, null(), null(), 0);
        if http2 {
            let protocols = WINHTTP_PROTOCOL_FLAG_HTTP2;
            WinHttpSetOption(session, WINHTTP_OPTION_ENABLE_HTTP_PROTOCOL, (&protocols as *const u32).cast(), 4);
        }
        WinHttpSetTimeouts(session, 5000, 5000, 5000, 5000);
        let connection = WinHttpConnect(session, wide(host).as_ptr(), port, 0);
        let handle = WinHttpOpenRequest(connection, wide("GET").as_ptr(), wide(path).as_ptr(), null(), null(), null(), if tls { WINHTTP_FLAG_SECURE } else { 0 });
        let never = REDIRECT_NEVER;
        WinHttpSetOption(handle, OPTION_REDIRECT_POLICY, (&never as *const u32).cast(), 4);
        if let Some(address) = address {
            let text = wide(address);
            WinHttpSetOption(handle, OPTION_RESOLUTION_HOSTNAME, text.as_ptr().cast(), text.len() as u32 - 1);
        }
        WinHttpSetStatusCallback(handle, Some(told), WINHTTP_CALLBACK_FLAG_ALL_NOTIFICATIONS, 0);
        // One header given the ordinary way, with the request.
        let first = wide("User-Agent: smuga\r\nX-First: given-with-the-request\r\n");
        let sent = WinHttpSendRequest(handle, first.as_ptr(), u32::MAX, null(), 0, 0, seen as usize);
        let error = GetLastError();
        let outcome = if sent == 0 {
            format!("sending FAILED: error {error}")
        } else if WinHttpReceiveResponse(handle, null_mut()) == 0 {
            format!("sent; no reply: error {}", GetLastError())
        } else {
            let (mut status, mut size) = (0u32, 4u32);
            WinHttpQueryHeaders(handle, QUERY_STATUS_NUMBER, null(), (&mut status as *mut u32).cast(), &mut size, null_mut());
            let (mut used, mut size) = (0u32, 4u32);
            WinHttpQueryOption(handle, WINHTTP_OPTION_HTTP_PROTOCOL_USED, (&mut used as *mut u32).cast(), &mut size);
            format!("sent; the reply's status {status}, in HTTP/{}", if used & WINHTTP_PROTOCOL_FLAG_HTTP2 != 0 { "2" } else { "1.1" })
        };
        if !(*seen).did.starts_with("the request was closed: Windows took") {
            WinHttpCloseHandle(handle);
        }
        WinHttpCloseHandle(connection);
        WinHttpCloseHandle(session);
        outcome
    };
    // SAFETY: allocated above and never freed.
    (outcome, unsafe { (*seen).clone() })
}

/// A listener on 127.0.0.1 that takes one connection, writes down what
/// arrives until the headers end (or two seconds pass), and answers 200.
fn listener() -> (u16, std::thread::JoinHandle<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("a port on 127.0.0.1");
    let port = listener.local_addr().expect("its port").port();
    listener.set_nonblocking(true).expect("non-blocking");
    let thread = std::thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(6);
        let mut stream = loop {
            match listener.accept() {
                Ok((stream, _)) => break stream,
                Err(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
                Err(_) => return "NOTHING CONNECTED".to_string(),
            }
        };
        let _ = stream.set_nonblocking(false);
        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
        let (mut got, mut buffer) = (Vec::new(), [0u8; 2048]);
        while !got.windows(4).any(|four| four == b"\r\n\r\n") {
            match stream.read(&mut buffer) {
                Ok(0) | Err(_) => break,
                Ok(count) => got.extend_from_slice(&buffer[..count]),
            }
        }
        let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
        if got.is_empty() {
            "connected, and NOT ONE BYTE came".to_string()
        } else {
            String::from_utf8_lossy(&got).lines().filter(|line| !line.is_empty()).collect::<Vec<_>>().join(" | ")
        }
    });
    (port, thread)
}

fn say(run: &str, outcome: &str, seen: &Seen, arrived: Option<&str>) {
    println!("{run}");
    println!("  the steps Windows told of: {}", seen.steps.iter().map(|&status| step(status)).collect::<Vec<_>>().join(", "));
    println!("  at \"sending the request\": {}", if seen.did.is_empty() { "the step was never told" } else { &seen.did });
    if seen.tls {
        println!("  the server's chain, asked for at that step: {}", if seen.chain.is_empty() { "the step was never told" } else { &seen.chain });
    }
    println!("  the request: {outcome}");
    if let Some(arrived) = arrived {
        println!("  what the listener got: {arrived}");
    }
}

fn main() {
    for (run, at) in [
        ("plain, nothing done", At::Nothing),
        ("plain, a header added at \"sending the request\"", At::AddHeader),
        ("plain, the request closed at \"sending the request\"", At::Close),
    ] {
        let (port, listening) = listener();
        let (outcome, seen) = request(false, "127.0.0.1", None, port, "/held", false, at);
        let arrived = listening.join().unwrap_or_default();
        say(run, &outcome, &seen, Some(&arrived));
    }
    let path = "/v1/servers/countries?limit=1";
    for (run, http2, at) in [
        ("TLS to Nord's API, HTTP/1.1, nothing done", false, At::Nothing),
        ("TLS to Nord's API, HTTP/1.1, a header added at \"sending the request\"", false, At::AddHeader),
        ("TLS to Nord's API, HTTP/1.1, the request closed at \"sending the request\"", false, At::Close),
        ("TLS to Nord's API, HTTP/2 offered, nothing done", true, At::Nothing),
        ("TLS to Nord's API, HTTP/2 offered, a header added at \"sending the request\"", true, At::AddHeader),
        ("TLS to Nord's API, HTTP/2 offered, the request closed at \"sending the request\"", true, At::Close),
    ] {
        let (outcome, seen) = request(true, "api.nordvpn.com", Some(NORD_API_ADDRESS), 443, path, http2, at);
        say(run, &outcome, &seen, None);
    }
}
