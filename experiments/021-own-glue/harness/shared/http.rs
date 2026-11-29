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
use windows_sys::Win32::Foundation::GetLastError;
use windows_sys::Win32::Networking::WinHttp::{
    WinHttpCloseHandle, WinHttpConnect, WinHttpOpen, WinHttpOpenRequest, WinHttpQueryHeaders, WinHttpReadData,
    WinHttpReceiveResponse, WinHttpSendRequest, WinHttpSetOption, WinHttpSetTimeouts,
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
}

pub(crate) struct Reply {
    /// The server's Date header, if it sent one.
    #[allow(dead_code)]
    pub(crate) date: Option<String>,
    pub(crate) body: Vec<u8>,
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

        check(WinHttpSendRequest(request.0, std::ptr::null(), 0, std::ptr::null(), 0, 0, 0), "sending the request")?;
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
                return Ok(Reply { date, body });
            }
            body.extend_from_slice(&chunk[..read as usize]);
            if body.len() > MAX_REPLY {
                bail!("the reply was longer than {MAX_REPLY} bytes");
            }
        }
    }
}
