//! One HTTPS GET through Windows' own client (WinHTTP), which uses the
//! system's TLS and certificate store. The tray asks Nord for the country
//! list and nothing else, so it carries no HTTP or TLS library of its own.

use std::ffi::c_void;

use anyhow::{bail, Result};
use windows_sys::Win32::Foundation::GetLastError;
use windows_sys::Win32::Networking::WinHttp::{
    WinHttpCloseHandle, WinHttpConnect, WinHttpOpen, WinHttpOpenRequest, WinHttpQueryHeaders, WinHttpReadData,
    WinHttpReceiveResponse, WinHttpSendRequest, WinHttpSetOption, WinHttpSetTimeouts,
};

// Declared here so the meaning of each number is on the page.
const ACCESS_AUTOMATIC_PROXY: u32 = 4;
const FLAG_SECURE: u32 = 0x0080_0000;
const OPTION_DECOMPRESSION: u32 = 118;
const DECOMPRESS_GZIP_AND_DEFLATE: u32 = 3;
const OPTION_REDIRECT_POLICY: u32 = 88;
const REDIRECT_NEVER: u32 = 0;
const QUERY_STATUS_NUMBER: u32 = 19 | 0x2000_0000;
const TIMEOUT_MS: i32 = 15_000;
/// Longest reply accepted. Nord's country list is about 56 KB.
const MAX_REPLY: usize = 1024 * 1024;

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
        bail!("{what}: error {}", unsafe { GetLastError() });
    }
    Ok(())
}

/// GET `https://host/path` and return the body. Certificates are checked
/// by Windows; redirects are not followed; anything but 200 is an error.
pub(crate) fn get(host: &str, path: &str) -> Result<Vec<u8>> {
    unsafe {
        let session = Handle::new(
            WinHttpOpen(wide("smuga").as_ptr(), ACCESS_AUTOMATIC_PROXY, std::ptr::null(), std::ptr::null(), 0),
            "starting a web session",
        )?;
        check(WinHttpSetTimeouts(session.0, TIMEOUT_MS, TIMEOUT_MS, TIMEOUT_MS, TIMEOUT_MS), "setting time limits")?;
        let connection = Handle::new(WinHttpConnect(session.0, wide(host).as_ptr(), 443, 0), "naming the server")?;
        let request = Handle::new(
            WinHttpOpenRequest(
                connection.0,
                wide("GET").as_ptr(),
                wide(path).as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                FLAG_SECURE,
            ),
            "preparing the request",
        )?;
        let set = |option: u32, value: u32| {
            WinHttpSetOption(request.0, option, (&value as *const u32).cast(), 4)
        };
        check(set(OPTION_REDIRECT_POLICY, REDIRECT_NEVER), "refusing redirects")?;
        // Smaller transfer when it works; harmless when it does not.
        let _ = set(OPTION_DECOMPRESSION, DECOMPRESS_GZIP_AND_DEFLATE);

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

        let mut body = Vec::new();
        let mut chunk = [0u8; 16 * 1024];
        loop {
            let mut read = 0u32;
            check(WinHttpReadData(request.0, chunk.as_mut_ptr().cast(), chunk.len() as u32, &mut read), "reading the reply")?;
            if read == 0 {
                return Ok(body);
            }
            body.extend_from_slice(&chunk[..read as usize]);
            if body.len() > MAX_REPLY {
                bail!("the reply was longer than {MAX_REPLY} bytes");
            }
        }
    }
}
