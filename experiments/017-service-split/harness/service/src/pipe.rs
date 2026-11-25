//! The named pipe the tray and CLI talk to.
//!
//! Who may connect: programs of a user signed in at this computer, and
//! administrators. Nobody over the network. Each connection carries one
//! request and one reply. A connection that sends nothing is cut after
//! five seconds, and at most eight are open at once, so a stuck or
//! hostile client cannot hold the pipe.

use std::{
    sync::{mpsc, Arc},
    time::Duration,
};

use anyhow::{bail, Result};
use windows_sys::Win32::{
    Foundation::{
        CloseHandle, GetLastError, LocalFree, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, HANDLE, INVALID_HANDLE_VALUE,
    },
    Security::{
        Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW, CheckTokenMembership, CreateWellKnownSid,
        RevertToSelf, WinBuiltinAdministratorsSid, SECURITY_ATTRIBUTES, TOKEN_QUERY,
    },
    Storage::FileSystem::{
        FlushFileBuffers, ReadFile, WriteFile, FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX,
    },
    System::{
        Pipes::{
            ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, ImpersonateNamedPipeClient, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_TYPE_BYTE, PIPE_WAIT,
        },
        Threading::{GetCurrentThread, OpenThreadToken},
        IO::CancelIoEx,
    },
};

use crate::proto::{Request, Response, MAX_REPLY, MAX_REQUEST, PIPE};

/// SYSTEM and administrators: everything. Interactive users (IU): read
/// and write data only. The mask is spelled out because the usual
/// "generic write" includes the right to create further instances of the
/// pipe, which would let a user's program pose as the service.
///   0x1 read data, 0x2 write data, 0x8 read extended attributes,
///   0x80 read attributes, 0x100 write attributes,
///   0x20000 read permissions, 0x100000 synchronize.
const PIPE_SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x12018b;;;IU)";
const MAX_INSTANCES: u32 = 8;
const REQUEST_TIME_LIMIT: Duration = Duration::from_secs(5);

/// What the service knows about who sent a request.
pub(crate) struct Caller {
    /// An administrator running elevated (or SYSTEM).
    pub(crate) elevated: bool,
}

struct Pipe(HANDLE);
// SAFETY: a pipe handle may be used from any thread.
unsafe impl Send for Pipe {}
unsafe impl Sync for Pipe {}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn create(first: bool) -> Result<HANDLE> {
    let mut descriptor = std::ptr::null_mut();
    // SAFETY: NUL-terminated SDDL; the descriptor is freed below, after
    // the pipe that copies it is created.
    unsafe {
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(wide(PIPE_SDDL).as_ptr(), 1, &mut descriptor, std::ptr::null_mut())
            == 0
        {
            bail!("pipe permissions could not be built: {}", std::io::Error::last_os_error());
        }
        let attributes = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor,
            bInheritHandle: 0,
        };
        let handle = CreateNamedPipeW(
            wide(PIPE).as_ptr(),
            // "First instance" fails if the name is already taken, so we
            // never join a pipe some other program created.
            PIPE_ACCESS_DUPLEX | if first { FILE_FLAG_FIRST_PIPE_INSTANCE } else { 0 },
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            MAX_INSTANCES,
            MAX_REPLY as u32,
            MAX_REQUEST as u32,
            0,
            &attributes,
        );
        let error = GetLastError();
        LocalFree(descriptor);
        if handle == INVALID_HANDLE_VALUE {
            if error == ERROR_PIPE_BUSY {
                return Ok(INVALID_HANDLE_VALUE);
            }
            bail!("pipe could not be created: {}", std::io::Error::from_raw_os_error(error as i32));
        }
        Ok(handle)
    }
}

/// One line, without its newline; None if it is too long, not UTF-8, or
/// the client went away.
fn read_line(pipe: HANDLE) -> Option<String> {
    let mut line = Vec::new();
    let mut chunk = [0u8; 256];
    loop {
        let mut got = 0u32;
        // SAFETY: the buffer and count outlive the call.
        if unsafe { ReadFile(pipe, chunk.as_mut_ptr(), chunk.len() as u32, &mut got, std::ptr::null_mut()) } == 0 || got == 0 {
            return None;
        }
        line.extend_from_slice(&chunk[..got as usize]);
        if let Some(end) = line.iter().position(|b| *b == b'\n') {
            line.truncate(end);
            return String::from_utf8(line).ok();
        }
        if line.len() > MAX_REQUEST {
            return None;
        }
    }
}

/// Whether the program at the other end runs as an elevated administrator.
/// Call after reading from the pipe. The client lets us identify it, not
/// act as it.
fn caller(pipe: HANDLE) -> Caller {
    let mut elevated = 0i32;
    // SAFETY: impersonation is undone before returning; the token handle
    // is closed; the SID buffer is the documented maximum size.
    unsafe {
        if ImpersonateNamedPipeClient(pipe) != 0 {
            let mut token: HANDLE = std::ptr::null_mut();
            let opened = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token);
            RevertToSelf();
            if opened != 0 {
                let mut sid = [0u8; 68];
                let mut size = sid.len() as u32;
                if CreateWellKnownSid(WinBuiltinAdministratorsSid, std::ptr::null_mut(), sid.as_mut_ptr().cast(), &mut size) != 0 {
                    // True only if the group is enabled in the token: an
                    // administrator who is not elevated does not count.
                    CheckTokenMembership(token, sid.as_mut_ptr().cast(), &mut elevated);
                }
                CloseHandle(token);
            }
        }
    }
    Caller { elevated: elevated != 0 }
}

fn handle(pipe: &Pipe, handler: &(dyn Fn(Request, Caller) -> Response + Send + Sync)) {
    let Some(line) = read_line(pipe.0) else { return };
    let who = caller(pipe.0);
    let reply = match serde_json::from_str::<Request>(&line) {
        Ok(request) => handler(request, who),
        Err(_) => Response::Refused("request not understood".into()),
    };
    let mut text = serde_json::to_string(&reply).unwrap_or_default();
    text.push('\n');
    let mut written = 0u32;
    // SAFETY: the buffer and count outlive the calls.
    unsafe {
        WriteFile(pipe.0, text.as_ptr(), text.len() as u32, &mut written, std::ptr::null_mut());
        FlushFileBuffers(pipe.0);
    }
}

/// Serve requests until the process ends.
pub(crate) fn serve(handler: Arc<dyn Fn(Request, Caller) -> Response + Send + Sync>) -> Result<()> {
    let mut first = true;
    loop {
        let handle_value = create(first)?;
        if handle_value == INVALID_HANDLE_VALUE {
            // All instances busy: wait for one to finish.
            std::thread::sleep(Duration::from_millis(100));
            continue;
        }
        first = false;
        // SAFETY: our handle; "already connected" is success.
        let connected =
            unsafe { ConnectNamedPipe(handle_value, std::ptr::null_mut()) != 0 || GetLastError() == ERROR_PIPE_CONNECTED };
        let pipe = Arc::new(Pipe(handle_value));
        if !connected {
            // SAFETY: nobody else has the handle.
            unsafe { CloseHandle(pipe.0) };
            continue;
        }
        let (done, finished) = mpsc::channel::<()>();
        let (for_work, handler) = (pipe.clone(), handler.clone());
        std::thread::spawn(move || {
            handle(&for_work, handler.as_ref());
            let _ = done.send(());
        });
        // The minder: cut a request that takes too long, then close.
        std::thread::spawn(move || {
            if finished.recv_timeout(REQUEST_TIME_LIMIT).is_err() {
                // SAFETY: the handle is open until this thread closes it.
                unsafe { CancelIoEx(pipe.0, std::ptr::null()) };
                let _ = finished.recv();
            }
            // SAFETY: the worker thread has finished with the handle.
            unsafe {
                DisconnectNamedPipe(pipe.0);
                CloseHandle(pipe.0);
            }
        });
    }
}
