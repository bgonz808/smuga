//! The named pipe the tray and CLI talk to.
//!
//! Two pipes, same requests. The ordinary one admits programs of a user
//! signed in at this computer, and administrators. The other admits
//! administrators and SYSTEM only, so that requests needing an
//! administrator have a way in that other programs cannot crowd.
//! Nobody over the network reaches either.
//!
//! Each connection carries one request and one reply. A connection that
//! sends nothing is cut after five seconds. Each pipe has at most eight
//! connections at once; on the ordinary one a single program may hold
//! two of them and a single sign-in session four.

use std::{
    sync::{mpsc, Arc, Mutex},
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
            GetNamedPipeClientProcessId, GetNamedPipeClientSessionId,
            ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, ImpersonateNamedPipeClient, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_TYPE_BYTE, PIPE_WAIT,
        },
        Threading::{GetCurrentThread, OpenThreadToken},
        IO::CancelIoEx,
    },
};

use crate::proto::{Request, Response, MAX_REPLY, MAX_REQUEST};

/// Network logons (NU): refused, ahead of everything else; the pipe
/// also rejects remote clients by itself. SYSTEM and administrators:
/// everything. Interactive users (IU): read and write data only. The mask is spelled out because the usual
/// "generic write" includes the right to create further instances of the
/// pipe, which would let a user's program pose as the service.
///   0x1 read data, 0x2 write data, 0x8 read extended attributes,
///   0x80 read attributes, 0x100 write attributes,
///   0x20000 read permissions, 0x100000 synchronize.
pub(crate) const USER_SDDL: &str = "D:P(D;;GA;;;NU)(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x12018b;;;IU)";
/// The administrators' pipe: no entry for users at all.
pub(crate) const ADMIN_SDDL: &str = "D:P(D;;GA;;;NU)(A;;GA;;;SY)(A;;GA;;;BA)";
const PER_PROGRAM: usize = 2;
const PER_SESSION: usize = 4;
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

fn create(name: &str, sddl: &str, first: bool) -> Result<HANDLE> {
    let mut descriptor = std::ptr::null_mut();
    // SAFETY: NUL-terminated SDDL; the descriptor is freed below, after
    // the pipe that copies it is created.
    unsafe {
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(wide(sddl).as_ptr(), 1, &mut descriptor, std::ptr::null_mut())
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
            wide(name).as_ptr(),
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

/// The process and sign-in session at the other end; zeros if Windows
/// will not say.
fn client_of(pipe: HANDLE) -> (u32, u32) {
    let (mut process, mut session) = (0u32, 0u32);
    // SAFETY: plain out-parameters.
    unsafe {
        GetNamedPipeClientProcessId(pipe, &mut process);
        GetNamedPipeClientSessionId(pipe, &mut session);
    }
    (process, session)
}

/// Serve requests on one pipe until the process ends. With `limits`, a
/// program or session already holding its share is turned away at once.
pub(crate) fn serve(
    name: &str,
    sddl: &str,
    limits: bool,
    handler: Arc<dyn Fn(Request, Caller) -> Response + Send + Sync>,
) -> Result<()> {
    let mut first = true;
    // (process, session) of each open connection.
    let open: Arc<Mutex<Vec<(u32, u32)>>> = Arc::new(Mutex::new(Vec::new()));
    loop {
        let handle_value = create(name, sddl, first)?;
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
        let who = client_of(pipe.0);
        let over = limits
            && open.lock().is_ok_and(|list| {
                list.iter().filter(|c| c.0 == who.0).count() >= PER_PROGRAM
                    || list.iter().filter(|c| c.1 == who.1).count() >= PER_SESSION
            });
        if over {
            // SAFETY: nobody else has the handle.
            unsafe {
                DisconnectNamedPipe(pipe.0);
                CloseHandle(pipe.0);
            }
            continue;
        }
        if let Ok(mut list) = open.lock() {
            list.push(who);
        }
        let open_list = open.clone();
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
            if let Ok(mut list) = open_list.lock() {
                if let Some(at) = list.iter().position(|c| *c == who) {
                    list.swap_remove(at);
                }
            }
        });
    }
}
