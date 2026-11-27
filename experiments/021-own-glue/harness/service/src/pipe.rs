//! The named pipe the tray and CLI talk to.
//!
//! Two pipes, same requests. The ordinary one admits programs of a user
//! signed in at this computer, and administrators. The other admits
//! administrators and SYSTEM only, so that requests needing an
//! administrator have a way in that other programs cannot crowd.
//! Nobody over the network reaches either.
//!
//! A connection carries one request and one reply, except `Watch`, which
//! keeps it and is sent the status each time it changes. A connection
//! that sends nothing, or does not take what it is sent, is cut after
//! five seconds.
//!
//! Each pipe is a fixed set of instances, each with its own thread, all
//! made when the service starts and kept until it ends. Nothing is
//! created per request (the first version made a pipe instance and two
//! threads for each, which was most of what the idle service did). The
//! instances exist for as long as the service runs, so the name is never
//! free for another program to take; and users are not granted the right
//! to add instances of their own.
//!
//! The ordinary pipe has four instances: a single program may hold two
//! at once and a sign-in session three; at most two may be watchers, one
//! per session, a later one taking the earlier one's place. So two
//! instances are always left for requests. The administrators' pipe has
//! two instances and no watchers.

use std::{
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc, Mutex,
    },
    time::{Duration, Instant},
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
const PER_SESSION: usize = 3;
const ORDINARY_INSTANCES: usize = 4;
const ADMIN_INSTANCES: usize = 2;
const WATCHERS: usize = 2;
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

fn create(name: &str, sddl: &str, first: bool, instances: usize) -> Result<HANDLE> {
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
            instances as u32,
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
            // The limit is on the line, wherever in a chunk it ends.
            if end > MAX_REQUEST {
                return None;
            }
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

/// Send one reply line. False if the client has gone or the write was
/// cut for taking too long.
fn send(pipe: HANDLE, reply: &Response) -> bool {
    let mut text = serde_json::to_string(reply).unwrap_or_default();
    text.push('\n');
    let mut written = 0u32;
    // SAFETY: the buffer and count outlive the call.
    unsafe { WriteFile(pipe, text.as_ptr(), text.len() as u32, &mut written, std::ptr::null_mut()) != 0 && written as usize == text.len() }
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

/// Where `Watch` gets the status from.
pub(crate) struct Feed {
    /// Block until the status is not version `seen` (0: any) and return
    /// it with its version; None once `stop` is set.
    pub(crate) next: Box<dyn Fn(u64, &AtomicBool) -> Option<(u64, Response)> + Send + Sync>,
    /// Make every waiting `next` look at its `stop` again.
    pub(crate) wake: Box<dyn Fn() + Send + Sync>,
}

/// One instance of the pipe and what it is doing.
struct Slot {
    pipe: Pipe,
    state: Mutex<Doing>,
    /// Set to end a watch on this instance.
    stop: AtomicBool,
}

#[derive(Default)]
struct Doing {
    /// (process, session) of the client being served, if any.
    who: Option<(u32, u32)>,
    watching: bool,
    /// When the read or write in progress is to be cut.
    deadline: Option<Instant>,
}

/// Start serving one pipe: `instances` threads, each with an instance,
/// and one more that cuts any read or write that outlasts its limit.
/// Returns once they are started. `ordinary` is the users' pipe, with
/// its limits and its watchers.
pub(crate) fn serve(
    name: &'static str,
    sddl: &str,
    ordinary: bool,
    handler: Arc<dyn Fn(Request, Caller) -> Response + Send + Sync>,
    feed: Arc<Feed>,
) -> Result<()> {
    let instances = if ordinary { ORDINARY_INSTANCES } else { ADMIN_INSTANCES };
    let mut slots = Vec::with_capacity(instances);
    for i in 0..instances {
        let handle = create(name, sddl, i == 0, instances)?;
        if handle == INVALID_HANDLE_VALUE {
            bail!("pipe instance {i} could not be created");
        }
        slots.push(Slot { pipe: Pipe(handle), state: Mutex::new(Doing::default()), stop: AtomicBool::new(false) });
    }
    let slots = Arc::new(slots);
    // The minder sleeps until a deadline is set, then until the nearest
    // one. With nothing in progress it does not wake at all.
    let (deadline_set, wake_minder) = mpsc::channel::<()>();
    let for_minder = slots.clone();
    std::thread::Builder::new().name("pipe-minder".into()).spawn(move || loop {
        let nearest = for_minder.iter().filter_map(|s| s.state.lock().ok()?.deadline).min();
        let woken = match nearest {
            None => wake_minder.recv().map_err(|_| ()),
            Some(at) => match wake_minder.recv_timeout(at.saturating_duration_since(Instant::now())) {
                Ok(()) | Err(mpsc::RecvTimeoutError::Timeout) => Ok(()),
                Err(mpsc::RecvTimeoutError::Disconnected) => Err(()),
            },
        };
        if woken.is_err() {
            return;
        }
        for slot in for_minder.iter() {
            // Held while cancelling: the worker clears the deadline under
            // the same lock before it starts anything else, so only the
            // read or write the deadline was set for can be cut.
            if let Ok(mut doing) = slot.state.lock() {
                if doing.deadline.is_some_and(|at| at <= Instant::now()) {
                    doing.deadline = None;
                    // SAFETY: the handle lives as long as the process.
                    unsafe { CancelIoEx(slot.pipe.0, std::ptr::null()) };
                }
            }
        }
    })?;
    for index in 0..instances {
        let (slots, handler, feed, deadline_set) = (slots.clone(), handler.clone(), feed.clone(), deadline_set.clone());
        std::thread::Builder::new().name("pipe".into()).spawn(move || {
            let slot = &slots[index];
            let limit = |on: bool| {
                if let Ok(mut doing) = slot.state.lock() {
                    doing.deadline = on.then(|| Instant::now() + REQUEST_TIME_LIMIT);
                }
                if on {
                    let _ = deadline_set.send(());
                }
            };
            loop {
                // SAFETY: our handle; "already connected" is success.
                let connected = unsafe { ConnectNamedPipe(slot.pipe.0, std::ptr::null_mut()) != 0 || GetLastError() == ERROR_PIPE_CONNECTED };
                if connected {
                    serve_one(&slots, index, ordinary, handler.as_ref(), &feed, &limit);
                } else {
                    // Should not happen; do not spin if it does.
                    std::thread::sleep(Duration::from_millis(200));
                }
                // Wait for the client to take the reply, but not for
                // ever: this too is cut at the limit.
                limit(true);
                // SAFETY: our handle.
                unsafe { FlushFileBuffers(slot.pipe.0) };
                limit(false);
                if let Ok(mut doing) = slot.state.lock() {
                    *doing = Doing::default();
                }
                slot.stop.store(false, Ordering::Relaxed);
                // SAFETY: our handle; the client's end is closed by this,
                // and the instance is ready for the next client.
                unsafe { DisconnectNamedPipe(slot.pipe.0) };
            }
        })?;
    }
    Ok(())
}

/// A request from its line. Everything a user's program can make the
/// service interpret goes through here.
fn parse(line: &str) -> serde_json::Result<Request> {
    serde_json::from_str(line)
}

/// One client on one instance, from its request to the last line sent.
fn serve_one(
    slots: &[Slot],
    index: usize,
    ordinary: bool,
    handler: &(dyn Fn(Request, Caller) -> Response + Send + Sync),
    feed: &Feed,
    limit: &dyn Fn(bool),
) {
    let slot = &slots[index];
    let who = client_of(slot.pipe.0);
    let others = |test: &dyn Fn(&Doing) -> bool| {
        slots.iter().enumerate().filter(|(i, s)| *i != index && s.state.lock().is_ok_and(|d| test(&d))).count()
    };
    if ordinary
        && (others(&|d| d.who.is_some_and(|w| w.0 == who.0)) >= PER_PROGRAM || others(&|d| d.who.is_some_and(|w| w.1 == who.1)) >= PER_SESSION)
    {
        // Already holding its share: turned away without a reply.
        return;
    }
    if let Ok(mut doing) = slot.state.lock() {
        doing.who = Some(who);
    }
    limit(true);
    let line = read_line(slot.pipe.0);
    limit(false);
    let Some(line) = line else { return };
    let request = parse(&line);
    if !matches!(request, Ok(Request::Watch)) || !ordinary {
        let reply = match request {
            Ok(request) => handler(request, caller(slot.pipe.0)),
            Err(_) => Response::Refused("request not understood".into()),
        };
        limit(true);
        send(slot.pipe.0, &reply);
        limit(false);
        return;
    }
    // A watcher. Any earlier one from the same sign-in session is ended:
    // it is most likely a tray that has gone, which we would otherwise
    // only notice at the next change.
    for (i, other) in slots.iter().enumerate() {
        if i != index && other.state.lock().is_ok_and(|d| d.watching && d.who.is_some_and(|w| w.1 == who.1)) {
            other.stop.store(true, Ordering::Relaxed);
        }
    }
    (feed.wake)();
    if others(&|d| d.watching && d.who.is_some_and(|w| w.1 != who.1)) >= WATCHERS {
        limit(true);
        send(slot.pipe.0, &Response::Refused("too many watchers".into()));
        limit(false);
        return;
    }
    if let Ok(mut doing) = slot.state.lock() {
        doing.watching = true;
    }
    let mut seen = 0;
    while let Some((version, status)) = (feed.next)(seen, &slot.stop) {
        // A client that does not take what it is sent is cut like one
        // that sends nothing.
        limit(true);
        let sent = send(slot.pipe.0, &status);
        limit(false);
        if !sent {
            return;
        }
        seen = version;
    }
}

#[cfg(test)]
#[path = "pipe_tests.rs"]
mod tests;
