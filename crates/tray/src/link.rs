//! The tray's end of the pipe: one request and one reply per connection,
//! and one connection kept open on which the service sends the status
//! each time it changes.

use std::path::PathBuf;

use anyhow::{bail, Context, Result};
use windows_sys::Win32::{
    Foundation::{CloseHandle, GetLastError, ERROR_PIPE_BUSY, HANDLE, INVALID_HANDLE_VALUE},
    Storage::FileSystem::{CreateFileW, ReadFile, WriteFile, OPEN_EXISTING},
    System::{
        Pipes::{GetNamedPipeServerProcessId, WaitNamedPipeW},
    },
};

use crate::proto::{Request, Response, MAX_REPLY, PIPE, PIPE_ADMIN};

const SERVICE_NAME: &str = "smuga-poc";
/// Read and write data, nothing more: the pipe grants users no more.
const ACCESS: u32 = 0x1 | 0x2 | 0x80 | 0x0010_0000;
/// Let the service see who we are, but not act as us.
const IDENTIFY_ONLY: u32 = 0x0010_0000 | 0x0001_0000;

pub(crate) fn install_dir() -> PathBuf {
    PathBuf::from(std::env::var_os("ProgramFiles").unwrap_or_else(|| r"C:\Program Files".into())).join("smuga-poc")
}

struct Pipe(HANDLE);
impl Drop for Pipe {
    fn drop(&mut self) {
        // SAFETY: our handle, closed once.
        unsafe { CloseHandle(self.0) };
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn open(admin: bool) -> Result<Pipe> {
    let name = wide(if admin { PIPE_ADMIN } else { PIPE });
    for _ in 0..3 {
        // SAFETY: NUL-terminated name; no template or security attributes.
        let handle = unsafe {
            CreateFileW(name.as_ptr(), ACCESS, 0, std::ptr::null(), OPEN_EXISTING, IDENTIFY_ONLY, std::ptr::null_mut())
        };
        if handle != INVALID_HANDLE_VALUE {
            return Ok(Pipe(handle));
        }
        // SAFETY: no arguments.
        if unsafe { GetLastError() } != ERROR_PIPE_BUSY {
            bail!("{}", std::io::Error::last_os_error());
        }
        // SAFETY: NUL-terminated name.
        unsafe { WaitNamedPipeW(name.as_ptr(), 2000) };
    }
    bail!("the service is busy")
}

/// The process the service manager says is running our service, or
/// None if it is not running. Any signed-in user may ask this. Only
/// administrators can register or change a service, so the answer can
/// be believed.
fn service_process() -> Option<u32> {
    use windows_sys::Win32::System::Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatusEx, SC_MANAGER_CONNECT, SC_STATUS_PROCESS_INFO,
        SERVICE_QUERY_STATUS, SERVICE_STATUS_PROCESS,
    };
    // SAFETY: NUL-terminated name; the buffer is the struct the call
    // fills; both handles are closed.
    unsafe {
        let manager = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
        if manager.is_null() {
            return None;
        }
        let service = OpenServiceW(manager, wide(SERVICE_NAME).as_ptr(), SERVICE_QUERY_STATUS);
        let mut found = None;
        if !service.is_null() {
            let mut status: SERVICE_STATUS_PROCESS = std::mem::zeroed();
            let mut needed = 0u32;
            let size = std::mem::size_of::<SERVICE_STATUS_PROCESS>() as u32;
            if QueryServiceStatusEx(service, SC_STATUS_PROCESS_INFO, (&mut status as *mut SERVICE_STATUS_PROCESS).cast(), size, &mut needed) != 0
                && status.dwProcessId != 0
            {
                found = Some(status.dwProcessId);
            }
            CloseServiceHandle(service);
        }
        CloseServiceHandle(manager);
        found
    }
}

/// Any program may create a pipe with our pipe's name if the service is
/// not running. So before believing a reply, check that the process at
/// the other end is the one the service manager is running as our
/// service.
///
/// The first version opened the process to read its path. Windows does
/// not let an unelevated program open a SYSTEM process, so that failed
/// for every real user.
fn check_server(pipe: &Pipe) -> Result<()> {
    let mut owner = 0u32;
    // SAFETY: plain out-parameter.
    if unsafe { GetNamedPipeServerProcessId(pipe.0, &mut owner) } == 0 {
        bail!("cannot tell which program owns the pipe");
    }
    match service_process() {
        None => bail!("the service is not running"),
        Some(service) if service != owner => bail!("the pipe is owned by another program (process {owner})"),
        Some(_) => Ok(()),
    }
}

fn send(pipe: &Pipe, request: &Request) -> Result<()> {
    let mut line = serde_json::to_string(request)?.into_bytes();
    line.push(b'\n');
    let mut count = 0u32;
    // SAFETY: the buffer and count outlive the call.
    let sent = unsafe { WriteFile(pipe.0, line.as_ptr(), line.len() as u32, &mut count, std::ptr::null_mut()) } != 0;
    let why = std::io::Error::last_os_error();
    // A request may carry the service's key: no copy of it is left here.
    line.fill(0);
    std::hint::black_box(&line);
    if !sent {
        bail!("could not send: {why}");
    }
    Ok(())
}

/// The next line the service sends. `pending` carries what has been read
/// beyond it, for the next call. Blocks until a whole line is there.
fn read_reply(pipe: &Pipe, pending: &mut Vec<u8>) -> Result<Response> {
    let mut chunk = [0u8; 1024];
    loop {
        if let Some(end) = pending.iter().position(|b| *b == b'\n') {
            let line: Vec<u8> = pending.drain(..=end).collect();
            return serde_json::from_slice(&line[..end]).context("the reply was not understood");
        }
        if pending.len() > MAX_REPLY {
            bail!("the reply is too long");
        }
        let mut count = 0u32;
        // SAFETY: the buffer and count outlive the call.
        if unsafe { ReadFile(pipe.0, chunk.as_mut_ptr(), chunk.len() as u32, &mut count, std::ptr::null_mut()) } == 0 || count == 0 {
            bail!("the service closed the connection");
        }
        pending.extend_from_slice(&chunk[..count as usize]);
    }
}

pub(crate) fn request(request: &Request) -> Result<Response> {
    // What needs an administrator goes by the administrators' pipe.
    let pipe = open(matches!(
        request,
        Request::KillSwitch { .. } | Request::Dns { .. } | Request::Locate { list: true, .. } | Request::Key { .. } | Request::Option { .. } | Request::RemoveDriver
    ))?;
    check_server(&pipe)?;
    send(&pipe, request)?;
    read_reply(&pipe, &mut Vec::new())
}

/// Ask to be sent the status now and at every change, and hand each one
/// to `each` as it arrives. Returns only when the connection ends: the
/// service stopped, refused, or took a newer watcher from this session.
/// Costs nothing while nothing changes: the thread sleeps in the read.
pub(crate) fn watch(each: &mut dyn FnMut(crate::proto::Status)) -> Result<()> {
    let pipe = open(false)?;
    check_server(&pipe)?;
    send(&pipe, &Request::Watch)?;
    let mut pending = Vec::new();
    loop {
        match read_reply(&pipe, &mut pending)? {
            Response::Status(status) => each(status),
            Response::Refused(why) => bail!("the service would not send changes: {why}"),
            Response::Accepted => {}
        }
    }
}
