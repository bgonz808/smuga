//! The tray's end of the pipe: one request, one reply, per connection.

use std::path::PathBuf;

use anyhow::{bail, Context, Result};
use windows_sys::Win32::{
    Foundation::{CloseHandle, GetLastError, ERROR_PIPE_BUSY, HANDLE, INVALID_HANDLE_VALUE},
    Storage::FileSystem::{CreateFileW, ReadFile, WriteFile, OPEN_EXISTING},
    System::{
        Pipes::{GetNamedPipeServerProcessId, WaitNamedPipeW},
        Threading::{OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION},
    },
};

use crate::proto::{Request, Response, MAX_REPLY, PIPE, PIPE_ADMIN};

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

/// Any program may create a pipe with our pipe's name if the service is
/// not running. So before believing a reply, check that the program at
/// the other end is the installed service: a file only administrators
/// can replace.
fn check_server(pipe: &Pipe) -> Result<()> {
    let mut pid = 0u32;
    let mut path = [0u16; 520];
    let mut length = path.len() as u32;
    // SAFETY: out-parameters sized as passed; the process handle is closed.
    unsafe {
        if GetNamedPipeServerProcessId(pipe.0, &mut pid) == 0 {
            bail!("cannot tell which program owns the pipe");
        }
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if process.is_null() {
            bail!("cannot look at the program that owns the pipe");
        }
        let ok = QueryFullProcessImageNameW(process, 0, path.as_mut_ptr(), &mut length);
        CloseHandle(process);
        if ok == 0 {
            bail!("cannot read the path of the program that owns the pipe");
        }
    }
    let actual = String::from_utf16_lossy(&path[..length as usize]);
    let expected = install_dir().join("smuga-service.exe");
    if !actual.eq_ignore_ascii_case(&expected.to_string_lossy()) {
        bail!("the pipe is owned by another program: {actual}");
    }
    Ok(())
}

pub(crate) fn request(request: &Request) -> Result<Response> {
    // What needs an administrator goes by the administrators' pipe.
    let pipe = open(matches!(request, Request::KillSwitch { .. }))?;
    check_server(&pipe)?;
    let mut line = serde_json::to_string(request)?;
    line.push('\n');
    let mut count = 0u32;
    // SAFETY: buffers and counts outlive the calls.
    unsafe {
        if WriteFile(pipe.0, line.as_ptr(), line.len() as u32, &mut count, std::ptr::null_mut()) == 0 {
            bail!("could not send: {}", std::io::Error::last_os_error());
        }
    }
    let mut reply = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        // SAFETY: as above.
        if unsafe { ReadFile(pipe.0, chunk.as_mut_ptr(), chunk.len() as u32, &mut count, std::ptr::null_mut()) } == 0 || count == 0 {
            bail!("the service closed the connection without a reply");
        }
        reply.extend_from_slice(&chunk[..count as usize]);
        if let Some(end) = reply.iter().position(|b| *b == b'\n') {
            reply.truncate(end);
            break;
        }
        if reply.len() > MAX_REPLY {
            bail!("the reply is too long");
        }
    }
    serde_json::from_slice(&reply).context("the reply was not understood")
}
