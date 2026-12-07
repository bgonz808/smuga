//! Giving the service its key.
//!
//! The service takes a key from an administrator and from nobody else
//! (its administrators' pipe, `Request::Key`): whoever gives the key
//! says whose account this computer's VPN is. There are two ways there.
//!
//! This program already runs as an administrator: straight to the
//! service.
//!
//! It does not, which is the ordinary case, and is why the token was
//! exchanged and Nord's reply read without an administrator's rights:
//! it starts itself once more, elevated (Windows asks the person), and
//! passes the key to that copy over a pipe made for the one occasion.
//!
//!   - The pipe's name is 128 random bits, made as the first of that
//!     name: nobody can have made it beforehand, and nobody who has
//!     not been told the name finds it.
//!   - Only administrators and SYSTEM may open it; and the key is sent
//!     only if the process that did open it is the one just started.
//!   - The elevated copy lets the other end see who it is and not act
//!     as it (experiment 034: a program that opens a lesser one's pipe
//!     without saying so lends it its own rights). It takes a key only
//!     from a process that is this same program file.
//!
//! No copy of the key is kept for the user: it is in this program's
//! memory until given, then overwritten.

use std::ptr::{null, null_mut};
use std::time::{Duration, Instant};

use windows_sys::Win32::{
    Foundation::{CloseHandle, GetLastError, LocalFree, HANDLE, INVALID_HANDLE_VALUE},
    Security::{Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW, Cryptography::BCryptGenRandom, SECURITY_ATTRIBUTES},
    Storage::FileSystem::{CreateFileW, FlushFileBuffers, ReadFile, WriteFile, OPEN_EXISTING},
    System::{
        Pipes::{ConnectNamedPipe, CreateNamedPipeW, GetNamedPipeClientProcessId, GetNamedPipeServerProcessId},
        Threading::{GetProcessId, OpenProcess, QueryFullProcessImageNameW, WaitForSingleObject},
    },
    UI::Shell::{IsUserAnAdmin, ShellExecuteExW, SHELLEXECUTEINFOW},
};

use crate::link;
use crate::proto::{Request, Response};

const PIPE_PREFIX: &str = r"\\.\pipe\smuga-key-";
/// How long the person has to answer Windows' question.
const FOR_THE_PROMPT: Duration = Duration::from_secs(180);
/// How long the elevated copy has to give the key to the service.
const FOR_THE_GIVING: Duration = Duration::from_secs(30);

// Declared here so the meaning of each number is on the page.
const GENERIC_READ_WRITE: u32 = 0x8000_0000 | 0x4000_0000;
const PIPE_ACCESS_DUPLEX: u32 = 3;
const FIRST_OF_ITS_NAME: u32 = 0x0008_0000;
/// Calls on the pipe answer at once, with or without what was asked.
const PIPE_NOWAIT: u32 = 1;
const PIPE_REJECT_REMOTE_CLIENTS: u32 = 8;
/// "The flags that follow say how far the server may act as me."
const SECURITY_SQOS_PRESENT: u32 = 0x0010_0000;
/// "It may see who I am; it may not act as me."
const SECURITY_IDENTIFICATION: u32 = 0x0001_0000;
const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
const SEE_MASK_NOCLOSEPROCESS: u32 = 0x40;
const USE_SYSTEM_PREFERRED_RNG: u32 = 2;
const ERROR_NO_DATA: u32 = 232;
const ERROR_PIPE_CONNECTED: u32 = 535;
const ERROR_PIPE_LISTENING: u32 = 536;
const ERROR_CANCELLED: u32 = 1223;

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(Some(0)).collect()
}

fn wipe(bytes: &mut [u8]) {
    bytes.fill(0);
    std::hint::black_box(bytes);
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Closes a handle when dropped.
struct Held(HANDLE);
impl Drop for Held {
    fn drop(&mut self) {
        // SAFETY: a handle of ours, closed once.
        unsafe { CloseHandle(self.0) };
    }
}

/// Straight to the service, on its administrators' pipe.
fn to_service(key: &[u8; 32]) -> Result<(), String> {
    let request = Request::Key { key: hex(key) };
    let answer = link::request(&request);
    if let Request::Key { key } = request {
        wipe(&mut key.into_bytes());
    }
    match answer {
        Ok(Response::Accepted) => Ok(()),
        Ok(Response::Refused(why)) => Err(why),
        Ok(Response::Status(_)) => Err("the service answered something else than was asked".to_owned()),
        Err(e) => Err(format!("the service could not be asked: {e:#}")),
    }
}

/// Give the service `key`: straight, if this program runs as an
/// administrator; otherwise through a copy of itself that does.
pub(crate) fn give(key: &[u8; 32]) -> Result<(), String> {
    // SAFETY: no arguments.
    if unsafe { IsUserAnAdmin() } != 0 {
        return to_service(key);
    }
    hand_over(key)
}

/// The program file a process runs, lower-cased, as Windows names it.
fn image_of(process: u32) -> Option<String> {
    // SAFETY: the handle is checked and closed; the buffer is of the length given.
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, process);
        if handle.is_null() {
            return None;
        }
        let handle = Held(handle);
        let (mut name, mut length) = ([0u16; 1024], 1024u32);
        (QueryFullProcessImageNameW(handle.0, 0, name.as_mut_ptr(), &mut length) != 0).then(|| String::from_utf16_lossy(&name[..length as usize]).to_lowercase())
    }
}

/// Not elevated: start this program again elevated, and pass it the key.
fn hand_over(key: &[u8; 32]) -> Result<(), String> {
    let mut random = [0u8; 16];
    // SAFETY: a buffer of the length given.
    if unsafe { BCryptGenRandom(null_mut(), random.as_mut_ptr(), random.len() as u32, USE_SYSTEM_PREFERRED_RNG) } != 0 {
        return Err("no name could be made for the pipe to the elevated copy".to_owned());
    }
    let name = hex(&random);
    // SAFETY: NUL-terminated strings; the descriptor is freed once the
    // pipe, which copies it, has been made; the handle is held to the end.
    let pipe = unsafe {
        let mut descriptor = null_mut();
        // SYSTEM and administrators, and nothing from anywhere else.
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(wide("D:P(A;;GA;;;SY)(A;;GA;;;BA)").as_ptr(), 1, &mut descriptor, null_mut()) == 0 {
            return Err(format!("the pipe's permissions could not be written: error {}", GetLastError()));
        }
        let attributes = SECURITY_ATTRIBUTES { nLength: size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: descriptor, bInheritHandle: 0 };
        let pipe = CreateNamedPipeW(wide(&format!("{PIPE_PREFIX}{name}")).as_ptr(), PIPE_ACCESS_DUPLEX | FIRST_OF_ITS_NAME, PIPE_NOWAIT | PIPE_REJECT_REMOTE_CLIENTS, 1, 512, 512, 0, &attributes);
        let error = GetLastError();
        LocalFree(descriptor);
        if pipe == INVALID_HANDLE_VALUE {
            return Err(format!("the pipe to the elevated copy could not be made: error {error}"));
        }
        Held(pipe)
    };

    println!("Windows now asks whether smuga may run as an administrator: that is what gives the key to the service.");
    let own = std::env::current_exe().map_err(|e| format!("this program's own file could not be found: {e}"))?;
    let (verb, file, arguments) = (wide("runas"), wide(&own.to_string_lossy()), wide(&format!("key --give {name}")));
    // SAFETY: a zeroed structure is a valid one; the strings outlive the
    // call; the process's handle is held to the end.
    let child = unsafe {
        let mut start: SHELLEXECUTEINFOW = std::mem::zeroed();
        start.cbSize = size_of::<SHELLEXECUTEINFOW>() as u32;
        start.fMask = SEE_MASK_NOCLOSEPROCESS;
        start.lpVerb = verb.as_ptr();
        start.lpFile = file.as_ptr();
        start.lpParameters = arguments.as_ptr();
        start.nShow = 0;
        if ShellExecuteExW(&mut start) == 0 || start.hProcess.is_null() {
            return Err(match GetLastError() {
                ERROR_CANCELLED => "Windows' question was answered no. The key was not given to the service, and is not kept".to_owned(),
                error => format!("the elevated copy could not be started: error {error}. The key was not given to the service, and is not kept"),
            });
        }
        Held(start.hProcess)
    };
    // SAFETY: handles of ours.
    let gone = || unsafe { WaitForSingleObject(child.0, 0) } == 0;

    // Wait for it to open the pipe.
    let deadline = Instant::now() + FOR_THE_PROMPT;
    loop {
        // SAFETY: a pipe of ours; no waiting (PIPE_NOWAIT).
        unsafe { ConnectNamedPipe(pipe.0, null_mut()) };
        match unsafe { GetLastError() } {
            ERROR_PIPE_CONNECTED => break,
            ERROR_PIPE_LISTENING if gone() => return Err("the elevated copy ended without taking the key. It was not given to the service, and is not kept".to_owned()),
            ERROR_PIPE_LISTENING if Instant::now() > deadline => return Err("the elevated copy did not come for the key in time. It was not given to the service, and is not kept".to_owned()),
            ERROR_PIPE_LISTENING => std::thread::sleep(Duration::from_millis(100)),
            error => return Err(format!("the pipe to the elevated copy failed: error {error}. The key was not given")),
        }
    }
    // The key goes to the process just started, and to no other that
    // may have opened the pipe.
    let mut client = 0u32;
    // SAFETY: handles of ours and a plain out-parameter.
    if unsafe { GetNamedPipeClientProcessId(pipe.0, &mut client) } == 0 || client != unsafe { GetProcessId(child.0) } {
        return Err("another program opened the pipe meant for the elevated copy. The key was not sent".to_owned());
    }
    let mut sent = 0u32;
    // SAFETY: the buffer and count outlive the call.
    if unsafe { WriteFile(pipe.0, key.as_ptr(), 32, &mut sent, null_mut()) } == 0 || sent != 32 {
        return Err(format!("the key could not be passed to the elevated copy: error {}", unsafe { GetLastError() }));
    }

    // What came of it: one line.
    let (mut answer, deadline) = (Vec::new(), Instant::now() + FOR_THE_GIVING);
    while !answer.contains(&b'\n') {
        let (mut chunk, mut count) = ([0u8; 256], 0u32);
        // SAFETY: the buffer and count outlive the call; no waiting.
        let read = unsafe { ReadFile(pipe.0, chunk.as_mut_ptr(), chunk.len() as u32, &mut count, null_mut()) } != 0;
        if read && count > 0 {
            answer.extend_from_slice(&chunk[..count as usize]);
        } else if !read && unsafe { GetLastError() } != ERROR_NO_DATA {
            break;
        } else if Instant::now() > deadline {
            return Err("the elevated copy took the key and did not say what came of it; `smuga status` says whether the service has a key".to_owned());
        } else {
            std::thread::sleep(Duration::from_millis(50));
        }
    }
    match String::from_utf8_lossy(&answer).trim() {
        "ok" => Ok(()),
        "" => Err("the elevated copy took the key and ended without a word; `smuga status` says whether the service has a key".to_owned()),
        why => Err(why.to_owned()),
    }
}

/// The elevated copy (`smuga key --give NAME`): take the key from the
/// pipe of that name and give it to the service.
pub(crate) fn take(name: &str) -> Result<i32, String> {
    if name.len() != 32 || !name.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("`--give` is for this program's own use".to_owned());
    }
    // SAFETY: NUL-terminated name; the handle is held to the end.
    let pipe = unsafe {
        let pipe = CreateFileW(wide(&format!("{PIPE_PREFIX}{name}")).as_ptr(), GENERIC_READ_WRITE, 0, null(), OPEN_EXISTING, SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, null_mut());
        if pipe == INVALID_HANDLE_VALUE {
            return Err(format!("there is no key to take: error {}", GetLastError()));
        }
        Held(pipe)
    };
    // A key is taken only from this same program.
    let mut server = 0u32;
    // SAFETY: a handle of ours and a plain out-parameter.
    let from = if unsafe { GetNamedPipeServerProcessId(pipe.0, &mut server) } != 0 { image_of(server) } else { None };
    let own = std::env::current_exe().ok().map(|path| path.to_string_lossy().to_lowercase());
    if from.is_none() || from != own {
        return Err("the key is offered by another program than this one; not taken".to_owned());
    }
    let (mut key, mut have) = ([0u8; 32], 0usize);
    while have < 32 {
        let mut count = 0u32;
        // SAFETY: the buffer and count outlive the call.
        if unsafe { ReadFile(pipe.0, key[have..].as_mut_ptr(), (32 - have) as u32, &mut count, null_mut()) } == 0 || count == 0 {
            wipe(&mut key);
            return Err("the key did not arrive whole; nothing was given to the service".to_owned());
        }
        have += count as usize;
    }
    let given = to_service(&key);
    wipe(&mut key);
    let line = match &given {
        Ok(()) => "ok\n".to_owned(),
        Err(why) => format!("{}\n", why.replace(['\r', '\n'], " ")),
    };
    let mut count = 0u32;
    // SAFETY: the buffer and count outlive the calls.
    unsafe {
        WriteFile(pipe.0, line.as_ptr(), line.len() as u32, &mut count, null_mut());
        FlushFileBuffers(pipe.0);
    }
    Ok(if given.is_ok() { 0 } else { 1 })
}
