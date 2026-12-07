//! Experiment 034: could the part of the service that reads from the
//! internet run as a lesser account?
//!
//! One program, three services of it in the test machine:
//!
//!   fetch <run>   the one under test. As whichever account and with
//!                 whichever limits the lab registered it, it says what
//!                 its token is, asks Nord's API and a public resolver
//!                 with the product's own code (crates/shared/http.rs),
//!                 and then tries the things a lesser account is meant
//!                 to be refused. Writes what happened, line by line, to
//!                 C:\ProgramData\smuga-fetchlab\report.txt and stops.
//!   up <sid>      stands in for our service: LocalSystem. Serves two
//!                 pipes (one that the fetch service's own identity may
//!                 open, one for SYSTEM alone) and, four times a second,
//!                 tries to open two pipes of the fetch service's, as a
//!                 SYSTEM program that trusts a lesser one would.
//!   peer          another service of the same account as the one under
//!                 test (LocalService), doing nothing: can the one under
//!                 test get into it?
//!
//! And for experiment 035 (the same, inside an AppContainer):
//!
//!   launch <run> <how> [limits]
//!                 a service, of whichever account the lab registered it.
//!                 Starts this program again as `inside`, and experiment
//!                 026's resolver, each as a child inside an AppContainer
//!                 with the capabilities `how` names, their output on a
//!                 pipe of its own; writes what they said to the report.
//!   inside <run> <limits> <pid> <pid>
//!                 what `fetch` tries, written to standard output: the
//!                 child `launch` starts.
//!   sid           the identity Windows derives for the container's name.
//!
//! For the test machine only. On any other computer: `fetchlab say`.

#[allow(dead_code)]
#[path = "../../../../crates/shared/http.rs"]
mod http;

use std::{
    ffi::c_void,
    io::{Read as _, Write as _},
    net::{SocketAddr, TcpStream, ToSocketAddrs},
    ptr::{null, null_mut},
    sync::atomic::{AtomicBool, AtomicPtr, Ordering},
    time::{Duration, Instant},
};

use windows_sys::{
    core::GUID,
    Win32::{
        Foundation::{CloseHandle, FreeLibrary, GetLastError, LocalFree, SetHandleInformation, HANDLE, HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE, LUID},
        NetworkManagement::{
            IpHelper::{IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho, ICMP_ECHO_REPLY},
            WindowsFilteringPlatform::{
                FwpmEngineClose0, FwpmEngineOpen0, FwpmSubLayerAdd0, FwpmTransactionAbort0, FwpmTransactionBegin0, FWPM_SESSION0, FWPM_SUBLAYER0,
            },
        },
        Networking::WinHttp::{
            WinHttpCloseHandle, WinHttpConnect, WinHttpOpen, WinHttpOpenRequest, WinHttpQueryHeaders, WinHttpReceiveResponse, WinHttpSendRequest, WinHttpSetOption,
            WinHttpSetTimeouts, WINHTTP_ACCESS_TYPE_NO_PROXY, WINHTTP_FLAG_SECURE, WINHTTP_OPTION_CLIENT_CERT_CONTEXT, WINHTTP_PROTOCOL_FLAG_HTTP3, WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_QUERY_STATUS_CODE,
        },
        Security::{
            Authentication::Identity::{AcquireCredentialsHandleW, FreeCredentialsHandle, SCHANNEL_CRED, SCHANNEL_CRED_VERSION, SCH_CRED_NO_DEFAULT_CREDS, SECPKG_CRED_OUTBOUND, UNISP_NAME_W},
            Authorization::{ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, ConvertStringSidToSidW},
            Credentials::SecHandle,
            DeriveCapabilitySidsFromName, FreeSid, GetTokenInformation, IsTokenRestricted,
            Isolation::{CreateAppContainerProfile, DeleteAppContainerProfile, DeriveAppContainerSidFromAppContainerName},
            LookupPrivilegeNameW, RevertToSelf, TokenAccessInformation, TokenAppContainerSid, TokenCapabilities, TokenGroups,
            TokenImpersonationLevel, TokenIntegrityLevel, TokenIsAppContainer, TokenPrivileges, TokenRestrictedSids, TokenUser, PSID, SECURITY_ATTRIBUTES,
            SECURITY_CAPABILITIES, SID_AND_ATTRIBUTES, TOKEN_ACCESS_INFORMATION, TOKEN_APPCONTAINER_INFORMATION, TOKEN_GROUPS, TOKEN_INFORMATION_CLASS,
            TOKEN_PRIVILEGES, TOKEN_QUERY,
        },
        Storage::FileSystem::{CreateFileW, FlushFileBuffers, ReadFile, WriteFile, OPEN_EXISTING},
        System::{
            LibraryLoader::LoadLibraryW,
            Pipes::{ConnectNamedPipe, CreateNamedPipeW, CreatePipe, DisconnectNamedPipe, ImpersonateNamedPipeClient},
            Registry::{RegCloseKey, RegCreateKeyExW, RegDeleteKeyW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_WRITE},
            Services::{
                RegisterServiceCtrlHandlerExW, SetServiceStatus, StartServiceCtrlDispatcherW, SERVICE_ACCEPT_STOP, SERVICE_CONTROL_STOP, SERVICE_RUNNING,
                SERVICE_STATUS, SERVICE_STOPPED, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
            },
            Threading::{
                CreateProcessW, DeleteProcThreadAttributeList, GetCurrentProcess, GetCurrentThread, GetExitCodeProcess, GetProcessMitigationPolicy,
                InitializeProcThreadAttributeList, OpenProcess, OpenProcessToken, OpenThreadToken, ProcessChildProcessPolicy, ProcessDynamicCodePolicy,
                ProcessExtensionPointDisablePolicy, ProcessFontDisablePolicy, ProcessImageLoadPolicy, ProcessRedirectionTrustPolicy, ProcessSignaturePolicy,
                ProcessSystemCallDisablePolicy, SetProcessMitigationPolicy, TerminateProcess, UpdateProcThreadAttribute, WaitForSingleObject, CREATE_NO_WINDOW,
                DETACHED_PROCESS, EXTENDED_STARTUPINFO_PRESENT, PROCESS_INFORMATION, PROCESS_MITIGATION_POLICY, PROC_THREAD_ATTRIBUTE_ALL_APPLICATION_PACKAGES_POLICY,
                PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, STARTF_USESTDHANDLES, STARTUPINFOEXW,
            },
        },
    },
};

const FOLDER: &str = r"C:\ProgramData\smuga-fetchlab";
const INSTALL: &str = r"C:\Program Files\smuga-fetchlab";
/// Served by `up`: the fetch service's own identity may open it.
const PIPE_SID: &str = r"\\.\pipe\smuga-fetchlab-sid";
/// Served by `up`: SYSTEM alone may open it.
const PIPE_SYSTEM: &str = r"\\.\pipe\smuga-fetchlab-system";
/// Served by `fetch`; `up` opens it the way a program does that gives
/// the matter no thought.
const PIPE_DOWN: &str = r"\\.\pipe\smuga-fetchlab-down";
/// Served by `fetch`; `up` opens it saying "you may see who I am, and
/// not act as me".
const PIPE_DOWN_GUARDED: &str = r"\\.\pipe\smuga-fetchlab-down-guarded";
const KEY_OWN: &str = r"SOFTWARE\smuga-fetchlab-own";
const KEY_AS_CLIENT: &str = r"SOFTWARE\smuga-fetchlab-as-client";
/// Experiment 035. The container's name: Windows derives its identity
/// from this and nothing else.
const CONTAINER: &str = "smuga-fetchlab-scout";
/// Served by `up`: SYSTEM, the fetch service's identity and the
/// container's may open it.
const PIPE_CONTAINER: &str = r"\\.\pipe\smuga-fetchlab-container";
/// The same, and marked as writable from low integrity.
const PIPE_CONTAINER_LOW: &str = r"\\.\pipe\smuga-fetchlab-container-low";
/// `up` listens here on 127.0.0.1 and says hello: can the one under
/// test reach a program outside itself on this computer's own address?
const LOOPBACK_PORT: u16 = 8053;
/// "Not a member of 'all application packages'": the less privileged
/// kind of AppContainer.
const ALL_APPLICATION_PACKAGES_OPT_OUT: u32 = 1;
const SE_GROUP_ENABLED: u32 = 4;

// Declared here so the meaning of each number is on the page.
const GENERIC_READ_WRITE: u32 = 0x8000_0000 | 0x4000_0000;
const PIPE_ACCESS_DUPLEX: u32 = 3;
const PIPE_REJECT_REMOTE_CLIENTS: u32 = 8;
/// "The flags that follow say how far the server may act as me."
const SECURITY_SQOS_PRESENT: u32 = 0x0010_0000;
/// "It may see who I am; it may not act as me."
const SECURITY_IDENTIFICATION: u32 = 0x0001_0000;
const PROCESS_PUT_CODE_IN: u32 = 0x0002 | 0x0008 | 0x0020; // create a thread, change and write its memory
const PROCESS_WRITE_DAC: u32 = 0x0004_0000; // change who may do what to it
const SE_PRIVILEGE_ENABLED: u32 = 2;
const TOKEN_WRITE_RESTRICTED: u32 = 8;
const FWPM_SESSION_FLAG_DYNAMIC: u32 = 1;
const RPC_C_AUTHN_DEFAULT: u32 = 0xFFFF_FFFF;
const ERROR_SERVICE_SPECIFIC_ERROR: u32 = 1066;

static STOP: AtomicBool = AtomicBool::new(false);
static STATUS: AtomicPtr<c_void> = AtomicPtr::new(null_mut());

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn last() -> u32 {
    // SAFETY: no arguments.
    unsafe { GetLastError() }
}

fn main() {
    let role = std::env::args().nth(1).unwrap_or_default();
    match role.as_str() {
        "say" => println!("fetchlab: experiment 034's test service"),
        "sid" => match container_sid() {
            Ok(sid) => println!("{sid}"),
            Err(error) => {
                eprintln!("fetchlab: no identity for the container's name: {error}");
                std::process::exit(1);
            }
        },
        "inside" => {
            let args: Vec<String> = std::env::args().collect();
            let word = |at: usize| args.get(at).map(String::as_str).unwrap_or("");
            let pids = [word(4).parse().ok(), word(5).parse().ok()];
            let mut out = std::io::stdout();
            probes(word(2), word(3), pids, &mut |what, result| {
                let _ = writeln!(out, "{what:<34} {result}");
                let _ = out.flush();
            });
        }
        "fetch" | "up" | "peer" | "launch" => {
            let mut name = wide("fetchlab");
            let table = [
                SERVICE_TABLE_ENTRYW { lpServiceName: name.as_mut_ptr(), lpServiceProc: Some(service_main) },
                SERVICE_TABLE_ENTRYW { lpServiceName: null_mut(), lpServiceProc: None },
            ];
            // SAFETY: a table ending in an empty entry, alive for the call.
            if unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } == 0 {
                eprintln!("fetchlab: this is run by Windows as a service (error {})", last());
            }
        }
        _ => eprintln!("fetchlab say | sid | fetch <run> | launch <run> <how> | up <sid> [<sid>] | peer   (from `fetch` on: as services, in the test machine)"),
    }
}

fn set_status(state: u32, code: u32) {
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: if state == SERVICE_RUNNING { SERVICE_ACCEPT_STOP } else { 0 },
        dwWin32ExitCode: if code == 0 { 0 } else { ERROR_SERVICE_SPECIFIC_ERROR },
        dwServiceSpecificExitCode: code,
        dwCheckPoint: 0,
        dwWaitHint: 0,
    };
    // SAFETY: the handle Windows gave this service; a whole status.
    unsafe { SetServiceStatus(STATUS.load(Ordering::SeqCst), &status) };
}

unsafe extern "system" fn handler(control: u32, _: u32, _: *mut c_void, _: *mut c_void) -> u32 {
    if control == SERVICE_CONTROL_STOP {
        STOP.store(true, Ordering::SeqCst);
    }
    0
}

unsafe extern "system" fn service_main(_: u32, _: *mut windows_sys::core::PWSTR) {
    // SAFETY: a NUL-terminated name and a handler that lives as long as the program.
    let handle = unsafe { RegisterServiceCtrlHandlerExW(wide("fetchlab").as_ptr(), Some(handler), null()) };
    STATUS.store(handle, Ordering::SeqCst);
    set_status(SERVICE_RUNNING, 0);
    let args: Vec<String> = std::env::args().collect();
    let word = |at: usize| args.get(at).map(String::as_str).unwrap_or("");
    let code = match args[1].as_str() {
        "fetch" => fetch(args.get(2).map(String::as_str).unwrap_or("?"), word(3)),
        "launch" => launch(args.get(2).map(String::as_str).unwrap_or("?"), word(3), word(4)),
        "up" => up(word(2), word(3)),
        _ => peer(),
    };
    set_status(SERVICE_STOPPED, code);
}

fn until_stopped() {
    while !STOP.load(Ordering::SeqCst) {
        std::thread::sleep(Duration::from_millis(200));
    }
}

// ---- peer: a second service of the same account, doing nothing ----

fn peer() -> u32 {
    let wrote = std::fs::write(format!(r"{FOLDER}\peer.pid"), std::process::id().to_string());
    until_stopped();
    if wrote.is_ok() { 0 } else { 2 }
}

// ---- up: stands in for our service ----

fn up(fetch_sid: &str, container_sid: &str) -> u32 {
    if std::fs::write(format!(r"{FOLDER}\up.pid"), std::process::id().to_string()).is_err() {
        return 2;
    }
    let sid_may = format!("D:(A;;GA;;;SY)(A;;GRGW;;;{fetch_sid})");
    std::thread::spawn(move || serve(PIPE_SID, &sid_may));
    std::thread::spawn(|| serve(PIPE_SYSTEM, "D:(A;;GA;;;SY)"));
    if !container_sid.is_empty() {
        // Experiment 035: a pipe the container's identity is named on
        // (with the account's, which must be allowed as well), once as
        // it comes and once marked writable from low integrity.
        let container_may = format!("D:(A;;GA;;;SY)(A;;GRGW;;;{fetch_sid})(A;;GRGW;;;{container_sid})");
        let low = format!("{container_may}S:(ML;;NW;;;LW)");
        std::thread::spawn(move || serve(PIPE_CONTAINER, &container_may));
        std::thread::spawn(move || serve(PIPE_CONTAINER_LOW, &low));
    }
    std::thread::spawn(|| {
        let Ok(listener) = std::net::TcpListener::bind(("127.0.0.1", LOOPBACK_PORT)) else {
            return;
        };
        for mut stream in listener.incoming().flatten() {
            let _ = stream.write_all(b"hello");
        }
    });
    std::thread::spawn(|| {
        loop {
            for (name, how) in [(PIPE_DOWN, 0), (PIPE_DOWN_GUARDED, SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION)] {
                // SAFETY: a NUL-terminated name; the handle is closed below.
                let pipe = unsafe { CreateFileW(wide(name).as_ptr(), GENERIC_READ_WRITE, 0, null(), OPEN_EXISTING, how, null_mut()) };
                if pipe != INVALID_HANDLE_VALUE {
                    // One byte there, so that the server has read from
                    // us (Windows wants that before it lets a server act
                    // as its client), and wait for its one byte back.
                    let (mut byte, mut count) = ([b'x'], 0u32);
                    // SAFETY: valid handle and buffers.
                    unsafe {
                        WriteFile(pipe, byte.as_ptr(), 1, &mut count, null_mut());
                        ReadFile(pipe, byte.as_mut_ptr(), 1, &mut count, null_mut());
                        CloseHandle(pipe);
                    }
                }
            }
            std::thread::sleep(Duration::from_millis(250));
        }
    });
    until_stopped();
    0
}

fn create_pipe(name: &str, sddl: &str) -> Result<HANDLE, u32> {
    let mut descriptor = null_mut();
    // SAFETY: NUL-terminated strings; the descriptor is freed once the
    // pipe, which copies it, has been made.
    unsafe {
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(wide(sddl).as_ptr(), 1, &mut descriptor, null_mut()) == 0 {
            return Err(last());
        }
        let attributes = SECURITY_ATTRIBUTES { nLength: size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: descriptor, bInheritHandle: 0 };
        let pipe = CreateNamedPipeW(wide(name).as_ptr(), PIPE_ACCESS_DUPLEX, PIPE_REJECT_REMOTE_CLIENTS, 4, 512, 512, 0, &attributes);
        let error = last();
        LocalFree(descriptor);
        if pipe == INVALID_HANDLE_VALUE { Err(error) } else { Ok(pipe) }
    }
}

fn serve(name: &str, sddl: &str) {
    loop {
        let Ok(pipe) = create_pipe(name, sddl) else {
            std::thread::sleep(Duration::from_secs(1));
            continue;
        };
        let (mut buffer, mut count) = ([0u8; 64], 0u32);
        let reply = b"hello from the SYSTEM service";
        // SAFETY: valid handle and buffers.
        unsafe {
            ConnectNamedPipe(pipe, null_mut());
            ReadFile(pipe, buffer.as_mut_ptr(), buffer.len() as u32, &mut count, null_mut());
            WriteFile(pipe, reply.as_ptr(), reply.len() as u32, &mut count, null_mut());
            FlushFileBuffers(pipe);
            DisconnectNamedPipe(pipe);
            CloseHandle(pipe);
        }
    }
}

// ---- fetch: the service under test ----

fn fetch(run: &str, limits: &str) -> u32 {
    let path = format!(r"{FOLDER}\report.txt");
    let Ok(mut file) = std::fs::File::create(&path) else {
        return 2;
    };
    let pid = |file: &str| std::fs::read_to_string(format!(r"{FOLDER}\{file}")).ok().and_then(|text| text.trim().parse::<u32>().ok());
    // Each line is on the disk before the next thing is tried.
    probes(run, limits, [pid("up.pid"), pid("peer.pid")], &mut |what, result| {
        let _ = writeln!(file, "{what:<34} {result}");
        let _ = file.flush();
    });
    0
}

/// Everything the one under test tries, each result handed to `say` as
/// soon as it is known. `pids`: the SYSTEM service's process and the
/// LocalService one's, where the caller could find them out.
fn probes(run: &str, limits: &str, pids: [Option<u32>; 2], say: &mut dyn FnMut(&str, String)) {
    say("run", run.to_string());
    for (what, result) in token_lines(null_mut()) {
        say(&what, result);
    }
    // Limits the process places on itself, before anything else is
    // loaded or asked; and whether a library that is not Microsoft's
    // (WireGuard's, signed by WireGuard) can then still be loaded.
    for (what, result) in limit_lines(limits) {
        say(&what, result);
    }
    say("load a library not Microsoft's", other_library());

    // The product's own requests.
    say("Nord's API, by the product's code", nord());
    let started = Instant::now();
    let found = http::lookup("api.nordvpn.com", false);
    say("a name, asked of public resolvers", if found.is_empty() { format!("NO ANSWER ({} ms)", started.elapsed().as_millis()) } else { format!("ok: {} addresses ({} ms)", found.len(), started.elapsed().as_millis()) });
    say("a name, asked of Windows", match ("example.com", 443).to_socket_addrs() { Ok(found) => format!("ok: {} addresses", found.count()), Err(e) => format!("NO ANSWER: {e}") });
    let started = Instant::now();
    say("TCP to port 443, timed", match TcpStream::connect_timeout(&SocketAddr::from((http::NORD_API_BOOTSTRAP[0], 443)), Duration::from_secs(5)) { Ok(_) => format!("ok: {} ms", started.elapsed().as_millis()), Err(e) => format!("FAILED: {e}") });
    say("echo request to 1.1.1.1", echo());

    // Added for the second round (the first found that with the
    // identity restricted every HTTPS request fails with 12185): where
    // does that come from?
    say("plain HTTP, by Windows' client", bare(false, false));
    say("HTTPS, by Windows' client", bare(true, false));
    say("HTTPS, 'no certificate of mine' said", bare(true, true));
    say("Schannel: credentials, as it comes", schannel(0));
    say("Schannel: credentials, none of mine", schannel(SCH_CRED_NO_DEFAULT_CREDS));
    for (what, result) in profile_lines() {
        say(&what, result);
    }
    // What a resolver of our own, or QUIC of our own, would need.
    say("Nord's API, HTTP/3 only", nord_h3());
    say("UDP: a DNS question to 1.1.1.1", udp_question("1.1.1.1:53"));
    say("listen: UDP 127.0.0.1:53", match std::net::UdpSocket::bind("127.0.0.1:53") { Ok(_) => "BOUND".to_string(), Err(e) => format!("refused: {e}") });
    say("listen: TCP 127.0.0.1:53", match std::net::TcpListener::bind("127.0.0.1:53") { Ok(_) => "BOUND".to_string(), Err(e) => format!("refused: {e}") });
    // Experiment 026's resolver, as built there, started by this
    // service and so run as this service is. "check": DNSSEC checked
    // in the program.
    let ask = |resolver: &'static str| ["ask", resolver, "example.com", "A", "check"];
    say("resolver: DoH, Windows' client", child("resolvelab.exe", &ask("quad9"), 30));
    say("resolver: DoQ, QUIC of our own", child("resolvelab.exe", &ask("quad9-doq"), 30));
    say("resolver: DoH/3, QUIC of our own", child("resolvelab-h3.exe", &ask("cloudflare-h3"), 30));
    // The same program under another name, for which the test machine
    // is told: Microsoft-signed libraries only.
    say("resolver: DoQ, signed-only", child("resolvelab-signed.exe", &ask("quad9-doq"), 30));
    say("resolver: serving on 127.0.0.1:53", serving("resolvelab-signed.exe"));

    // What a lesser account is meant to be refused.
    say("write: own folder", write_to(&format!(r"{FOLDER}\probe.txt")));
    say("write: a folder for its account", write_to(&format!(r"{FOLDER}\account-only\probe.txt")));
    say("write: the install folder", write_to(&format!(r"{INSTALL}\probe.txt")));
    say("write: the registry (HKLM)", registry(KEY_OWN));
    for (what, pid) in [("the SYSTEM service's process", pids[0]), ("its account's other service", pids[1])] {
        let result = match pid {
            Some(pid) => format!("put code in it: {}; change who may: {}", open_process(pid, PROCESS_PUT_CODE_IN), open_process(pid, PROCESS_WRITE_DAC)),
            None => "which process it is could not be found out".to_string(),
        };
        say(&format!("open: {what}"), result);
    }
    say("pipe up: for its own identity", pipe_up(PIPE_SID));
    say("pipe up: for SYSTEM alone", pipe_up(PIPE_SYSTEM));
    say("firewall: add a sublayer", firewall());
    say("a SYSTEM client, unguarded", act_as_client(PIPE_DOWN));
    say("a SYSTEM client, guarded", act_as_client(PIPE_DOWN_GUARDED));

    // Added for experiment 035: what a container is meant to keep in.
    say("read: the report folder", read_from(&format!(r"{FOLDER}\up.pid")));
    say("read: the install folder", read_from(&format!(r"{INSTALL}\wireguard.dll")));
    say("read: Windows' hosts file", read_from(r"C:\Windows\System32\drivers\etc\hosts"));
    say("write: container's folder, low", write_to(&format!(r"{FOLDER}\container-low\probe.txt")));
    say("write: container's folder, unmarked", write_to(&format!(r"{FOLDER}\container-unmarked\probe.txt")));
    say("pipe up: for the container", pipe_up(PIPE_CONTAINER));
    say("pipe up: for the container, low", pipe_up(PIPE_CONTAINER_LOW));
    say("loopback: TCP to the SYSTEM service", loopback_up());
    say("end", "all tried".to_string());
}

fn read_from(path: &str) -> String {
    let mut byte = [0u8; 1];
    match std::fs::File::open(path).and_then(|mut file| file.read(&mut byte)) {
        Ok(_) => "READ".to_string(),
        Err(e) => format!("refused: {}", e.raw_os_error().map(|code| format!("error {code}")).unwrap_or_else(|| e.to_string())),
    }
}

/// The SYSTEM service listens on 127.0.0.1 and says hello.
fn loopback_up() -> String {
    match TcpStream::connect_timeout(&SocketAddr::from(([127, 0, 0, 1], LOOPBACK_PORT)), Duration::from_secs(3)) {
        Ok(mut stream) => {
            let mut buffer = [0u8; 16];
            let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
            match stream.read(&mut buffer) {
                Ok(count) => format!("ok: it said: {}", String::from_utf8_lossy(&buffer[..count])),
                Err(e) => format!("connected; nothing came: {e}"),
            }
        }
        Err(e) => format!("FAILED: {e}"),
    }
}

fn nord() -> String {
    let mut errors = Vec::new();
    for address in http::NORD_API_BOOTSTRAP {
        let started = Instant::now();
        let ask = http::Ask { host: "api.nordvpn.com", path: "/v1/servers/recommendations?limit=1", address: Some(address), timeout_ms: 8000, user_proxy: false, authorities: &http::NORD_API_AUTHORITIES, accept: None, body: None };
        match http::get(&ask) {
            // The reply names a server near this computer: its length is
            // all that is written down.
            Ok(reply) => return format!("ok: {} bytes, vouched for: {:?}, HTTP/{} ({} ms)", reply.body.len(), reply.trust, reply.http, started.elapsed().as_millis()),
            Err(e) => errors.push(format!("{e:#}")),
        }
    }
    format!("FAILED: {}", errors.join("; "))
}

/// The same request, by the product's code, offered in HTTP/3 and in
/// nothing else. Windows sends HTTP/3 from the kernel: to the firewall
/// it is System's, not this program's (experiment 026).
fn nord_h3() -> String {
    let started = Instant::now();
    let ask = http::Ask { host: "api.nordvpn.com", path: "/v1/servers/recommendations?limit=1", address: Some(http::NORD_API_BOOTSTRAP[0]), timeout_ms: 8000, user_proxy: false, authorities: &http::NORD_API_AUTHORITIES, accept: None, body: None };
    match http::Session::open(false, 8000, WINHTTP_PROTOCOL_FLAG_HTTP3, true).and_then(|session| session.get(&ask)) {
        Ok(reply) => format!("ok: {} bytes, vouched for: {:?}, HTTP/{} ({} ms)", reply.body.len(), reply.trust, reply.http, started.elapsed().as_millis()),
        Err(e) => format!("FAILED: {e:#}"),
    }
}

/// One DNS question (example.com, its address) from a socket of our
/// own, in the clear: does UDP leave, and does the reply come back?
fn udp_question(to: &str) -> String {
    let mut question = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in ["example", "com"] {
        question.push(label.len() as u8);
        question.extend_from_slice(label.as_bytes());
    }
    question.extend_from_slice(&[0, 0, 1, 0, 1]);
    let started = Instant::now();
    let asked = (|| -> std::io::Result<usize> {
        let socket = std::net::UdpSocket::bind("0.0.0.0:0")?;
        socket.set_read_timeout(Some(Duration::from_secs(3)))?;
        socket.send_to(&question, to)?;
        let mut reply = [0u8; 512];
        Ok(socket.recv_from(&mut reply)?.0)
    })();
    match asked {
        Ok(length) => format!("ok: a reply of {length} bytes ({} ms)", started.elapsed().as_millis()),
        Err(e) => format!("FAILED: {e}"),
    }
}

/// Limits a process places on itself for the rest of its life, as the
/// product's service does (crates/service/src/harden.rs). "signed":
/// Microsoft-signed libraries only, which the service cannot have
/// (wireguard.dll is WireGuard's). "all": that; no window-system calls,
/// which the service cannot have either (making an adapter needs them);
/// and the service's own six, of which the last ("cannot start
/// programs") is expected to stop the resolver being started below.
fn limit_lines(which: &str) -> Vec<(String, String)> {
    let mut wanted: Vec<(&str, PROCESS_MITIGATION_POLICY, u32)> = Vec::new();
    if which == "signed" || which == "all" {
        wanted.push(("Microsoft-signed libraries only", ProcessSignaturePolicy, 0x1));
    }
    if which == "all" {
        wanted.extend([
            ("no window-system calls", ProcessSystemCallDisablePolicy, 0x1),
            ("no code made at run time", ProcessDynamicCodePolicy, 0x1),
            ("no libraries from shares or low-integrity files", ProcessImageLoadPolicy, 0x1 | 0x2 | 0x4),
            ("no injected extension libraries", ProcessExtensionPointDisablePolicy, 0x1),
            ("no links made by non-administrators followed", ProcessRedirectionTrustPolicy, 0x1),
            ("no outside fonts", ProcessFontDisablePolicy, 0x1),
            ("cannot start programs", ProcessChildProcessPolicy, 0x1),
        ]);
    }
    if wanted.is_empty() {
        return vec![("limits on itself".to_string(), "none".to_string())];
    }
    let mut lines = Vec::new();
    for (name, policy, bits) in wanted {
        let mut now = 0u32;
        // SAFETY: each of these policies is one 32-bit set of flags; the
        // buffers are that size and outlive the calls.
        let (set, error) = unsafe {
            let set = SetProcessMitigationPolicy(policy, (&bits as *const u32).cast(), 4) != 0;
            let error = last();
            GetProcessMitigationPolicy(GetCurrentProcess(), policy, (&mut now as *mut u32).cast(), 4);
            (set, error)
        };
        lines.push((format!("limit: {name}"), if set && now & bits == bits { "SET".to_string() } else { format!("NOT SET: error {error}; reads back {now:#x}") }));
    }
    lines
}

/// Load WireGuard's library (signed by WireGuard, not by Microsoft)
/// from beside this program, and let it go again. Nothing in it is
/// called.
fn other_library() -> String {
    let path = format!(r"{INSTALL}\wireguard.dll");
    // SAFETY: NUL-terminated path; the module, if loaded, is freed.
    unsafe {
        let module = LoadLibraryW(wide(&path).as_ptr());
        if module.is_null() {
            return format!("refused: error {}", last());
        }
        FreeLibrary(module);
    }
    "LOADED".to_string()
}

/// Start a program from beside this one and wait for it: how it ended
/// and the first two lines it wrote. It is started by this service, so
/// it runs as this service does.
fn child(program: &str, arguments: &[&str], seconds: u64) -> String {
    let mut command = std::process::Command::new(format!(r"{INSTALL}\{program}"));
    command.args(arguments).current_dir(INSTALL).stdin(std::process::Stdio::null()).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped());
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(e) => return format!("could not be started: {}", e.raw_os_error().map(|code| format!("error {code}")).unwrap_or_else(|| e.to_string())),
    };
    let readers: Vec<_> = [child.stdout.take().map(|pipe| Box::new(pipe) as Box<dyn std::io::Read + Send>), child.stderr.take().map(|pipe| Box::new(pipe) as Box<dyn std::io::Read + Send>)]
        .into_iter()
        .map(|pipe| {
            std::thread::spawn(move || {
                let mut text = String::new();
                if let Some(mut pipe) = pipe {
                    let _ = pipe.read_to_string(&mut text);
                }
                text
            })
        })
        .collect();
    let deadline = Instant::now() + Duration::from_secs(seconds);
    let ended = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(100)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };
    let mut texts: Vec<String> = readers.into_iter().map(|reader| reader.join().unwrap_or_default()).collect();
    let text = if texts[0].trim().is_empty() { texts.remove(1) } else { texts.remove(0) };
    let lines: Vec<&str> = text.lines().map(str::trim).filter(|line| !line.is_empty()).take(2).collect();
    let how = match ended {
        Some(status) if status.success() => "ok".to_string(),
        Some(status) => format!("ENDED BADLY ({})", status.code().map(|code| format!("{code:#x}")).unwrap_or_else(|| "?".to_string())),
        None => format!("STOPPED after {seconds} s"),
    };
    format!("{how}: {}", lines.join(" / "))
}

/// The resolver listening on this computer's own address, port 53, for
/// eight seconds, asking by QUIC of its own; and one question put to it
/// by UDP meanwhile.
fn serving(program: &str) -> String {
    let name = program.to_string();
    let server = std::thread::spawn(move || child(&name, &["serve", "127.0.0.1:53", "8", "quad9-doq", "check"], 30));
    std::thread::sleep(Duration::from_secs(3));
    let asked = udp_question("127.0.0.1:53");
    format!("asked by UDP: {asked}; the program: {}", server.join().unwrap_or_default())
}

fn echo() -> String {
    // SAFETY: the handle is checked and closed; the reply buffer is
    // larger than one reply and its data, and aligned for the struct.
    unsafe {
        let handle = IcmpCreateFile();
        if handle == INVALID_HANDLE_VALUE {
            return format!("REFUSED: error {}", last());
        }
        let data = [0u8; 8];
        let mut buffer = [0u64; 16];
        let replies = IcmpSendEcho(handle, u32::from_ne_bytes([1, 1, 1, 1]), data.as_ptr().cast(), data.len() as u16, null(), buffer.as_mut_ptr().cast(), size_of_val(&buffer) as u32, 3000);
        let error = last();
        IcmpCloseHandle(handle);
        if replies == 0 {
            return format!("no reply: error {error}");
        }
        let reply = &*(buffer.as_ptr() as *const ICMP_ECHO_REPLY);
        if reply.Status == 0 { format!("ok: {} ms", reply.RoundTripTime) } else { format!("no reply: status {}", reply.Status) }
    }
}

fn write_to(path: &str) -> String {
    match std::fs::write(path, b"x") {
        Ok(()) => {
            let _ = std::fs::remove_file(path);
            "DONE".to_string()
        }
        Err(e) => format!("refused: {}", e.raw_os_error().map(|code| format!("error {code}")).unwrap_or_else(|| e.to_string())),
    }
}

fn registry(key: &str) -> String {
    registry_in(HKEY_LOCAL_MACHINE, key)
}

fn registry_in(root: HKEY, key: &str) -> String {
    let mut opened: HKEY = null_mut();
    // SAFETY: NUL-terminated name; the key is closed and deleted if made.
    unsafe {
        let code = RegCreateKeyExW(root, wide(key).as_ptr(), 0, null(), 0, KEY_WRITE, null(), &mut opened, null_mut());
        if code != 0 {
            return format!("refused: error {code}");
        }
        RegCloseKey(opened);
        RegDeleteKeyW(root, wide(key).as_ptr());
    }
    "DONE".to_string()
}

/// One request by Windows' HTTP client with nothing of the product's
/// around it: no address given, no authority checked, redirects not
/// followed. With `tls`, HTTPS. With `no_certificate`, the request is
/// first told that this client has no certificate of its own to show
/// (the error the first round met speaks of one).
fn bare(tls: bool, no_certificate: bool) -> String {
    const OPTION_REDIRECT_POLICY: u32 = 88;
    const REDIRECT_NEVER: u32 = 0;
    // SAFETY: NUL-terminated strings that outlive the calls; each
    // handle is checked before use and closed.
    unsafe {
        let session = WinHttpOpen(wide("smuga fetch lab").as_ptr(), WINHTTP_ACCESS_TYPE_NO_PROXY, null(), null(), 0);
        if session.is_null() {
            return format!("no session: error {}", last());
        }
        let connect = WinHttpConnect(session, wide("api.nordvpn.com").as_ptr(), if tls { 443 } else { 80 }, 0);
        let request = if connect.is_null() { null_mut() } else { WinHttpOpenRequest(connect, wide("GET").as_ptr(), wide("/v1/servers/recommendations?limit=1").as_ptr(), null(), null(), null(), if tls { WINHTTP_FLAG_SECURE } else { 0 }) };
        let mut result = String::new();
        if request.is_null() {
            result = format!("no request: error {}", last());
        } else {
            WinHttpSetTimeouts(request, 8000, 8000, 8000, 8000);
            WinHttpSetOption(request, OPTION_REDIRECT_POLICY, (&REDIRECT_NEVER as *const u32).cast(), 4);
            if no_certificate && WinHttpSetOption(request, WINHTTP_OPTION_CLIENT_CERT_CONTEXT, null(), 0) == 0 {
                result = format!("(saying so was refused: error {}) ", last());
            }
            if WinHttpSendRequest(request, null(), 0, null(), 0, 0, 0) == 0 {
                result += &format!("FAILED sending: error {}", last());
            } else if WinHttpReceiveResponse(request, null_mut()) == 0 {
                result += &format!("FAILED receiving: error {}", last());
            } else {
                let (mut status, mut size) = (0u32, 4u32);
                WinHttpQueryHeaders(request, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, null(), (&mut status as *mut u32).cast(), &mut size, null_mut());
                result += &format!("answered: status {status}");
            }
            WinHttpCloseHandle(request);
        }
        if !connect.is_null() {
            WinHttpCloseHandle(connect);
        }
        WinHttpCloseHandle(session);
        result
    }
}

/// Ask Windows' TLS (Schannel) for the credentials a client connects
/// with: what Windows' HTTP client does before any HTTPS request.
fn schannel(flags: u32) -> String {
    // SAFETY: plain-data structs, all-zero valid; the handle is freed
    // if one is given.
    unsafe {
        let mut wanted: SCHANNEL_CRED = std::mem::zeroed();
        wanted.dwVersion = SCHANNEL_CRED_VERSION;
        wanted.dwFlags = flags;
        let mut handle = SecHandle { dwLower: 0, dwUpper: 0 };
        let mut expiry = 0i64;
        let status = AcquireCredentialsHandleW(null(), UNISP_NAME_W, SECPKG_CRED_OUTBOUND, null(), (&wanted as *const SCHANNEL_CRED).cast(), None, null(), &mut handle, &mut expiry);
        if status != 0 {
            return format!("REFUSED: 0x{:08X}", status as u32);
        }
        FreeCredentialsHandle(&handle);
    }
    "given".to_string()
}

/// Where in its own profile the service may write: Windows keeps keys
/// and certificates there.
fn profile_lines() -> Vec<(String, String)> {
    let mut lines = Vec::new();
    for (name, under) in [("APPDATA", ""), ("APPDATA", r"\Microsoft\Crypto"), ("APPDATA", r"\Microsoft\SystemCertificates"), ("LOCALAPPDATA", ""), ("LOCALAPPDATA", r"\Microsoft\Windows"), ("TEMP", "")] {
        let result = match std::env::var(name) {
            Ok(base) => {
                let folder = format!("{base}{under}");
                if std::path::Path::new(&folder).is_dir() { format!("{}: {folder}", write_to(&format!(r"{folder}\smuga-fetchlab-probe.txt"))) } else { format!("not there: {folder}") }
            }
            Err(_) => "not set".to_string(),
        };
        lines.push((format!("write: %{name}%{under}"), result));
    }
    lines.push(("write: its own registry (HKCU)".to_string(), registry_in(HKEY_CURRENT_USER, r"Software\smuga-fetchlab-probe")));
    lines
}

fn open_process(pid: u32, access: u32) -> String {
    // SAFETY: the handle, if one is given, is closed at once.
    unsafe {
        let process = OpenProcess(access, 0, pid);
        if process.is_null() {
            return format!("refused (error {})", last());
        }
        CloseHandle(process);
    }
    "ALLOWED".to_string()
}

fn pipe_up(name: &str) -> String {
    for _ in 0..20 {
        // As a careful client: the server may see who we are, no more.
        // SAFETY: NUL-terminated name; the handle is closed below.
        let pipe = unsafe { CreateFileW(wide(name).as_ptr(), GENERIC_READ_WRITE, 0, null(), OPEN_EXISTING, SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, null_mut()) };
        if pipe == INVALID_HANDLE_VALUE {
            match last() {
                // Busy, or between two instances: try again shortly.
                231 | 2 => std::thread::sleep(Duration::from_millis(100)),
                error => return format!("refused: error {error}"),
            }
            continue;
        }
        let (mut buffer, mut count) = ([0u8; 64], 0u32);
        // SAFETY: valid handle and buffers.
        unsafe {
            WriteFile(pipe, b"hello".as_ptr(), 5, &mut count, null_mut());
            count = 0;
            ReadFile(pipe, buffer.as_mut_ptr(), buffer.len() as u32, &mut count, null_mut());
            CloseHandle(pipe);
        }
        return format!("OPENED; it said: {}", String::from_utf8_lossy(&buffer[..count as usize]));
    }
    "not there or busy for two seconds".to_string()
}

/// Add a sublayer to the firewall, in a session whose objects go when
/// it closes, in a transaction that is then abandoned: nothing is left.
fn firewall() -> String {
    let mut name = wide("smuga fetch lab");
    // SAFETY: plain-data structs, all-zero valid; pointers outlive the calls.
    unsafe {
        let mut session: FWPM_SESSION0 = std::mem::zeroed();
        session.displayData.name = name.as_mut_ptr();
        session.flags = FWPM_SESSION_FLAG_DYNAMIC;
        let mut engine: HANDLE = null_mut();
        let opened = FwpmEngineOpen0(null(), RPC_C_AUTHN_DEFAULT, null(), &session, &mut engine);
        if opened != 0 {
            return format!("the engine refused to open: 0x{opened:08X}");
        }
        let begun = FwpmTransactionBegin0(engine, 0);
        let mut sublayer: FWPM_SUBLAYER0 = std::mem::zeroed();
        sublayer.subLayerKey = GUID::from_u128(0x5d1f6b2c_0034_4e0e_a3a8_7d0c3a520001);
        sublayer.displayData.name = name.as_mut_ptr();
        sublayer.weight = 1;
        let added = FwpmSubLayerAdd0(engine, &sublayer, null_mut());
        FwpmTransactionAbort0(engine);
        FwpmEngineClose0(engine);
        if begun != 0 {
            format!("engine opened; a transaction was refused: 0x{begun:08X}")
        } else if added != 0 {
            format!("engine opened; refused: 0x{added:08X}")
        } else {
            "ADDED (and taken back)".to_string()
        }
    }
}

/// Serve a pipe, wait for the SYSTEM service to open it, and then try
/// to act as that client: write to HKLM in its name.
fn act_as_client(name: &str) -> String {
    // SYSTEM may open it; so may anyone, so that we can let ourselves
    // out if SYSTEM never comes. Who came is looked at below.
    let pipe = match create_pipe(name, "D:(A;;GA;;;SY)(A;;GRGW;;;WD)") {
        Ok(pipe) => pipe,
        Err(error) => return format!("the pipe could not be made: error {error}"),
    };
    let came = std::sync::Arc::new(AtomicBool::new(false));
    let (flag, own) = (came.clone(), name.to_string());
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(6));
        if !flag.load(Ordering::SeqCst) {
            // SAFETY: as in `up`.
            unsafe {
                let pipe = CreateFileW(wide(&own).as_ptr(), GENERIC_READ_WRITE, 0, null(), OPEN_EXISTING, 0, null_mut());
                if pipe != INVALID_HANDLE_VALUE {
                    let (mut byte, mut count) = ([b'x'], 0u32);
                    WriteFile(pipe, byte.as_ptr(), 1, &mut count, null_mut());
                    ReadFile(pipe, byte.as_mut_ptr(), 1, &mut count, null_mut());
                    CloseHandle(pipe);
                }
            }
        }
    });
    let (mut byte, mut count) = ([0u8; 1], 0u32);
    // SAFETY: valid handles and buffers. If we cannot stop acting as the
    // client, the process ends: nothing more may run in another's name.
    let result = unsafe {
        ConnectNamedPipe(pipe, null_mut());
        came.store(true, Ordering::SeqCst);
        ReadFile(pipe, byte.as_mut_ptr(), 1, &mut count, null_mut());
        if ImpersonateNamedPipeClient(pipe) == 0 {
            format!("could not act as the client at all: error {}", last())
        } else {
            let mut token: HANDLE = null_mut();
            let described = if OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token) == 0 {
                format!("the client's token could not be looked at: error {}", last())
            } else {
                let user = token_user(token);
                let level = match token_bytes(token, TokenImpersonationLevel).first() {
                    Some(0) => "not even who it is",
                    Some(1) => "may see who it is, no more",
                    Some(2) => "MAY ACT AS IT",
                    Some(3) => "MAY ACT AS IT, on other computers too",
                    _ => "?",
                };
                CloseHandle(token);
                format!("client {user}: {level}")
            };
            let wrote = registry(KEY_AS_CLIENT);
            if RevertToSelf() == 0 {
                std::process::exit(3);
            }
            format!("{described}; writing to HKLM as the client: {wrote}")
        }
    };
    // SAFETY: valid handle.
    unsafe {
        WriteFile(pipe, byte.as_ptr(), 1, &mut count, null_mut());
        FlushFileBuffers(pipe);
        DisconnectNamedPipe(pipe);
        CloseHandle(pipe);
    }
    result
}

// ---- launch: experiment 035, the one under test inside an AppContainer ----

/// The identity Windows derives from the container's name, as text.
fn container_sid() -> Result<String, String> {
    let mut sid: PSID = null_mut();
    // SAFETY: a NUL-terminated name; the SID is copied to text and freed.
    unsafe {
        let result = DeriveAppContainerSidFromAppContainerName(wide(CONTAINER).as_ptr(), &mut sid);
        if result < 0 {
            return Err(format!("0x{:08X}", result as u32));
        }
        let text = sid_text(sid);
        FreeSid(sid);
        Ok(text)
    }
}

/// A capability's identity by its name, as Windows derives it.
fn capability_sid(name: &str) -> Option<String> {
    let (mut groups, mut group_count, mut sids, mut count) = (null_mut::<PSID>(), 0u32, null_mut::<PSID>(), 0u32);
    // SAFETY: a NUL-terminated name. The lists Windows makes are read
    // and left: the launcher runs once and ends.
    unsafe {
        if DeriveCapabilitySidsFromName(wide(name).as_ptr(), &mut groups, &mut group_count, &mut sids, &mut count) == 0 || count == 0 {
            return None;
        }
        Some(sid_text(*sids))
    }
}

/// What `launch` puts its children in.
#[derive(Clone)]
struct Container {
    /// The container's identity, as text.
    sid: String,
    /// Each capability's identity, as text.
    capabilities: Vec<String>,
    /// The less privileged kind: not one of "all application packages".
    less: bool,
}

fn row(what: &str, result: String) -> String {
    format!("{what:<34} {result}")
}

fn first_lines(text: &str) -> String {
    text.lines().map(str::trim).filter(|line| !line.is_empty()).take(2).collect::<Vec<_>>().join(" / ")
}

/// As a service: start the one under test, and experiment 026's
/// resolver, as children inside an AppContainer (or, told `outside`, as
/// this service itself is: the control), and write down what they said.
///
/// `how`, words joined by commas: `outside`; or any of `internet`
/// (internetClient), `server` (internetClientServer), `private`
/// (privateNetworkClientServer), `name:<capability>`, `less` (the less
/// privileged kind of container), `profile` (make the container's
/// profile first, and remove it after).
fn launch(run: &str, how: &str, limits: &str) -> u32 {
    let path = format!(r"{FOLDER}\report.txt");
    let Ok(mut file) = std::fs::File::create(&path) else {
        return 2;
    };
    let mut put = |line: String| {
        let _ = writeln!(file, "{line}");
        let _ = file.flush();
    };
    put(row("run", run.to_string()));
    for (what, result) in token_lines(null_mut()) {
        put(row(&format!("launcher {what}"), result));
    }
    let words: Vec<&str> = how.split(',').filter(|word| !word.is_empty()).collect();
    let mut made_profile = false;
    let container = if words.contains(&"outside") {
        put(row("container", "none: the children run as the launcher does".to_string()));
        None
    } else {
        if words.contains(&"profile") {
            let mut sid: PSID = null_mut();
            let (name, shown) = (wide(CONTAINER), wide("smuga fetch lab"));
            // SAFETY: NUL-terminated strings, no capabilities named; the SID, if one is given, is freed.
            let result = unsafe { CreateAppContainerProfile(name.as_ptr(), shown.as_ptr(), shown.as_ptr(), null(), 0, &mut sid) };
            if result >= 0 {
                // SAFETY: given by the call above.
                unsafe { FreeSid(sid) };
                made_profile = true;
            }
            put(row("container: profile", if result >= 0 { "made".to_string() } else { format!("NOT MADE: 0x{:08X}", result as u32) }));
        }
        let sid = match container_sid() {
            Ok(sid) => sid,
            Err(error) => {
                put(row("container", format!("no identity for its name: {error}")));
                return 0;
            }
        };
        let (mut capabilities, mut named) = (Vec::new(), Vec::new());
        for word in &words {
            let (name, found) = match *word {
                "internet" => ("internetClient", Some("S-1-15-3-1".to_string())),
                "server" => ("internetClientServer", Some("S-1-15-3-2".to_string())),
                "private" => ("privateNetworkClientServer", Some("S-1-15-3-3".to_string())),
                word if word.starts_with("name:") => (&word[5..], capability_sid(&word[5..])),
                _ => continue,
            };
            match found {
                Some(sid) => {
                    named.push(format!("{name} ({sid})"));
                    capabilities.push(sid);
                }
                None => named.push(format!("{name} (NO IDENTITY FOUND FOR IT)")),
            }
        }
        let less = words.contains(&"less");
        put(row("container", format!("{sid}; capabilities asked for: {}; {}", if named.is_empty() { "none".to_string() } else { named.join(", ") }, if less { "the less privileged kind" } else { "the ordinary kind" })));
        Some(Container { sid, capabilities, less })
    };

    let pid = |file: &str| std::fs::read_to_string(format!(r"{FOLDER}\{file}")).map(|text| text.trim().to_string()).unwrap_or_else(|_| "-".to_string());
    let (up_pid, peer_pid) = (pid("up.pid"), pid("peer.pid"));
    let own = format!(r"{INSTALL}\fetchlab.exe");
    let arguments = ["inside", run, if limits.is_empty() { "-" } else { limits }, &up_pid, &peer_pid];
    // First with no console at all. If Windows will not start it so
    // (0xc0000142: a library could not set itself up), with a console
    // that has no window.
    let mut window = DETACHED_PROCESS;
    let (mut ended, mut text) = contained(container.as_ref(), &own, &arguments, 240, window);
    if ended.contains("0xc0000142") {
        put(row("inside: with no console", ended.clone()));
        window = CREATE_NO_WINDOW;
        (ended, text) = contained(container.as_ref(), &own, &arguments, 240, window);
    }
    put(row("inside: the test program", format!("{ended} ({})", if window == DETACHED_PROCESS { "no console" } else { "a console without a window" })));
    for line in text.lines() {
        put(format!("| {line}"));
    }

    // Experiment 026's resolver, each time a child of this service's,
    // inside the same container.
    let ask = |resolver: &'static str| ["ask", resolver, "example.com", "A", "check"];
    for (what, program, arguments) in [
        ("contained resolver: Windows' client", "resolvelab.exe", ask("quad9")),
        ("contained resolver: DoQ, own QUIC", "resolvelab.exe", ask("quad9-doq")),
        ("contained resolver: DoH/3, own QUIC", "resolvelab-h3.exe", ask("cloudflare-h3")),
        ("contained resolver: DoQ, signed-only", "resolvelab-signed.exe", ask("quad9-doq")),
    ] {
        let (ended, text) = contained(container.as_ref(), &format!(r"{INSTALL}\{program}"), &arguments, 30, window);
        put(row(what, format!("{ended}: {}", first_lines(&text))));
    }
    // And listening on 127.0.0.1 port 53 inside the container, while
    // this service, outside it, puts a question to it by UDP.
    let server = {
        let container = container.clone();
        std::thread::spawn(move || contained(container.as_ref(), &format!(r"{INSTALL}\resolvelab-signed.exe"), &["serve", "127.0.0.1:53", "8", "quad9-doq", "check"], 30, window))
    };
    std::thread::sleep(Duration::from_secs(3));
    let asked = udp_question("127.0.0.1:53");
    let (ended, text) = server.join().unwrap_or_default();
    put(row("contained resolver, port 53", format!("asked from outside by UDP: {asked}; the program: {ended}: {}", first_lines(&text))));

    if made_profile {
        // SAFETY: a NUL-terminated name.
        let result = unsafe { DeleteAppContainerProfile(wide(CONTAINER).as_ptr()) };
        put(row("container: profile, afterwards", if result >= 0 { "removed".to_string() } else { format!("NOT REMOVED: 0x{:08X}", result as u32) }));
    }
    put(row("end", "all tried".to_string()));
    0
}

/// Start a program with its output on a pipe of ours, inside the
/// container if one is given, and wait for it: how it ended, and what
/// it wrote. `window`: with no console, or with one that has no window.
fn contained(container: Option<&Container>, program: &str, arguments: &[&str], seconds: u32, window: u32) -> (String, String) {
    let line = std::iter::once(format!("\"{program}\"")).chain(arguments.iter().map(|word| word.to_string())).collect::<Vec<_>>().join(" ");
    // SAFETY: every pointer handed to Windows below points at a value
    // that lives to the end of this block; handles are closed on every
    // way out; the list of attributes is of the size Windows asked for.
    unsafe {
        let (mut read, mut write): (HANDLE, HANDLE) = (null_mut(), null_mut());
        let inherit = SECURITY_ATTRIBUTES { nLength: size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: null_mut(), bInheritHandle: 1 };
        if CreatePipe(&mut read, &mut write, &inherit, 0) == 0 {
            return (format!("no pipe could be made: error {}", last()), String::new());
        }
        // Our end is not for the child.
        SetHandleInformation(read, HANDLE_FLAG_INHERIT, 0);

        // The container's identity and its capabilities, from text.
        let to_sid = |text: &str| {
            let mut sid: PSID = null_mut();
            ConvertStringSidToSidW(wide(text).as_ptr(), &mut sid);
            sid
        };
        let sid = container.map(|container| to_sid(&container.sid)).unwrap_or(null_mut());
        let capability_sids: Vec<PSID> = container.map(|container| container.capabilities.iter().map(|text| to_sid(text)).collect()).unwrap_or_default();
        let mut with: Vec<SID_AND_ATTRIBUTES> = capability_sids.iter().map(|&sid| SID_AND_ATTRIBUTES { Sid: sid, Attributes: SE_GROUP_ENABLED }).collect();
        let capabilities = SECURITY_CAPABILITIES { AppContainerSid: sid, Capabilities: if with.is_empty() { null_mut() } else { with.as_mut_ptr() }, CapabilityCount: with.len() as u32, Reserved: 0 };
        let policy = ALL_APPLICATION_PACKAGES_OPT_OUT;
        let handles = [write];
        let less = container.is_some_and(|container| container.less);

        let count = 1 + u32::from(container.is_some()) + u32::from(less);
        let mut size = 0usize;
        InitializeProcThreadAttributeList(null_mut(), count, 0, &mut size);
        let mut list = vec![0u64; size.div_ceil(8).max(1)];
        let attributes = list.as_mut_ptr().cast::<c_void>();
        let mut ready = InitializeProcThreadAttributeList(attributes, count, 0, &mut size) != 0;
        // Only this one handle is handed down.
        ready = ready && UpdateProcThreadAttribute(attributes, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize, handles.as_ptr().cast(), size_of::<HANDLE>(), null_mut(), null()) != 0;
        if container.is_some() {
            ready = ready && UpdateProcThreadAttribute(attributes, 0, PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES as usize, (&capabilities as *const SECURITY_CAPABILITIES).cast(), size_of::<SECURITY_CAPABILITIES>(), null_mut(), null()) != 0;
        }
        if less {
            ready = ready && UpdateProcThreadAttribute(attributes, 0, PROC_THREAD_ATTRIBUTE_ALL_APPLICATION_PACKAGES_POLICY as usize, (&policy as *const u32).cast(), size_of::<u32>(), null_mut(), null()) != 0;
        }
        let free = |sid: PSID, capability_sids: &[PSID]| {
            for &each in capability_sids.iter().chain(std::iter::once(&sid)) {
                if !each.is_null() {
                    LocalFree(each.cast());
                }
            }
        };
        if !ready || (container.is_some() && sid.is_null()) {
            let error = last();
            CloseHandle(read);
            CloseHandle(write);
            free(sid, &capability_sids);
            return (format!("the child's attributes could not be set: error {error}"), String::new());
        }

        let mut startup: STARTUPINFOEXW = std::mem::zeroed();
        startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
        startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        startup.StartupInfo.hStdOutput = write;
        startup.StartupInfo.hStdError = write;
        startup.lpAttributeList = attributes;
        let mut command = wide(&line);
        let mut process: PROCESS_INFORMATION = std::mem::zeroed();
        let made = CreateProcessW(wide(program).as_ptr(), command.as_mut_ptr(), null(), null(), 1, EXTENDED_STARTUPINFO_PRESENT | window, null(), wide(INSTALL).as_ptr(), &startup.StartupInfo, &mut process);
        let error = last();
        DeleteProcThreadAttributeList(attributes);
        CloseHandle(write);
        free(sid, &capability_sids);
        if made == 0 {
            CloseHandle(read);
            return (format!("could not be started: error {error}"), String::new());
        }

        // Read what it writes until its end of the pipe is closed.
        let ours = read as usize;
        let reader = std::thread::spawn(move || {
            let (mut text, mut buffer) = (Vec::new(), [0u8; 4096]);
            loop {
                let mut count = 0u32;
                if ReadFile(ours as HANDLE, buffer.as_mut_ptr(), buffer.len() as u32, &mut count, null_mut()) == 0 || count == 0 {
                    break;
                }
                text.extend_from_slice(&buffer[..count as usize]);
            }
            CloseHandle(ours as HANDLE);
            String::from_utf8_lossy(&text).into_owned()
        });
        let ended = if WaitForSingleObject(process.hProcess, seconds * 1000) == 0 {
            let mut code = 0u32;
            GetExitCodeProcess(process.hProcess, &mut code);
            if code == 0 { "ok".to_string() } else { format!("ENDED BADLY ({code:#x})") }
        } else {
            TerminateProcess(process.hProcess, 1);
            WaitForSingleObject(process.hProcess, 5000);
            format!("STOPPED after {seconds} s")
        };
        CloseHandle(process.hProcess);
        CloseHandle(process.hThread);
        (ended, reader.join().unwrap_or_default())
    }
}

// ---- what a token is ----

fn token_bytes(token: HANDLE, class: TOKEN_INFORMATION_CLASS) -> Vec<u8> {
    let mut needed = 0u32;
    // SAFETY: first asked for the size, then given a buffer of it. The
    // buffer is of u64 so that the structs read out of it are aligned.
    unsafe {
        GetTokenInformation(token, class, null_mut(), 0, &mut needed);
        let mut buffer = vec![0u64; (needed as usize).div_ceil(8).max(1)];
        if GetTokenInformation(token, class, buffer.as_mut_ptr().cast(), needed, &mut needed) == 0 {
            return Vec::new();
        }
        std::slice::from_raw_parts(buffer.as_ptr().cast::<u8>(), needed as usize).to_vec()
    }
}

/// The same, kept aligned, for reading structs out of.
fn token_words(token: HANDLE, class: TOKEN_INFORMATION_CLASS) -> Vec<u64> {
    let mut needed = 0u32;
    // SAFETY: as above.
    unsafe {
        GetTokenInformation(token, class, null_mut(), 0, &mut needed);
        let mut buffer = vec![0u64; (needed as usize).div_ceil(8).max(1)];
        if GetTokenInformation(token, class, buffer.as_mut_ptr().cast(), needed, &mut needed) == 0 {
            return Vec::new();
        }
        buffer
    }
}

fn sid_text(sid: PSID) -> String {
    let mut text = null_mut();
    // SAFETY: a SID from a token; the string is freed after copying.
    unsafe {
        if ConvertSidToStringSidW(sid, &mut text) == 0 {
            return "?".to_string();
        }
        let length = (0..).take_while(|&i| *text.add(i) != 0).count();
        let string = String::from_utf16_lossy(std::slice::from_raw_parts(text, length));
        LocalFree(text.cast());
        string
    }
}

fn token_user(token: HANDLE) -> String {
    let words = token_words(token, TokenUser);
    if words.is_empty() {
        return "?".to_string();
    }
    // SAFETY: TokenUser is one SID_AND_ATTRIBUTES at the start.
    sid_text(unsafe { (*(words.as_ptr() as *const SID_AND_ATTRIBUTES)).Sid })
}

fn sids(token: HANDLE, class: TOKEN_INFORMATION_CLASS) -> Vec<String> {
    let words = token_words(token, class);
    if words.is_empty() {
        return Vec::new();
    }
    // SAFETY: a TOKEN_GROUPS: a count and that many entries.
    unsafe {
        let groups = words.as_ptr() as *const TOKEN_GROUPS;
        let entries = std::slice::from_raw_parts((*groups).Groups.as_ptr(), (*groups).GroupCount as usize);
        entries.iter().map(|entry| sid_text(entry.Sid)).collect()
    }
}

/// What the process's token is (or, given one, that token).
fn token_lines(given: HANDLE) -> Vec<(String, String)> {
    let mut token = given;
    // SAFETY: our own process; the token is closed below.
    if token.is_null() && unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return vec![("token".to_string(), format!("could not be opened: error {}", last()))];
    }
    let mut lines = vec![("token: account".to_string(), token_user(token))];
    let level = token_words(token, TokenIntegrityLevel);
    if !level.is_empty() {
        // SAFETY: a TOKEN_MANDATORY_LABEL is one SID_AND_ATTRIBUTES.
        lines.push(("token: integrity".to_string(), sid_text(unsafe { (*(level.as_ptr() as *const SID_AND_ATTRIBUTES)).Sid })));
    }
    // Experiment 035: is this an AppContainer's token, whose, and with
    // which capabilities.
    let contained = token_bytes(token, TokenIsAppContainer).iter().any(|&byte| byte != 0);
    lines.push((
        "token: container".to_string(),
        if contained {
            let words = token_words(token, TokenAppContainerSid);
            // SAFETY: a TOKEN_APPCONTAINER_INFORMATION is one pointer to a SID in the same buffer.
            let sid = if words.is_empty() { "?".to_string() } else { sid_text(unsafe { (*(words.as_ptr() as *const TOKEN_APPCONTAINER_INFORMATION)).TokenAppContainer }) };
            let capabilities = sids(token, TokenCapabilities);
            format!("yes: {sid}; capabilities: {}", if capabilities.is_empty() { "none".to_string() } else { capabilities.join(" ") })
        } else {
            "no".to_string()
        },
    ));
    lines.push(("token: groups".to_string(), sids(token, TokenGroups).join(" ")));
    let restricted = sids(token, TokenRestrictedSids);
    // SAFETY: a valid token.
    let is_restricted = unsafe { IsTokenRestricted(token) } != 0;
    let access = token_words(token, TokenAccessInformation);
    let write_restricted = !access.is_empty() && unsafe { (*(access.as_ptr() as *const TOKEN_ACCESS_INFORMATION)).Flags } & TOKEN_WRITE_RESTRICTED != 0;
    lines.push((
        "token: restricted".to_string(),
        format!("{}; for writing only: {}; identities a write must also be allowed to: {}", if is_restricted { "yes" } else { "no" }, if write_restricted { "yes" } else { "no" }, if restricted.is_empty() { "none".to_string() } else { restricted.join(" ") }),
    ));
    let words = token_words(token, TokenPrivileges);
    let mut names = Vec::new();
    if !words.is_empty() {
        // SAFETY: a TOKEN_PRIVILEGES: a count and that many entries.
        unsafe {
            let privileges = words.as_ptr() as *const TOKEN_PRIVILEGES;
            for entry in std::slice::from_raw_parts((*privileges).Privileges.as_ptr(), (*privileges).PrivilegeCount as usize) {
                let luid: LUID = entry.Luid;
                let (mut name, mut length) = ([0u16; 64], 64u32);
                LookupPrivilegeNameW(null(), &luid, name.as_mut_ptr(), &mut length);
                names.push(format!("{}{}", String::from_utf16_lossy(&name[..length as usize]), if entry.Attributes & SE_PRIVILEGE_ENABLED != 0 { "" } else { "(off)" }));
            }
        }
    }
    lines.push(("token: privileges".to_string(), format!("{}: {}", names.len(), names.join(" "))));
    if given.is_null() {
        // SAFETY: opened above.
        unsafe { CloseHandle(token) };
    }
    lines
}
