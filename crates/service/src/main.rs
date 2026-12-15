//! Experiment 017: the privileged half. A Windows service, running as
//! SYSTEM, that owns the tunnel, the routes, the firewall rules and the
//! key, and does what a small set of requests on a named pipe ask.
//!
//!   smuga-service run         what the service manager starts
//!
//! Nothing else. Installing and removing are another program's work
//! (`setup/`), so that this one, which runs all day as SYSTEM, does not
//! carry the code or the Windows libraries that needs: the shell, the
//! window system, starting a program with another user's token.
//!
//! Built with the feature `tamper-test` (never for a release) it also
//! takes `drop-rule`, `drop-route` and `change-dns`: each breaks one
//! thing the service looks after, from outside it, to see that it
//! notices and repairs. Run those elevated.

#[allow(dead_code)]
#[cfg(test)]
mod fuzz;
mod harden;
mod client;
mod dns;
#[path = "../../shared/dns_https.rs"]
mod dns_https;
mod helpers;
#[cfg(feature = "winhttp")]
#[path = "../../shared/http.rs"]
mod http;
mod history;
mod intact;
// Shared with the set-up program; each uses its part.
#[path = "../../shared/keys.rs"]
#[allow(dead_code)]
mod keys;
#[allow(dead_code)]
mod log;
mod net;
#[cfg(test)]
mod neptun_tests;
mod locate;
mod options;
mod pipe;
mod position;
#[path = "../../shared/place.rs"]
#[allow(dead_code)]
mod place;
#[path = "../../shared/proto.rs"]
#[allow(dead_code)]
mod proto;
// Shared with the set-up program and the command-line program.
#[path = "../../shared/settings.rs"]
mod settings;
mod shared_driver;
mod store;
#[allow(dead_code)]
mod telio_log;
mod verify;
mod wan;
mod wfp;
#[path = "../../shared/wfp_engine.rs"]
#[allow(dead_code)]
mod wfp_engine;
mod worker;

use std::{
    sync::{
        atomic::{AtomicPtr, Ordering},
        mpsc, Arc, Mutex, OnceLock,
    },
    time::Duration,
};

use anyhow::{bail, Context, Result};
use windows_sys::Win32::System::Services::*;

use proto::{Phase, Request, Response, Status};
use worker::{Command, Shared};

pub(crate) use place::{data_dir, wide};
use place::SERVICE_NAME;

/// The two DLL defences from experiment 009: restrict the search path and
/// preload wireguard.dll from beside the exe by its full path.
fn dll_defences() -> Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::System::LibraryLoader::{
        LoadLibraryExW, SetDefaultDllDirectories, LOAD_LIBRARY_SEARCH_SYSTEM32,
    };
    let dll = std::env::current_exe()?.parent().context("exe has no folder")?.join("wireguard.dll");
    if !dll.exists() {
        bail!("wireguard.dll is not beside the program. {}", put_right(place::package_family().is_some()));
    }
    verify::wireguard_dll(&dll).with_context(|| put_right(place::package_family().is_some()))?;
    let wide: Vec<u16> = dll.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    // SAFETY: plain flags; NUL-terminated absolute path. The module handle
    // is kept for the life of the process on purpose.
    unsafe {
        // System32 only, for every library asked for by name from here
        // on, including those wireguard.dll brings in later by itself.
        // Our own folder is not searched: wireguard.dll is the one file
        // we need from it, and it is loaded just below by its full path.
        // libtelio later asks for "wireguard.dll" by bare name and gets
        // this loaded copy (tried with this search setting: the bare name
        // fails before the preload and returns the same module after).
        if SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) == 0 {
            bail!("SetDefaultDllDirectories failed");
        }
        let library = LoadLibraryExW(wide.as_ptr(), std::ptr::null_mut(), 0);
        if library.is_null() {
            bail!("preloading wireguard.dll by full path failed");
        }
        shared_driver::loaded(library);
    }
    Ok(())
}

/// What to do when `wireguard.dll` is missing or is not the file this
/// program was built to use. The service does not mend it: the file is
/// the installation's, and the service will not run without it. (The
/// driver is another matter: the library carries it and installs it
/// when it makes an adapter, so a missing driver mends itself at the
/// next connection.)
fn put_right(packaged: bool) -> &'static str {
    if packaged {
        "smuga's package is not as it was installed. Removing smuga and adding it again puts the file back; the key goes with the package, so give it again afterwards: smuga key"
    } else {
        "Run smuga-setup install again: it puts the file back"
    }
}

/// Name of the thread that owns the tunnel and the rules.
const WORKER: &str = "worker";

type Handler = Arc<pipe::Handler>;

/// Start the worker and the pipes. Returns the way to stop the worker
/// and the thread to wait for.
fn start() -> Result<(mpsc::Sender<Command>, std::thread::JoinHandle<()>)> {
    log::event(
        "start",
        &format!(
            "service version {} commit {} pid {} boot {}",
            env!("CARGO_PKG_VERSION"),
            option_env!("SMUGA_COMMIT").unwrap_or("unknown"),
            std::process::id(),
            log::boot_id()
        ),
    );
    dll_defences()?;
    // After wireguard.dll is loaded, before anything from outside is read.
    harden::apply();
    telio_log::listen();
    log::event("history", &history::summary());
    // One cryptography library for TLS: the one WireGuard already uses.
    #[cfg(feature = "own-tls")]
    let _ = rustls::crypto::ring::default_provider().install_default();

    let shared = new_shared();
    // A key the set-up program left, encrypted to the machine, is taken
    // into the service's own keeping now and not at the first connect:
    // the less time any program that can read the file can decrypt it.
    let from_set_up = keys::machine_key_path().is_file();
    match keys::load_service_key() {
        Ok(Some(mut key)) => {
            key.fill(0);
            if from_set_up && !keys::machine_key_path().is_file() {
                log::event("key", "the key the set-up program left is now kept encrypted to the service's own account");
            }
        }
        Ok(None) => log::event("key", "there is no key yet: `smuga key` gives the service one"),
        Err(e) => log::event("warning", &format!("the key could not be read: {e:#}")),
    }
    // Looked at, reported, not repaired: see intact.rs.
    let damage = intact::problems();
    if damage.is_empty() {
        // Each says what was looked at, and no more: in a package there
        // is no set-up program to have left anything (until 2026-12-07
        // the first line was written there too; experiment 039).
        log::event(
            "installation",
            if place::package_family().is_some() {
                "in a package: the programs are Windows' to guard; the folder Windows keeps for this package's data is there"
            } else {
                "as the set-up program left it (both folders writable by SYSTEM alone; each installed file as recorded; set-up program present)"
            },
        );
    } else {
        for problem in &damage {
            log::event("warning", &format!("installation: {problem}"));
        }
        if let Ok(mut s) = shared.lock() {
            s.notices += 1;
            s.last_notice = Some((s.notices, format!("The installation needs attention: {}. Run smuga-setup install again.", damage.join("; "))));
            // About the program, not a connection: Disconnect keeps it.
            s.lasting_notice = s.last_notice.clone();
        }
    }
    let (tx, rx) = mpsc::channel();
    let for_worker = shared.clone();
    let worker = std::thread::Builder::new().name(WORKER.into()).spawn(move || worker::run(rx, for_worker))?;
    worker::set_waker(tx.clone());

    let (for_handler, commands) = (shared.clone(), Mutex::new(tx.clone()));
    let handler: Handler = Arc::new(move |request, who| answer(request, who, &for_handler, &commands));
    let feed = status_feed(shared);
    for (name, sddl, ordinary) in [(proto::PIPE, pipe::USER_SDDL, true), (proto::PIPE_ADMIN, pipe::ADMIN_SDDL, false)] {
        serve_or_keep_trying(name, sddl, ordinary, &handler, &feed);
    }
    Ok((tx, worker))
}

/// What the worker writes and the pipes read, as it is before anything
/// has happened.
fn new_shared() -> Arc<Mutex<Shared>> {
    let (kill_switch, recover) = worker::load_settings();
    Arc::new(Mutex::new(Shared {
        phase: Phase::Disconnected,
        session: false,
        at: None,
        current: None,
        kill_switch,
        recover,
        kill_switch_engaged: false,
        notice: None,
        step: None,
        stats: None,
        located: None,
        locates: 0,
        dns: {
            let saved = dns::saved();
            proto::DnsStatus { choice: dns::word_in_force(&saved), ..Default::default() }
        },
        dns_saved: dns::saved(),
        version: 1,
        // Numbered from the clock, not from 1, so that a message from a
        // service that has just restarted still counts as new to a tray
        // that saw the earlier service's messages.
        notices: std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0),
        last_notice: None,
        lasting_notice: None,
    }))
}

/// What is said to a request to connect while the service has no key.
/// It says that nothing was changed: the person may have expected the
/// kill switch to have closed the computer.
pub(crate) const NO_KEY: &str = "smuga has no key yet, so it cannot connect. Nothing was changed: the internet is as it was. Give it the key from the tray's menu, or with `smuga key` at a prompt.";

/// How long a request to remove WireGuard's driver waits for the worker
/// to have tried. The worker reads a command at once unless it is in
/// the middle of a connection's step, and then the answer would be "not
/// while connecting" anyway.
const DRIVER_ANSWER: Duration = Duration::from_secs(20);

/// The answer to one request from a client. Everything a client can ask
/// for passes through here: status is read, and the rest becomes a
/// command for the worker or is refused.
fn answer(request: Request, who: pipe::Caller, shared: &Mutex<Shared>, commands: &Mutex<mpsc::Sender<Command>>) -> Response {
    let send = |command: Command| {
        // Counted before it is passed on, so that a wait for a server
        // is given up for it (net.rs); taken off again if it cannot be.
        let stops = command.stops_a_wait();
        if stops {
            net::stop_is_waiting();
            // When it was asked, by the service's own clock: with the
            // worker's lines that follow, how long the asking took to
            // be acted on.
            log::event("asked", match command {
                Command::Disconnect => "to disconnect",
                Command::KillSwitch(false) => "to turn the kill switch off",
                Command::KillSwitch(true) => "to turn the kill switch on",
                _ => "to stop",
            });
        }
        match commands.lock().map(|tx| tx.send(command)) {
            Ok(Ok(())) => Response::Accepted,
            _ => {
                if stops {
                    net::stop_was_read();
                }
                Response::Refused("the service is stopping".into())
            }
        }
    };
    match request {
        Request::Status => match shared.lock() {
            Ok(s) => Response::Status(status_of(&s)),
            Err(_) => Response::Refused("status not available".into()),
        },
        // Answered by the pipe itself, which keeps the connection.
        Request::Watch => Response::Refused("not on this pipe".into()),
        Request::Connect { target, label, fresh } => {
            // No key, no tunnel: nothing is asked of the worker, and so
            // nothing is held. With the kill switch on, a request to
            // connect closes the computer to everything but the tunnel
            // from that moment, before Nord is asked anything; with no
            // key the tunnel could never come. Whoever had just
            // installed smuga and chose Connect would have lost their
            // internet until they found Disconnect (seen on reading the
            // code, 2026-12-09, before anyone else had the product).
            if !keys::key_present() {
                log::event("refused", "connect: the service has no key, so nothing is begun and nothing is held");
                return Response::Refused(NO_KEY.into());
            }
            if fresh {
                worker::ASK_NORD_NEXT.store(true, std::sync::atomic::Ordering::Relaxed);
            }
            if let proto::Target::Group(group) = &target {
                if !proto::GROUPS.contains(&group.as_str()) {
                    return Response::Refused("unknown server group".into());
                }
            }
            send(Command::Connect(target, proto::tidy(&label, 80)))
        }
        Request::Disconnect => send(Command::Disconnect),
        Request::Probe => send(Command::Probe),
        // Which servers every lookup on this computer goes to is an
        // administrator's to say, as Windows itself has it for any
        // adapter's DNS servers. And only by a word we know: a request
        // never names a resolver.
        Request::Dns { choice } => {
            if !who.elevated {
                log::event("refused", "changing the DNS servers: the caller is not an elevated administrator");
                Response::Refused("Changing the DNS servers needs an administrator.".into())
            } else if !proto::DNS_CHOICES.iter().any(|(word, _)| *word == choice) {
                Response::Refused("unknown DNS choice".into())
            } else {
                send(Command::Dns(choice))
            }
        }
        // Timing is anyone's to ask for. Having Nord's list fetched
        // from our own address is not: it shows the network the name
        // of Nord's API, which whoever set `find_city=timing`
        // set it to prevent, and whatever weakens a protection needs
        // an administrator (decision 0008). The flag in the request is
        // only a wish; who sent it decides (a review of 2026-11-30
        // found it was being taken at its word).
        Request::Locate { list: true, .. } if !who.elevated => {
            log::event("refused", "fetching Nord's list from our own address: the caller is not an elevated administrator");
            Response::Refused("Fetching Nord's list from this computer's own address needs an administrator: run `smuga locate --fetch-list` from an elevated prompt.".into())
        }
        Request::Locate { how, list } => send(Command::Locate(how, list)),
        Request::Recover { on } => send(Command::Recover(on)),
        // Whoever gives the key says whose account this computer's VPN
        // is: an administrator's to say. Kept by the service itself,
        // encrypted to its own account (`shared/keys.rs`).
        Request::Key { key } => {
            let mut text = key.into_bytes();
            let given = std::str::from_utf8(&text).ok().and_then(keys::from_hex);
            text.fill(0);
            let answer = match given {
                _ if !who.elevated => {
                    log::event("refused", "giving the service its key: the caller is not an elevated administrator");
                    Response::Refused("Giving the service its key needs an administrator.".into())
                }
                None => Response::Refused("the key is not 64 hexadecimal characters".into()),
                Some(mut bytes) => {
                    let kept = keys::store_own_key(&bytes);
                    bytes.fill(0);
                    match kept {
                        Ok(()) => {
                            log::event("key", "given by an administrator; kept encrypted to the service's own account");
                            // Whoever watches the status is told there is a key now.
                            if let Ok(mut s) = shared.lock() {
                                s.version += 1;
                                worker::CHANGED.notify_all();
                            }
                            Response::Accepted
                        }
                        Err(e) => {
                            log::event("key", &format!("given by an administrator and not kept: {e:#}"));
                            Response::Refused(format!("The key was not kept: {e:#}"))
                        }
                    }
                }
            };
            answer
        }
        // A setting is an administrator's to change, as it was when
        // only the set-up program wrote them. And only one the service
        // knows, to a value it takes: the line written is ours, never
        // the caller's text (`options.rs`).
        Request::Option { line } => {
            if !who.elevated {
                log::event("refused", "changing a setting: the caller is not an elevated administrator");
                Response::Refused("Changing a setting needs an administrator.".into())
            } else {
                match options::set(&line) {
                    Ok(now) => {
                        log::event("option", &format!("{now}, by an administrator"));
                        // The status says who is asked for names. A
                        // resolver of the user's own, set or taken out,
                        // shows there now and not at the next connection
                        // (experiment 042: it went on naming Nord's).
                        if let Ok(mut s) = shared.lock() {
                            let word = dns::word_in_force(&s.dns_saved);
                            s.dns.choice = word;
                            s.version += 1;
                            worker::CHANGED.notify_all();
                        }
                        Response::Accepted
                    }
                    Err(why) => Response::Refused(why),
                }
            }
        }
        // WireGuard's driver serves every program on the computer that
        // uses WireGuard: an administrator's to have removed. Done by
        // the worker, which owns the tunnel, and answered when it has
        // been: the reply says whether the driver went.
        Request::RemoveDriver => {
            if !who.elevated {
                log::event("refused", "removing WireGuard's driver: the caller is not an elevated administrator");
                Response::Refused("Removing WireGuard's driver needs an administrator.".into())
            } else if shared.lock().map(|s| matches!(s.phase, Phase::Connecting(_) | Phase::Waiting(_) | Phase::Connected(_) | Phase::Reconnecting(_))).unwrap_or(false) {
                // Said at once: the worker, in the middle of a
                // connection, would not read the request for a while,
                // and would then say the same.
                log::event("driver", "asked by an administrator to remove WireGuard's driver; left: smuga is connected or connecting");
                Response::Refused("smuga is connected or connecting: disconnect first".into())
            } else {
                let (reply, outcome) = mpsc::channel();
                match send(Command::RemoveDriver(reply)) {
                    Response::Accepted => match outcome.recv_timeout(DRIVER_ANSWER) {
                        Ok(Ok(())) => Response::Accepted,
                        Ok(Err(why)) => Response::Refused(why),
                        Err(_) => Response::Refused("the service was busy and has not said; `smuga remove-driver` again asks again".into()),
                    },
                    refused => refused,
                }
            }
        }
        Request::KillSwitch { on } => {
            if who.elevated {
                send(Command::KillSwitch(on))
            } else {
                log::event("refused", &format!("kill switch {}: the caller is not an elevated administrator", if on { "on" } else { "off" }));
                Response::Refused("Changing the kill switch needs an administrator.".into())
            }
        }
    }
}

/// For `Watch`: wait until the status is not the one the client has, or
/// until told to stop. No timer: an idle service does not wake.
fn status_feed(shared: Arc<Mutex<Shared>>) -> Arc<pipe::Feed> {
    let for_wake = shared.clone();
    Arc::new(pipe::Feed {
        next: Box::new(move |seen, stop| {
            let mut s = shared.lock().ok()?;
            while s.version == seen && !stop.load(Ordering::Relaxed) {
                s = worker::CHANGED.wait(s).ok()?;
            }
            (!stop.load(Ordering::Relaxed)).then(|| (s.version, Response::Status(status_of(&s))))
        }),
        // With the lock held, so a waiter between its check and its
        // wait cannot miss this.
        wake: Box::new(move || {
            let _held = for_wake.lock();
            worker::CHANGED.notify_all();
        }),
    })
}

/// Serve one pipe. If its name cannot be had, most likely another
/// program made a pipe of this name while we were not running. We do not
/// join it (it could then pose as us), and we do not give up either:
/// when that program goes, the name is ours again.
fn serve_or_keep_trying(name: &'static str, sddl: &'static str, ordinary: bool, handler: &Handler, feed: &Arc<pipe::Feed>) {
    let Err(e) = pipe::serve(name, sddl, ordinary, handler.clone(), feed.clone()) else { return };
    log::event("error", &format!("pipe {name}: {e:#}; trying again every 5 s"));
    let (handler, feed) = (handler.clone(), feed.clone());
    std::thread::spawn(move || loop {
        std::thread::sleep(Duration::from_secs(5));
        if pipe::serve(name, sddl, ordinary, handler.clone(), feed.clone()).is_ok() {
            log::event("pipe", &format!("{name} is ours now"));
            break;
        }
    });
}

/// What clients are told, from what the worker has written.
fn status_of(s: &Shared) -> Status {
    Status {
        phase: s.phase.clone(),
        session: s.session,
        at: s.at,
        current: s.current.clone(),
        kill_switch: s.kill_switch,
        kill_switch_engaged: s.kill_switch_engaged,
        recover: s.recover,
        notice: s.last_notice.clone(),
        service_version: option_env!("SMUGA_COMMIT").unwrap_or("unknown").to_owned(),
        step: s.step.clone(),
        stats: s.stats.clone(),
        located: s.located.clone(),
        locates: s.locates,
        dns: Some(s.dns.clone()),
        has_key: keys::key_present(),
    }
}

// ---- Under the service manager ----

static STATUS_HANDLE: AtomicPtr<core::ffi::c_void> = AtomicPtr::new(std::ptr::null_mut());
static STOP: OnceLock<Mutex<mpsc::Sender<Command>>> = OnceLock::new();

fn report(state: u32) {
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: if state == SERVICE_RUNNING { SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN } else { 0 },
        dwWin32ExitCode: 0,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: 0,
        dwWaitHint: if state == SERVICE_RUNNING || state == SERVICE_STOPPED { 0 } else { 10_000 },
    };
    // SAFETY: the handle came from RegisterServiceCtrlHandlerExW.
    unsafe { SetServiceStatus(STATUS_HANDLE.load(Ordering::Relaxed), &status) };
}

unsafe extern "system" fn control(
    control: u32,
    _event: u32,
    _data: *mut core::ffi::c_void,
    _context: *mut core::ffi::c_void,
) -> u32 {
    match control {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            log::event("service", if control == SERVICE_CONTROL_STOP { "asked to stop" } else { "Windows is shutting down" });
            report(SERVICE_STOP_PENDING);
            if let Some(Ok(tx)) = STOP.get().map(|m| m.lock()) {
                // As in `answer`: a wait for a server is given up for it.
                net::stop_is_waiting();
                if tx.send(Command::Quit).is_err() {
                    net::stop_was_read();
                }
            }
            0
        }
        SERVICE_CONTROL_INTERROGATE => 0,
        _ => 120, // ERROR_CALL_NOT_IMPLEMENTED
    }
}

unsafe extern "system" fn service_main(_count: u32, _arguments: *mut *mut u16) {
    // SAFETY: NUL-terminated name; the callback lives for the process.
    let handle = unsafe { RegisterServiceCtrlHandlerExW(wide(SERVICE_NAME).as_ptr(), Some(control), std::ptr::null()) };
    STATUS_HANDLE.store(handle, Ordering::Relaxed);
    report(SERVICE_START_PENDING);
    match start() {
        Ok((tx, worker)) => {
            let _ = STOP.set(Mutex::new(tx));
            report(SERVICE_RUNNING);
            let _ = worker.join();
            log::event("stop", "clean exit");
        }
        Err(e) => log::event("error", &format!("could not start: {e:#}")),
    }
    report(SERVICE_STOPPED);
}

fn run_as_service() -> Result<()> {
    let mut name = wide(SERVICE_NAME);
    let table = [
        SERVICE_TABLE_ENTRYW { lpServiceName: name.as_mut_ptr(), lpServiceProc: Some(service_main) },
        SERVICE_TABLE_ENTRYW { lpServiceName: std::ptr::null_mut(), lpServiceProc: None },
    ];
    // SAFETY: a NULL-terminated table that outlives the call, which
    // returns when the service has stopped.
    if unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } == 0 {
        bail!("not started by the service manager: {}", std::io::Error::last_os_error());
    }
    Ok(())
}

fn main() {
    let argument = std::env::args().nth(1).unwrap_or_default();
    let result = match argument.as_str() {
        "run" => {
            let _ = log::init();
            std::panic::set_hook(Box::new(|info| {
                log::event("panic", &info.to_string());
                // Without its worker the service is a shell that answers
                // and does nothing. End the process instead, leaving the
                // rules: Windows starts it again and it resumes.
                if std::thread::current().name() == Some(WORKER) {
                    log::event("panic", "the worker died; ending the process so Windows restarts it. Rules stay in place");
                    std::process::exit(70);
                }
            }));
            run_as_service()
        }
        #[cfg(feature = "tamper-test")]
        "change-dns" => net::change_dns().map(|()| log::event("test", "change-dns: set 192.0.2.53 as the tunnel adapter's resolver by hand, from outside the service")),
        #[cfg(feature = "tamper-test")]
        "drop-route" => net::drop_route().map(|()| log::event("test", "drop-route: removed the tunnel's route for 0.0.0.0/1 by hand, from outside the service")),
        #[cfg(feature = "tamper-test")]
        "drop-rule" => wfp::drop_one().map(|id| match id {
            Some(id) => log::event("test", &format!("drop-rule: removed filter {id} by hand, from outside the service")),
            None => log::event("test", "drop-rule: no rules of ours are installed"),
        }),
        _ => Err(anyhow::anyhow!("this is the service; Windows starts it. To install or remove: smuga-setup")),
    };
    if let Err(e) = result {
        log::event("error", &format!("{argument}: {e:#}"));
        eprintln!("{e:#}");
        std::process::exit(1);
    }
}
