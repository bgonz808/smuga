//! Random tests of what a user's program can send down the pipe.
//!
//! The pipe is the one place where a program without administrator
//! rights hands bytes to the SYSTEM service. Two stages read them:
//! `read_line` (bytes to a line) and `parse` (a line to a request). These
//! tests throw a few hundred thousand damaged requests at each and check
//! the rules below. A panic or a crash anywhere fails the test.
//!
//! This is random testing from valid examples, not coverage-guided
//! fuzzing: nothing steers it towards code it has not reached yet. The
//! same seed gives the same cases; set SMUGA_FUZZ_SEED and
//! SMUGA_FUZZ_CASES to change them.

use windows_sys::Win32::{Foundation::CloseHandle, System::Pipes::CreatePipe};

use super::*;
use crate::fuzz::{mutate, setting, Rng};
use crate::proto::{hidden, tidy, Target, GROUPS};

/// One valid line for every kind of request.
const VALID: [&str; 15] = [
    r#""Status""#,
    r#"{"Connect":{"target":"Fastest","label":"Fastest"}}"#,
    r#"{"Connect":{"target":{"Country":228},"label":"United States"}}"#,
    r#"{"Connect":{"target":{"City":8787782},"label":"Des Moines, IA"}}"#,
    r#"{"Connect":{"target":{"Group":"legacy_double_vpn"},"label":"Double VPN"}}"#,
    r#""Disconnect""#,
    r#"{"Recover":{"on":true}}"#,
    r#"{"KillSwitch":{"on":false}}"#,
    r#""Watch""#,
    r#""Probe""#,
    r#"{"Locate":{"how":"Kept"}}"#,
    r#"{"Locate":{"how":"IfNone"}}"#,
    r#"{"Locate":{"how":"Anew"}}"#,
    r#"{"Locate":{"how":"Anew","list":true}}"#,
    r#"{"Dns":{"choice":"quad9"}}"#,
];

fn case(rng: &mut Rng) -> Vec<u8> {
    let mut line = VALID[rng.below(VALID.len())].as_bytes().to_vec();
    for _ in 0..rng.below(5) {
        mutate(rng, &mut line, &VALID);
    }
    line.truncate(1600);
    line
}

#[test]
fn every_kind_of_request_is_understood() {
    for line in VALID {
        assert!(parse(line).is_ok(), "{line}");
    }
    // A search is asked for in one of three ways and no other, and
    // the asker names nothing to time.
    for wrong in [r#""Locate""#, r#"{"Locate":{}}"#, r#"{"Locate":{"how":"Everything"}}"#, r#"{"Locate":{"how":"Anew","server":"203.0.113.5"}}"#] {
        assert!(parse(wrong).is_err(), "{wrong}");
    }
}

/// The flag that asks for Nord's list to be fetched from our own
/// address is honoured for an administrator and for nobody else,
/// whatever the request says; timing alone is anyone's to ask for.
#[test]
fn only_an_administrator_may_have_the_list_fetched_from_here() {
    use crate::proto::{Response, Seek};
    use crate::worker::Command;
    let shared = crate::new_shared();
    let (sender, queued) = std::sync::mpsc::channel();
    let commands = std::sync::Mutex::new(sender);
    let ask = |line: &str, elevated: bool| crate::answer(parse(line).unwrap(), Caller { elevated }, &shared, &commands);
    let fetching = r#"{"Locate":{"how":"Anew","list":true}}"#;
    assert!(matches!(ask(fetching, false), Response::Refused(why) if why.contains("administrator")));
    assert!(queued.try_recv().is_err(), "nothing reaches the worker");
    assert!(matches!(ask(fetching, true), Response::Accepted));
    assert!(matches!(queued.try_recv(), Ok(Command::Locate(Seek::Anew, true))));
    for line in [r#"{"Locate":{"how":"Anew"}}"#, r#"{"Locate":{"how":"Kept","list":false}}"#] {
        assert!(matches!(ask(line, false), Response::Accepted), "{line}");
        assert!(matches!(queued.try_recv(), Ok(Command::Locate(_, false))));
    }
}

/// The DNS servers are changed for an administrator and for nobody
/// else, and only to a choice the service knows by its word: never to
/// an address, and never to "custom", which is not a request's to make.
#[test]
fn only_an_administrator_changes_dns_and_only_by_a_word_we_know() {
    use crate::proto::Response;
    use crate::worker::Command;
    let shared = crate::new_shared();
    let (sender, queued) = std::sync::mpsc::channel();
    let commands = std::sync::Mutex::new(sender);
    let ask = |choice: &str, elevated: bool| crate::answer(crate::proto::Request::Dns { choice: choice.to_owned() }, Caller { elevated }, &shared, &commands);
    for (word, _) in crate::proto::DNS_CHOICES {
        assert!(matches!(ask(word, false), Response::Refused(why) if why.contains("administrator")), "{word}");
        assert!(queued.try_recv().is_err());
        assert!(matches!(ask(word, true), Response::Accepted), "{word}");
        assert!(matches!(queued.try_recv(), Ok(Command::Dns(taken)) if taken == word));
    }
    for wrong in ["custom", "", "google", "9.9.9.9", "9.9.9.9 https://dns.quad9.net/dns-query", "QUAD9"] {
        assert!(matches!(ask(wrong, true), Response::Refused(_)), "{wrong}");
        assert!(queued.try_recv().is_err(), "{wrong}");
    }
    // A request cannot carry anything but the word.
    assert!(parse(r#"{"Dns":{"choice":"quad9","server":"203.0.113.5"}}"#).is_err());
    assert!(parse(r#"{"Dns":{}}"#).is_err());
}

/// **The service's key is an administrator's to give and nobody
/// else's**: whoever gives it says whose account this computer's VPN
/// is. And only a key: 64 hexadecimal characters. Given by an
/// administrator it is kept, in the service's own keeping, and is the
/// one read back.
#[test]
fn only_an_administrator_gives_the_service_its_key() {
    use crate::proto::{Request, Response};
    let _held = crate::keys::KEY_FILES.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    let _ = crate::place::DATA_DIR.set(std::env::temp_dir().join(format!("smuga-test-data-{}", std::process::id())));
    std::fs::create_dir_all(crate::data_dir().join("secret")).unwrap();
    let _ = std::fs::remove_file(crate::keys::own_key_path());
    let _ = std::fs::remove_file(crate::keys::machine_key_path());
    let shared = crate::new_shared();
    let (sender, _queued) = std::sync::mpsc::channel();
    let commands = std::sync::Mutex::new(sender);
    let ask = |key: &str, elevated: bool| crate::answer(Request::Key { key: key.to_owned() }, Caller { elevated }, &shared, &commands);
    let key = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    assert!(matches!(ask(key, false), Response::Refused(why) if why.contains("administrator")));
    assert!(!crate::keys::key_present(), "nothing is kept for one who is not an administrator");
    for wrong in ["", "00", &key[..63], &format!("{key}0"), &key.replace('f', "g"), &format!(" {}", &key[..63])] {
        assert!(matches!(ask(wrong, true), Response::Refused(_)), "{wrong}");
        assert!(!crate::keys::key_present(), "{wrong}");
    }
    let before = shared.lock().unwrap().version;
    assert!(matches!(ask(key, true), Response::Accepted));
    assert!(shared.lock().unwrap().version > before, "whoever watches the status is told");
    let expected: [u8; 32] = core::array::from_fn(|i| i as u8);
    assert_eq!(crate::keys::load_service_key().unwrap(), Some(expected));
    assert!(crate::status_of(&shared.lock().unwrap()).has_key);
    let _ = std::fs::remove_file(crate::keys::own_key_path());
    // A request cannot carry anything but the key.
    assert!(parse(r#"{"Key":{"key":"00","path":"C:/x"}}"#).is_err());
    assert!(parse(r#"{"Key":{}}"#).is_err());
}

/// The longest status there can be still fits the line a client will
/// read: the longest search (as many cities as one can time, every
/// number as long as it can be) on top of the longest of everything
/// else.
#[test]
fn the_longest_status_fits_the_line_a_client_reads() {
    use crate::proto::{Current, DnsStatus, Located, Phase, Response, Stats, Status, TimedCity, MAX_REPLY, MOST_TIMED};
    let long = "x".repeat(200);
    let timed = vec![TimedCity { city: u64::MAX, lat: -9000, lon: -18000, tenths: u32::MAX, tries: 255, round: 255 }; MOST_TIMED];
    let status = Status {
        phase: Phase::Reconnecting(long.clone()),
        session: true,
        at: Some((-89.123_456_789, -179.123_456_789)),
        current: Some(Current { country: u64::MAX, city: u64::MAX, group: Some(long.clone()) }),
        kill_switch: false,
        kill_switch_engaged: false,
        recover: false,
        notice: Some((u64::MAX, "y".repeat(600))),
        service_version: long.clone(),
        step: Some(long.clone()),
        stats: Some(Stats { host: long, ping_ms: Some(u32::MAX), load: Some(u32::MAX) }),
        located: Some(Located { when: i64::MIN, timed, soonest: u16::MAX, proven: false, of: u16::MAX, stale: true }),
        locates: u64::MAX,
        has_key: false,
        dns: Some(DnsStatus { choice: "x".repeat(40), asked: Some("x".repeat(120)), plain_to: 255, resolver_ms: Some(u32::MAX), names_found: Some(false), validates: Some(false) }),
    };
    let line = serde_json::to_string(&Response::Status(status)).unwrap();
    println!("the longest status is {} bytes of {MAX_REPLY}", line.len());
    assert!(line.len() + 1 < MAX_REPLY, "{} bytes", line.len());
}

/// Whatever the line, `parse` returns. What it accepts can be written out
/// and read back to the same request, and what `tidy` then makes of a
/// label is short and has nothing in it that would not show.
#[test]
fn damaged_requests_are_refused_or_sound() {
    let mut rng = Rng(setting("SMUGA_FUZZ_SEED", 0x5eed_0f_5a17));
    let cases = setting("SMUGA_FUZZ_CASES", 300_000);
    let (mut text, mut accepted, mut connects, mut unknown_groups) = (0u64, 0u64, 0u64, 0u64);
    for _ in 0..cases {
        let bytes = case(&mut rng);
        let Ok(line) = String::from_utf8(bytes) else { continue };
        text += 1;
        let Ok(request) = parse(&line) else { continue };
        accepted += 1;
        let written = serde_json::to_string(&request).expect("a request can be written");
        let again = parse(&written).unwrap_or_else(|e| panic!("accepted {line:?}, wrote {written:?}, which is refused: {e}"));
        assert_eq!(written, serde_json::to_string(&again).expect("a request can be written"), "from {line:?}");
        if let Request::Connect { target, label, .. } = &request {
            connects += 1;
            let shown = tidy(label, 80);
            assert!(shown.chars().count() <= 80, "{shown:?}");
            assert!(!shown.chars().any(|c| c.is_control() || hidden(c)), "{shown:?}");
            if matches!(target, Target::Group(g) if !GROUPS.contains(&g.as_str())) {
                unknown_groups += 1;
            }
        }
    }
    println!("{cases} cases: {text} were text, {accepted} accepted as requests, {connects} of them Connect ({unknown_groups} naming a group the service refuses)");
    assert!(accepted > 0 && accepted < text, "the cases should include both accepted and refused lines");
}

fn through_a_pipe(bytes: &[u8]) -> Option<String> {
    let (mut read, mut write): (HANDLE, HANDLE) = (std::ptr::null_mut(), std::ptr::null_mut());
    // SAFETY: two handles to receive; no security attributes. The buffer
    // is larger than any case, so the write cannot block.
    assert!(unsafe { CreatePipe(&mut read, &mut write, std::ptr::null(), 4096) } != 0);
    if !bytes.is_empty() {
        let mut put = 0u32;
        // SAFETY: the buffer and count outlive the call.
        assert!(unsafe { WriteFile(write, bytes.as_ptr(), bytes.len() as u32, &mut put, std::ptr::null_mut()) } != 0);
        assert_eq!(put as usize, bytes.len());
    }
    // SAFETY: ours, closed once each. Closing the writing end is what
    // tells the reader the client went away.
    unsafe { CloseHandle(write) };
    let line = read_line(read);
    // SAFETY: as above.
    unsafe { CloseHandle(read) };
    line
}

/// `read_line` gives a line exactly when the rule says so: a newline
/// arrived, no more than MAX_REQUEST bytes came before it, and those
/// bytes are text. Checked against the rule written out plainly.
#[test]
fn lines_are_read_as_the_rule_says() {
    let mut rng = Rng(setting("SMUGA_FUZZ_SEED", 0x5eed_0f_5a17) ^ 0x11);
    let cases = setting("SMUGA_FUZZ_CASES", 300_000) / 30;
    let (mut given, mut edge) = (0u64, 0u64);
    for _ in 0..cases {
        let mut bytes = case(&mut rng);
        // Half the time, a newline somewhere; some of them right at the limit.
        match rng.below(4) {
            0 => bytes.insert(rng.below(bytes.len() + 1), b'\n'),
            1 => {
                bytes.resize(MAX_REQUEST - 2 + rng.below(5), b'a');
                bytes.push(b'\n');
                edge += 1;
            }
            _ => {}
        }
        let rule = match bytes.iter().position(|b| *b == b'\n') {
            Some(end) if end <= MAX_REQUEST => String::from_utf8(bytes[..end].to_vec()).ok(),
            _ => None,
        };
        let got = through_a_pipe(&bytes);
        assert_eq!(got, rule, "{} bytes, newline at {:?}", bytes.len(), bytes.iter().position(|b| *b == b'\n'));
        given += u64::from(got.is_some());
    }
    println!("{cases} cases through a real pipe: {given} gave a line, {edge} ended within two bytes of the limit");
    assert!(given > 0 && given < cases);
}

/// **While the service has no key, a request to connect is refused and
/// nothing reaches the worker**, which is where the kill switch's rules
/// are put in: so nothing is held, and the internet is as it was. With
/// the kill switch on (as it comes), the worker closes the computer to
/// everything but the tunnel the moment it takes up a request to
/// connect; with no key that tunnel could never come. Whoever asks, an
/// administrator or not.
#[test]
fn without_a_key_a_request_to_connect_is_refused_and_nothing_is_held() {
    use crate::proto::{Request, Response, Target};
    use crate::worker::Command;
    let _held = crate::keys::KEY_FILES.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    let _ = crate::place::DATA_DIR.set(std::env::temp_dir().join(format!("smuga-test-data-{}", std::process::id())));
    std::fs::create_dir_all(crate::data_dir().join("secret")).unwrap();
    let _ = std::fs::remove_file(crate::keys::own_key_path());
    let _ = std::fs::remove_file(crate::keys::machine_key_path());
    let shared = crate::new_shared();
    // The case that would have held: the kill switch on. (It is off as
    // it comes, since decision 0017.)
    shared.lock().unwrap().kill_switch = true;
    let (sender, queued) = std::sync::mpsc::channel();
    let commands = std::sync::Mutex::new(sender);
    let ask = |target: Target, fresh: bool, elevated: bool| crate::answer(Request::Connect { target, label: "a place".to_owned(), fresh }, Caller { elevated }, &shared, &commands);
    for (target, fresh, elevated) in [(Target::Fastest, false, false), (Target::Country(228), true, false), (Target::City(8787782), false, true), (Target::Group("legacy_double_vpn".to_owned()), false, true)] {
        let said = ask(target, fresh, elevated);
        assert!(matches!(&said, Response::Refused(why) if why.contains("no key") && why.contains("smuga key") && why.contains("Nothing was changed")), "{said:?}");
        assert!(queued.try_recv().is_err(), "nothing reaches the worker, so nothing is held");
    }
    assert!(!crate::worker::ASK_NORD_NEXT.load(std::sync::atomic::Ordering::Relaxed), "nor is anything else of the request kept");
    assert_eq!(shared.lock().unwrap().phase, crate::proto::Phase::Disconnected);
    // With a key it is the worker's, as before.
    crate::keys::store_own_key(&[7u8; 32]).unwrap();
    assert!(matches!(ask(Target::Fastest, false, false), Response::Accepted));
    assert!(matches!(queued.try_recv(), Ok(Command::Connect(Target::Fastest, _))));
    let _ = std::fs::remove_file(crate::keys::own_key_path());
}

/// **A setting is an administrator's to change and nobody else's**,
/// and only one the service knows, to a value it takes: the line
/// written is the service's own, never the caller's text. Tried with
/// the tray's setting, which nothing in the service reads, so that no
/// other test is disturbed.
#[test]
fn only_an_administrator_changes_a_setting_and_only_a_listed_one() {
    use crate::proto::{Request, Response};
    let _ = crate::place::DATA_DIR.set(std::env::temp_dir().join(format!("smuga-test-data-{}", std::process::id())));
    std::fs::create_dir_all(crate::data_dir()).unwrap();
    let shared = crate::new_shared();
    let (sender, queued) = std::sync::mpsc::channel();
    let commands = std::sync::Mutex::new(sender);
    let ask = |line: &str, elevated: bool| crate::answer(Request::Option { line: line.to_owned() }, Caller { elevated }, &shared, &commands);
    let read = || std::fs::read_to_string(crate::data_dir().join("options")).unwrap_or_default();
    assert!(matches!(ask("list_refresh_days=7", false), Response::Refused(why) if why.contains("administrator")));
    assert!(!read().contains("list_refresh_days"), "nothing is written for one who is not an administrator");
    for wrong in ["", "list_refresh_days", "list_refresh_days=8", "anything=1", "list_refresh_days=7\nanything=1", "log_readers=users", "dns_over_https=192.168.1.1 https://dns.example/q"] {
        assert!(matches!(ask(wrong, true), Response::Refused(_)), "{wrong:?}");
        let now = read();
        assert!(!now.contains("list_refresh_days") && !now.contains("anything") && !now.contains("log_readers") && !now.contains("dns_over_https"), "{wrong:?}: {now:?}");
    }
    let before = shared.lock().unwrap().version;
    assert!(matches!(ask("list_refresh_days=7", true), Response::Accepted));
    assert!(read().lines().any(|line| line == "list_refresh_days=7"));
    assert!(shared.lock().unwrap().version > before, "whoever watches the status is told: it may read differently now");
    assert!(matches!(ask("list_refresh_days=", true), Response::Accepted));
    assert!(!read().contains("list_refresh_days"), "the line is taken out by its name alone");
    assert!(queued.try_recv().is_err(), "none of it is the worker's");
    // A request cannot carry anything but the line.
    assert!(parse(r#"{"Option":{"line":"list_refresh_days=7","file":"elsewhere"}}"#).is_err());
    assert!(parse(r#"{"Option":{}}"#).is_err());
}

/// **WireGuard's driver is removed for an administrator and for nobody
/// else**, and the reply is what the worker, which owns the tunnel,
/// found: left, with why, or gone.
#[test]
fn only_an_administrator_has_the_driver_removed() {
    use crate::proto::{Request, Response};
    use crate::worker::Command;
    let shared = crate::new_shared();
    let (sender, queued) = std::sync::mpsc::channel();
    let commands = std::sync::Mutex::new(sender);
    assert!(matches!(parse(r#""RemoveDriver""#), Ok(Request::RemoveDriver)));
    assert!(matches!(crate::answer(Request::RemoveDriver, Caller { elevated: false }, &shared, &commands), Response::Refused(why) if why.contains("administrator")));
    assert!(queued.try_recv().is_err(), "nothing reaches the worker");
    // While a connection is up or being made it is said at once, and
    // the worker is not asked.
    for phase in [crate::proto::Phase::Connecting("x".into()), crate::proto::Phase::Waiting("x".into()), crate::proto::Phase::Connected("x".into()), crate::proto::Phase::Reconnecting("x".into())] {
        shared.lock().unwrap().phase = phase;
        assert!(matches!(crate::answer(Request::RemoveDriver, Caller { elevated: true }, &shared, &commands), Response::Refused(why) if why.contains("disconnect first")));
        assert!(queued.try_recv().is_err());
    }
    shared.lock().unwrap().phase = crate::proto::Phase::Disconnected;
    // In the worker's place: once that it was left, once that it went.
    let worker = std::thread::spawn(move || {
        for outcome in [Err("in use by a WireGuard adapter: another product's".to_owned()), Ok(())] {
            match queued.recv().unwrap() {
                Command::RemoveDriver(reply) => reply.send(outcome).unwrap(),
                _ => panic!("another command reached the worker"),
            }
        }
        queued
    });
    assert!(matches!(crate::answer(Request::RemoveDriver, Caller { elevated: true }, &shared, &commands), Response::Refused(why) if why.contains("in use by")));
    assert!(matches!(crate::answer(Request::RemoveDriver, Caller { elevated: true }, &shared, &commands), Response::Accepted));
    assert!(worker.join().unwrap().try_recv().is_err(), "one command for each asking, and no more");
}
