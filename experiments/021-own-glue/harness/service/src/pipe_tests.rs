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

use windows_sys::Win32::System::Pipes::CreatePipe;

use super::*;
use crate::proto::{hidden, tidy, Target, GROUPS};

/// xorshift64: small, repeatable, good enough to scatter mutations.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
}

fn setting(name: &str, default: u64) -> u64 {
    std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default)
}

/// One valid line for every kind of request.
const VALID: [&str; 10] = [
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
];

/// Pieces worth dropping into a line: JSON structure, numbers at and past
/// the limits, escapes, bytes that are not text, hidden characters.
const PIECES: [&[u8]; 24] = [
    b"{",
    b"}",
    b"[",
    b"]",
    b"\"",
    b":",
    b",",
    b"\\",
    b"null",
    b"true",
    b"-1",
    b"18446744073709551615",
    b"18446744073709551616",
    b"1e999",
    b"0.5",
    b"\\u202e",
    b"\\ud800",
    b"\\u0000",
    b"\n",
    b"\0",
    b"\xff\xfe",
    "\u{202e}\u{200b}".as_bytes(),
    b"[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[",
    b"{\"a\":{\"a\":{\"a\":{\"a\":{\"a\":{\"a\":",
];

fn mutate(rng: &mut Rng, line: &mut Vec<u8>) {
    let at = rng.below(line.len() + 1);
    let within = at % line.len().max(1);
    match rng.below(9) {
        0 if !line.is_empty() => line[within] ^= 1 << rng.below(8),
        1 if !line.is_empty() => line[within] = rng.next() as u8,
        2 => {
            let piece = PIECES[rng.below(PIECES.len())];
            line.splice(at..at, piece.iter().copied());
        }
        3 if !line.is_empty() => {
            let end = (at + 1 + rng.below(8)).min(line.len());
            line.drain(at.min(end)..end);
        }
        4 => {
            let end = (at + rng.below(24)).min(line.len());
            let copy = line[at..end].to_vec();
            line.splice(at..at, copy);
        }
        5 => line.truncate(at),
        6 => {
            let other = VALID[rng.below(VALID.len())].as_bytes();
            let from = rng.below(other.len());
            line.splice(at..at, other[from..].iter().copied());
        }
        // Long runs, to cross the length limit and the nesting limit.
        7 => {
            let piece = PIECES[rng.below(PIECES.len())];
            for _ in 0..rng.below(200) {
                line.extend_from_slice(piece);
            }
        }
        _ => {
            let byte = rng.next() as u8;
            let count = rng.below(1400);
            line.splice(at..at, std::iter::repeat(byte).take(count));
        }
    }
    line.truncate(1600);
}

fn case(rng: &mut Rng) -> Vec<u8> {
    let mut line = VALID[rng.below(VALID.len())].as_bytes().to_vec();
    for _ in 0..rng.below(5) {
        mutate(rng, &mut line);
    }
    line
}

#[test]
fn every_kind_of_request_is_understood() {
    for line in VALID {
        assert!(parse(line).is_ok(), "{line}");
    }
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
        if let Request::Connect { target, label } = &request {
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
