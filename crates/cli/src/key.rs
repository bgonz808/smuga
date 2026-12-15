//! `smuga key`: the Nord access token, typed once, for this account's
//! NordLynx key, which is then given to the service.
//!
//! Nord's API gives the key to whoever presents the account's access
//! token. Until 2026-12-07 only a test program did this (experiment
//! 007), so the product could be installed only where that had been
//! run. Here, in the unprivileged program:
//!
//!   - the token is typed or pasted without being shown, or read from
//!     standard input when that is not a keyboard. Never an argument (a
//!     command line is seen by other programs and kept in a shell's
//!     history) and never the environment;
//!   - it goes to Nord's API in one header, and that header is added to
//!     the request only after the connection is made and the server's
//!     certificates are seen to be under the authority known for Nord's
//!     API (`http::get_holding`). To any other server nothing is sent;
//!   - the reply holds the key. It is given to the service (`give.rs`),
//!     which keeps it encrypted to its own account. No copy is kept for
//!     the user;
//!   - the token is kept nowhere. It, the header, the reply and the key
//!     are overwritten in this program's memory when done with. (What
//!     Windows' own HTTP and TLS code copied meanwhile is not ours to
//!     reach.)
//!
//! `smuga key --have` is for one who has the key already (from another
//! of Nord's programs, say): it asks for the key itself, unseen, and
//! gives it to the service the same way. Nothing is asked of Nord.
//!
//! Nothing here is printed or logged but what happened: never the
//! token, the key, or any part of Nord's reply.

use std::net::Ipv4Addr;

use crate::{give, http, link, log};

const API_HOST: &str = "api.nordvpn.com";
const CREDENTIALS: &str = "/v1/users/services/credentials";

/// Overwrite, in a way the compiler may not drop as pointless.
fn wipe(bytes: &mut [u8]) {
    bytes.fill(0);
    std::hint::black_box(bytes);
}

/// The same for text, which is then empty.
fn wipe_text(text: &mut String) {
    let mut bytes = std::mem::take(text).into_bytes();
    wipe(&mut bytes);
}

/// A Nord access token is 64 hexadecimal characters.
fn token_shaped(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|byte| byte.is_ascii_hexdigit())
}

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Base64 as RFC 4648 section 4 has it, padded.
fn base64(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len().div_ceil(3) * 4);
    for group in bytes.chunks(3) {
        let three = [group[0], *group.get(1).unwrap_or(&0), *group.get(2).unwrap_or(&0)];
        let all = u32::from(three[0]) << 16 | u32::from(three[1]) << 8 | u32::from(three[2]);
        for place in 0..4 {
            out.push(if place <= group.len() { ALPHABET[(all >> (18 - 6 * place) & 63) as usize] } else { b'=' });
        }
    }
    out
}

/// And back. Only that alphabet, whole groups of four, padding where
/// it belongs and nowhere else, no bits left over.
fn unbase64(text: &[u8]) -> Option<Vec<u8>> {
    if text.len() % 4 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(text.len() / 4 * 3);
    let groups = text.len() / 4;
    for (at, group) in text.chunks(4).enumerate() {
        let padding = group.iter().rev().take_while(|&&byte| byte == b'=').count();
        if padding > 2 || (padding > 0 && at + 1 != groups) {
            return None;
        }
        let mut all = 0u32;
        for &byte in &group[..4 - padding] {
            all = all << 6 | ALPHABET.iter().position(|&letter| letter == byte)? as u32;
        }
        all <<= 6 * padding as u32;
        let bytes = [(all >> 16) as u8, (all >> 8) as u8, all as u8];
        // Bits beyond the bytes written must be nought.
        if bytes[3 - padding..].iter().any(|&byte| byte != 0) {
            return None;
        }
        out.extend_from_slice(&bytes[..3 - padding]);
    }
    Some(out)
}

/// The header Nord's API takes the token in: HTTP's "Basic", the user
/// named `token`.
fn authorization(token: &str) -> String {
    let mut pair = [b"token:", token.as_bytes()].concat();
    let mut encoded = base64(&pair);
    let line = [b"Authorization: Basic ", &encoded[..], b"\r\n"].concat();
    wipe(&mut pair);
    wipe(&mut encoded);
    // Letters, digits, and the few marks above: always text.
    String::from_utf8(line).unwrap_or_default()
}

/// The key out of Nord's reply: 32 bytes, written in base64 under
/// `nordlynx_private_key`. What is wrong with a reply is said without
/// repeating any of it.
fn key_of(reply: &[u8]) -> Result<[u8; 32], String> {
    #[derive(serde::Deserialize)]
    struct Credentials {
        nordlynx_private_key: String,
    }
    let credentials: Credentials = serde_json::from_slice(reply).map_err(|_| "Nord's reply was not the expected one: no NordLynx key was found in it".to_owned())?;
    let mut text = credentials.nordlynx_private_key.into_bytes();
    let decoded = unbase64(&text);
    wipe(&mut text);
    let mut decoded = decoded.ok_or("the NordLynx key in Nord's reply is not written as expected (base64)")?;
    let key: Result<[u8; 32], _> = decoded.as_slice().try_into();
    wipe(&mut decoded);
    key.map_err(|_| "the NordLynx key in Nord's reply is not 32 bytes long".to_owned())
}

/// One line from the keyboard, not shown as it is typed; or, when
/// standard input is not a keyboard, its first line.
fn hidden_line(prompt: &str) -> Result<String, String> {
    use windows_sys::Win32::{
        Storage::FileSystem::ReadFile,
        System::Console::{GetConsoleMode, GetStdHandle, ReadConsoleW, SetConsoleMode, ENABLE_ECHO_INPUT, STD_INPUT_HANDLE},
    };
    // SAFETY: the buffers are of the lengths given and outlive the
    // calls; the keyboard is left as it was found.
    unsafe {
        let input = GetStdHandle(STD_INPUT_HANDLE);
        let mut mode = 0u32;
        if GetConsoleMode(input, &mut mode) != 0 {
            eprint!("{prompt}");
            SetConsoleMode(input, mode & !ENABLE_ECHO_INPUT);
            let (mut typed, mut count) = ([0u16; 512], 0u32);
            let read = ReadConsoleW(input, typed.as_mut_ptr().cast(), typed.len() as u32, &mut count, std::ptr::null());
            SetConsoleMode(input, mode);
            eprintln!();
            // One copy, trimmed where it lies: no second one is left.
            let mut line = String::from_utf16_lossy(&typed[..count as usize]);
            typed.fill(0);
            std::hint::black_box(&typed);
            let kept = line.trim_end().len();
            line.truncate(kept);
            if line.starts_with(char::is_whitespace) {
                let inner = line.trim_start().to_owned();
                wipe_text(&mut line);
                line = inner;
            }
            if read == 0 {
                return Err("nothing could be read from the keyboard".to_owned());
            }
            Ok(line)
        } else {
            let (mut given, mut count) = ([0u8; 512], 0u32);
            let read = ReadFile(input, given.as_mut_ptr(), given.len() as u32, &mut count, std::ptr::null_mut());
            let line = String::from_utf8_lossy(&given[..count as usize]).lines().next().unwrap_or("").trim().to_owned();
            wipe(&mut given);
            if read == 0 {
                return Err("nothing could be read from standard input".to_owned());
            }
            Ok(line)
        }
    }
}

/// Where Nord's API is asked: the addresses that last answered the
/// service, the ones compiled in, and failing those what a public
/// resolver says over HTTPS. Never by name: that would tell this
/// network's resolver, in the clear, that this computer talks to Nord.
fn addresses(resolved: bool) -> Vec<Ipv4Addr> {
    if resolved {
        return http::lookup(API_HOST, true).into_iter().take(2).collect();
    }
    let kept = std::fs::read_to_string(link::install_dir().join("data").join("api-addresses")).unwrap_or_default();
    let mut addresses: Vec<Ipv4Addr> = kept.lines().filter_map(|line| line.trim().parse().ok()).take(4).collect();
    for address in http::NORD_API_BOOTSTRAP {
        if !addresses.contains(&address) {
            addresses.push(address);
        }
    }
    addresses
}

/// The token for the key. `held` is the header with the token in it.
fn exchange(held: &str) -> Result<[u8; 32], String> {
    let mut last = "no address of Nord's API is known".to_owned();
    for resolved in [false, true] {
        for address in addresses(resolved) {
            let ask = http::Ask { host: API_HOST, path: CREDENTIALS, address: Some(address), timeout_ms: 8_000, user_proxy: true, authorities: &http::NORD_API_AUTHORITIES, accept: None, body: None };
            match http::get_holding(&ask, held) {
                Ok(mut reply) => {
                    let key = key_of(&reply.body);
                    wipe(&mut reply.body);
                    return key;
                }
                Err(e) => {
                    let why = format!("{e:#}");
                    if why.contains("closed before anything of it was sent") {
                        // Not Nord's authority: another address will be
                        // answered by the same thing. The token is still
                        // here and nowhere else.
                        return Err(format!("{why}. The token was not sent. If this computer or network inspects HTTPS (some security products and workplaces do), the token cannot be exchanged from here"));
                    }
                    if why.contains("the server answered 401") || why.contains("the server answered 403") {
                        return Err("Nord refused the token: is it an access token of this account, whole, and not expired or revoked?".to_owned());
                    }
                    last = why;
                }
            }
        }
    }
    Err(format!("Nord's API was not reached: {last}"))
}

/// The key itself, typed or pasted unseen, as Nord writes it: 32 bytes
/// in base64.
fn typed_key() -> Result<[u8; 32], String> {
    let mut text = hidden_line("NordLynx private key (it is not shown): ")?.into_bytes();
    let decoded = unbase64(&text);
    wipe(&mut text);
    let mut decoded = decoded.ok_or("that is not a key as Nord writes one (base64). Nothing was done")?;
    let key: Result<[u8; 32], _> = decoded.as_slice().try_into();
    wipe(&mut decoded);
    key.map_err(|_| "that is not a key of 32 bytes. Nothing was done".to_owned())
}

/// `have`: the person has the key itself; nothing is asked of Nord.
pub(crate) fn run(have: bool) -> Result<i32, String> {
    let mut key = if have {
        println!("The account's NordLynx key itself is asked for, and given to the service. It is not kept anywhere else.");
        typed_key()?
    } else {
        println!("Nord's access token for your account is asked for once, exchanged with Nord for the account's NordLynx key, and not kept.");
        let mut token = hidden_line("Nord access token (it is not shown): ")?;
        if !token_shaped(&token) {
            wipe_text(&mut token);
            return Err("that is not the shape of a Nord access token (64 characters, each 0-9 or a-f). Nothing was sent".to_owned());
        }
        let mut held = authorization(&token);
        wipe_text(&mut token);
        let key = exchange(&held);
        wipe_text(&mut held);
        match key {
            Ok(key) => key,
            Err(why) => {
                log::event("key", &format!("not obtained: {why}"));
                return Err(why);
            }
        }
    };
    let given = give::give(&key);
    wipe(&mut key);
    match given {
        Ok(()) => {
            log::event("key", if have { "given to the service" } else { "obtained from Nord with an access token and given to the service; the token was not kept" });
            println!("The service has the key, and keeps it encrypted to its own account. No copy is kept for you{}.", if have { "" } else { ", and the token was not kept" });
            // Whoever has just made smuga usable has its icon from now
            // on: Windows starts a package's tray at sign-in only once
            // it has been started a first time.
            if crate::start_tray() {
                println!("The tray icon is started, near the clock: it shows what smuga is doing, and is where to connect.");
            }
            Ok(0)
        }
        Err(why) => {
            log::event("key", &format!("not given to the service: {why}"));
            Err(why)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 4648's own examples, both ways; and RFC 7617's for a name
    /// and password.
    #[test]
    fn base64_is_as_the_rfc_has_it() {
        for (plain, coded) in [("", ""), ("f", "Zg=="), ("fo", "Zm8="), ("foo", "Zm9v"), ("foob", "Zm9vYg=="), ("fooba", "Zm9vYmE="), ("foobar", "Zm9vYmFy"), ("Aladdin:open sesame", "QWxhZGRpbjpvcGVuIHNlc2FtZQ==")] {
            assert_eq!(base64(plain.as_bytes()), coded.as_bytes(), "{plain}");
            assert_eq!(unbase64(coded.as_bytes()).as_deref(), Some(plain.as_bytes()), "{coded}");
        }
    }

    /// **What is not base64 is not read as if it were**: a wrong length,
    /// a character outside the alphabet, padding in the middle or too
    /// much of it, bits left over.
    #[test]
    fn what_is_not_base64_is_refused() {
        for bad in ["Zg=", "Zg", "Z===", "Zm9v=", "Zm9$", "Zg==Zg==", "Zm 9", "Zh==", "Zm9="] {
            assert_eq!(unbase64(bad.as_bytes()), None, "{bad}");
        }
    }

    #[test]
    fn a_token_is_64_hexadecimal_characters() {
        assert!(token_shaped(&"0123456789abcdefABCDEF0123456789".repeat(2)));
        for not in ["", "abc", &"g".repeat(64), &"a".repeat(63), &"a".repeat(65), &format!("{} ", "a".repeat(63))] {
            assert!(!token_shaped(not), "{not}");
        }
    }

    /// The header is HTTP's Basic for the user `token`, on one line.
    #[test]
    fn the_token_goes_as_basic_for_the_user_token() {
        let token = "a".repeat(64);
        let line = authorization(&token);
        let coded = line.strip_prefix("Authorization: Basic ").and_then(|rest| rest.strip_suffix("\r\n")).expect("the header's form");
        assert_eq!(unbase64(coded.as_bytes()), Some(format!("token:{token}").into_bytes()));
        assert_eq!(line.matches('\r').count(), 1);
    }

    /// The key is read out of a reply of Nord's form.
    #[test]
    fn the_key_is_read_out_of_nords_reply() {
        let key: Vec<u8> = (1..=32).collect();
        let reply = format!(r#"{{"id":1,"username":"x","nordlynx_private_key":"{}"}}"#, String::from_utf8(base64(&key)).unwrap());
        assert_eq!(key_of(reply.as_bytes()).unwrap().to_vec(), key);
    }

    /// **A reply that is not that is refused, and nothing of it is
    /// repeated**: what Nord sends back here is a secret, or stands
    /// where one would.
    #[test]
    fn a_wrong_reply_is_refused_without_repeating_it() {
        let secret = "SECRETSECRETSECRETSECRETSECRETSECRETSECRETSEC";
        for reply in [
            format!(r#"{{"nordlynx_private_key":"{secret}"}}"#),
            format!(r#"{{"nordlynx_private_key":"{}"}}"#, String::from_utf8(base64(&[7u8; 31])).unwrap()),
            format!(r#"{{"nordlynx_private_key":["{secret}"]}}"#),
            format!(r#"{{"something_else":"{secret}"}}"#),
            format!("{secret} is not JSON"),
        ] {
            let refused = key_of(reply.as_bytes()).unwrap_err();
            assert!(!refused.contains("SECRET") && !refused.contains("Bwc"), "{refused}");
        }
    }
}
