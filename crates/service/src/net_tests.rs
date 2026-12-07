//! Random tests of what Nord's API can send us.
//!
//! The reply to "which server?" decides where the tunnel goes and which
//! address the kill switch is opened towards, and its texts reach the log
//! and every user's menu. TLS says the reply is Nord's; these tests ask
//! what happens if it is wrong anyway. Valid replies are damaged at
//! random and given to the same function the service uses.
//!
//! Random testing from valid examples, as in `pipe_tests.rs`: nothing
//! steers it towards code not yet reached.

use super::*;
use crate::fuzz::{mutate, setting, Rng};
use crate::proto::hidden;

/// Replies in the API's shape. The key is 32 bytes of 0x01, not a real
/// server's; the addresses are public ones Nord does not use.
const VALID: [&str; 3] = [
    r#"[{"station":"198.18.7.1","hostname":"us1234.nordvpn.com","load":11,"technologies":[{"id":35,"metadata":[{"name":"public_key","value":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="}]}],"locations":[{"latitude":41.6,"longitude":-93.6,"country":{"id":228,"name":"United States","city":{"id":8787782,"name":"Des Moines"},"subdivision":{"code":"IA"}}}]}]"#,
    r#"[{"station":"203.0.114.9","hostname":"pt138.nordvpn.com","load":7,"technologies":[{"id":3,"metadata":[]},{"id":35,"metadata":[{"name":"public_key","value":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="}]}],"locations":[{"latitude":38.7,"longitude":-9.1,"country":{"id":174,"name":"Portugal","city":{"id":6906665,"name":"Lisbon"}}}]}]"#,
    r#"[{"station":"198.18.7.1","hostname":"a.nordvpn.com","technologies":[{"id":35,"metadata":[{"name":"public_key","value":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="}]}]},{"station":"2001:db8::1","hostname":"b.nordvpn.com","technologies":[]}]"#,
];

/// Addresses a reply must never get the service to treat as a server.
const NOT_SERVERS: [&str; 10] =
    ["127.0.0.1", "10.0.0.1", "192.168.1.1", "172.16.0.1", "169.254.1.1", "100.100.100.100", "224.0.0.1", "0.0.0.0", "255.255.255.255", "240.0.0.1"];

#[test]
fn valid_replies_give_servers() {
    assert_eq!(picks_from(VALID[0].as_bytes(), None).unwrap().len(), 1);
    let pick = &picks_from(VALID[0].as_bytes(), None).unwrap()[0];
    assert_eq!(pick.place, "United States, Des Moines, IA");
    assert_eq!(pick.at, Some((41.6, -93.6)));
    assert_eq!(picks_from(VALID[1].as_bytes(), None).unwrap()[0].place, "Portugal, Lisbon");
    // No location: the host name stands in. No IPv4 address or key: left out.
    let third = picks_from(VALID[2].as_bytes(), None).unwrap();
    assert_eq!(third.len(), 1);
    assert_eq!(third[0].place, "a.nordvpn.com");
}

#[test]
fn local_addresses_are_never_servers() {
    for address in NOT_SERVERS {
        let reply = VALID[0].replace("198.18.7.1", address);
        assert!(picks_from(reply.as_bytes(), None).unwrap().is_empty(), "{address} was accepted as a server");
    }
}

/// Whatever the reply, `picks_from` returns, and every server it gives
/// has a public address, short printable texts and a position on the
/// globe or none.
#[test]
fn damaged_replies_are_refused_or_sound() {
    let mut rng = Rng(setting("SMUGA_FUZZ_SEED", 0x5eed_0f_5a17) ^ 0x22);
    let cases = setting("SMUGA_FUZZ_CASES", 300_000);
    let (mut understood, mut servers) = (0u64, 0u64);
    for _ in 0..cases {
        let mut reply = VALID[rng.below(VALID.len())].as_bytes().to_vec();
        for _ in 0..rng.below(5) {
            mutate(&mut rng, &mut reply, &VALID);
        }
        // Now and then, an address that must be refused.
        if rng.below(8) == 0 {
            let swapped = String::from_utf8_lossy(&reply).replace("198.18.7.1", NOT_SERVERS[rng.below(NOT_SERVERS.len())]);
            reply = swapped.into_bytes();
        }
        let Ok(picks) = picks_from(&reply, None) else { continue };
        understood += 1;
        for pick in picks {
            servers += 1;
            assert!(public_address(pick.station), "{} from {:?}", pick.station, String::from_utf8_lossy(&reply));
            for (text, most) in [(&pick.hostname, 64), (&pick.place, 40 + 2 + 40 + 2 + 4)] {
                assert!(!text.is_empty() && text.chars().count() <= most, "{text:?}");
                assert!(!text.chars().any(|c| c.is_control() || hidden(c)), "{text:?}");
            }
            assert!(pick.load <= 100);
            if let Some((lat, lon)) = pick.at {
                assert!((-90.0..=90.0).contains(&lat) && (-180.0..=180.0).contains(&lon), "{lat} {lon}");
            }
        }
    }
    println!("{cases} replies: {understood} understood, giving {servers} servers");
    assert!(understood > 0 && understood < cases && servers > 0);
}

/// The `Date` header: a real one gives the right second; a damaged one
/// gives nothing or a moment between 1970 and the year 10000, never a
/// panic. (In a test build an overflow panics, so this would catch one.)
#[test]
fn damaged_dates_are_refused_or_sound() {
    let real = "Wed, 25 Nov 2026 09:12:33 GMT";
    assert_eq!(http_date(real), Some(1_795_597_953));
    let mut rng = Rng(setting("SMUGA_FUZZ_SEED", 0x5eed_0f_5a17) ^ 0x33);
    let cases = setting("SMUGA_FUZZ_CASES", 300_000);
    let numbers = ["0", "00", "9", "31", "32", "99", "1969", "10000", "9223372036854775807", "-1", "-9223372036854775808", "18446744073709551616"];
    let mut read = 0u64;
    for _ in 0..cases {
        let mut parts: Vec<String> = real.split(' ').map(str::to_owned).collect();
        for _ in 0..rng.below(4) {
            let number = numbers[rng.below(numbers.len())];
            // Earlier changes may have removed parts.
            if parts.len() < 5 {
                parts.push(number.into());
                continue;
            }
            match rng.below(6) {
                0 => parts[1] = number.into(),
                1 => parts[3] = number.into(),
                2 => {
                    let mut time: Vec<String> = parts[4].split(':').map(str::to_owned).collect();
                    let at = rng.below(time.len());
                    time[at] = number.into();
                    parts[4] = time.join(":");
                }
                3 => parts[2] = ["Feb", "Dec", "Foo", ""][rng.below(4)].into(),
                4 => {
                    let at = rng.below(parts.len());
                    parts.remove(at);
                }
                _ => parts.push(number.into()),
            }
        }
        if let Some(seconds) = http_date(&parts.join(" ")) {
            read += 1;
            assert!((0..253_402_300_800 + 31 * 86_400).contains(&seconds), "{seconds} from {parts:?}");
        }
    }
    println!("{cases} dates: {read} read as a moment");
    assert!(read > 0 && read < cases);
}

/// The public key that goes with a private key, against the published
/// test values for X25519 (RFC 7748, section 6.1; both parties). The
/// service derives its own public key this way. Written before libtelio's
/// key code was changed to drop a library (rules.toml, "crypto-box-*"),
/// passing before the change and after it.
#[test]
fn public_key_matches_the_published_values() {
    fn bytes(hex: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (i, byte) in out.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
        }
        out
    }
    for (private, public) in [
        ("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a", "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"),
        ("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb", "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"),
    ] {
        assert_eq!(SecretKey::new(bytes(private)).public().0, bytes(public));
    }
}


fn pick(host: &str, last: u8, load: u32) -> Pick {
    Pick {
        hostname: host.to_owned(),
        station: Ipv4Addr::new(185, 1, 2, last),
        key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".parse().unwrap(),
        place: "Germany, Berlin".to_owned(),
        country_id: 81,
        city_id: 2181458,
        load,
        at: Some((52.5, 13.4)),
        clock_offset: None,
        id: 7,
        virtual_location: false,
        kinds: 0,
    }
}

#[test]
fn kept_servers_are_few_ordered_and_only_public() {
    let hosts = |text: &str, key: &str| kept_in(text, key).into_iter().map(|(p, when)| (p.hostname, when)).collect::<Vec<_>>();
    // One that worked goes first and keeps the others behind it.
    let text = with_kept("", "fastest", &[pick("a", 1, 0)], 100);
    let text = with_kept(&text, "fastest", &[pick("b", 2, 0)], 200);
    let text = with_kept(&text, "fastest", &[pick("a", 1, 0)], 300);
    assert_eq!(hosts(&text, "fastest"), [("a".to_owned(), 300), ("b".to_owned(), 200)]);
    // One that did not answer goes last and is not lost.
    let text = demoted(&with_kept(&text, "country:81", &[pick("z", 9, 0)], 310), "fastest", Ipv4Addr::new(185, 1, 2, 1));
    assert_eq!(hosts(&text, "fastest"), [("b".to_owned(), 200), ("a".to_owned(), 300)]);
    assert_eq!(hosts(&text, "country:81"), [("z".to_owned(), 310)]);
    // A listing from Nord goes in front; what it does not name stays behind.
    let text = with_kept(&text, "fastest", &[pick("n0", 10, 0), pick("n1", 11, 0)], 400);
    assert_eq!(hosts(&text, "fastest").iter().map(|(h, _)| h.as_str()).collect::<Vec<_>>(), ["n0", "n1", "b", "a"]);
    // Unseen for longer than the limit, a server goes at the next writing.
    let later = with_kept(&text, "fastest", &[pick("n0", 10, 0)], 400 + KEPT_AT_MOST_S);
    assert_eq!(hosts(&later, "fastest").iter().map(|(h, _)| h.as_str()).collect::<Vec<_>>(), ["n0", "n1"]);
    // No more than the limit stay.
    let many: Vec<Pick> = (0..12).map(|i| pick(&format!("m{i}"), 20 + i, 0)).collect();
    let text = with_kept(&text, "fastest", &many, 450);
    assert_eq!(hosts(&text, "fastest").len(), KEPT_PER_PLACE);
    assert_eq!(hosts(&text, "fastest")[0], ("m0".to_owned(), 450));
    // Other places are untouched, and only so many places are kept.
    let mut text = with_kept(&text, "country:81", &[pick("c", 3, 0)], 500);
    assert_eq!(hosts(&text, "fastest").len(), KEPT_PER_PLACE);
    for i in 0..20 {
        text = with_kept(&text, &format!("city:{i}"), &[pick("d", 4, 0)], 600);
    }
    assert_eq!(text.lines().map(|l| l.split('\t').next().unwrap()).collect::<std::collections::BTreeSet<_>>().len(), KEPT_PLACES);
    assert!(hosts(&text, "fastest").is_empty());
    // A line from before times were written reads, as very old; one
    // naming a local address, or damaged, is passed over.
    let old = "fastest\told\t185.1.2.9\tAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\t81\t1\t0\t0\tGermany";
    let local = "fastest\tbad\t192.168.1.1\tAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\t81\t1\t0\t0\tGermany\t5";
    assert_eq!(hosts(&format!("{old}\n{local}\nfastest\tshort\n"), "fastest"), [("old".to_owned(), 0)]);
}

#[test]
fn the_fastest_is_kept_for_each_network_and_another_networks_is_the_last_resort() {
    assert_eq!(fastest_key(""), "fastest");
    assert_eq!(fastest_key("ab12"), "fastest@ab12");
    let text = with_kept("", "fastest", &[pick("before", 1, 0)], 100);
    let text = with_kept(&text, "fastest@home", &[pick("h1", 2, 0), pick("h2", 3, 0)], 200);
    let text = with_kept(&text, "country:81", &[pick("c", 4, 0)], 300);
    let text = with_kept(&text, "fastest@work", &[pick("w", 5, 0)], 400);
    let hosts = |list: Vec<(Pick, i64)>| list.into_iter().map(|(p, _)| p.hostname).collect::<Vec<_>>();
    // A network has its own, and a new one has none.
    assert_eq!(hosts(kept_in(&text, "fastest@home")), ["h1", "h2"]);
    assert!(kept_in(&text, "fastest@cafe").is_empty());
    // From the new one, everybody else's "fastest", the most lately
    // used network's first; never a country's or the network's own.
    assert_eq!(hosts(kept_elsewhere_in(&text, "fastest@cafe")), ["w", "h1", "h2", "before"]);
    assert_eq!(hosts(kept_elsewhere_in(&text, "fastest@home")), ["w", "before"]);
    assert_eq!(hosts(kept_elsewhere_in(&text, "fastest")), ["w", "h1", "h2"]);
}

/// Against Nord's API, so not part of the ordinary run: servers come
/// with their numbers, one asked about by number is confirmed, the
/// same one with another key is said to differ, and a country Nord
/// serves only virtually is marked so.
#[test]
#[ignore]
fn live_a_server_is_confirmed_by_number() {
    // On its own TLS the service names the cryptography library at its
    // start (main.rs); a test has no such start. Without this the test
    // stopped inside reqwest ("No rustls crypto provider is
    // configured") when first run on that build, 2026-12-07.
    #[cfg(feature = "own-tls")]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let _ = crate::place::DATA_DIR.set(std::env::temp_dir().join("smuga-live-test"));
    let list = fetch_servers(&Target::Fastest, 3).unwrap();
    assert!(list.iter().all(|p| p.id != 0 && !p.virtual_location), "numbers and no virtual server among Nord's own choice");
    let mut pick = list[0].clone();
    assert!(matches!(confirm(&pick).unwrap(), Confirmed::Same));
    pick.key = list[1].key;
    match confirm(&pick).unwrap() {
        Confirmed::Differs(what) => println!("with another server's key: {}", what.split(' ').take(4).collect::<Vec<_>>().join(" ")),
        _ => panic!("a wrong key was not noticed"),
    }
    pick.id = 1;
    assert!(matches!(confirm(&pick).unwrap(), Confirmed::NotListed));
    // The Bahamas: 16 in Nord's country list, virtual throughout when looked at on 2026-11-29.
    let bahamas = fetch_servers(&Target::Country(16), 3).unwrap_or_default();
    println!("Bahamas: {:?}", bahamas.iter().map(|p| (p.place.as_str(), p.virtual_location)).collect::<Vec<_>>());
}
