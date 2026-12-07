//! smuga at a prompt: the same requests the tray makes, typed.
//!
//! An unprivileged program like the tray, and held to the same rule: it
//! can name a place, never a server. It talks to the service over the
//! users' pipe with the tray's own code (`tray/src/link.rs`), and knows
//! places by the tray's saved or built-in country list, without asking
//! Nord anything.
//!
//!   smuga status
//!   smuga connect [fastest | COUNTRY [CITY]] [--refresh] [--no-wait]
//!   smuga disconnect
//!   smuga countries [TEXT]
//!   smuga locate [--again] [--fetch-list]
//!   smuga dns [nord | cloudflare | quad9 | dnssb | quad9+cloudflare | cloudflare+quad9]
//!   smuga key
//!
//! `key` is how the service comes by the account's NordLynx key: it
//! asks for Nord's access token (never as an argument: it is typed or
//! pasted unseen), exchanges it with Nord, and gives the key to the
//! service, which takes one from an administrator only: so Windows asks
//! once, unless this was started as an administrator (`key.rs`,
//! `give.rs`). The token is kept nowhere, and no copy of the key is
//! kept for the user. `--have`: the key itself is asked for, and
//! nothing of Nord. This is the one time this program asks Nord
//! anything.
//!
//! `dns` says who is asked for names and how that is going; with a
//! word, it changes who (from an elevated prompt: it is every lookup
//! on the computer).
//! `locate` says which of Nord's cities answers soonest from this
//! network, as the service found by timing them: what is kept for the
//! network, or, if nothing is, a search made now. `--again` makes one
//! now whatever is kept. The service times only while disconnected.
//! Before its first connection the service knows only the few servers
//! built into it; `--fetch-list` has it fetch Nord's whole list first,
//! from this computer's own address, which shows this network the name
//! of Nord's API (`api.nordvpn.com`). That needs an administrator: run
//! it from an elevated prompt.
//! COUNTRY is a name, the start of one, or its two-letter code.
//! `--refresh` asks Nord for a server now instead of using a kept one.
//! Leaves 0 when what was asked for happened, 1 when it did not, 2 for
//! a request not understood.

#[path = "../../shared/http.rs"]
#[allow(dead_code)]
mod http;
mod give;
mod key;
#[path = "../../tray/src/link.rs"]
#[allow(dead_code)]
mod link;
#[path = "../../tray/src/log.rs"]
#[allow(dead_code)]
mod log;
#[path = "../../tray/src/net.rs"]
#[allow(dead_code, unused_imports)]
mod net;
#[path = "../../shared/proto.rs"]
#[allow(dead_code)]
mod proto;

use std::time::{Duration, Instant};

use proto::{Located, Phase, Request, Response, Seek, Status, Target};

const USAGE: &str = "usage: smuga status | connect [fastest | COUNTRY [CITY]] [--refresh] [--no-wait] | disconnect | countries [TEXT] | locate [--again] [--fetch-list] | dns [CHOICE] | key [--have]";

/// How long `locate` waits for the service to have dealt with it; the
/// longer when the list is to be fetched first.
const LOCATE_WAIT: Duration = Duration::from_secs(25);
const FETCH_WAIT: Duration = Duration::from_secs(90);
/// How long `connect` watches before giving the prompt back.
const WAIT: Duration = Duration::from_secs(90);

/// The place typed, as a target and what to call it. Pure: the list is
/// passed in.
fn place(words: &[String], countries: &[net::Country]) -> Result<(Target, String), String> {
    let lower = |s: &str| s.to_lowercase();
    let Some(first) = words.first().map(|w| lower(w)) else { return Ok((Target::Fastest, "fastest server".into())) };
    if first == "fastest" && words.len() == 1 {
        return Ok((Target::Fastest, "fastest server".into()));
    }
    // The longest run of words that names one country; the rest is the city.
    for split in (1..=words.len()).rev() {
        let name = lower(&words[..split].join(" "));
        let exact: Vec<&net::Country> = countries.iter().filter(|c| lower(&c.name) == name || (split == 1 && lower(&c.code) == name)).collect();
        let found = if exact.is_empty() { countries.iter().filter(|c| lower(&c.name).starts_with(&name)).collect() } else { exact };
        match found.as_slice() {
            [] => continue,
            [country] if split == words.len() => return Ok((Target::Country(country.id), country.name.clone())),
            [country] => {
                let wanted = lower(&words[split..].join(" "));
                let cities: Vec<&net::CityInfo> = country.cities.iter().filter(|c| lower(&c.name).starts_with(&wanted)).collect();
                return match cities.as_slice() {
                    [city] => Ok((Target::City(city.id), format!("{}, {}", city.shown(), country.name))),
                    [] => Err(format!("no city of {} begins with \"{wanted}\". It has: {}", country.name, country.cities.iter().map(|c| c.name.as_str()).collect::<Vec<_>>().join(", "))),
                    many => Err(format!("\"{wanted}\" could be: {}", many.iter().map(|c| c.shown()).collect::<Vec<_>>().join(", "))),
                };
            }
            many if split == words.len() => return Err(format!("\"{name}\" could be: {}", many.iter().map(|c| c.name.as_str()).collect::<Vec<_>>().join(", "))),
            _ => continue,
        }
    }
    Err(format!("no country is called \"{}\"; `smuga countries` lists them", words.join(" ")))
}

/// The status in a few lines, as the tray's menu would say it.
fn show(status: &Status) {
    println!("{}", status.phase.text());
    if let Some(stats) = &status.stats {
        let ping = stats.ping_ms.map_or("no answer".to_owned(), |ms| format!("{ms} ms"));
        let load = stats.load.map_or("unknown".to_owned(), |l| format!("{l}%"));
        println!("  server {}, round trip {ping}, load {load}", stats.host);
    }
    if !status.has_key {
        println!("  the service has no key yet: `smuga key` gives it one");
    }
    println!(
        "  kill switch {}{}",
        if status.kill_switch { "on" } else { "off" },
        if status.kill_switch_engaged { ": internet is allowed only through the VPN" } else { "" }
    );
    if let Some(dns) = &status.dns {
        for line in dns_lines(dns, status.kill_switch_engaged) {
            println!("  {line}");
        }
    }
    if let Some((_, notice)) = &status.notice {
        println!("  note: {notice}");
    }
}

/// The DNS choice by its menu name, then what is known of it.
fn dns_lines(dns: &proto::DnsStatus, kill_switch_engaged: bool) -> Vec<String> {
    let name = match proto::DNS_CHOICES.iter().find(|(word, _)| *word == dns.choice) {
        Some((word, label)) => format!("{label} [{word}]"),
        None if dns.choice == proto::DNS_CUSTOM => "set by a dns_over_https line in data\\options".to_owned(),
        None => dns.choice.clone(),
    };
    let mut lines = vec![format!("DNS: {name}")];
    lines.extend(dns.rows(kill_switch_engaged).into_iter().map(|row| format!("  {row}")));
    lines
}

/// A search for the near city, in lines: the verdict, then each city
/// timed, soonest first. `now` in seconds since 1970.
fn told(located: &Located, countries: &[net::Country], now: i64) -> Vec<String> {
    let name = |id: u64| {
        countries
            .iter()
            .find_map(|country| country.cities.iter().find(|city| city.id == id).map(|city| format!("{}, {}", country.name, city.shown())))
            .unwrap_or_else(|| format!("city {id}"))
    };
    let ms = |tenths: u32| format!("{}.{}", tenths / 10, tenths % 10);
    let ago = proto::ago(now - located.when);
    let soonest = &located.timed[usize::from(located.soonest)];
    let mut lines = vec![format!(
        "Nearest by timing, from this network, {ago}: {}, {} ms. {} of {} cities timed{}.",
        name(soonest.city),
        ms(soonest.tenths),
        located.timed.len(),
        located.of,
        if located.proven { "; none of the rest could be nearer" } else { "; not all that could be nearer were timed" }
    )];
    if located.stale {
        lines.push("This search is old: `smuga locate --again` makes a new one, and where the city is found by timing it is found again at the next Quick connect.".to_owned());
    }
    let mut timed: Vec<&proto::TimedCity> = located.timed.iter().collect();
    timed.sort_by_key(|t| t.tenths);
    lines.push("      ms  tries  within km  round".to_owned());
    for t in timed {
        // A delay is a hundred km for each ms, at most.
        lines.push(format!("{:>8}  {:>5}  {:>9}  {:>5}  {}", ms(t.tenths), t.tries, u64::from(t.tenths) * 10, t.round, name(t.city)));
    }
    lines
}

fn ask(request: &Request) -> Result<Response, String> {
    link::request(request).map_err(|e| format!("the service did not answer: {e:#}"))
}

fn status() -> Result<Status, String> {
    match ask(&Request::Status)? {
        Response::Status(status) => Ok(status),
        Response::Refused(why) => Err(format!("refused: {why}")),
        Response::Accepted => Err("the service gave no status".into()),
    }
}

/// Say each change until connected (0), failed (1), or out of patience.
fn watch_connect() -> i32 {
    let (started, mut said) = (Instant::now(), String::new());
    while started.elapsed() < WAIT {
        std::thread::sleep(Duration::from_millis(400));
        let Ok(now) = status() else { continue };
        let line = match &now.step {
            Some(step) if !matches!(now.phase, Phase::Connected(_)) => format!("{} ({step})", now.phase.text()),
            _ => now.phase.text(),
        };
        if line != said {
            println!("{line}");
            said = line;
        }
        match now.phase {
            Phase::Connected(_) => return 0,
            Phase::Failed(_) | Phase::Disconnected => return 1,
            _ => {}
        }
    }
    println!("still trying after {} s; `smuga status` says how it stands, `smuga disconnect` stops it", WAIT.as_secs());
    1
}

fn run(arguments: &[String]) -> Result<i32, String> {
    let (flags, words): (Vec<&String>, Vec<&String>) = arguments.iter().skip(1).partition(|a| a.starts_with("--"));
    if let Some(unknown) = flags.iter().find(|f| !["--refresh", "--no-wait", "--again", "--fetch-list", "--have", "--give"].contains(&f.as_str())) {
        return Err(format!("{unknown} is not an option. {USAGE}"));
    }
    let has = |flag: &str| flags.iter().any(|f| *f == flag);
    let words: Vec<String> = words.into_iter().cloned().collect();
    match arguments.first().map(String::as_str) {
        Some("status") => {
            show(&status()?);
            Ok(0)
        }
        Some("key") => match (has("--give"), words.as_slice()) {
            // This program's own second half, elevated (`give.rs`).
            (true, [name]) if !has("--have") => give::take(name),
            (false, []) => key::run(has("--have")),
            _ => Err(USAGE.to_owned()),
        },
        Some("disconnect") => match ask(&Request::Disconnect)? {
            Response::Refused(why) => Err(format!("refused: {why}")),
            _ => {
                println!("asked to disconnect");
                Ok(0)
            }
        },
        Some("countries") => {
            let text = words.join(" ").to_lowercase();
            for country in net::stored().0.iter().filter(|c| c.name.to_lowercase().contains(&text)) {
                println!("{}  {}: {}", country.code, country.name, country.cities.iter().map(|c| c.shown()).collect::<Vec<_>>().join(", "));
            }
            Ok(0)
        }
        Some("dns") => {
            if let Some(word) = words.first() {
                if words.len() > 1 || !proto::DNS_CHOICES.iter().any(|(known, _)| known == word) {
                    return Err(format!("the choices are: {}", proto::DNS_CHOICES.iter().map(|(known, label)| format!("{known} ({label})")).collect::<Vec<_>>().join("; ")));
                }
                match ask(&Request::Dns { choice: word.clone() }) {
                    // The administrators' pipe did not open for us.
                    Err(why) => return Err(format!("changing the DNS servers needs an administrator: run it from an elevated prompt ({why})")),
                    Ok(Response::Refused(why)) => return Err(format!("refused: {why}")),
                    Ok(_) => println!("asked for DNS: {word}"),
                }
                // Long enough for a tunnel that is up to have been given them.
                std::thread::sleep(Duration::from_millis(1500));
            }
            let now = status()?;
            match &now.dns {
                Some(dns) => dns_lines(dns, now.kill_switch_engaged).iter().for_each(|line| println!("{line}")),
                None => println!("the service says nothing of DNS (an older one?)"),
            }
            Ok(0)
        }
        Some("locate") => {
            let before = status()?;
            // A list fetched for the purpose is a reason to time again.
            let list = has("--fetch-list");
            let how = if has("--again") || list { Seek::Anew } else { Seek::IfNone };
            let asked = ask(&Request::Locate { how, list });
            if let (true, Err(why)) = (list, &asked) {
                // The administrators' pipe did not open for us.
                return Err(format!("--fetch-list needs an administrator: run it from an elevated prompt ({why})"));
            }
            if let Response::Refused(why) = asked? {
                return Err(format!("refused: {why}"));
            }
            if list {
                println!("asked the service to fetch Nord's list from this network first, if it has none");
            }
            // The service counts each one it has dealt with.
            let started = Instant::now();
            let after = loop {
                std::thread::sleep(Duration::from_millis(250));
                match status() {
                    Ok(now) if now.locates != before.locates => break now,
                    _ if started.elapsed() > if list { FETCH_WAIT } else { LOCATE_WAIT } => return Err("the service has not answered yet; `smuga locate` again shows what it finds".into()),
                    _ => {}
                }
            };
            if let Some((_, note)) = after.notice.as_ref().filter(|n| Some(n.0) != before.notice.as_ref().map(|b| b.0)) {
                println!("note: {note}");
            }
            match after.located.and_then(Located::checked) {
                Some(located) => {
                    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64);
                    for line in told(&located, &net::stored().0, now) {
                        println!("{line}");
                    }
                    Ok(0)
                }
                None => {
                    println!("nothing is known for this network");
                    Ok(1)
                }
            }
        }
        Some("connect") => {
            let (target, label) = place(&words, &net::stored().0)?;
            let fresh = has("--refresh");
            match ask(&Request::Connect { target, label: label.clone(), fresh })? {
                Response::Refused(why) => Err(format!("refused: {why}")),
                _ => {
                    println!("asked to connect: {label}{}", if fresh { ", asking Nord again" } else { "" });
                    Ok(if has("--no-wait") { 0 } else { watch_connect() })
                }
            }
        }
        _ => {
            eprintln!("{USAGE}");
            Ok(2)
        }
    }
}

fn main() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let code = run(&arguments).unwrap_or_else(|why| {
        eprintln!("{why}");
        1
    });
    std::process::exit(code);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(text: &str) -> Vec<String> {
        text.split_whitespace().map(str::to_owned).collect()
    }

    #[test]
    fn dns_is_told_by_its_menu_name() {
        let dns = proto::DnsStatus { choice: "quad9".into(), asked: Some("over HTTPS only: 9.9.9.9, 149.112.112.112".into()), plain_to: 0, resolver_ms: Some(9), names_found: Some(true), validates: Some(true) };
        let lines = dns_lines(&dns, true);
        assert_eq!(lines[0], "DNS: Quad9, over HTTPS (blocks known-bad names) [quad9]");
        assert_eq!(lines[1..], ["  Asked over HTTPS only: 9.9.9.9, 149.112.112.112", "  Port 53: shut everywhere", "  Resolver reached in 9 ms", "  Names are found: yes", "  Forged answers refused (DNSSEC): yes"]);
        let custom = proto::DnsStatus { choice: proto::DNS_CUSTOM.into(), ..Default::default() };
        assert_eq!(dns_lines(&custom, false), ["DNS: set by a dns_over_https line in data\\options", "  Not connected: no names are asked through the VPN"]);
    }

    #[test]
    fn a_search_is_told_soonest_first() {
        let list = net::stored().0;
        let us = list.iter().find(|c| c.code == "US").unwrap();
        let city = |name: &str| us.cities.iter().find(|c| c.name == name).unwrap().id;
        let timed = |city, tenths, tries, round| proto::TimedCity { city, lat: 0, lon: 0, tenths, tries, round };
        let located = Located { when: 1000, timed: vec![timed(city("Dallas"), 463, 1, 1), timed(city("San Francisco"), 35, 8, 2), timed(7, 130, 8, 2)], soonest: 1, proven: true, of: 96, stale: false };
        let lines = told(&located, &list, 1000 + 600);
        assert_eq!(lines[0], "Nearest by timing, from this network, 10 minutes ago: United States, San Francisco, CA, 3.5 ms. 3 of 96 cities timed; none of the rest could be nearer.");
        assert_eq!(lines.len(), 5);
        assert!(lines[2].starts_with("     3.5      8        350      2  United States, San Francisco, CA"), "{:?}", lines[2]);
        assert!(lines[3].ends_with("city 7") && lines[4].contains("46.3") && lines[4].contains("4630"), "{lines:?}");
        // As it comes off the pipe: `soonest` must be one of them.
        assert!(Located { soonest: 3, ..located.clone() }.checked().is_none());
        let old = told(&Located { when: 0, proven: false, stale: true, ..located }, &list, 400_000);
        assert_eq!(old[0].split(": ").next().unwrap(), "Nearest by timing, from this network, 4 days ago");
        assert!(old[1].starts_with("This search is old") && old.len() == 6);
        assert_eq!([0, 119, 120, 7199, 7200, 172_799, 172_800, -5].map(proto::ago), ["just now", "just now", "2 minutes ago", "119 minutes ago", "2 hours ago", "47 hours ago", "2 days ago", "just now"]);
    }

    /// Against the list compiled into the program.
    #[test]
    fn places_are_understood() {
        let list = net::stored().0;
        assert!(list.len() > 100);
        let ok = |text: &str| place(&words(text), &list).unwrap_or_else(|e| panic!("{text}: {e}"));
        assert_eq!(ok("").0, Target::Fastest);
        assert_eq!(ok("fastest").0, Target::Fastest);
        let germany = list.iter().find(|c| c.code == "DE").unwrap();
        assert_eq!(ok("germany"), (Target::Country(germany.id), "Germany".to_owned()));
        assert_eq!(ok("DE").0, Target::Country(germany.id));
        assert_eq!(ok("Germ").0, Target::Country(germany.id));
        // Two words of country, then a city; and a city by its start.
        let us = list.iter().find(|c| c.code == "US").unwrap();
        let dallas = us.cities.iter().find(|c| c.name == "Dallas").unwrap();
        assert_eq!(ok("united states dallas").0, Target::City(dallas.id));
        assert_eq!(ok("us dal").0, Target::City(dallas.id));
        assert!(ok("us dallas").1.starts_with("Dallas"));
        // Not a place; more than one place; a city that is not there.
        assert!(place(&words("atlantis"), &list).is_err());
        assert!(place(&words("united"), &list).unwrap_err().contains("could be"));
        assert!(place(&words("germany dallas"), &list).unwrap_err().contains("no city"));
        // A code is only ever the first word alone.
        assert!(place(&words("xx"), &list).is_err());
    }
}
