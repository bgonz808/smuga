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
//!
//! COUNTRY is a name, the start of one, or its two-letter code.
//! `--refresh` asks Nord for a server now instead of using a kept one.
//! Leaves 0 when what was asked for happened, 1 when it did not, 2 for
//! a request not understood.

#[path = "../../shared/http.rs"]
#[allow(dead_code)]
mod http;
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

use proto::{Phase, Request, Response, Status, Target};

const USAGE: &str = "usage: smuga status | connect [fastest | COUNTRY [CITY]] [--refresh] [--no-wait] | disconnect | countries [TEXT]";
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
    println!(
        "  kill switch {}{}",
        if status.kill_switch { "on" } else { "off" },
        if status.kill_switch_engaged { ": internet is allowed only through the VPN" } else { "" }
    );
    if let Some((_, notice)) = &status.notice {
        println!("  note: {notice}");
    }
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
    if let Some(unknown) = flags.iter().find(|f| !["--refresh", "--no-wait"].contains(&f.as_str())) {
        return Err(format!("{unknown} is not an option. {USAGE}"));
    }
    let has = |flag: &str| flags.iter().any(|f| *f == flag);
    let words: Vec<String> = words.into_iter().cloned().collect();
    match arguments.first().map(String::as_str) {
        Some("status") => {
            show(&status()?);
            Ok(0)
        }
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
