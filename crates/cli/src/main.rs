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
//!   smuga kill-switch [on | off]
//!   smuga option [NAME=VALUE | NAME=]
//!   smuga unblock
//!   smuga remove-driver
//!
//! `kill-switch` says whether the kill switch is on, and with a word
//! turns it on or off (from an elevated prompt). It is off until it is
//! turned on (decision 0017): on, nothing leaves the computer but
//! through the VPN from the moment a connection is asked for until
//! `smuga disconnect`, also while the VPN cannot connect.
//! `option` changes one of the service's settings, or with `NAME=`
//! takes its line out; alone, it lists them. The service writes the
//! line itself, for an administrator: from an elevated prompt.
//! `unblock` is the way out when the service cannot run and the kill
//! switch's rules still hold: it removes them (`unblock.rs`).
//! `remove-driver` has WireGuard's library take its driver off the
//! computer, which Windows allows only while no WireGuard adapter of
//! anyone's is there; from an elevated prompt. For before smuga itself
//! is removed: whatever uses WireGuard next installs the driver again.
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
#[path = "../../shared/settings.rs"]
mod settings;
mod unblock;
#[path = "../../shared/wfp_engine.rs"]
#[allow(dead_code)]
mod wfp;

use std::time::{Duration, Instant};

use proto::{Located, Phase, Request, Response, Seek, Status, Target};

const USAGE: &str = "usage: smuga status | connect [fastest | COUNTRY [CITY]] [--refresh] [--no-wait] | disconnect | countries [TEXT] | locate [--again] [--fetch-list] | dns [CHOICE] | key [--have] | kill-switch [on | off] | option [NAME=VALUE | NAME=] | unblock | remove-driver";

/// What turning the kill switch on means, said when it is turned on:
/// it is the one setting that can leave a computer without internet.
const KILL_SWITCH_ON: [&str; 3] = [
    "kill switch on. From the moment you ask to connect, nothing leaves this computer except through the VPN, until you disconnect.",
    "That holds while the VPN cannot connect, and after sleep or a shutdown that found it connected: the internet is then closed, not open.",
    "`smuga disconnect` opens it; `smuga unblock` does if the service does not answer; `smuga kill-switch off` turns this off again.",
];

/// Start the tray for the person at this session, if it lies beside this
/// program: so that whoever has just given smuga its key also has, near
/// the clock, what it is doing. Not as an administrator (the tray would
/// then run as one), and not where there is no desktop (session 0).
/// A tray that is already there ends the new one itself.
fn start_tray() -> bool {
    use windows_sys::Win32::System::{RemoteDesktop::ProcessIdToSessionId, Threading::GetCurrentProcessId};
    use windows_sys::Win32::UI::Shell::{IsUserAnAdmin, ShellExecuteExW, SHELLEXECUTEINFOW};
    let Some(tray) = std::env::current_exe().ok().and_then(|own| own.parent().map(|folder| folder.join("smuga-tray.exe"))).filter(|tray| tray.is_file()) else { return false };
    let wide = |text: &str| text.encode_utf16().chain(std::iter::once(0)).collect::<Vec<u16>>();
    let (verb, file) = (wide("open"), wide(&tray.to_string_lossy()));
    // SAFETY: plain calls; a zeroed structure is a valid one; the strings
    // outlive the call. No handle is asked for, so none is left open.
    unsafe {
        let mut session = 0u32;
        if IsUserAnAdmin() != 0 || ProcessIdToSessionId(GetCurrentProcessId(), &mut session) == 0 || session == 0 {
            return false;
        }
        let mut start: SHELLEXECUTEINFOW = std::mem::zeroed();
        start.cbSize = size_of::<SHELLEXECUTEINFOW>() as u32;
        start.lpVerb = verb.as_ptr();
        start.lpFile = file.as_ptr();
        start.nShow = 1;
        ShellExecuteExW(&mut start) != 0
    }
}

/// Whether `line` is worth asking the service for: a listed setting
/// with a value it takes, a line to take out, or a resolver of the
/// user's own, which the service judges.
fn option_shaped(line: &str) -> bool {
    settings::setting(line).is_some() || settings::cleared(line).is_some() || line.strip_prefix(settings::OWN_RESOLVER).is_some_and(|rest| rest.starts_with('=') && rest.len() > 1)
}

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
        Some("kill-switch") => match words.as_slice() {
            [] => {
                let now = status()?;
                println!("kill switch {}{}", if now.kill_switch { "on" } else { "off" }, if now.kill_switch_engaged { ": internet is allowed only through the VPN" } else { "" });
                if !now.kill_switch {
                    println!("  While the VPN is down or connecting, the internet is open. `smuga kill-switch on`, from an elevated prompt, changes that.");
                }
                Ok(0)
            }
            [word] if word == "on" || word == "off" => match ask(&Request::KillSwitch { on: word == "on" }) {
                // The administrators' pipe did not open for us.
                Err(why) => Err(format!("changing the kill switch needs an administrator: run it from an elevated prompt ({why})")),
                Ok(Response::Refused(why)) => Err(format!("refused: {why}")),
                Ok(_) => {
                    if word == "on" {
                        KILL_SWITCH_ON.iter().for_each(|line| println!("{line}"));
                    } else {
                        println!("kill switch off. While the VPN is down or connecting, the internet is open.");
                    }
                    Ok(0)
                }
            },
            _ => Err(USAGE.to_owned()),
        },
        Some("option") => {
            let line = words.join(" ");
            if line.is_empty() {
                println!("The settings, and what each takes: {}.", settings::known());
                println!("`smuga option NAME=VALUE` sets one; `smuga option NAME=` takes its line out, so that it is as it comes. From an elevated prompt.");
                return Ok(0);
            }
            if !option_shaped(&line) {
                return Err(format!("\"{line}\" is not a setting, or not a value it takes. The settings: {}", settings::known()));
            }
            match ask(&Request::Option { line: line.clone() }) {
                // The administrators' pipe did not open for us.
                Err(why) => Err(format!("changing a setting needs an administrator: run it from an elevated prompt ({why})")),
                Ok(Response::Refused(why)) => Err(format!("refused: {why}")),
                Ok(_) => {
                    println!("{}. The service reads it at its next connection; the tray at its next start.", if line.ends_with('=') { format!("{} is as it comes", line.trim_end_matches('=')) } else { line });
                    Ok(0)
                }
            }
        }
        Some("unblock") if words.is_empty() => unblock::run(),
        Some("remove-driver") if words.is_empty() => match ask(&Request::RemoveDriver) {
            // The administrators' pipe did not open for us.
            Err(why) => Err(format!("removing WireGuard's driver needs an administrator: run it from an elevated prompt ({why})")),
            Ok(Response::Refused(why)) => {
                println!("WireGuard's driver is left: {why}");
                Ok(1)
            }
            Ok(_) => {
                // What goes is the driver's package in Windows' store of
                // drivers. Its file and its entry among the services
                // are not the library's to take (experiment 042).
                println!("WireGuard's driver is taken out of Windows' driver store. Whatever uses WireGuard next, smuga included, installs its own again.");
                println!("Left by WireGuard's library: the file wireguard.sys and the driver's entry among the services.");
                Ok(0)
            }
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

    /// The service is asked only for what could be a setting: nobody is
    /// sent to an elevated prompt for a word it does not know.
    #[test]
    fn only_what_could_be_a_setting_is_asked_for() {
        for line in ["post_quantum=0", "block_outlives_service=1", "post_quantum=", "dns_over_https=", "dns_over_https=9.9.9.9 https://dns.quad9.net/dns-query"] {
            assert!(option_shaped(line), "{line}");
        }
        for line in ["", "post_quantum", "post_quantum=2", "anything=1", "dns_over_https", "=1"] {
            assert!(!option_shaped(line), "{line:?}");
        }
        // `run` takes it from the words typed, joined by one space.
        assert!(option_shaped(&words("dns_over_https=9.9.9.9,149.112.112.112   https://dns.quad9.net/dns-query").join(" ")));
        assert!(USAGE.contains("option") && USAGE.contains("unblock") && USAGE.contains("remove-driver") && USAGE.contains("kill-switch"));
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
