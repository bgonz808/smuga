//! Which DNS servers the tunnel's adapter is given.
//!
//! Left alone, Nord's own two, asked in the clear through the tunnel:
//! the network outside sees no lookup, Nord sees every one.
//!
//! With a line in `data\options` (a file only administrators can
//! write),
//!
//!   dns_over_https=9.9.9.9,149.112.112.112 https://dns.quad9.net/dns-query
//!
//! the adapter is given those servers instead (one or two addresses),
//! and Windows' own DNS client is told to ask them over HTTPS and
//! never any other way (decision 0009: no resolver of our own;
//! experiments 014 and 022). The lookups still go through the tunnel.
//! Nord then sees an encrypted connection to the resolver and no
//! names; the resolver sees the names, coming from Nord's address and
//! not ours. Nord still sees which addresses are then connected to.
//!
//! The name in the address after `https://` is what the resolver's
//! certificate must be for; Windows checks it. Port 53 stays shut on
//! every adapter, the tunnel's too, so nothing can fall back to the
//! clear: if the resolver cannot be reached, names are not found, and
//! the tray says so.
//!
//! No resolver is suggested by this program: naming one is vouching
//! for it. The two in the example validate DNSSEC, which Nord's do not
//! (experiment 012), and say they do not pass the asker's network on.
//!
//! **A line that is there and cannot be understood stops the
//! connection** with what is wrong with it. Using Nord's servers
//! instead would be doing quietly the one thing the line was written
//! to prevent.

use std::net::{Ipv4Addr, SocketAddr};

use anyhow::{bail, Result};

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Choice {
    pub(crate) servers: Vec<Ipv4Addr>,
    /// Asked over HTTPS, at this address; None: in the clear.
    pub(crate) template: Option<String>,
}

// ---- The resolvers that can be chosen from the menu ----
//
// Decision 0009 says naming a resolver is vouching for it, and for a
// week none was named: the only way to another resolver was the line in
// `data\options`. The owner then asked for the choice in the menu
// (2026-11-30). So three are named, each for what its operator says of
// itself in its own pages, read that day, and for answering our own
// test (`live_the_resolvers_offered_answer`):
//
//   Cloudflare  checks DNSSEC; does not pass the asker's network on;
//               filters nothing.
//   Quad9       checks DNSSEC; at these two addresses does not pass the
//               asker's network on; refuses names on its list of
//               harmful ones, which is its purpose. Swiss foundation.
//   DNS.SB      checks DNSSEC; does not pass the asker's network on;
//               filters nothing. German company.
//
// Google is not offered: it passes the asker's network on. To review
// when a release is made: an operator can change what it does.
//
// A request names one of these by its word (`proto::DNS_CHOICES`); the
// addresses are here and nowhere a client can reach.
const OFFERED: [(&str, [Ipv4Addr; 2], &str); 3] = [
    ("cloudflare", [Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(1, 0, 0, 1)], "https://cloudflare-dns.com/dns-query"),
    ("quad9", [Ipv4Addr::new(9, 9, 9, 9), Ipv4Addr::new(149, 112, 112, 112)], "https://dns.quad9.net/dns-query"),
    ("dnssb", [Ipv4Addr::new(185, 222, 222, 222), Ipv4Addr::new(45, 11, 45, 11)], "https://doh.dns.sb/dns-query"),
];
/// A name whose DNSSEC signature is wrong on purpose (Comcast keeps it
/// so): a resolver that checks signatures will not answer for it.
const WRONGLY_SIGNED: &str = "dnssec-failed.org";

/// The word chosen from the menu and kept in `data\settings`; "nord"
/// if none, or one that is no longer offered.
pub(crate) fn saved() -> String {
    let text = std::fs::read_to_string(crate::data_dir().join("settings")).unwrap_or_default();
    let word = text.lines().find_map(|l| l.trim().strip_prefix("dns=")).unwrap_or("nord");
    if named(word).is_some() { word } else { "nord" }.to_owned()
}

/// What a word of `proto::DNS_CHOICES` means.
pub(crate) fn named(word: &str) -> Option<Choice> {
    if word == "nord" {
        return Some(Choice::nords());
    }
    OFFERED.iter().find(|(name, _, _)| *name == word).map(|(_, servers, template)| Choice { servers: servers.to_vec(), template: Some((*template).to_owned()) })
}

/// The choice in force, as the status names it: the word saved, unless
/// an administrator's line in `data\options` overrides the menu.
pub(crate) fn word_in_force(saved: &str) -> String {
    if crate::net::setting("dns_over_https").is_some() { crate::proto::DNS_CUSTOM } else { saved }.to_owned()
}

/// From the line in `data\options`, if there is one (it is the
/// administrator's own writing, and wins), else from the word saved.
fn decide(line: Option<&str>, saved: &str) -> Result<Choice> {
    match line {
        Some(text) => parse(text).map_err(|why| anyhow::anyhow!("dns_over_https in data\\options is not understood ({why}); correct it, or remove the line to choose from the menu")),
        None => Ok(named(saved).unwrap_or_else(Choice::nords)),
    }
}

impl Choice {
    pub(crate) fn nords() -> Self {
        Self { servers: crate::net::NORD_DNS.to_vec(), template: None }
    }

    /// What is asked for: by `data\options`, or by the menu.
    pub(crate) fn chosen() -> Result<Self> {
        decide(crate::net::setting("dns_over_https").as_deref(), &saved())
    }

    /// In a few words, for a menu row: "over HTTPS only: 9.9.9.9,
    /// 149.112.112.112".
    pub(crate) fn brief(&self) -> String {
        let servers = self.as_text().join(", ");
        match &self.template {
            Some(_) => format!("over HTTPS only: {servers}"),
            None if *self == Self::nords() => "not encrypted: Nord's own two".to_owned(),
            None => format!("not encrypted: {servers}"),
        }
    }

    /// The servers that are asked on port 53, which the kill switch
    /// must let through. None of them when they are asked over HTTPS.
    pub(crate) fn plain(&self) -> &[Ipv4Addr] {
        if self.template.is_some() {
            &[]
        } else {
            &self.servers
        }
    }

    /// As the adapter's setting reads back.
    pub(crate) fn as_text(&self) -> Vec<String> {
        self.servers.iter().map(|s| s.to_string()).collect()
    }

    /// Where a connection to the first server shows it answers.
    pub(crate) fn reached_at(&self) -> Option<SocketAddr> {
        Some(SocketAddr::new((*self.servers.first()?).into(), if self.template.is_some() { 443 } else { 53 }))
    }

    /// For the log and the tray.
    pub(crate) fn told(&self) -> String {
        let servers = self.as_text().join(" and ");
        match &self.template {
            Some(template) => format!("DNS over HTTPS to {servers} by {template}, and no other way"),
            None if *self == Self::nords() => "Nord's DNS servers".to_owned(),
            None => format!("DNS servers {servers}"),
        }
    }
}

/// "address[,address] https://name/path".
fn parse(text: &str) -> Result<Choice, String> {
    let mut parts = text.split_whitespace();
    let (Some(addresses), Some(template), None) = (parts.next(), parts.next(), parts.next()) else {
        return Err("it should be one or two addresses, a space, and an https:// address".into());
    };
    let servers: Vec<Ipv4Addr> = addresses.split(',').map(|a| a.parse().map_err(|_| format!("{a} is not an IPv4 address"))).collect::<Result<_, _>>()?;
    if servers.is_empty() || servers.len() > 2 {
        return Err("one or two addresses, no more".into());
    }
    if let Some(local) = servers.iter().find(|s| !crate::net::public_address(**s)) {
        return Err(format!("{local} is not an address on the internet"));
    }
    if servers.len() == 2 && servers[0] == servers[1] {
        return Err("the same address twice".into());
    }
    let name = template.strip_prefix("https://").map(|rest| rest.split('/').next().unwrap_or_default()).unwrap_or_default();
    let name_ok = name.contains('.') && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-') && !name.starts_with('.') && !name.ends_with('.');
    if !name_ok || template.len() > 200 || !template.bytes().all(|b| b.is_ascii_graphic()) || !template["https://".len() + name.len()..].starts_with('/') {
        return Err(format!("{template} is not an address of the form https://name/path"));
    }
    Ok(Choice { servers, template: Some(template.to_owned()) })
}

/// The adapter's servers, as chosen.
pub(crate) fn apply(luid: u64, choice: &Choice) -> Result<()> {
    match &choice.template {
        Some(template) => crate::helpers::set_dns_https(luid, &choice.servers, template),
        None => crate::helpers::set_dns(luid, &choice.servers),
    }
}

/// Whether a name signed wrongly on purpose is refused: asked of
/// Windows as any name is, so of whatever resolver the adapter has.
/// Only worth asking once `names_are_found` has said that names are.
pub(crate) fn forged_answers_refused() -> bool {
    use std::net::ToSocketAddrs;
    !(WRONGLY_SIGNED, 443).to_socket_addrs().is_ok_and(|mut found| found.next().is_some())
}

/// Ask Windows for a name, as any program would: through its DNS
/// client, so through whatever the adapter was just given.
pub(crate) fn names_are_found() -> Result<()> {
    use std::net::ToSocketAddrs;
    match (crate::helpers::API_HOST, 443).to_socket_addrs().map(|mut found| found.next().is_some()) {
        Ok(true) => Ok(()),
        Ok(false) => bail!("no address came back"),
        Err(e) => bail!("{e}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_line_in_options_is_read_strictly() {
        let quad9 = parse("9.9.9.9,149.112.112.112 https://dns.quad9.net/dns-query").unwrap();
        assert_eq!(quad9, Choice { servers: vec![Ipv4Addr::new(9, 9, 9, 9), Ipv4Addr::new(149, 112, 112, 112)], template: Some("https://dns.quad9.net/dns-query".into()) });
        assert_eq!(quad9.told(), "DNS over HTTPS to 9.9.9.9 and 149.112.112.112 by https://dns.quad9.net/dns-query, and no other way");
        // Nothing of it is let through on port 53; it is reached on 443.
        assert!(quad9.plain().is_empty());
        assert_eq!(quad9.reached_at(), Some("9.9.9.9:443".parse().unwrap()));
        assert_eq!(parse("  1.1.1.1   https://cloudflare-dns.com/dns-query ").unwrap().servers, [Ipv4Addr::new(1, 1, 1, 1)]);
        for wrong in [
            "",
            "9.9.9.9",
            "https://dns.quad9.net/dns-query",
            "9.9.9.9 dns.quad9.net",
            "9.9.9.9 http://dns.quad9.net/dns-query",
            "9.9.9.9 https://dns.quad9.net",
            "9.9.9.9 https:///dns-query",
            "9.9.9.9 https://localhost/dns-query",
            "9.9.9.9 https://9.9.9.9:8443/dns-query",
            "9.9.9.9 https://dns.quad9.net/dns-query extra",
            "9.9.9.9,9.9.9.9 https://dns.quad9.net/dns-query",
            "9.9.9.9,1.1.1.1,8.8.8.8 https://dns.quad9.net/dns-query",
            "9.9.9.9, https://dns.quad9.net/dns-query",
            "dns.quad9.net https://dns.quad9.net/dns-query",
            // Not on the internet: this computer, the local network, a tailnet.
            "127.0.0.1 https://dns.example.net/dns-query",
            "192.168.1.1 https://dns.example.net/dns-query",
            "100.100.100.100 https://dns.example.net/dns-query",
            "9.9.9.9 https://dns.quad9.net/\u{e9}",
        ] {
            assert!(parse(wrong).is_err(), "{wrong:?}");
        }
        assert!(parse(&format!("9.9.9.9 https://dns.quad9.net/{}", "a".repeat(200))).is_err());
    }

    #[test]
    fn the_menus_words_and_what_they_mean() {
        // Every word a request may name means something here, and nothing else does.
        for (word, _) in crate::proto::DNS_CHOICES {
            let choice = named(word).unwrap_or_else(|| panic!("{word}"));
            assert_eq!(choice.template.is_none(), word == "nord", "{word}");
            assert!(choice.servers.len() == 2 && choice.servers.iter().all(|s| crate::net::public_address(*s)), "{word}");
            // What is offered would pass the reading an administrator's own line gets.
            if let Some(template) = &choice.template {
                assert_eq!(parse(&format!("{},{} {template}", choice.servers[0], choice.servers[1])).unwrap(), choice);
            }
        }
        assert_eq!(crate::proto::DNS_CHOICES.len(), OFFERED.len() + 1);
        assert!(named("custom").is_none() && named("").is_none() && named("google").is_none());
        assert_eq!(named("quad9").unwrap().brief(), "over HTTPS only: 9.9.9.9, 149.112.112.112");
        assert_eq!(Choice::nords().brief(), "not encrypted: Nord's own two");
        // The administrator's line wins over the menu; a bad line stops, and is not passed over for the menu's word.
        assert_eq!(decide(None, "cloudflare").unwrap(), named("cloudflare").unwrap());
        assert_eq!(decide(None, "no such word").unwrap(), Choice::nords());
        assert_eq!(decide(Some("9.9.9.9 https://dns.quad9.net/dns-query"), "cloudflare").unwrap().servers, [Ipv4Addr::new(9, 9, 9, 9)]);
        assert!(decide(Some("nonsense"), "cloudflare").is_err());
    }

    #[test]
    fn what_a_menu_says_of_dns() {
        use crate::proto::DnsStatus;
        let idle = DnsStatus { choice: "quad9".into(), ..Default::default() };
        assert_eq!(idle.rows(true), ["Not connected: no names are asked through the VPN"]);
        let up = DnsStatus { choice: "quad9".into(), asked: Some(named("quad9").unwrap().brief()), plain_to: 0, resolver_ms: Some(12), names_found: Some(true), validates: Some(true) };
        assert_eq!(
            up.rows(true),
            ["Asked over HTTPS only: 9.9.9.9, 149.112.112.112", "Port 53: shut everywhere", "Resolver reached in 12 ms", "Names are found: yes", "Forged answers refused (DNSSEC): yes"]
        );
        let nords = DnsStatus { choice: "nord".into(), asked: Some(Choice::nords().brief()), plain_to: 2, resolver_ms: None, names_found: None, validates: Some(false) };
        assert_eq!(
            nords.rows(true),
            ["Asked not encrypted: Nord's own two", "Port 53: open to those 2 only, through the VPN", "Resolver not timed yet", "Names are found: not tried yet", "Forged answers refused (DNSSEC): no"]
        );
        assert_eq!(nords.rows(false)[1], "Port 53: not shut (the kill switch is off)");
        // The same number of lines whatever is known: an open menu keeps its shape.
        assert_eq!(up.rows(true).len(), nords.rows(false).len());
    }

    /// Against the real resolvers, so not part of the ordinary run:
    ///     ./build.sh test live_the_resolvers_offered -- --ignored
    /// Each resolver offered, at each of its two addresses, answers a
    /// question over HTTPS under the name its template gives.
    #[test]
    #[ignore]
    fn live_the_resolvers_offered_answer() {
        for (word, servers, template) in OFFERED {
            let rest = template.strip_prefix("https://").unwrap();
            let (host, path) = rest.split_at(rest.find('/').unwrap());
            for server in servers {
                let found = crate::http::answers_over_https(host, server, path, "example.com");
                println!("{word} at {server} ({host}{path}): {found:?}");
                assert!(matches!(found, Ok(n) if n > 0), "{word} at {server}");
            }
        }
    }

    #[test]
    fn left_alone_it_is_nords_in_the_clear() {
        let nords = Choice::nords();
        assert_eq!(nords.plain(), crate::net::NORD_DNS);
        assert_eq!(nords.told(), "Nord's DNS servers");
        assert_eq!(nords.as_text(), ["103.86.96.100", "103.86.99.100"]);
        assert_eq!(nords.reached_at(), Some("103.86.96.100:53".parse().unwrap()));
    }
}
