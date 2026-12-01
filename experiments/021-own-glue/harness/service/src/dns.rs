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

impl Choice {
    pub(crate) fn nords() -> Self {
        Self { servers: crate::net::NORD_DNS.to_vec(), template: None }
    }

    /// What `data\options` asks for.
    pub(crate) fn chosen() -> Result<Self> {
        match crate::net::setting("dns_over_https") {
            None => Ok(Self::nords()),
            Some(text) => parse(&text).map_err(|why| anyhow::anyhow!("dns_over_https in data\\options is not understood ({why}); correct it, or remove the line to use Nord's DNS servers")),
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
    fn left_alone_it_is_nords_in_the_clear() {
        let nords = Choice::nords();
        assert_eq!(nords.plain(), crate::net::NORD_DNS);
        assert_eq!(nords.told(), "Nord's DNS servers");
        assert_eq!(nords.as_text(), ["103.86.96.100", "103.86.99.100"]);
        assert_eq!(nords.reached_at(), Some("103.86.96.100:53".parse().unwrap()));
    }
}
