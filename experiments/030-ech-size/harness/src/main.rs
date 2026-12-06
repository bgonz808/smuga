//! Experiment 030: what Encrypted Client Hello (ECH) costs in bytes on
//! rustls with aws-lc, and whether it does what it says.
//!
//!   echlab <host> plain        an ordinary TLS 1.3 handshake
//!   echlab <host> ech          with ECH, from the host's HTTPS record
//!   echlab <host> ech-broken   with ECH, one byte of the key changed
//!
//! It asks `https://<host>/cdn-cgi/trace`, a page every host behind
//! Cloudflare serves, which says how the server saw the handshake.
//!
//! Three witnesses, and the run fails unless they agree with the mode:
//!
//! - rustls's own account (`ech_status`);
//! - every byte this program handed to the network, searched for the
//!   host's name, which is what a watcher on the path would have;
//! - the server's account (`sni=encrypted` or `sni=plaintext`).
//!
//! No name is looked up in the clear: the host's address and its HTTPS
//! record are asked over DoH, of a resolver reached by its address.
//!
//! Never printed: the trace page's `ip=` line (this computer's address
//! as the server saw it), or any address.

use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use rustls::client::EchStatus;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection};
use rustls_platform_verifier::BuilderVerifierExt;

/// Asked over DoH for the host's address (and its HTTPS record).
const RESOLVER: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 1);
const RESOLVER_NAME: &str = "cloudflare-dns.com";
const TYPE_A: u16 = 1;
#[cfg(feature = "ech")]
const TYPE_HTTPS: u16 = 65;
const WAIT: Duration = Duration::from_secs(15);

/// A connection that keeps every byte handed to the network.
struct Tap {
    stream: TcpStream,
    sent: Vec<u8>,
}

impl Read for Tap {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.stream.read(buf)
    }
}

impl Write for Tap {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.stream.write(buf)?;
        self.sent.extend_from_slice(&buf[..n]);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

/// One request on one connection, and what was seen of it.
struct Seen {
    /// The whole reply, or why there was none.
    reply: Result<Vec<u8>>,
    sent: Vec<u8>,
    ech: EchStatus,
    group: Option<String>,
}

fn fetch(config: &Arc<ClientConfig>, address: Ipv4Addr, name: &str, request: &[u8]) -> Result<Seen> {
    let stream = TcpStream::connect_timeout(&SocketAddr::from((address, 443)), WAIT).context("connecting")?;
    stream.set_read_timeout(Some(WAIT))?;
    stream.set_write_timeout(Some(WAIT))?;
    let mut tap = Tap { stream, sent: Vec::new() };
    let mut conn = ClientConnection::new(config.clone(), ServerName::try_from(name.to_owned())?)?;
    let reply = exchange(&mut conn, &mut tap, request);
    Ok(Seen {
        reply,
        sent: tap.sent,
        ech: conn.ech_status(),
        group: conn.negotiated_key_exchange_group().map(|g| format!("{:?}", g.name())),
    })
}

fn exchange(conn: &mut ClientConnection, tap: &mut Tap, request: &[u8]) -> Result<Vec<u8>> {
    let mut tls = rustls::Stream::new(conn, tap);
    tls.write_all(request)?;
    tls.flush()?;
    let mut reply = Vec::new();
    match tls.read_to_end(&mut reply) {
        Ok(_) => {}
        // A server that hangs up without saying so in TLS first: what
        // was read stands.
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof && !reply.is_empty() => {}
        Err(e) => return Err(e.into()),
    }
    Ok(reply)
}

/// The status line and the body of an HTTP/1.1 reply.
fn http(reply: &[u8]) -> Result<(String, Vec<u8>)> {
    let end = reply.windows(4).position(|w| w == b"\r\n\r\n").ok_or_else(|| anyhow!("no end to the reply's headers"))?;
    let head = std::str::from_utf8(&reply[..end]).context("the reply's headers")?;
    let status = head.lines().next().unwrap_or_default().to_owned();
    let chunked = head.lines().any(|l| {
        let l = l.to_ascii_lowercase();
        l.starts_with("transfer-encoding:") && l.contains("chunked")
    });
    let rest = &reply[end + 4..];
    Ok((status, if chunked { unchunk(rest)? } else { rest.to_vec() }))
}

fn unchunk(mut rest: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let end = rest.windows(2).position(|w| w == b"\r\n").ok_or_else(|| anyhow!("a chunk's length has no end"))?;
        let text = std::str::from_utf8(&rest[..end])?.split(';').next().unwrap_or_default().trim();
        let size = usize::from_str_radix(text, 16).context("a chunk's length")?;
        rest = &rest[end + 2..];
        if size == 0 {
            return Ok(out);
        }
        if rest.len() < size + 2 {
            bail!("a chunk is shorter than it says");
        }
        out.extend_from_slice(&rest[..size]);
        rest = &rest[size + 2..];
    }
}

/// Reads a DNS message, or a part of one, never past its end.
struct Cursor<'a> {
    data: &'a [u8],
    at: usize,
}

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.at.checked_add(n)?;
        let part = self.data.get(self.at..end)?;
        self.at = end;
        Some(part)
    }

    fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }

    fn u16(&mut self) -> Option<u16> {
        let b = self.take(2)?;
        Some(u16::from_be_bytes([b[0], b[1]]))
    }

    /// Steps over a name, whether written out or pointed to.
    fn name(&mut self) -> Option<()> {
        loop {
            let len = self.u8()?;
            if len == 0 {
                return Some(());
            }
            if len & 0xc0 == 0xc0 {
                self.u8()?;
                return Some(());
            }
            self.take(usize::from(len))?;
        }
    }

    #[cfg(feature = "ech")]
    fn left(&self) -> usize {
        self.data.len() - self.at
    }
}

fn question(name: &str, kind: u16) -> Result<Vec<u8>> {
    // Recursion wanted, one question.
    let mut q = vec![0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.trim_end_matches('.').split('.') {
        let len = u8::try_from(label.len()).ok().filter(|l| (1..=63).contains(l)).ok_or_else(|| anyhow!("{name} is not a name"))?;
        q.push(len);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&kind.to_be_bytes());
    q.extend_from_slice(&[0, 1]);
    Ok(q)
}

/// The data of each answer of one kind.
fn answers(message: &[u8], kind: u16) -> Option<Vec<&[u8]>> {
    let mut c = Cursor { data: message, at: 4 };
    let (questions, count) = (c.u16()?, c.u16()?);
    c.take(4)?;
    for _ in 0..questions {
        c.name()?;
        c.take(4)?;
    }
    let mut found = Vec::new();
    for _ in 0..count {
        c.name()?;
        let this = c.u16()?;
        c.take(6)?; // class, time to live
        let len = c.u16()?;
        let data = c.take(usize::from(len))?;
        if this == kind {
            found.push(data);
        }
    }
    Some(found)
}

/// Asks the resolver over DoH, and gives back its DNS message.
fn lookup(config: &Arc<ClientConfig>, name: &str, kind: u16) -> Result<Vec<u8>> {
    let q = question(name, kind)?;
    let mut request = format!(
        "POST /dns-query HTTP/1.1\r\nHost: {RESOLVER_NAME}\r\nContent-Type: application/dns-message\r\nAccept: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        q.len()
    )
    .into_bytes();
    request.extend_from_slice(&q);
    let (status, body) = http(&fetch(config, RESOLVER, RESOLVER_NAME, &request)?.reply?)?;
    if !status.contains(" 200") {
        bail!("the resolver answered {status}");
    }
    Ok(body)
}

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

/// TLS 1.3 only, the certificate checked by Windows, no ECH.
fn plain() -> Result<Arc<ClientConfig>> {
    let mut config = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_platform_verifier()?
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

#[cfg(feature = "ech")]
mod ech {
    use super::*;
    use rustls::client::{EchConfig, EchMode};
    use rustls::crypto::aws_lc_rs::hpke::ALL_SUPPORTED_SUITES;
    use rustls::pki_types::EchConfigListBytes;

    /// The ECH configurations in an HTTPS record's data (parameter 5).
    pub(super) fn list(record: &[u8]) -> Option<&[u8]> {
        let mut c = Cursor { data: record, at: 0 };
        c.u16()?; // priority
        c.name()?; // target
        while c.left() > 0 {
            let (key, len) = (c.u16()?, c.u16()?);
            let value = c.take(usize::from(len))?;
            if key == 5 {
                return Some(value);
            }
        }
        None
    }

    /// Of the first configuration in a list: where its public key ends,
    /// and the name it has a watcher see instead of the real one.
    pub(super) fn first(list: &[u8]) -> Option<(usize, String)> {
        let mut c = Cursor { data: list, at: 0 };
        c.u16()?; // the list's length
        c.u16()?; // version
        c.u16()?; // this configuration's length
        c.u8()?; // its number
        c.u16()?; // how the key is used
        let key = c.u16()?;
        c.take(usize::from(key))?;
        let key_end = c.at;
        let suites = c.u16()?;
        c.take(usize::from(suites))?;
        c.u8()?; // the longest name
        let name = c.u8()?;
        let name = String::from_utf8(c.take(usize::from(name))?.to_vec()).ok()?;
        Some((key_end, name))
    }

    pub(super) fn config(list: &[u8]) -> Result<Arc<ClientConfig>> {
        let chosen = EchConfig::new(EchConfigListBytes::from(list), ALL_SUPPORTED_SUITES)?;
        let mut config = ClientConfig::builder_with_provider(provider())
            .with_ech(EchMode::Enable(chosen))?
            .with_platform_verifier()?
            .with_no_client_auth();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Arc::new(config))
    }
}

fn holds(sent: &[u8], name: &str) -> bool {
    sent.windows(name.len()).any(|w| w.eq_ignore_ascii_case(name.as_bytes()))
}

fn yes(b: bool) -> &'static str {
    if b { "yes" } else { "no" }
}

fn run() -> Result<bool> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (host, mode) = match args.as_slice() {
        [host, mode] if ["plain", "ech", "ech-broken"].contains(&mode.as_str()) => (host.as_str(), mode.as_str()),
        _ => bail!("usage: echlab <host> plain|ech|ech-broken"),
    };
    let ordinary = plain()?;
    let message = lookup(&ordinary, host, TYPE_A)?;
    let address = answers(&message, TYPE_A)
        .and_then(|found| found.first().and_then(|a| <[u8; 4]>::try_from(*a).ok()))
        .map(Ipv4Addr::from)
        .ok_or_else(|| anyhow!("no address for {host}"))?;

    #[cfg(feature = "ech")]
    let (config, public) = if mode == "plain" {
        (ordinary, None)
    } else {
        let message = lookup(&ordinary, host, TYPE_HTTPS)?;
        let records = answers(&message, TYPE_HTTPS).ok_or_else(|| anyhow!("the HTTPS answer could not be read"))?;
        let mut list = records.iter().find_map(|r| ech::list(r)).ok_or_else(|| anyhow!("{host} offers no ECH"))?.to_vec();
        let (key_end, public) = ech::first(&list).ok_or_else(|| anyhow!("the ECH configuration could not be read"))?;
        println!("offered: ECH, {} bytes of configuration, public name {public}", list.len());
        if mode == "ech-broken" {
            list[key_end - 1] ^= 1;
        }
        (ech::config(&list)?, Some(public))
    };
    #[cfg(not(feature = "ech"))]
    let (config, public): (_, Option<String>) = {
        if mode != "plain" {
            bail!("this build has no ECH");
        }
        (ordinary, None)
    };

    let request = format!("GET /cdn-cgi/trace HTTP/1.1\r\nHost: {host}\r\nUser-Agent: echlab\r\nAccept: */*\r\nConnection: close\r\n\r\n");
    let seen = fetch(&config, address, host, request.as_bytes())?;
    println!("mode: {mode}");
    println!("rustls: ECH {:?}", seen.ech);
    if let Some(group) = &seen.group {
        println!("rustls: key exchange {group}");
    }
    let named = holds(&seen.sent, host);
    println!("watcher: {host} in the {} bytes sent: {}", seen.sent.len(), yes(named));
    let fronted = public.as_deref().map(|p| holds(&seen.sent, p));
    if let (Some(public), Some(fronted)) = (&public, fronted) {
        println!("watcher: {public} in the bytes sent: {}", yes(fronted));
    }
    let mut server_sni = None;
    match &seen.reply {
        Ok(reply) => {
            let (status, body) = http(reply)?;
            println!("http: {status}");
            for line in String::from_utf8_lossy(&body).lines() {
                // Not the `ip=` line, nor the place: only how the
                // handshake looked from there.
                if ["sni=", "tls=", "kex=", "http="].iter().any(|p| line.starts_with(p)) {
                    println!("server: {line}");
                }
                if let Some(sni) = line.strip_prefix("sni=") {
                    server_sni = Some(sni.to_owned());
                }
            }
        }
        // What kind of failure, without the configurations a refusing
        // server sends back for a second try.
        Err(e) => println!("failed: {}", format!("{e:#}").split('(').next().unwrap_or_default()),
    }

    Ok(match mode {
        "plain" => seen.ech == EchStatus::NotOffered && named && server_sni.as_deref() == Some("plaintext"),
        "ech" => seen.ech == EchStatus::Accepted && !named && fronted == Some(true) && server_sni.as_deref() == Some("encrypted"),
        // The server could not read the hidden hello, said so, and
        // rustls went no further. The name still did not go out.
        _ => seen.ech == EchStatus::Rejected && !named && seen.reply.is_err(),
    })
}

fn main() {
    match run() {
        Ok(true) => println!("as expected"),
        Ok(false) => {
            println!("NOT as expected");
            std::process::exit(1);
        }
        Err(e) => {
            println!("error: {e:#}");
            std::process::exit(2);
        }
    }
}
