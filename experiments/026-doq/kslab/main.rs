//! The kill switch's own rules, put in place by hand, for the virtual
//! machine tests of whether HTTP/3, DoQ or anything else gets past them
//! (experiment 026). `wfp.rs` and `wfp_engine.rs` are the product's
//! (experiment 021), compiled unchanged; the three things they ask of the
//! service are stood in for below. The rules are persistent, as the
//! product's are: they stay when this program ends, until `kslab off`.
//!
//!   kslab hold <program>         the hold (before any tunnel), narrowed as
//!                                the product now makes it: everything
//!                                blocked but DHCP and this program by TCP
//!                                to port 443 at Nord's API's two built-in
//!                                addresses and the seven resolvers it is
//!                                looked up with; port 53 blocked
//!   kslab hold-wide <program>    the hold as it was until 2026-12-04: this
//!                                program let reach anything
//!   kslab hold-widen <program> <address>...
//!                                the narrowed hold, then `wfp::widen` with
//!                                these addresses, in the one process (as
//!                                the service does when a lookup finds the
//!                                API elsewhere while the hold stands)
//!   kslab hold                   the hold with no program let through
//!   kslab engaged                the engaged rules for a tunnel adapter
//!                                that does not exist and a VPN server at
//!                                192.0.2.1:51820 (a documentation address)
//!   kslab tunnel <adapter> <resolver> [loose]
//!                                the engaged rules with a real adapter in
//!                                the tunnel's place (everything through it
//!                                let through, as through a tunnel) and
//!                                <resolver> its resolver for port 53;
//!                                strict DNS (port 853 blocked as port 53
//!                                is) unless `loose`, as before 2026-12-04
//!   kslab off                    our rules removed
//!   kslab probe tcp:<a.b.c.d:port> udp:<a.b.c.d:port>...
//!                                as this program: a TCP connection, or a
//!                                UDP datagram sent, to each; says what
//!                                Windows let happen
// The product's modules have more than this tool calls.
#![allow(dead_code, unused_imports)]

#[path = "../../021-own-glue/harness/service/src/wfp.rs"]
mod wfp;
#[path = "../../021-own-glue/harness/shared/wfp_engine.rs"]
mod wfp_engine;

mod log {
    pub(crate) fn event(kind: &str, text: &str) {
        println!("{kind}: {text}");
    }
}

mod worker {
    pub(crate) fn wake() {}
}

mod net {
    pub(crate) fn deaf() -> bool {
        false
    }
}

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream, UdpSocket};
use std::time::Duration;

/// Where the product's hold lets the service reach (`net::api_reach`), as
/// written on 2026-12-04, kept and found addresses aside: Nord's API's two
/// built-in addresses (`http::NORD_API_BOOTSTRAP`) and the resolvers it is
/// looked up with (`http::RESOLVERS`).
const REACH: [Ipv4Addr; 9] = [
    Ipv4Addr::new(104, 16, 208, 203),
    Ipv4Addr::new(104, 19, 159, 190),
    Ipv4Addr::new(1, 1, 1, 1),
    Ipv4Addr::new(8, 8, 8, 8),
    Ipv4Addr::new(9, 9, 9, 9),
    Ipv4Addr::new(185, 222, 222, 222),
    Ipv4Addr::new(94, 140, 14, 14),
    Ipv4Addr::new(194, 242, 2, 2),
    Ipv4Addr::new(223, 5, 5, 5),
];

fn hold(program: &str) -> wfp::Policy {
    wfp::Policy { dhcp: true, block_dns: true, strict_dns: true, narrow_apps: vec![(program.into(), REACH.to_vec())], ..Default::default() }
}

/// One probe: `tcp:` a connection within 3 s, `udp:` one datagram sent.
fn probe(spec: &str) -> String {
    let Some((kind, at)) = spec.split_once(':') else { return format!("{spec}: not tcp:<address:port> or udp:<address:port>") };
    let Ok(to) = at.parse::<SocketAddr>() else { return format!("{spec}: not an address and port") };
    let said = match kind {
        "tcp" => TcpStream::connect_timeout(&to, Duration::from_secs(3)).map(|_| "connected".to_owned()),
        "udp" => UdpSocket::bind("0.0.0.0:0").and_then(|s| s.connect(to).and_then(|()| s.send(b"smuga kill switch probe"))).map(|_| "sent".to_owned()),
        _ => return format!("{spec}: tcp or udp"),
    };
    match said {
        Ok(what) => format!("{spec}: {what}"),
        Err(e) => format!("{spec}: refused ({}, error {})", e.kind(), e.raw_os_error().unwrap_or(0)),
    }
}

fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let policy = match args.as_slice() {
        ["hold", program] => hold(program),
        ["hold-wide", program] => wfp::Policy { dhcp: true, block_dns: true, apps: vec![(*program).into()], ..Default::default() },
        ["hold-widen", program, addresses @ ..] => {
            let ks = wfp::KillSwitch::engage(&hold(program))?;
            let addresses: Vec<Ipv4Addr> = addresses.iter().map(|a| a.parse()).collect::<Result<_, _>>()?;
            println!("rules installed: {}", ks.filters);
            println!("widened by: {}", wfp::widen(&addresses)?);
            std::mem::forget(ks);
            return Ok(());
        }
        ["probe", specs @ ..] => {
            specs.iter().for_each(|spec| println!("{}", probe(spec)));
            return Ok(());
        }
        ["hold"] => wfp::Policy { dhcp: true, block_dns: true, ..Default::default() },
        ["tunnel", alias, resolver, rest @ ..] => {
            let luid = wfp::luid_by_alias(alias).ok_or_else(|| anyhow::anyhow!("no adapter called {alias}"))?;
            let resolver: Ipv4Addr = resolver.parse()?;
            wfp::Policy {
                dhcp: true,
                block_dns: true,
                strict_dns: !rest.contains(&"loose"),
                interfaces: vec![((*alias).to_owned(), luid)],
                dns_servers: vec![(resolver, luid)],
                ..Default::default()
            }
        }
        ["engaged"] => wfp::Policy {
            dhcp: true,
            block_dns: true,
            strict_dns: true,
            interfaces: vec![("smuga-lab: no such tunnel".to_owned(), 0x0123_4567_89AB_CDEF)],
            udp_endpoints: vec![SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 51820)],
            ..Default::default()
        },
        ["off"] => {
            println!("rules removed: {}", wfp::purge(true)?);
            return Ok(());
        }
        _ => anyhow::bail!("kslab hold [program] | hold-wide <program> | hold-widen <program> <address>... | tunnel <adapter> <resolver> [loose] | engaged | off | probe <spec>..."),
    };
    let ks = wfp::KillSwitch::engage(&policy)?;
    println!("rules installed: {}", ks.filters);
    // Left in place, as the product leaves them across a crash: `off`
    // removes them.
    std::mem::forget(ks);
    Ok(())
}
