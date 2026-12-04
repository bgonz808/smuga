//! The kill switch's own rules, put in place by hand, for the virtual
//! machine test of whether HTTP/3 or DoQ gets past them (experiment 026).
//! `wfp.rs` and `wfp_engine.rs` are the product's (experiment 021),
//! compiled unchanged; the three things they ask of the service are
//! stood in for below. The rules are persistent, as the product's are:
//! they stay when this program ends, until `kslab off`.
//!
//!   kslab hold <program>   the hold (before any tunnel): everything
//!                          blocked but DHCP and this program, port 53
//!                          blocked (021's `hold_policy`, without Tailscale)
//!   kslab hold             the same with no program let through
//!   kslab engaged          the engaged rules (021's `engage_policy`) for a
//!                          tunnel adapter that does not exist and a VPN
//!                          server at 192.0.2.1:51820 (a documentation
//!                          address): nothing should leave by the real
//!                          adapter
//!   kslab off              our rules removed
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

use std::net::{Ipv4Addr, SocketAddrV4};

fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let policy = match args.as_slice() {
        ["hold", program] => wfp::Policy { dhcp: true, block_dns: true, apps: vec![(*program).into()], ..Default::default() },
        ["hold"] => wfp::Policy { dhcp: true, block_dns: true, ..Default::default() },
        ["engaged"] => wfp::Policy {
            dhcp: true,
            block_dns: true,
            interfaces: vec![("smuga-lab: no such tunnel".to_owned(), 0x0123_4567_89AB_CDEF)],
            udp_endpoints: vec![SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 51820)],
            ..Default::default()
        },
        ["off"] => {
            println!("rules removed: {}", wfp::purge(true)?);
            return Ok(());
        }
        _ => anyhow::bail!("kslab hold [program] | engaged | off"),
    };
    let ks = wfp::KillSwitch::engage(&policy)?;
    println!("rules installed: {}", ks.filters);
    // Left in place, as the product leaves them across a crash: `off`
    // removes them.
    std::mem::forget(ks);
    Ok(())
}
