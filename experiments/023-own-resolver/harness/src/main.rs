//! Experiment 023: a resolver of our own, as small as it can be, and
//! what checking DNSSEC here would add to it. See ../README.md.
//!
//!   resolvelab ask <resolvers> <name> [A|AAAA|number] [check]
//!       One question to each resolver at once; what each said, what
//!       was decided, and (built with `validate`, and asked to `check`)
//!       whether the signatures hold.
//!   resolvelab serve <address:port> <seconds> <resolvers> [check]
//!       Answer DNS questions arriving by UDP at that address, by
//!       asking the resolvers over HTTPS. Counts at the end.
//!   resolvelab signals [walks] [file]
//!       What the router says its outer address is, and the first
//!       routers on the way out. No address is written.
//!
//! <resolvers>: of cloudflare, quad9, dnssb, with commas between.
//! Nothing here touches an adapter, a route or the firewall.

// Written for the 2021 edition, where the body of an `unsafe fn` needs
// no `unsafe` block of its own; this crate is on 2024, which asks for
// one. The file is the product's, used as it is.
#[path = "../../../021-own-glue/harness/shared/http.rs"]
#[allow(dead_code, unsafe_op_in_unsafe_fn)]
mod http;

mod ask;
mod cache;
mod signals;
#[cfg(feature = "validate")]
mod validate;
mod wire;

use std::net::UdpSocket;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};

use ask::{Core, How, Outcome};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    let done = match words.as_slice() {
        ["ask", resolvers, name, rest @ ..] => ask_once(resolvers, name, rest),
        ["serve", at, seconds, resolvers, rest @ ..] => serve(at, seconds, resolvers, rest.contains(&"check")),
        ["signals", rest @ ..] => signals(rest),
        _ => Err(anyhow::anyhow!("usage: resolvelab ask|serve|signals ... (see the top of src/main.rs)")),
    };
    if let Err(error) = done {
        eprintln!("resolvelab: {error:#}");
        std::process::exit(1);
    }
}

fn kind_number(word: &str) -> Result<u16> {
    Ok(match word {
        "A" => wire::A,
        "AAAA" => wire::AAAA,
        other => other.parse().context("a record type: A, AAAA or its number")?,
    })
}

/// What each resolver said, in the order they answered.
fn said(core: &Core, outcome: &Outcome) -> String {
    let words = core.words();
    outcome
        .said
        .iter()
        .map(|s| format!("{} {:?}{} {}, {} addresses", words[s.who], s.read.kind, if s.read.checked { " (says checked)" } else { "" }, ms(s.ns), s.read.addresses.len()))
        .collect::<Vec<_>>()
        .join("; ")
}

#[cfg(feature = "validate")]
fn checked(core: &Arc<Core>, name: &str, kind: u16) -> Option<(bool, String)> {
    let began = Instant::now();
    let (verdict, why) = validate::check(core, name, kind);
    Some((verdict == validate::Checked::Wrong, format!("{verdict:?} in {} ({why})", ms(began.elapsed().as_nanos() as u64))))
}

#[cfg(not(feature = "validate"))]
fn checked(_: &Arc<Core>, _: &str, _: u16) -> Option<(bool, String)> {
    None
}

fn ask_once(resolvers: &str, name: &str, rest: &[&str]) -> Result<()> {
    let core = Core::new(resolvers)?;
    let check = rest.contains(&"check");
    let kind = kind_number(rest.iter().find(|w| **w != "check").copied().unwrap_or("A"))?;
    let asked = wire::make_question(name, kind, false);
    let q = wire::question(&asked).context("not a name that can be asked")?;
    // Twice: the second shows what a kept connection and memory do.
    for round in ["first", "again"] {
        let outcome = core.resolve(&asked, &q);
        println!("{round}: {:?}, {:?}, {}, {} bytes back. {}", outcome.how, outcome.kind, ms(outcome.ns), outcome.reply.len(), said(&core, &outcome));
        if check {
            match checked(&core, name, kind) {
                Some((_, words)) => println!("{round}: checked here: {words}"),
                None => bail!("this program was built without the validator (feature `validate`)"),
            }
        }
    }
    Ok(())
}

/// Nanoseconds, shown as milliseconds to the microsecond. All times
/// here are taken with `Instant`, the clock that only goes forward,
/// and kept in nanoseconds; whole numbers are divided for showing
/// (printing a fraction would bring in ten kilobytes of code for it).
fn ms(ns: u64) -> String {
    format!("{}.{:03} ms", ns / 1_000_000, ns / 1000 % 1000)
}

fn middle(times: &[u64]) -> String {
    let mut sorted = times.to_vec();
    sorted.sort_unstable();
    match sorted.len() {
        0 => "-".into(),
        n => format!("{} (least {}, most {})", ms(sorted[n / 2]), ms(sorted[0]), ms(sorted[n - 1])),
    }
}

/// One question answered: what goes back, and a line for the list.
fn answer_one(core: &Arc<Core>, asked: &[u8], q: &wire::Question, check: bool, by: &str) -> (Vec<u8>, bool) {
    let outcome = core.resolve(asked, q);
    let mut reply = outcome.reply.clone();
    let (mut note, mut refused) = (String::new(), false);
    if check && outcome.kind != wire::Kind::Failed {
        if let Some((wrong, words)) = checked(core, &q.name, q.kind) {
            note = format!(" checked here: {words}");
            if wrong {
                reply = wire::failed(asked, q);
                refused = true;
            }
        }
    }
    println!("{by} {} {}: {:?}, {:?}, {}, {} bytes back. {}{note}", q.name, q.kind, outcome.how, outcome.kind, ms(outcome.ns), reply.len(), said(core, &outcome));
    (reply, refused)
}

/// Questions over one TCP connection (RFC 7766): each with its length
/// in front, as many as the asker sends, until it closes or is quiet
/// for five seconds. What an asker falls back to when an answer was
/// too long for its packet; nothing is cut short here.
fn by_tcp(core: &Arc<Core>, mut stream: std::net::TcpStream, check: bool, wrong: &std::sync::mpsc::Sender<()>) {
    use std::io::{Read, Write};
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    loop {
        let mut length = [0u8; 2];
        if stream.read_exact(&mut length).is_err() {
            return;
        }
        let mut asked = vec![0u8; u16::from_be_bytes(length) as usize];
        if stream.read_exact(&mut asked).is_err() {
            return;
        }
        let Some(mut q) = wire::question(&asked) else { return };
        q.roomy = true;
        let (reply, refused) = answer_one(core, &asked, &q, check, "tcp");
        if refused {
            let _ = wrong.send(());
        }
        let Ok(length) = u16::try_from(reply.len()) else { return };
        if stream.write_all(&length.to_be_bytes()).and_then(|_| stream.write_all(&reply)).is_err() {
            return;
        }
    }
}

fn serve(at: &str, seconds: &str, resolvers: &str, check: bool) -> Result<()> {
    let core = Core::new(resolvers)?;
    if check && checked(&core, "invalid", wire::A).is_none() {
        bail!("this program was built without the validator (feature `validate`)");
    }
    let socket = Arc::new(UdpSocket::bind(at).with_context(|| format!("listening at {at} (UDP)"))?);
    let listener = std::net::TcpListener::bind(at).with_context(|| format!("listening at {at} (TCP)"))?;
    // The lab looks at each in turn, a fifth of a second at a time, so as
    // to stop when its time is up. (The service would wait on both at
    // once, woken by Windows when something arrives: no looking.)
    socket.set_read_timeout(Some(Duration::from_millis(200)))?;
    listener.set_nonblocking(true)?;
    let until = Instant::now() + Duration::from_secs(seconds.parse().context("seconds")?);
    println!("listening at {at} (UDP and TCP), asking {}", core.words().join(", "));
    let (mut not_questions, mut by_tcp_count) = (0u64, 0u64);
    let mut answering = Vec::new();
    let (wrong_tell, wrong_told) = std::sync::mpsc::channel::<()>();
    while Instant::now() < until {
        while let Ok((stream, _)) = listener.accept() {
            by_tcp_count += 1;
            let (core, wrong_tell) = (core.clone(), wrong_tell.clone());
            answering.push(std::thread::spawn(move || by_tcp(&core, stream, check, &wrong_tell)));
        }
        let mut packet = [0u8; 1500];
        let Ok((n, who)) = socket.recv_from(&mut packet) else { continue };
        let asked = packet[..n].to_vec();
        let Some(q) = wire::question(&asked) else {
            not_questions += 1;
            continue;
        };
        let (core, socket, wrong_tell) = (core.clone(), socket.clone(), wrong_tell.clone());
        answering.push(std::thread::spawn(move || {
            let (reply, refused) = answer_one(&core, &asked, &q, check, "udp");
            if refused {
                let _ = wrong_tell.send(());
            }
            let _ = socket.send_to(&reply, who);
        }));
    }
    // The last answers out before counting.
    for thread in answering {
        let _ = thread.join();
    }
    let c = core.counts.lock().unwrap();
    println!("\nquestions: {} (TCP connections: {by_tcp_count}; packets that were not a question we pass on: {not_questions})", c.questions);
    for how in [How::Memory, How::Agreed, How::Split, How::Alone, How::Nobody] {
        println!("  {how:?}: {}", c.how[how as usize]);
    }
    println!("  found by two or more, with other addresses: {}", c.other_addresses);
    println!("  refused here as wrongly signed: {}", wrong_told.try_iter().count());
    println!("  from the first answer to the decision, when two agreed: {}", middle(&c.waited));
    for (word, each) in core.words().iter().zip(&c.each) {
        println!("  {word}: answered {}, first {}, no answer {}, unusable {}, middle {}", each.answered, each.first, each.failed, each.unusable, middle(&each.ns));
    }
    let (kept, served, missed) = core.memory();
    println!("  memory: {kept} kept; served {served}, not there {missed} (counts our own questions too)");
    Ok(())
}

fn signals(rest: &[&str]) -> Result<()> {
    let walks = rest.first().and_then(|w| w.parse().ok()).unwrap_or(3);
    let lines = signals::report(walks);
    for line in &lines {
        println!("{line}");
    }
    if let Some(file) = rest.get(1) {
        std::fs::write(file, lines.join("\r\n") + "\r\n").with_context(|| format!("writing {file}"))?;
    }
    Ok(())
}
