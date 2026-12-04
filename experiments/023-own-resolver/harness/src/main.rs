//! Experiment 023: a resolver of our own, as small as it can be, and
//! what checking DNSSEC here would add to it. See ../README.md.
//!
//!   resolvelab ask <resolvers> <name> [A|AAAA|number] [check]
//!       One question to each resolver at once; what each said, what
//!       was decided, and (built with `validate`, and asked to `check`)
//!       whether the signatures hold.
//!   resolvelab serve <address:port> <seconds> <resolvers> [check]
//!       Answer DNS questions arriving by UDP and TCP at that address
//!       (this computer's own, or it refuses), by asking the resolvers
//!       over HTTPS. Counts at the end. See serve.rs.
//!   resolvelab record <resolver> <file> <name> <A|AAAA|number>
//!       (Built with `validate`.) Check the name's signatures, and
//!       write every answer the checking used to the file: what
//!       `src/recorded/` holds, for the tests to check again and to
//!       tamper with.
//!   resolvelab probe <address:port>
//!       Put some forty questions to whatever resolver listens there
//!       (this one, or any other), and write down what comes back.
//!   resolvelab power <seconds>
//!       Write down each power event Windows reports for so long, and
//!       a line every ten seconds (a gap in those is the program
//!       suspended): for seeing whether the memories would be emptied
//!       before this computer sleeps or hibernates.
//!   resolvelab signals [walks] [file]
//!       What the router says its outer address is, and the first
//!       routers on the way out. No address is written.
//!
//! <resolvers>: of cloudflare, quad9, dnssb, with commas between.
//! Nothing here touches an adapter, a route or the firewall.

#[path = "../../../021-own-glue/harness/shared/http.rs"]
#[allow(dead_code)]
mod http;

mod ask;
mod cache;
mod hist;
#[cfg(feature = "validate")]
mod iana;
mod power;
mod probe;
#[cfg(feature = "validate")]
mod roots;
mod serve;
mod show;
mod signals;
mod threads;
#[cfg(feature = "validate")]
mod validate;
mod wire;

use std::net::UdpSocket;
use std::sync::Arc;
use std::time::Duration;
#[cfg(feature = "validate")]
use std::time::Instant;

use anyhow::{bail, Context, Result};

use ask::{Core, How, Outcome};

/// Every allocation counted (feature `count`): for measuring what an
/// answer costs in allocations, not for a program in use.
#[cfg(feature = "count")]
mod counted {
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

    pub(crate) static CALLS: AtomicU64 = AtomicU64::new(0);
    pub(crate) static BYTES: AtomicU64 = AtomicU64::new(0);
    pub(crate) static HELD: AtomicU64 = AtomicU64::new(0);
    pub(crate) static MOST_HELD: AtomicU64 = AtomicU64::new(0);

    struct Counting;

    fn took(bytes: usize) {
        CALLS.fetch_add(1, Relaxed);
        BYTES.fetch_add(bytes as u64, Relaxed);
        let held = HELD.fetch_add(bytes as u64, Relaxed) + bytes as u64;
        MOST_HELD.fetch_max(held, Relaxed);
    }

    // SAFETY: every call is handed on to the system's allocator as it
    // came; this only counts.
    unsafe impl GlobalAlloc for Counting {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            took(layout.size());
            // SAFETY: the caller's own promise, passed on.
            unsafe { System.alloc(layout) }
        }
        unsafe fn dealloc(&self, at: *mut u8, layout: Layout) {
            HELD.fetch_sub(layout.size() as u64, Relaxed);
            // SAFETY: as above.
            unsafe { System.dealloc(at, layout) }
        }
        unsafe fn realloc(&self, at: *mut u8, layout: Layout, size: usize) -> *mut u8 {
            HELD.fetch_sub(layout.size() as u64, Relaxed);
            took(size);
            // SAFETY: as above.
            unsafe { System.realloc(at, layout, size) }
        }
    }

    #[global_allocator]
    static ALLOCATOR: Counting = Counting;

    /// Four times a second while the resolver runs, to the error
    /// stream: the time, the counts so far, and what the memory weighs.
    pub(crate) fn say_while_running(core: &std::sync::Arc<crate::ask::Core>, stop: &std::sync::Arc<std::sync::atomic::AtomicBool>) {
        let (core, stop) = (core.clone(), stop.clone());
        std::thread::spawn(move || {
            while !stop.load(std::sync::atomic::Ordering::SeqCst) {
                let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis()).unwrap_or(0);
                let (kept, answers, names, _) = core.weight();
                eprintln!("COUNT {now} calls {} bytes {} held {} most {} kept {kept} answers {answers} names {names}", CALLS.load(Relaxed), BYTES.load(Relaxed), HELD.load(Relaxed), MOST_HELD.load(Relaxed));
                std::thread::sleep(std::time::Duration::from_millis(250));
            }
        });
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    let done = match words.as_slice() {
        ["ask", resolvers, name, rest @ ..] => ask_once(resolvers, name, rest),
        ["serve", at, seconds, resolvers, rest @ ..] => serve(at, seconds, resolvers, rest.contains(&"check")),
        ["probe", at] => probe::run(at),
        ["power", seconds] => power_watch(seconds),
        ["signals", rest @ ..] => signals(rest),
        #[cfg(feature = "validate")]
        ["record", resolver, file, name, kind] => kind_number(kind).and_then(|kind| validate::record(resolver, file, name, kind)),
        ["agent"] => agent(),
        _ => Err(anyhow::anyhow!("usage: resolvelab ask|serve|probe|record|signals ... (see the top of src/main.rs)")),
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

/// The name's signatures checked, if this program was built to: words
/// for the list.
#[cfg(feature = "validate")]
fn checked(core: &Arc<Core>, name: &str, kind: u16) -> Option<String> {
    let began = Instant::now();
    let (verdict, why) = validate::check(core, name, kind);
    Some(format!("{verdict:?} in {} ({why})", ms(began.elapsed().as_nanos() as u64)))
}

#[cfg(not(feature = "validate"))]
fn checked(_: &Arc<Core>, _: &str, _: u16) -> Option<String> {
    None
}

/// A question answered with its signatures checked, if this program
/// was built to (validate.rs, `judged`).
#[cfg(feature = "validate")]
pub(crate) fn judged(core: &Arc<Core>, asked: &[u8], q: &wire::Question) -> Option<validate::Judgement> {
    Some(validate::judged(core, asked, q))
}

/// Built without the validator: nobody to judge.
#[cfg(not(feature = "validate"))]
pub(crate) struct Judgement {
    pub(crate) outcome: Outcome,
    pub(crate) reply: Vec<u8>,
    pub(crate) refused: bool,
    pub(crate) holds: bool,
    pub(crate) words: String,
}

#[cfg(not(feature = "validate"))]
pub(crate) fn judged(_: &Arc<Core>, _: &[u8], _: &wire::Question) -> Option<Judgement> {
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
                Some(words) => println!("{round}: checked here: {words}"),
                None => bail!("this program was built without the validator (feature `validate`)"),
            }
        }
    }
    Ok(())
}

use show::time as ms;

/// What a histogram of times comes to, on one line: the middle, nine
/// in ten, ninety-nine in a hundred (each read to within a quarter,
/// see `hist.rs`), and the least and most, which are exact.
fn middle(times: &hist::Hist) -> String {
    match (times.at(500), times.at(900), times.at(990), times.mean()) {
        (Some(p50), Some(p90), Some(p99), Some(mean)) => format!("middle {}, nine in ten {}, 99 in 100 {} (least {}, most {}, mean {}; of {})", ms(p50), ms(p90), ms(p99), ms(times.least), ms(times.most), ms(mean), times.count),
        _ => "-".into(),
    }
}

/// With checking on: have the validator's questions about a name put
/// all at once (validate.rs, `chain_at_once`). RESOLVELAB_CHAIN_IN_TURN
/// leaves the validator to ask one after another as before, for
/// measuring one way against the other.
///
/// (Until 2026-12-02 this also fetched the root's keys and those of
/// twelve top zones at the start and looked at them again every five
/// minutes. Measured, it made no difference that could be seen: with
/// the chain asked for at once, a top zone's keys come back in the
/// same trip as everything else. Taken out with the owner's leave.
/// What matters of it is kept another way: the top of every chain is
/// the last thing the memory puts out to make room, cache.rs.)
#[cfg(feature = "validate")]
fn ahead_of_need(core: &Arc<Core>) {
    core.chain_at_once.store(std::env::var_os("RESOLVELAB_CHAIN_IN_TURN").is_none(), std::sync::atomic::Ordering::Relaxed);
}

#[cfg(not(feature = "validate"))]
fn ahead_of_need(_: &Arc<Core>) {}

/// `resolvelab power`: see the top of this file.
fn power_watch(seconds: &str) -> Result<()> {
    let seconds: u64 = seconds.parse().context("seconds")?;
    // A resolver with nobody to ask: only its memories are wanted.
    let core = Core::of(Vec::new());
    power::SAY_EVENTS.store(true, std::sync::atomic::Ordering::SeqCst);
    let watch = power::PowerWatch::start(&core).context("Windows would not say when the computer is about to sleep")?;
    let began = std::time::Instant::now();
    println!("{} watching for {seconds} s (times: seconds since 1970)", power::clock());
    while began.elapsed().as_secs() < seconds {
        std::thread::sleep(Duration::from_secs(10));
        println!("{} still here", power::clock());
    }
    drop(watch);
    println!("{} done; emptied for the computer's sleep: {}", power::clock(), power::EMPTIED_FOR_SLEEP.load(std::sync::atomic::Ordering::SeqCst));
    Ok(())
}

fn serve(at: &str, seconds: &str, resolvers: &str, check: bool) -> Result<()> {
    let core = Core::new(resolvers)?;
    // Which names may be given an address of this computer or its
    // network: RESOLVELAB_PRIVATE_NAMES, with commas between; "*" for
    // any name (the guard off). Unless said, none.
    match std::env::var("RESOLVELAB_PRIVATE_NAMES").ok().as_deref() {
        Some("*") => core.allow_private(None),
        Some(names) => core.allow_private(Some(names.split(',').map(str::to_string).filter(|n| !n.is_empty()).collect())),
        None => {}
    }
    if check && !cfg!(feature = "validate") {
        bail!("this program was built without the validator (feature `validate`)");
    }
    // Refused before a socket is opened: opening one on an address
    // that can be reached from outside is itself what makes Windows'
    // firewall ask the person at the computer.
    let address: std::net::SocketAddr = at.parse().with_context(|| format!("{at}: an address and a port, as 127.0.0.1:53535"))?;
    if !serve::this_computers_own(address) {
        bail!("{at}: this listens on this computer's own address and no other (127.0.0.1, ::1)");
    }
    let udp = UdpSocket::bind(at).with_context(|| format!("listening at {at} (UDP)"))?;
    let tcp = std::net::TcpListener::bind(at).with_context(|| format!("listening at {at} (TCP)"))?;
    let seconds: u64 = seconds.parse().context("seconds")?;
    // The lab stops when its time is up.
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stopping = stop.clone();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(seconds));
        stopping.store(true, std::sync::atomic::Ordering::SeqCst);
    });
    println!("listening at {at} (UDP and TCP), asking {}", core.words().join(", "));
    if check {
        ahead_of_need(&core);
    }
    #[cfg(feature = "count")]
    counted::say_while_running(&core, &stop);
    // Both memories emptied before the computer sleeps (power.rs).
    let power = power::PowerWatch::start(&core);
    if power.is_none() {
        println!("Windows would not say when the computer is about to sleep: the memories are not emptied then");
    }
    let tally = serve::run(core.clone(), udp, tcp, check, stop, serve::Limits::default(), true)?;
    let of = |count: &std::sync::atomic::AtomicU64| count.load(std::sync::atomic::Ordering::SeqCst);
    let c = core.counts.lock().unwrap();
    println!(
        "\nquestions: {} (TCP connections: {}; packets refused with an answer code: {}; packets not to be answered: {}; turned away at a limit: {})",
        c.questions,
        of(&tally.connections),
        of(&tally.refused),
        of(&tally.unanswerable),
        of(&tally.turned_away)
    );
    for how in [How::Memory, How::Past, How::FailedLately, How::Shared, How::Agreed, How::Split, How::Alone, How::Nobody, How::Here] {
        println!("  {how:?}: {}; {}", c.how[how as usize], middle(&c.took[how as usize]));
    }
    println!("  asked for again behind an answer given past its time: {}", c.asked_behind);
    println!("  found by two or more, with other addresses: {}", c.other_addresses);
    println!("  answers with a private address for a public name: {}; questions for names in international form (xn--): {}", c.private_answers, c.international);
    println!("  refused here as wrongly signed: {}", of(&tally.wrongly_signed));
    println!("  refused for giving a public name an address of this computer or its network: {}", c.rebinding_refused);
    let used = |i: usize| ask::HTTP_USED[i].load(std::sync::atomic::Ordering::Relaxed);
    println!("  replies by HTTP version: 1.1 {}, 2 {}, 3 {}", used(0), used(1), used(2));
    println!("  signatures checked afresh: {}; answers given on a verdict kept from an earlier check: {}; taken from another resolver when the first failed its check: {}", c.judged, c.judged_before, c.second_opinions);
    println!("  threads started for the questions that came by UDP: {}", of(&tally.threads_started));
    println!("  from the first answer to the decision, when two agreed: {}", middle(&c.waited));
    for (word, each) in core.words().iter().zip(&c.each) {
        println!("  {word}: answered {}, first {}, no answer {}, unusable {}, set aside {} times; {}", each.answered, each.first, each.failed, each.unusable, each.set_aside, middle(&each.ns));
    }
    let (kept, served, missed, crowded_out) = core.memory();
    println!("  memory: {kept} kept; served {served}, not there {missed}, put out while still good {crowded_out} (counts our own questions too)");
    for (what, sizes) in [("from resolvers", &c.from_resolvers), ("given from memory", &c.from_memory)] {
        println!("  answers {what}, by size:");
        for (most, of) in ask::SIZES.iter().zip(sizes.iter()).filter(|(_, of)| of.answers > 0) {
            println!("    up to {most:>5} bytes: {:>6} answers, {:>9} bytes in all, {} each on average", of.answers, of.bytes, ms(of.ns / of.answers));
        }
    }
    let (long_kept, long_put_out, too_long) = core.long_answers();
    println!(
        "  answers longer than {} bytes: {long_kept} kept in the room set aside for them ({} bytes), {long_put_out} put out of it for another, {too_long} too long for it (all given to the asker all the same)",
        cache::LONGEST_KEPT,
        cache::LONG_BYTES
    );
    let (s, keeping) = core.sizing();
    println!("  memory, by kind (answers, zones' keys, tops of chains): given {:?}, not there {:?}; given past their time {}", s.served_by, s.missed_by, s.stale_given);
    println!(
        "  memory, room: put out while still good {} (life left {} s in all, {} s at the most); asked for again after that (would have been given had there been room): {}; making room took {} in all, {} at the most",
        s.crowded_out, s.life_left_seconds, s.life_left_most, s.ghost_hits, ms(s.making_room_ns), ms(s.making_room_most_ns)
    );
    println!("  memory, the most held at once: {} answers, {} bytes of them, {} bytes in all (the limit {}); keeping them costs {} bytes besides now; emptied for the computer's sleep: {}", s.most_held, s.most_bytes_held, s.most_held_in_all, cache::MOST_BYTES, keeping, power::EMPTIED_FOR_SLEEP.load(std::sync::atomic::Ordering::SeqCst));
    let (slots, filled, slot_bytes) = core.slots();
    println!("  memory, its table: {slots} slots of {slot_bytes} bytes, {filled} filled");
    let blocks = core.in_blocks();
    if let Some((_, _, answers)) = blocks.first().filter(|(_, _, answers)| *answers > 0) {
        let said: Vec<String> = blocks.iter().map(|(way, bytes, _)| format!("{way}: {bytes} ({:+.0}%)", (*bytes as f64 / *answers as f64 - 1.0) * 100.0)).collect();
        println!("  these {answers} bytes of answers, in blocks of fixed sizes: {}", said.join("; "));
    }
    let (_, answers, names, longest) = core.weight();
    let each = cache::Cache::fixed_cost();
    println!(
        "  what is kept weighs: {answers} bytes of answers (the longest {longest}), {names} of names, {each} more for each: {} bytes in all, {} to an answer; room for {} answers and {} bytes, everything counted",
        answers + names + kept * each,
        (answers + names + kept * each).checked_div(kept).unwrap_or(0),
        cache::MOST,
        cache::MOST_BYTES
    );
    Ok(())
}

/// What name our HTTPS requests give: Cloudflare's page says back the
/// `User-Agent` it was sent. Asked twice, as experiment 021's code asks
/// anyone, and as it asks Nord's API (a request with an authority
/// pinned; the one here is nobody's, which only makes the verdict
/// "public", not a refusal). Only that line of the page is shown: the
/// page also says the address it was asked from.
fn agent() -> Result<()> {
    let nobody = [[0u8; 32]];
    for (whom, authorities) in [("anyone", &[][..]), ("a server with its authority pinned, as Nord's API is", &nobody[..])] {
        let reply = http::get(&http::Ask {
            host: "1.1.1.1",
            path: "/cdn-cgi/trace",
            address: Some(std::net::Ipv4Addr::new(1, 1, 1, 1)),
            timeout_ms: 5000,
            user_proxy: false,
            authorities,
            accept: None,
            body: None,
        })?;
        let text = String::from_utf8_lossy(&reply.body).into_owned();
        let said = text.lines().find_map(|l| l.strip_prefix("uag=")).unwrap_or("(the page has no such line)");
        println!("to {whom}: the name the server was given is \"{said}\"");
    }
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
