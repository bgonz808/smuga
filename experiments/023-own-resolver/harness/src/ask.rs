//! Asking several resolvers the same question at once, over HTTPS by
//! Windows' own client (experiment 021's `shared/http.rs`, one kept
//! session each), and deciding what to answer from what they say.

use std::net::Ipv4Addr;
use std::collections::HashMap;
use std::sync::mpsc;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use anyhow::{bail, Result};

use crate::cache::{Cache, Had, Key, Stamp, Vouched};
use crate::threads::{idle_time, Threads, KEPT_QUIET};
use crate::hist::Hist;
use crate::http;
use crate::wire::{self, Answer, Kind, Question};

pub(crate) struct Resolver {
    pub(crate) word: &'static str,
    host: &'static str,
    /// Connected to by address: the resolver's own name is never looked
    /// up, by us or by Windows.
    address: Ipv4Addr,
    path: &'static str,
}

/// The three the service offers (experiment 021, `service/src/dns.rs`).
pub(crate) const OFFERED: [Resolver; 3] = [
    Resolver { word: "cloudflare", host: "cloudflare-dns.com", address: Ipv4Addr::new(1, 1, 1, 1), path: "/dns-query" },
    Resolver { word: "quad9", host: "dns.quad9.net", address: Ipv4Addr::new(9, 9, 9, 9), path: "/dns-query" },
    Resolver { word: "dnssb", host: "doh.dns.sb", address: Ipv4Addr::new(185, 222, 222, 222), path: "/dns-query" },
];

/// The hostile-resolver test's resolver (`./build.sh hostile`, the
/// feature `hostile-lab`): a server of ours that misbehaves on purpose,
/// on the virtual machine's own address, under the name its test
/// certificate is for (scripts/hostile_doh.py). Only in that build.
#[cfg(feature = "hostile-lab")]
const HOSTILE: [Resolver; 1] = [Resolver { word: "hostile", host: "hostile.test", address: Ipv4Addr::new(127, 0, 0, 1), path: "/dns-query" }];
#[cfg(not(feature = "hostile-lab"))]
const HOSTILE: [Resolver; 0] = [];

/// How many must say the same kind of thing before it is believed
/// without waiting for the rest. Not for the validator's own questions:
/// there the signatures decide, and the first usable answer is taken
/// (the owner, 2026-12-03).
const ENOUGH: usize = 2;
/// Once one resolver has answered, how much longer the others are
/// waited for to agree: until three times as long as the first took,
/// and 50 ms after it at the least; never past `WAIT`. Until 2026-12-03
/// the whole of `WAIT` was waited, and one resolver that did not answer,
/// beside one that did, held every question for 2 s (the hostile
/// resolver in the virtual machine: no asker had an answer within 8 s).
/// What waiting longer would buy is small: agreement compares the kind
/// of answer, not its addresses.
const AFTER_THE_FIRST: u32 = 3;
const AFTER_THE_FIRST_LEAST: Duration = Duration::from_millis(50);
/// A resolver that has failed so many times in a row (no answer, a
/// failure, an answer that cannot be used) is set aside: still asked,
/// so that it is seen to come back, but not waited for, and not counted
/// among those that must agree. For 30 s, doubling each time it is set
/// aside again without having answered in between, 5 minutes at most;
/// taken back at its first usable answer.
const BENCH_AFTER: u32 = 3;
const BENCH_FOR: Duration = Duration::from_secs(30);
const BENCH_MOST: Duration = Duration::from_secs(300);

/// How a resolver has been doing lately (`BENCH_AFTER`).
#[derive(Clone, Copy, Default)]
struct Health {
    /// Failures in a row.
    straight: u32,
    /// Set aside until then.
    until: Option<Instant>,
    /// Times set aside without a usable answer in between.
    times: u32,
}
/// An answer no more than this far past its time is given at once,
/// and asked for again behind the asker's back: the asker is not kept
/// waiting, and the next one gets the new answer. Nothing is asked
/// that the asker did not ask; it is only answered sooner. Further
/// past (to a day), it is given only if nobody can be asked.
const WHILE_ASKING: u64 = 3600;
/// What an answer given past its time says it may be kept for.
const PAST_TTL: u32 = 30;
/// How long the slowest is waited for.
const WAIT: Duration = Duration::from_millis(2000);
const KIND: &str = "application/dns-message";

/// One resolver, as the deciding sees it: a question in, an answer
/// out. Over HTTPS in the program; whatever a test likes in a test,
/// which is how a resolver that lies is stood up.
pub(crate) type Asker = Box<dyn Fn(&[u8]) -> Result<Vec<u8>> + Send + Sync>;

/// A session of Windows' HTTP client. Its handles may be used from
/// several threads at once (Microsoft's documentation of WinHTTP says
/// so of session handles); the type that holds one does not say so
/// because it holds a raw pointer.
struct Kept(http::Session);
unsafe impl Send for Kept {}
unsafe impl Sync for Kept {}

impl Kept {
    /// Through the wrapper, so that a closure which asks holds the
    /// wrapper (which may cross threads) and not the session inside it.
    fn get(&self, ask: &http::Ask) -> Result<http::Reply> {
        self.0.get(ask)
    }
}

/// The longest a DNS message can be: its length is written in two
/// bytes (RFC 1035, 4.2.2). Exactly that, with nothing added: over
/// HTTPS the body of a reply is the message and nothing else (RFC
/// 8484, 4.2.1), and the headers are counted apart.
const LONGEST_MESSAGE: usize = 65_535;

/// Connections kept to one resolver at the most. HTTP/2 carries many
/// questions down one; a second is room for one that has gone bad.
const CONNECTIONS_TO_A_RESOLVER: u32 = 2;

/// Bytes one HTTP/2 stream may send before it is told to go on: the
/// least Windows will work with. One byte less (65,535, the longest
/// DNS message, which was the first thing tried) and Windows takes the
/// setting without complaint and then every request fails (seen
/// 2026-12-02). A hint is not always "as if nothing was said".
/// RESOLVELAB_WINDOW sets another, to measure with.
const STREAM_WINDOW: u32 = 65_536;

/// Bytes of headers taken in a resolver's reply. They send a few
/// hundred; Windows allows 64 KB unless told.
const HEADER_BYTES: u32 = 16 * 1024;

/// One of the resolvers on offer, asked over HTTPS: its word, and the
/// asking.
pub(crate) fn over_https(word: &str) -> Result<(&'static str, Asker)> {
    let Some(resolver) = OFFERED.iter().chain(HOSTILE.iter()).chain(custom()).find(|r| r.word == word) else {
        bail!("no resolver called {word}: one of cloudflare, quad9, dnssb");
    };
    // HTTP/2 offered (1), unless RESOLVELAB_HTTP1 is set (to measure what
    // Windows holds for a connection of each kind), or RESOLVELAB_HTTP3,
    // which offers HTTP/3 as well (1 | 2: Windows takes 3 where it can).
    // A DNS message is at most 65,535 bytes: nothing longer is read.
    // HTTP/3 kept off the hot path (026's builds only): see `Promotion`.
    #[cfg(feature = "doq")]
    let promote = std::env::var("RESOLVELAB_HTTP3").as_deref() == Ok("promote");
    #[cfg(not(feature = "doq"))]
    let promote = false;
    let offered = if std::env::var_os("RESOLVELAB_HTTP1").is_some() {
        0
    } else if std::env::var_os("RESOLVELAB_HTTP3").is_some() && !promote {
        1 | 2
    } else {
        1
    };
    // For finding out only (026, RESOLVELAB_HTTP_WAIT_MS): how long
    // WinHTTP is let take, to see whether it ever falls back from
    // HTTP/3 by itself (the asking above still gives up at WAIT).
    #[cfg(feature = "doq")]
    let wait_ms = std::env::var("RESOLVELAB_HTTP_WAIT_MS").ok().and_then(|ms| ms.parse().ok()).unwrap_or(WAIT.as_millis() as i32);
    #[cfg(not(feature = "doq"))]
    let wait_ms = WAIT.as_millis() as i32;
    let session = http::Session::open(false, wait_ms, offered, false)?.taking_no_more_than(LONGEST_MESSAGE);
    // What Windows is told this session will never need (README,
    // 2026-12-02). RESOLVELAB_NO_HINTS leaves it unsaid, to measure
    // the difference.
    if std::env::var_os("RESOLVELAB_NO_HINTS").is_none() {
        // RESOLVELAB_HINTS names which to say (of: connections, headers,
        // window), for telling their effects apart.
        // The window is not said unless asked for: measured, none of
        // the three changes what Windows holds for a connection (7.4 MB
        // with all of them, 7.2 without, three resolvers), so the two
        // that are said are said as limits and not as savings, and the
        // one with a trap in it (`STREAM_WINDOW`) is left alone.
        let said = std::env::var("RESOLVELAB_HINTS").unwrap_or_else(|_| "connections,headers".into());
        let only = |word: &str, limit: u32| if said.split(',').any(|w| w.trim() == word) { limit } else { 0 };
        for (what, taken) in session.told_its_limits(only("connections", std::env::var("RESOLVELAB_CONNECTIONS").ok().and_then(|n| n.parse().ok()).unwrap_or(CONNECTIONS_TO_A_RESOLVER)), only("headers", HEADER_BYTES), only("window", std::env::var("RESOLVELAB_WINDOW").ok().and_then(|w| w.parse().ok()).unwrap_or(STREAM_WINDOW))) {
            if !taken {
                eprintln!("{}: this Windows did not take the limit on {what}", resolver.word);
            }
        }
    }
    let session = std::sync::Arc::new(Kept(session));
    #[cfg(feature = "doq")]
    let promotion = if promote { Some(std::sync::Arc::new(Promotion::open(wait_ms)?)) } else { None };
    Ok((
        resolver.word,
        Box::new(move |question: &[u8]| {
            #[cfg(feature = "doq")]
            let began = std::time::Instant::now();
            #[cfg(feature = "doq")]
            let reply = match &promotion {
                Some(p) => p.ask(&session, resolver, question),
                None => asked_by(&session, resolver, question),
            };
            #[cfg(not(feature = "doq"))]
            let reply = asked_by(&session, resolver, question);
            // For finding out only (026, RESOLVELAB_TRACE).
            #[cfg(feature = "doq")]
            if std::env::var_os("RESOLVELAB_TRACE").is_some() {
                match &reply {
                    Ok(r) => eprintln!("doh {}: answered by HTTP/{} after {:?}", resolver.word, ["1.1", "2", "3"][(r.http as usize).clamp(1, 3) - 1], began.elapsed()),
                    Err(e) => eprintln!("doh {}: failed after {:?}: {e}", resolver.word, began.elapsed()),
                }
            }
            let reply = reply?;
            if let Some(count) = HTTP_USED.get(reply.http as usize - 1) {
                count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            Ok(reply.body)
        }),
    ))
}

/// One question to one resolver, in one session.
fn asked_by(session: &Kept, resolver: &'static Resolver, question: &[u8]) -> Result<http::Reply> {
    session.get(&http::Ask {
        host: resolver.host,
        path: resolver.path,
        address: Some(via().unwrap_or(resolver.address)),
        timeout_ms: 0,
        user_proxy: false,
        authorities: &[],
        accept: Some(KIND),
        body: Some((KIND, question)),
    })
}

/// HTTP/3 kept off the hot path (026's builds only, with
/// `RESOLVELAB_HTTP3=promote`; the owner, 2026-12-04: "start in H2, but
/// bootstrap to H3 in the background so even if there's a wait it's
/// never in hot path"). Every question is asked over HTTP/2 until
/// HTTP/3 has answered one in the background, in a session of its own
/// that offers HTTP/3 alone with a short handshake limit (it fails in
/// that time where there is no HTTP/3, where WinHTTP left to itself
/// waits 10 s and then falls back, every time). Once it has, questions
/// go over HTTP/3, with HTTP/2 started beside one that has had no
/// answer within `backstop` (`http::first_of`: the first answer wins).
/// Two misses in a row put HTTP/3 aside again; it is tried again in the
/// background later, the wait doubling from a minute to half an hour.
#[cfg(feature = "doq")]
struct Promotion {
    h3: std::sync::Arc<Kept>,
    on_h3: std::sync::atomic::AtomicBool,
    misses: std::sync::atomic::AtomicU32,
    trying: std::sync::atomic::AtomicBool,
    /// When HTTP/3 may next be tried, and the wait after that.
    next: std::sync::Mutex<(std::time::Instant, Duration)>,
    backstop: Duration,
    trace: bool,
}

#[cfg(feature = "doq")]
impl Promotion {
    const FIRST_WAIT: Duration = Duration::from_secs(60);
    const LONGEST_WAIT: Duration = Duration::from_secs(30 * 60);
    const MISSES: u32 = 2;

    fn open(wait_ms: i32) -> Result<Self> {
        let ms = |name: &str, default: u64| std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default);
        let h3 = http::Session::open(false, wait_ms, 2, true)?.taking_no_more_than(LONGEST_MESSAGE);
        if !h3.http3_handshake_within(ms("RESOLVELAB_H3_HANDSHAKE_MS", 1000) as u32) {
            eprintln!("this Windows did not take the limit on HTTP/3's handshake");
        }
        Ok(Self {
            h3: std::sync::Arc::new(Kept(h3)),
            on_h3: Default::default(),
            misses: Default::default(),
            trying: Default::default(),
            next: std::sync::Mutex::new((std::time::Instant::now(), Self::FIRST_WAIT)),
            backstop: Duration::from_millis(ms("RESOLVELAB_H3_BACKSTOP_MS", 250)),
            trace: std::env::var_os("RESOLVELAB_TRACE").is_some(),
        })
    }

    fn ask(self: &std::sync::Arc<Self>, h2: &std::sync::Arc<Kept>, resolver: &'static Resolver, question: &[u8]) -> Result<http::Reply> {
        use std::sync::atomic::Ordering::{AcqRel, Relaxed};
        if self.on_h3.load(Relaxed) {
            let (q3, q2, s3, s2) = (question.to_vec(), question.to_vec(), self.h3.clone(), h2.clone());
            let reply = http::first_of(vec![Box::new(move || asked_by(&s3, resolver, &q3)), Box::new(move || asked_by(&s2, resolver, &q2))], self.backstop);
            if matches!(&reply, Ok(r) if r.http == 3) {
                self.misses.store(0, Relaxed);
            } else if self.misses.fetch_add(1, AcqRel) + 1 >= Self::MISSES {
                self.set_aside(resolver, "missed twice in a row");
            }
            return reply;
        }
        let reply = asked_by(h2, resolver, question);
        self.try_in_the_background(resolver, question);
        reply
    }

    fn try_in_the_background(self: &std::sync::Arc<Self>, resolver: &'static Resolver, question: &[u8]) {
        use std::sync::atomic::Ordering::{AcqRel, Release};
        if std::time::Instant::now() < self.next.lock().expect("not poisoned").0 || self.trying.swap(true, AcqRel) {
            return;
        }
        let (me, q) = (self.clone(), question.to_vec());
        std::thread::spawn(move || {
            let began = std::time::Instant::now();
            match asked_by(&me.h3, resolver, &q) {
                Ok(r) if r.http == 3 => {
                    me.misses.store(0, Release);
                    me.next.lock().expect("not poisoned").1 = Self::FIRST_WAIT;
                    me.on_h3.store(true, Release);
                    if me.trace {
                        eprintln!("doh {}: HTTP/3 answered in the background after {:?}; questions go by HTTP/3 now", resolver.word, began.elapsed());
                    }
                }
                other => {
                    let why = other.err().map_or("answered by another version".to_string(), |e| e.to_string());
                    me.set_aside(resolver, &format!("not answering in the background after {:?} ({why})", began.elapsed()));
                }
            }
            me.trying.store(false, Release);
        });
    }

    fn set_aside(&self, resolver: &'static Resolver, why: &str) {
        self.on_h3.store(false, std::sync::atomic::Ordering::Release);
        let mut next = self.next.lock().expect("not poisoned");
        let wait = next.1;
        *next = (std::time::Instant::now() + wait, (wait * 2).min(Self::LONGEST_WAIT));
        if self.trace {
            eprintln!("doh {}: HTTP/3 {why}; HTTP/2 until it is tried again in {wait:?}", resolver.word);
        }
    }
}

/// Replies by the version of HTTP Windows used for them: 1.1, 2, 3.
pub(crate) static HTTP_USED: [std::sync::atomic::AtomicU64; 3] = [const { std::sync::atomic::AtomicU64::new(0) }; 3];

/// For the DoQ lab's loss test only (026, `RESOLVELAB_VIA`): every
/// resolver reached at this address instead of its own, its name kept
/// for the certificate (relays in WSL, with netem on their far side).
#[cfg(feature = "doq")]
pub(crate) fn via() -> Option<Ipv4Addr> {
    std::env::var("RESOLVELAB_VIA").ok()?.parse().ok()
}

#[cfg(not(feature = "doq"))]
fn via() -> Option<Ipv4Addr> {
    None
}

/// For the DoQ lab's survey of resolvers only (026,
/// `RESOLVELAB_CUSTOM=host,address[,path]`): one more resolver, named
/// when the program starts, called `custom` over HTTPS and `custom-doq`
/// over QUIC. Its certificate is checked as any other's.
#[cfg(feature = "doq")]
pub(crate) fn custom() -> Option<&'static Resolver> {
    static CUSTOM: std::sync::OnceLock<Option<&'static Resolver>> = std::sync::OnceLock::new();
    *CUSTOM.get_or_init(|| {
        let spec = std::env::var("RESOLVELAB_CUSTOM").ok()?;
        let mut parts = spec.split(',').map(str::trim);
        let kept = |text: &str| -> &'static str { Box::leak(text.to_owned().into_boxed_str()) };
        let host = kept(parts.next()?);
        let address = parts.next()?.parse().ok()?;
        let path = kept(parts.next().unwrap_or("/dns-query"));
        Some(&*Box::leak(Box::new(Resolver { word: "custom", host, address, path })))
    })
}

#[cfg(not(feature = "doq"))]
fn custom() -> Option<&'static Resolver> {
    None
}

/// One resolver by its word: over HTTPS, or (the DoQ lab, feature
/// `doq`) by DNS over QUIC where the word ends in `-doq`, or (feature
/// `doh3`) by DNS over HTTPS/3 with hickory's own client where it ends
/// in `-h3`.
fn resolver(word: &str) -> Result<(&'static str, Asker)> {
    #[cfg(feature = "doq")]
    if word.ends_with("-doq") {
        return doq::over_quic(word);
    }
    #[cfg(feature = "doh3")]
    if word.ends_with("-h3") {
        return doq::over_h3(word);
    }
    over_https(word)
}

/// The DoQ lab (feature `doq`; the owner, 2026-12-03): resolvers asked by
/// DNS over QUIC (RFC 9250) with hickory's own client, on quinn and rustls
/// (ring), the certificate checked by Windows (rustls-platform-verifier).
/// Which public resolvers speak it was not known when this was written:
/// the list is of those to try, by the address and name each gives for
/// its other encrypted ways.
#[cfg(feature = "doq")]
pub(crate) mod doq {
    use std::net::{Ipv4Addr, SocketAddr};
    use std::sync::Arc;
    use std::time::Duration;

    use anyhow::{anyhow, Context, Result};
    use futures_util::StreamExt;
    use hickory_net::proto::op::{DnsRequest, DnsRequestOptions, Message};
    #[cfg(feature = "doh3")]
    use hickory_net::h3::H3ClientStream;
    use hickory_net::quic::QuicClientStream;
    use hickory_net::xfer::{DnsRequestSender, DnsResponseStream};
    use rustls::crypto::{ActiveKeyExchange, SupportedKxGroup};
    use rustls_platform_verifier::BuilderVerifierExt;

    use super::{Asker, WAIT};

    pub(crate) struct OverQuic {
        pub(crate) word: &'static str,
        host: &'static str,
        address: Ipv4Addr,
    }

    /// DoQ's port (RFC 9250, 4.1.1).
    const PORT: u16 = 853;

    pub(crate) const OFFERED: [OverQuic; 4] = [
        OverQuic { word: "adguard-doq", host: "dns.adguard-dns.com", address: Ipv4Addr::new(94, 140, 14, 14) },
        OverQuic { word: "quad9-doq", host: "dns.quad9.net", address: Ipv4Addr::new(9, 9, 9, 9) },
        OverQuic { word: "cloudflare-doq", host: "cloudflare-dns.com", address: Ipv4Addr::new(1, 1, 1, 1) },
        OverQuic { word: "dnssb-doq", host: "dot.sb", address: Ipv4Addr::new(185, 222, 222, 222) },
    ];

    /// TLS 1.3 alone (QUIC knows no other), ring, and Windows' own check
    /// of the server's certificate. (Not yet: the refusal of a chain to a
    /// root of this computer's own that shared/http.rs makes.)
    fn crypto(trace: bool) -> Result<rustls::ClientConfig> {
        let mut provider = library();
        // For finding out only: the key exchanges without the post-quantum
        // hybrid (aws-lc), to tell its cost from aws-lc's own.
        if std::env::var("RESOLVELAB_DOQ_KX").as_deref() == Ok("classic") {
            provider.kx_groups.retain(|group| group.name() != rustls::NamedGroup::X25519MLKEM768);
        }
        if trace {
            // The library's first random bytes in this process (aws-lc seeds
            // its generator then), before any connection.
            let began = std::time::Instant::now();
            provider.secure_random.fill(&mut [0u8; 32]).map_err(|_| anyhow!("no random bytes from the library"))?;
            eprintln!("doq: the library's first random bytes in {:?}", began.elapsed());
            provider.kx_groups = provider.kx_groups.into_iter().map(|group| &*Box::leak(Box::new(Watched(group))) as &'static dyn SupportedKxGroup).collect();
        }
        let provider = Arc::new(provider);
        let builder = rustls::ClientConfig::builder_with_provider(provider.clone()).with_protocol_versions(&[&rustls::version::TLS13])?;
        let mut config = if trace {
            builder.dangerous().with_custom_certificate_verifier(Arc::new(Timed(rustls_platform_verifier::Verifier::new(provider)?))).with_no_client_auth()
        } else {
            builder.with_platform_verifier()?.with_no_client_auth()
        };
        // For finding out only: 0-RTT (RFC 9250 4.5), a question sent in
        // the first flight of a connection resumed within this process
        // (rustls keeps the tickets in memory; hickory uses them when this
        // is on). Off unless asked for: 7.1's privacy questions first.
        config.enable_early_data = std::env::var_os("RESOLVELAB_DOQ_EARLY").is_some();
        Ok(config)
    }

    // One cryptography library at a time, for DNSSEC, TLS and QUIC alike
    // (026's features crypto-ring and crypto-aws-lc; the owner, 2026-12-04:
    // "the ability to run just ring vs just aws-lc").
    #[cfg(all(feature = "crypto-ring", feature = "crypto-aws-lc"))]
    compile_error!("one cryptography library at a time: crypto-ring or crypto-aws-lc, not both");

    /// aws-lc: with rustls's `prefer-post-quantum` (026 sets it), the
    /// post-quantum hybrid X25519MLKEM768 is offered first, with X25519 on
    /// its own beside it in the same first message.
    #[cfg(feature = "crypto-aws-lc")]
    fn library() -> rustls::crypto::CryptoProvider {
        rustls::crypto::aws_lc_rs::default_provider()
    }

    /// ring: X25519, P-256 and P-384; nothing post-quantum.
    #[cfg(not(feature = "crypto-aws-lc"))]
    fn library() -> rustls::crypto::CryptoProvider {
        rustls::crypto::ring::default_provider()
    }

    /// For finding out only (RESOLVELAB_TRACE): which key exchange each
    /// handshake offered and which the server took. Everything else is
    /// passed through as it is, the hybrid's classical half included.
    #[derive(Debug)]
    struct Watched(&'static dyn SupportedKxGroup);

    impl SupportedKxGroup for Watched {
        fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, rustls::Error> {
            let began = std::time::Instant::now();
            let started = self.0.start()?;
            eprintln!("doq: key exchange offered: {:?}{} ({} bytes, made in {:?})", self.0.name(), started.hybrid_component().map_or(String::new(), |(alone, _)| format!(", and {alone:?} alone beside it")), started.pub_key().len(), began.elapsed());
            Ok(Box::new(WatchedActive(started)))
        }

        fn ffdhe_group(&self) -> Option<rustls::ffdhe_groups::FfdheGroup<'static>> {
            self.0.ffdhe_group()
        }

        fn name(&self) -> rustls::NamedGroup {
            self.0.name()
        }

        fn fips(&self) -> bool {
            self.0.fips()
        }

        fn usable_for_version(&self, version: rustls::ProtocolVersion) -> bool {
            self.0.usable_for_version(version)
        }
    }

    struct WatchedActive(Box<dyn ActiveKeyExchange>);

    impl ActiveKeyExchange for WatchedActive {
        fn complete(self: Box<Self>, peer: &[u8]) -> Result<rustls::crypto::SharedSecret, rustls::Error> {
            eprintln!("doq: key exchange agreed: {:?}", self.0.group());
            self.0.complete(peer)
        }

        fn complete_for_tls_version(self: Box<Self>, peer: &[u8], version: &rustls::SupportedProtocolVersion) -> Result<rustls::crypto::SharedSecret, rustls::Error> {
            eprintln!("doq: key exchange agreed: {:?}", self.0.group());
            self.0.complete_for_tls_version(peer, version)
        }

        fn hybrid_component(&self) -> Option<(rustls::NamedGroup, &[u8])> {
            self.0.hybrid_component()
        }

        fn complete_hybrid_component(self: Box<Self>, peer: &[u8]) -> Result<rustls::crypto::SharedSecret, rustls::Error> {
            eprintln!("doq: key exchange agreed: {:?} alone, not the hybrid {:?}", self.0.hybrid_component().map(|(alone, _)| alone), self.0.group());
            self.0.complete_hybrid_component(peer)
        }

        fn ffdhe_group(&self) -> Option<rustls::ffdhe_groups::FfdheGroup<'static>> {
            self.0.ffdhe_group()
        }

        fn pub_key(&self) -> &[u8] {
            self.0.pub_key()
        }

        fn group(&self) -> rustls::NamedGroup {
            self.0.group()
        }
    }

    /// For finding out only (RESOLVELAB_TRACE): how long Windows takes to
    /// check the server's certificate (the platform verifier asks it to
    /// check the end certificate's revocation, over the network if it has
    /// nothing cached, waiting up to 10 s).
    #[derive(Debug)]
    struct Timed(rustls_platform_verifier::Verifier);

    impl rustls::client::danger::ServerCertVerifier for Timed {
        fn verify_server_cert(
            &self,
            end_entity: &rustls::pki_types::CertificateDer<'_>,
            intermediates: &[rustls::pki_types::CertificateDer<'_>],
            server_name: &rustls::pki_types::ServerName<'_>,
            ocsp_response: &[u8],
            now: rustls::pki_types::UnixTime,
        ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            let began = std::time::Instant::now();
            let verdict = self.0.verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now);
            eprintln!("doq: the certificate checked by Windows in {:?} ({}; {} bytes of OCSP stapled)", began.elapsed(), if verdict.is_ok() { "held" } else { "refused" }, ocsp_response.len());
            verdict
        }

        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &rustls::pki_types::CertificateDer<'_>,
            dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            self.0.verify_tls12_signature(message, cert, dss)
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &rustls::pki_types::CertificateDer<'_>,
            dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            let began = std::time::Instant::now();
            let verdict = self.0.verify_tls13_signature(message, cert, dss);
            eprintln!("doq: the handshake's signature ({:?}) checked by the library in {:?}", dss.scheme, began.elapsed());
            verdict
        }

        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            self.0.supported_verify_schemes()
        }
    }

    /// Asked again, on another stream of the same connection, when the
    /// first has had no answer by then. Quad9's DoQ left a stream
    /// unanswered now and then and never answered it (2 and 5 of 150 new
    /// names asked one at a time, 2026-12-03; none over its DoH, none over
    /// AdGuard's DoQ). The cause, found the same day: a question whose end
    /// (the stream's FIN) went in a packet of its own, which dnsdist never
    /// answers (pdns#18438). Asking as a task beside quinn's own work (see
    /// `over_quic`) stopped it: 0 of 610 against 15 of 610. This stays for
    /// a server that leaves a stream unanswered for any other reason. A
    /// slow answer that was coming anyway costs one more question.
    const AGAIN_AFTER: Duration = Duration::from_millis(400);

    /// A connection: DoQ, or DoH over HTTP/3 (feature `doh3`), both
    /// hickory's own clients on quinn, and so our program's sockets.
    enum Stream {
        Quic(QuicClientStream),
        #[cfg(feature = "doh3")]
        H3(H3ClientStream),
    }

    impl Stream {
        fn send_message(&mut self, request: DnsRequest) -> DnsResponseStream {
            match self {
                Stream::Quic(s) => s.send_message(request),
                #[cfg(feature = "doh3")]
                Stream::H3(s) => s.send_message(request),
            }
        }
    }

    /// The connection kept, numbered: a thread that finds the connection
    /// it used at fault puts it out only if it is still the one kept.
    type Kept = Arc<tokio::sync::Mutex<(u64, Option<Stream>)>>;

    struct Dial {
        config: rustls::ClientConfig,
        address: SocketAddr,
        host: Arc<str>,
        /// DoH over HTTP/3 to this path; DoQ when none.
        path: Option<Arc<str>>,
        wait: Duration,
    }

    /// The question sent on the connection kept, a new one opened first if
    /// none is kept or if the one kept is `stale` (by its number). Says on
    /// which connection, and whether it was new.
    async fn send(kept: &Kept, stale: Option<u64>, dial: &Dial, message: &Message) -> Result<(DnsResponseStream, u64, bool)> {
        let mut held = kept.lock().await;
        if stale == Some(held.0) {
            held.1 = None;
        }
        let new = held.1.is_none();
        if new {
            let began = std::time::Instant::now();
            let stream = match &dial.path {
                None => Stream::Quic(
                    tokio::time::timeout(WAIT, QuicClientStream::builder().crypto_config(dial.config.clone()).request_timeout(dial.wait).build(dial.address, dial.host.clone()))
                        .await
                        .map_err(|_| anyhow!("no QUIC connection within {WAIT:?}"))??,
                ),
                #[cfg(feature = "doh3")]
                Some(path) => Stream::H3(
                    tokio::time::timeout(WAIT, H3ClientStream::builder().crypto_config(dial.config.clone()).request_timeout(dial.wait).build(dial.address, dial.host.clone(), path.clone()))
                        .await
                        .map_err(|_| anyhow!("no HTTP/3 connection within {WAIT:?}"))??,
                ),
                #[cfg(not(feature = "doh3"))]
                Some(_) => anyhow::bail!("built without HTTP/3 (feature doh3)"),
            };
            held.0 += 1;
            held.1 = Some(stream);
            if std::env::var_os("RESOLVELAB_TRACE").is_some() {
                eprintln!("doq: connection {} made in {:?}", held.0, began.elapsed());
            }
        }
        let on = held.0;
        Ok((held.1.as_mut().expect("just made").send_message(DnsRequest::new(message.clone(), DnsRequestOptions::default())), on, new))
    }

    pub(crate) fn over_quic(word: &str) -> Result<(&'static str, Asker)> {
        let custom = super::custom().map(|r| &*Box::leak(Box::new(OverQuic { word: "custom-doq", host: r.host, address: r.address })));
        let Some(resolver) = OFFERED.iter().chain(custom).find(|r| r.word == word) else {
            anyhow::bail!("no DoQ resolver called {word}: one of {}", OFFERED.iter().map(|r| r.word).collect::<Vec<_>>().join(", "));
        };
        asker(resolver.word, resolver.host, SocketAddr::from((super::via().unwrap_or(resolver.address), PORT)), None)
    }

    /// DoH over HTTP/3 by hickory's own client (feature `doh3`): the
    /// resolver of the same word without `-h3` (023's list, or `custom`),
    /// on UDP 443. Our program's sockets to Windows, where WinHTTP's
    /// HTTP/3 is System's (026, in the virtual machine).
    #[cfg(feature = "doh3")]
    pub(crate) fn over_h3(word: &str) -> Result<(&'static str, Asker)> {
        let base = word.strip_suffix("-h3").unwrap_or(word);
        let Some(resolver) = super::OFFERED.iter().chain(super::custom()).find(|r| r.word == base) else {
            anyhow::bail!("no resolver called {base} for HTTP/3: one of cloudflare, quad9, dnssb (with -h3)");
        };
        let word: &'static str = Box::leak(format!("{}-h3", resolver.word).into_boxed_str());
        asker(word, resolver.host, SocketAddr::from((super::via().unwrap_or(resolver.address), 443)), Some(Arc::from(resolver.path)))
    }

    /// The asking, the same for DoQ and HTTP/3: one connection kept.
    fn asker(word: &'static str, host: &'static str, address: SocketAddr, path: Option<Arc<str>>) -> Result<(&'static str, Asker)> {
        // One runtime for the resolver: its connection's work is done on
        // it, whichever thread is asking.
        let runtime = Arc::new(tokio::runtime::Builder::new_multi_thread().worker_threads(1).thread_name("doq").enable_all().build()?);
        let trace = std::env::var_os("RESOLVELAB_TRACE").is_some();
        let dial = Arc::new(Dial {
            config: crypto(trace)?,
            address,
            host: Arc::from(host),
            path,
            // For finding out only: how long a stalled stream takes to be
            // answered, if it ever is (the asking that called this gives
            // up at WAIT whatever this says).
            wait: std::env::var("RESOLVELAB_DOQ_WAIT_MS").ok().and_then(|ms| ms.parse().ok()).map_or(WAIT, Duration::from_millis),
        });
        let kept: Kept = Arc::default();
        // The asking is a task on the runtime's one thread, beside quinn's
        // own work for the connection: then quinn cannot send the question
        // before hickory has marked its end (the stream's FIN), which it
        // does just after writing it. Asked from the caller's thread, as
        // first written, the question and its FIN often went in two
        // packets, which dnsdist (Quad9's DoQ) never answers (pdns#18438,
        // fixed 2026-12-02, not yet released; hickory#4256). For finding
        // out only: RESOLVELAB_DOQ_CALLERS_THREAD asks the first way.
        let on_the_callers_thread = std::env::var_os("RESOLVELAB_DOQ_CALLERS_THREAD").is_some();
        Ok((
            word,
            Box::new(move |question: &[u8]| {
                let message = Message::from_vec(question).context("not a question we can send")?;
                let asking = asked(dial.clone(), kept.clone(), message, trace);
                if on_the_callers_thread {
                    runtime.block_on(asking)
                } else {
                    runtime.block_on(runtime.spawn(asking))?
                }
            }),
        ))
    }

    /// One question, on the connection kept (see `over_quic`).
    async fn asked(dial: Arc<Dial>, kept: Kept, message: Message, trace: bool) -> Result<Vec<u8>> {
        let began = tokio::time::Instant::now();
        let deadline = began + dial.wait;
        let name = message.queries.first().map(|q| format!("{} {}", q.name(), q.query_type())).unwrap_or_default();
        let (first, mut on, mut anew) = send(&kept, None, &dial, &message).await?;
        if trace {
            eprintln!("doq {name}: sent on connection {on}{} after {:?}", if anew { ", new" } else { "" }, began.elapsed());
        }
        // Each stream tagged with its place (0 the first), for the trace.
        let mut streams = futures_util::stream::SelectAll::new();
        streams.push(first.zip(futures_util::stream::repeat(0u8)));
        let (mut again_at, mut failed) = (Some(began + AGAIN_AFTER), anyhow!("no answer within {:?}", dial.wait));
        loop {
            let until = again_at.map_or(deadline, |at| at.min(deadline));
            match tokio::time::timeout_at(until, streams.next()).await {
                Ok(Some((Ok(response), place))) => {
                    if trace {
                        eprintln!("doq {name}: answered on stream {place} after {:?}", began.elapsed());
                    }
                    return Ok(response.into_buffer());
                }
                // The connection kept may have been closed while
                // nothing was asked (quinn closes one quiet for
                // 30 s, and hickory's DoQ client sends nothing to
                // keep it open): once, on a new one.
                Ok(Some((Err(e), place))) if !anew => {
                    if trace {
                        eprintln!("doq {name}: stream {place} failed after {:?} ({e}): a new connection", began.elapsed());
                    }
                    let (stream, n, _) = send(&kept, Some(on), &dial, &message).await?;
                    (on, anew) = (n, true);
                    streams.push(stream.zip(futures_util::stream::repeat(1)));
                }
                Ok(Some((Err(e), _))) => failed = anyhow!("{e}"),
                Ok(None) | Err(_) if again_at.is_none() || tokio::time::Instant::now() >= deadline => break,
                // Nothing yet: once more, on another stream of the
                // same connection, the first still waited for.
                _ => {
                    again_at = None;
                    let (stream, n, _) = send(&kept, None, &dial, &message).await?;
                    on = n;
                    if trace {
                        eprintln!("doq {name}: asked again on connection {on} after {:?}", began.elapsed());
                    }
                    streams.push(stream.zip(futures_util::stream::repeat(2)));
                }
            }
        }
        // Nothing answered: the connection may be at fault, and
        // the next question opens another.
        let mut held = kept.lock().await;
        if held.0 == on {
            held.1 = None;
        }
        if trace {
            eprintln!("doq {name}: failed after {:?}: {failed}", began.elapsed());
        }
        Err(failed)
    }
}

/// What one resolver said to one question.
pub(crate) struct Said {
    pub(crate) who: usize,
    /// By the clock that only goes forward (`Instant`), in nanoseconds.
    pub(crate) ns: u64,
    pub(crate) reply: Vec<u8>,
    pub(crate) read: Answer,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum How {
    /// Served from memory; nobody asked.
    Memory,
    /// Enough of them said the same kind of thing.
    Agreed,
    /// They answered and did not agree: the most cautious answer went back.
    Split,
    /// Only one answered in time.
    Alone,
    /// Nobody answered.
    Nobody,
    /// A name that is never sent out (`wire::kept_here`): answered
    /// here, as missing.
    Here,
    /// From memory, past its time (RFC 8767): either while it is being
    /// asked for again behind this answer, or because nobody answered.
    Past,
    /// The same question was already being asked for somebody else:
    /// this one waited for that answer and asked nobody.
    Shared,
    /// Asking for this failed lately and is not tried again yet
    /// (RFC 9520): the failure, from memory.
    FailedLately,
}

/// How many ways there are of deciding (`How`).
pub(crate) const WAYS: usize = 9;

pub(crate) struct Outcome {
    pub(crate) how: How,
    /// What goes back to the asker.
    pub(crate) reply: Vec<u8>,
    pub(crate) kind: Kind,
    /// Everything that had arrived when it was decided, in order.
    pub(crate) said: Vec<Said>,
    /// From the question to the decision, in nanoseconds.
    pub(crate) ns: u64,
    /// The resolver's answer that was chosen, as it came (less its
    /// padding): what anybody else waiting for the same question makes
    /// an answer of their own from. `None`: nobody answered.
    pub(crate) raw: Option<Vec<u8>>,
    /// If this answer is one kept in memory, within its time: which
    /// putting it is, and what the checker of signatures made of it if
    /// that was written down and still stands (cache.rs, `Stamp`).
    /// Nothing for an answer that is not kept, or is past its time.
    pub(crate) stamp: Option<Stamp>,
}

/// An asking under way, and those waiting for it.
#[derive(Default)]
struct Flight {
    landed: Mutex<Option<Landed>>,
    bell: Condvar,
}

#[derive(Clone)]
struct Landed {
    raw: Option<Vec<u8>>,
}

/// Held by whoever is doing the asking: when it goes (the asking is
/// over, or the thread died in it), the flight is taken off the list
/// and everybody waiting is woken, with an answer or without.
struct Flying<'a> {
    core: &'a Core,
    key: Key,
    flight: Arc<Flight>,
}

impl Drop for Flying<'_> {
    fn drop(&mut self) {
        self.core.flights.lock().unwrap().remove(&self.key);
        self.flight.landed.lock().unwrap().get_or_insert(Landed { raw: None });
        self.flight.bell.notify_all();
    }
}

/// The sizes answers are counted by: up to what a plain UDP answer
/// may be (512), what this resolver says it takes (1,232), 2 kB, what
/// is kept in memory (4,096), 16 kB, and the longest there can be.
pub(crate) const SIZES: [usize; 6] = [512, 1232, 2048, 4096, 16384, 65535];

/// Answers of one range of sizes: how many, their bytes, and the time
/// they took (for answers from resolvers, from asking to having the
/// answer; for answers from memory, the whole of answering).
#[derive(Default, Clone, Copy)]
pub(crate) struct OfASize {
    pub(crate) answers: u64,
    pub(crate) bytes: u64,
    pub(crate) ns: u64,
}

impl OfASize {
    fn note(all: &mut [OfASize; 6], bytes: usize, ns: u64) {
        let which = SIZES.iter().position(|&most| bytes <= most).unwrap_or(SIZES.len() - 1);
        all[which].answers += 1;
        all[which].bytes += bytes as u64;
        all[which].ns += ns;
    }
}

#[derive(Default)]
pub(crate) struct Counts {
    /// By size (`SIZES`): every answer a resolver gave, and every
    /// answer given from memory. To see where the limits could be
    /// drawn tighter, or are too tight, and what each range costs.
    pub(crate) from_resolvers: [OfASize; 6],
    pub(crate) from_memory: [OfASize; 6],
    /// Answers judged good from another resolver after the one first
    /// taken failed its check (validate.rs, `judged`).
    pub(crate) second_opinions: u64,
    /// Answers refused to an asker because they gave a public name an
    /// address of this computer or its network (serve.rs, `answered`).
    pub(crate) rebinding_refused: u64,
    /// Answers whose signatures were checked afresh, and answers given
    /// on a verdict kept from an earlier check (validate.rs, `judged`).
    pub(crate) judged: u64,
    pub(crate) judged_before: u64,
    pub(crate) questions: u64,
    pub(crate) how: [u64; WAYS],
    /// Askings begun behind an answer given past its time.
    pub(crate) asked_behind: u64,
    /// Questions for names in their international form (`xn--`).
    /// Counted, nothing more: they are names like any other here.
    pub(crate) international: u64,
    /// Answers that gave a private or loopback address for a name on
    /// the internet. Counted and passed on: some services do it on
    /// purpose, and it is also how a web page is pointed at the
    /// asker's own network.
    pub(crate) private_answers: u64,
    /// Found by two or more, with different addresses.
    pub(crate) other_addresses: u64,
    /// Nanoseconds from the first answer to the decision, when enough
    /// agreed: what waiting for a second opinion cost.
    pub(crate) waited: Hist,
    /// From the question to the decision, for each way of deciding.
    pub(crate) took: [Hist; WAYS],
    pub(crate) each: Vec<Each>,
}

/// One resolver's part.
#[derive(Default)]
pub(crate) struct Each {
    pub(crate) answered: u64,
    /// Times it was the first to answer.
    pub(crate) first: u64,
    /// No answer: refused, timed out, not HTTP 200.
    pub(crate) failed: u64,
    /// Something came that was not a DNS answer we can read, or was an
    /// answer to another question. Never used; counted, because a
    /// resolver that does this is one to stop asking.
    pub(crate) unusable: u64,
    /// Times set aside for failing (`BENCH_AFTER`).
    pub(crate) set_aside: u64,
    pub(crate) ns: Hist,
}

pub(crate) struct Core {
    asked: Vec<(&'static str, Asker)>,
    /// How each resolver has been doing, for setting it aside.
    health: Mutex<Vec<Health>>,
    cache: Mutex<Cache>,
    pub(crate) counts: Mutex<Counts>,
    /// How far ahead of the real clock this one runs: nothing, but in
    /// tests, which cannot wait an hour.
    ahead: Mutex<Duration>,
    /// For the checker of signatures (validate.rs), which this file
    /// knows nothing about: the one it keeps for as long as this
    /// resolver lives, with what it has already checked.
    #[cfg_attr(not(feature = "validate"), allow(dead_code))]
    pub(crate) kept: Mutex<Option<Box<dyn std::any::Any + Send + Sync>>>,
    /// How many validators were made: one, and one more each time
    /// both memories are emptied (`forget_everything`).
    #[cfg_attr(not(feature = "validate"), allow(dead_code))]
    pub(crate) validators_made: std::sync::atomic::AtomicU64,
    /// The root's keys as held, for the checker of signatures
    /// (validate.rs, `Roots`; roots.rs): which it trusts, and what it is
    /// waiting to trust. Not emptied with the memories.
    #[cfg_attr(not(feature = "validate"), allow(dead_code))]
    pub(crate) roots: Mutex<Option<Box<dyn std::any::Any + Send + Sync>>>,
    /// The questions being asked of the resolvers at this moment. A
    /// second question for the same thing waits for the first one's
    /// answer and does not ask again. (Measured without this,
    /// 2026-12-01: forty questions at once made 424 askings for 208
    /// different things.)
    flights: Mutex<HashMap<Key, Arc<Flight>>>,
    /// Whether the questions the checker of signatures will go on to
    /// ask about a name are put all at once when the name is first
    /// asked for, and not one after another as it comes to need them
    /// (validate.rs, `chain_at_once`). Off unless switched on: `serve`
    /// switches it on when it checks.
    #[cfg_attr(not(feature = "validate"), allow(dead_code))]
    pub(crate) chain_at_once: std::sync::atomic::AtomicBool,
    /// Names that may be given an address of this computer or its
    /// network (and all names under them). `None`: any name may; no
    /// answer is refused for that (serve.rs, `answered`).
    private_allowed: Mutex<Option<Vec<String>>>,
    /// The threads that ask resolvers: each asking of one resolver is
    /// one thing for one of them to do, and waits on nothing but the
    /// resolver. So many and no more (`ASKING_A_RESOLVER` for each
    /// resolver): what is over waits its turn.
    askers: Vec<Threads>,
    /// For each resolver: a question is on its way to it while it is set
    /// aside (one at a time, to see it come back).
    probing: Vec<std::sync::atomic::AtomicBool>,
    /// The threads that ask ahead, or again behind an answer given
    /// past its time: each of those is a whole question, which itself
    /// waits on the askers. Apart from them, so that nothing that
    /// waits on the askers can take the askers' own threads.
    fetchers: Threads,
}

/// Threads for asking, to each resolver. With HTTP/2 that many
/// questions are on their way down one connection at once.
/// RESOLVELAB_ASKING sets the number for all resolvers together, to
/// measure with.
const ASKING_A_RESOLVER: usize = 16;

/// Threads for asking ahead and behind. RESOLVELAB_AHEAD sets it.
const FETCHING: usize = 32;

/// Askings ahead that may wait for one of those threads. Past this
/// they are not taken: nothing is lost by it, since the validator asks
/// for what it needs itself when it comes to need it.
const AHEAD_WAITING: usize = 256;

fn sized(variable: &str, unless_said: usize) -> usize {
    std::env::var(variable).ok().and_then(|said| said.parse().ok()).filter(|&n| n > 0).unwrap_or(unless_said)
}

impl Core {
    /// `words`: resolvers by their words, with commas between.
    pub(crate) fn new(words: &str) -> Result<Arc<Self>> {
        Ok(Self::of(words.split(',').map(resolver).collect::<Result<_>>()?))
    }

    /// With resolvers given as they are.
    pub(crate) fn of(asked: Vec<(&'static str, Asker)>) -> Arc<Self> {
        let asking = sized("RESOLVELAB_ASKING", ASKING_A_RESOLVER * asked.len().max(1));
        Self::of_sized(asked, asking, sized("RESOLVELAB_AHEAD", FETCHING))
    }

    /// The same, with so many threads for asking and for asking ahead.
    pub(crate) fn of_sized(asked: Vec<(&'static str, Asker)>, asking: usize, fetching: usize) -> Arc<Self> {
        let counts = Counts { each: asked.iter().map(|_| Default::default()).collect(), ..Default::default() };
        let resolvers = asked.len();
        Arc::new(Self { health: Mutex::new(vec![Health::default(); resolvers]), private_allowed: Mutex::new(Some(Vec::new())), askers: (0..resolvers).map(|_| Threads::elastic(asking.div_ceil(resolvers.max(1)), idle_time(), 1, KEPT_QUIET)).collect(), probing: (0..resolvers).map(|_| Default::default()).collect(), fetchers: Threads::elastic(fetching, idle_time(), 1, KEPT_QUIET), asked, cache: Mutex::new(Cache::default()), counts: Mutex::new(counts), ahead: Mutex::new(Duration::ZERO), kept: Default::default(), validators_made: Default::default(), roots: Default::default(), flights: Default::default(), chain_at_once: Default::default() })
    }

    pub(crate) fn words(&self) -> Vec<&'static str> {
        self.asked.iter().map(|(word, _)| *word).collect()
    }

    /// Kept; served; not there; put out while still good.
    pub(crate) fn memory(&self) -> (usize, u64, u64, u64) {
        let c = self.cache.lock().unwrap();
        (c.len(), c.served, c.missed, c.crowded_out)
    }

    /// Answers longer than an ordinary one may be: kept in the room
    /// set aside for them, put out of it for another, and not kept.
    pub(crate) fn long_answers(&self) -> (u64, u64, u64) {
        let c = self.cache.lock().unwrap();
        (c.long_kept, c.long_put_out, c.too_long)
    }

    /// The connection has changed: what failed may not fail now.
    #[allow(dead_code)]
    pub(crate) fn forget_failures(&self) {
        self.cache.lock().unwrap().forget_failures();
    }

    fn one(&self, who: usize, question: &[u8]) -> Result<Vec<u8>> {
        (self.asked[who].1)(question)
    }

    /// How a resolver did with one question, whenever its reply came
    /// (or its asking gave up): usably, or not (`BENCH_AFTER`).
    fn noted(&self, who: usize, usable: bool) {
        let now = self.now();
        let mut health = self.health.lock().unwrap();
        let h = &mut health[who];
        if usable {
            *h = Health::default();
            return;
        }
        h.straight += 1;
        if h.straight >= BENCH_AFTER && h.until.is_none_or(|until| until <= now) {
            h.times += 1;
            h.until = Some(now + BENCH_FOR.saturating_mul(1 << (h.times - 1).min(4)).min(BENCH_MOST));
            h.straight = 0;
            drop(health);
            self.counts.lock().unwrap().each[who].set_aside += 1;
        }
    }

    /// Which resolvers are set aside now. Never all of them: then none.
    fn set_aside(&self) -> Vec<bool> {
        let now = self.now();
        let aside: Vec<bool> = self.health.lock().unwrap().iter().map(|h| h.until.is_some_and(|until| until > now)).collect();
        if aside.iter().all(|&a| a) {
            vec![false; aside.len()]
        } else {
            aside
        }
    }

    /// Answer a question: from memory, or by asking every resolver at
    /// once and deciding.
    pub(crate) fn resolve(self: &Arc<Self>, asked: &[u8], q: &Question) -> Outcome {
        let started = Instant::now();
        // A name of one part asked about as a zone goes out only when
        // it is our own validator asking (`q.ours`): from anybody else
        // it is judged as a machine's name would be.
        if wire::kept_here(&q.name, if q.ours { q.kind } else { wire::A }) {
            let mut c = self.counts.lock().unwrap();
            c.questions += 1;
            c.how[How::Here as usize] += 1;
            let (reply, kind) = wire::here(asked, q);
            return Outcome { how: How::Here, reply, kind, said: Vec::new(), ns: started.elapsed().as_nanos() as u64, raw: None, stamp: None };
        }
        if q.name.split('.').any(|label| label.starts_with("xn--")) {
            self.counts.lock().unwrap().international += 1;
        }
        let key = Key { name: q.name.as_str().into(), kind: q.kind, class: q.class, signatures: q.wants_signatures, unchecked: q.unchecked };
        let ordinary = q.plain || q.edns.is_some();
        let now = self.now();
        let mut past = None;
        if ordinary {
            let had = self.cache.lock().unwrap().look(&key, now);
            match had {
                Some(Had::Fresh(reply, age, stamp)) => {
                    if let Some(read) = wire::answer(&reply) {
                        let mut outcome = self.from_memory(How::Memory, wire::incoming(&reply, &read, asked, q, age), read.kind, started);
                        outcome.stamp = Some(stamp);
                        return outcome;
                    }
                }
                // Asking for it failed lately: what was said then,
                // and nobody asked.
                Some(Had::Failed(reply)) => {
                    let out = match wire::answer(&reply) {
                        Some(read) => wire::incoming(&reply, &read, asked, q, wire::Age::fresh(q.kind, read.kind)),
                        None => wire::failed(asked, q),
                    };
                    return self.from_memory(How::FailedLately, out, Kind::Failed, started);
                }
                Some(Had::Past { reply, by, asking, quiet }) if by <= WHILE_ASKING || quiet => {
                    if !asking {
                        let (core, asked, q, key) = (self.clone(), asked.to_vec(), q.clone(), key.clone());
                        self.counts.lock().unwrap().asked_behind += 1;
                        self.fetchers.give(move || {
                            core.ask_once_for_all(&asked, &q, key.clone(), true, now);
                            core.cache.lock().unwrap().asked(&key);
                        });
                    }
                    if let Some(read) = wire::answer(&reply) {
                        return self.from_memory(How::Past, self.past_its_time(&reply, &read, asked, q), read.kind, started);
                    }
                }
                Some(Had::Past { reply, .. }) => past = Some(reply),
                None => {}
            }
        }
        let outcome = self.ask_once_for_all(asked, q, key.clone(), ordinary, now);
        if past.is_some() {
            self.cache.lock().unwrap().asked(&key);
        }
        match (outcome.how, past.and_then(|reply| wire::answer(&reply).map(|read| (reply, read)))) {
            // Nobody could be asked, and there is an old answer: better
            // that than none.
            (How::Nobody, Some((reply, read))) => self.from_memory(How::Past, self.past_its_time(&reply, &read, asked, q), read.kind, started),
            _ => outcome,
        }
    }

    /// An answer given past its time: thirty seconds to keep it, and
    /// (to an asker that can read it) the word that it is stale.
    fn past_its_time(&self, reply: &[u8], read: &Answer, asked: &[u8], q: &Question) -> Vec<u8> {
        let mut out = wire::incoming(reply, read, asked, q, wire::Age::fresh(q.kind, read.kind));
        wire::ttls_to(&mut out, read, PAST_TTL);
        wire::with_reason(out, q, if read.kind == Kind::NoName { wire::STALE_NO_NAME } else { wire::STALE })
    }

    /// Ask, unless the same question is already being asked for
    /// somebody else: then wait for that answer and make ours from it.
    fn ask_once_for_all(self: &Arc<Self>, asked: &[u8], q: &Question, key: Key, ordinary: bool, now: Instant) -> Outcome {
        if !ordinary {
            // Passed on as it came: not the same bytes as anybody's.
            return self.ask(asked, q, key, ordinary, now);
        }
        let started = Instant::now();
        let (flight, ours) = {
            let mut flights = self.flights.lock().unwrap();
            match flights.get(&key) {
                Some(flight) => (flight.clone(), false),
                None => {
                    let flight = Arc::new(Flight::default());
                    flights.insert(key.clone(), flight.clone());
                    (flight, true)
                }
            }
        };
        if ours {
            let flying = Flying { core: self, key: key.clone(), flight };
            let outcome = self.ask(asked, q, key, ordinary, now);
            *flying.flight.landed.lock().unwrap() = Some(Landed { raw: outcome.raw.clone() });
            return outcome;
        }
        // Somebody else's asking: wait for it, a little longer than it
        // can take. If it never lands, ask on our own account.
        let landed = {
            let waiting = flight.landed.lock().unwrap();
            let (landed, _) = flight.bell.wait_timeout_while(waiting, WAIT + Duration::from_millis(500), |landed| landed.is_none()).unwrap();
            landed.clone()
        };
        let Some(landed) = landed else {
            return self.ask(asked, q, key, ordinary, now);
        };
        let ns = started.elapsed().as_nanos() as u64;
        let read = landed.raw.as_deref().and_then(|raw| wire::answer(raw).map(|read| (raw, read)));
        let (how, reply, kind) = match read {
            Some((raw, read)) => (How::Shared, wire::incoming(raw, &read, asked, q, wire::Age::fresh(q.kind, read.kind)), read.kind),
            // Nobody answered the one who asked: nobody answered us.
            None => (How::Nobody, wire::failed_because(asked, q, wire::NOBODY_ANSWERED), Kind::Failed),
        };
        let mut c = self.counts.lock().unwrap();
        c.questions += 1;
        c.how[how as usize] += 1;
        c.took[how as usize].note(ns);
        Outcome { how, reply, kind, said: Vec::new(), ns, raw: landed.raw, stamp: None }
    }

    fn now(&self) -> Instant {
        Instant::now() + *self.ahead.lock().unwrap()
    }

    /// Write down what the checker of signatures made of the answer
    /// kept for this question, to stand for so long from now and no
    /// longer (cache.rs, `vouch`: only against the putting that was
    /// judged, and never for longer than the answer is kept as good).
    #[cfg_attr(not(feature = "validate"), allow(dead_code))]
    pub(crate) fn vouch(&self, q: &Question, mark: u64, how: Vouched, good_for: Duration) -> bool {
        let key = Key { name: q.name.as_str().into(), kind: q.kind, class: q.class, signatures: q.wants_signatures, unchecked: q.unchecked };
        self.cache.lock().unwrap().vouch(&key, mark, how, self.now() + good_for)
    }

    /// An answer to this very question that was judged before, made
    /// ready then for an asker who wants no signatures, and whose
    /// verdict still stands (`keep_judged`): the answer for this asker,
    /// and whether its signatures held (if not, it was proved to be
    /// unsigned). Nothing, if there is no such answer in memory within
    /// its time with a verdict standing; the caller then has it judged.
    ///
    /// An answer under the same question that nobody judged (one put
    /// there by asking without checking) carries no verdict, and is
    /// never given by this.
    pub(crate) fn judged_before(&self, asked: &[u8], q: &Question) -> Option<(Outcome, bool)> {
        let started = Instant::now();
        if q.wants_signatures || q.unchecked || q.verbatim || q.class != 1 {
            return None;
        }
        let key = Key { name: q.name.as_str().into(), kind: q.kind, class: q.class, signatures: false, unchecked: false };
        let (reply, age, stamp) = self.cache.lock().unwrap().vouched_fresh(&key, self.now())?;
        let how = stamp.vouched?;
        let read = wire::answer(&reply)?;
        let mut outcome = self.from_memory(How::Memory, wire::incoming(&reply, &read, asked, q, age), read.kind, started);
        outcome.stamp = Some(stamp);
        self.counts.lock().unwrap().judged_before += 1;
        Some((outcome, how == Vouched::Signed))
    }

    /// Keep a judged answer as it is given to an asker who wants no
    /// signatures (`ready`: the judged records less those that are only
    /// for checking), under that asker's question, with the verdict,
    /// which stands for `good_for` and no longer. So that the next such
    /// asker is given it without the signatures being taken out again
    /// (36 allocations each time, measured 2026-12-02).
    #[cfg_attr(not(feature = "validate"), allow(dead_code))]
    pub(crate) fn keep_judged(&self, q: &Question, ready: &[u8], how: Vouched, good_for: Duration) {
        if q.wants_signatures || q.unchecked || q.verbatim || q.class != 1 {
            return;
        }
        let Some(read) = wire::answer(ready) else { return };
        let key = Key { name: q.name.as_str().into(), kind: q.kind, class: q.class, signatures: false, unchecked: false };
        let now = self.now();
        let mut cache = self.cache.lock().unwrap();
        if let Some(mark) = cache.put_as(key.clone(), ready, read.kind, read.keep, now, read.through_an_alias) {
            cache.vouch(&key, mark, how, now + good_for);
        }
    }

    /// Ask this ahead of need, on one of the threads kept for it; if
    /// they are all busy, when one is free.
    #[cfg_attr(not(feature = "validate"), allow(dead_code))]
    pub(crate) fn fetch_ahead(self: &Arc<Self>, asked: Vec<u8>, q: Question) -> bool {
        let core = self.clone();
        self.fetchers.give_if_room(AHEAD_WAITING, move || {
            core.resolve(&asked, &q);
        })
    }

    /// Wait until everything asked ahead has been asked: for a test.
    #[cfg(all(test, feature = "validate"))]
    pub(crate) fn fetched(&self) {
        self.fetchers.quiet();
    }

    /// The clock moved on, for a test that cannot wait.
    #[cfg(all(test, feature = "validate"))]
    pub(crate) fn forward(&self, by: Duration) {
        *self.ahead.lock().unwrap() += by;
    }

    /// Keep this answer for this question, in place of what is kept
    /// (an answer that failed its check, when this one did not): its
    /// stamp, to write the verdict against. Nothing if it is not kept.
    #[cfg_attr(not(feature = "validate"), allow(dead_code))]
    pub(crate) fn keep_instead(&self, q: &Question, reply: &[u8]) -> Option<Stamp> {
        let read = wire::answer(reply)?;
        let key = Key { name: q.name.as_str().into(), kind: q.kind, class: q.class, signatures: q.wants_signatures, unchecked: q.unchecked };
        let mark = self.cache.lock().unwrap().put_as(key, reply, read.kind, read.keep, self.now(), read.through_an_alias)?;
        Some(Stamp { mark, vouched: None })
    }

    /// Forget all that both memories hold: the answers (each wiped as
    /// it goes), and the validator with all it has checked (a new one
    /// is made when next wanted). When the computer is about to sleep
    /// or hibernate (what is in memory may then be written to disk:
    /// the owner, 2026-12-02, "1 yes"), and whenever the world changes
    /// (the tunnel up or down). Until 2026-12-02 the validator's memory
    /// was never emptied (docs/dev/design/dns-caches.md).
    pub(crate) fn forget_everything(&self) {
        self.cache.lock().unwrap().empty();
        *self.kept.lock().unwrap() = None;
    }

    /// What the memory's counters say (cache.rs, `Sizing`), and what
    /// keeping it costs besides the answers.
    pub(crate) fn sizing(&self) -> (crate::cache::Sizing, usize) {
        let c = self.cache.lock().unwrap();
        (c.sizing(), c.keeping())
    }

    /// The memory's table (cache.rs, `slots`), and what its answers
    /// would take in blocks of fixed sizes (`in_blocks`).
    pub(crate) fn slots(&self) -> (usize, usize, usize) {
        self.cache.lock().unwrap().slots()
    }

    pub(crate) fn in_blocks(&self) -> Vec<(&'static str, usize, usize)> {
        self.cache.lock().unwrap().in_blocks()
    }

    /// Which names may be given an address of this computer or its
    /// network: `None`, any name; otherwise these and the names under
    /// them. Unless said, none.
    pub(crate) fn allow_private(&self, names: Option<Vec<String>>) {
        *self.private_allowed.lock().unwrap() = names.map(|names| names.into_iter().map(|n| n.trim_end_matches('.').to_ascii_lowercase()).collect());
    }

    /// Whether an answer for this name may carry such an address.
    pub(crate) fn may_be_private(&self, name: &str) -> bool {
        match &*self.private_allowed.lock().unwrap() {
            None => true,
            Some(allowed) => allowed.iter().any(|zone| name == zone || name.ends_with(&format!(".{zone}"))),
        }
    }

    /// What the memory weighs (cache.rs, `weight`).
    pub(crate) fn weight(&self) -> (usize, usize, usize, usize) {
        self.cache.lock().unwrap().weight()
    }

    /// Whether this question would be answered now from memory, nobody
    /// asked. Counts nothing.
    #[cfg_attr(not(feature = "validate"), allow(dead_code))]
    pub(crate) fn settled(&self, q: &Question) -> bool {
        let key = Key { name: q.name.as_str().into(), kind: q.kind, class: q.class, signatures: q.wants_signatures, unchecked: q.unchecked };
        self.cache.lock().unwrap().settled(&key, self.now())
    }

    fn from_memory(&self, how: How, reply: Vec<u8>, kind: Kind, started: Instant) -> Outcome {
        let ns = started.elapsed().as_nanos() as u64;
        let mut c = self.counts.lock().unwrap();
        c.questions += 1;
        c.how[how as usize] += 1;
        c.took[how as usize].note(ns);
        OfASize::note(&mut c.from_memory, reply.len(), ns);
        Outcome { how, reply, kind, said: Vec::new(), ns, raw: None, stamp: None }
    }

    /// Put the question to every resolver at once and decide. What is
    /// agreed is kept, as of `now`.
    fn ask(self: &Arc<Self>, asked: &[u8], q: &Question, key: Key, ordinary: bool, now: Instant) -> Outcome {
        let started = Instant::now();
        let question = Arc::new(wire::outgoing(asked, q));
        let aside = self.set_aside();
        let (tell, told) = mpsc::channel();
        for who in 0..self.asked.len() {
            // A resolver set aside is asked one question at a time, to see
            // it come back, and not every question: each asking of one that
            // does not answer holds a thread for the whole wait.
            if aside[who] && self.probing[who].swap(true, std::sync::atomic::Ordering::AcqRel) {
                continue;
            }
            let (core, question, tell, q, probe) = (self.clone(), question.clone(), tell.clone(), q.clone(), aside[who]);
            // Each resolver's own threads: one that does not answer holds
            // up its own questions and nobody else's. (Until 2026-12-03 they
            // were shared, and a burst of questions to a silent resolver
            // took them all: in the virtual machine, ten new names at once
            // beside Cloudflare all failed at the wait.)
            self.askers[who].give(move || {
                let began = Instant::now();
                let reply = core.one(who, &question);
                // Noted here, whenever it comes: a resolver set aside is
                // seen to come back though nobody is waiting for it.
                core.noted(who, reply.as_ref().is_ok_and(|r| wire::answer(r).is_some_and(|read| wire::answers(r, &read, &question, &q))));
                if probe {
                    core.probing[who].store(false, std::sync::atomic::Ordering::Release);
                }
                let _ = tell.send((who, reply, began.elapsed().as_nanos() as u64));
            });
        }
        drop(tell);
        // Those not set aside: the ones waited for, and that must agree.
        let mut waiting_for = aside.iter().filter(|&&a| !a).count();
        let enough = if q.ours { 1 } else { ENOUGH.min(waiting_for) };
        let mut deadline = WAIT;
        let mut said: Vec<Said> = Vec::new();
        let (mut failures, mut unusable) = (Vec::new(), Vec::new());
        let mut chosen = None;
        while chosen.is_none() {
            let Some(left) = deadline.checked_sub(started.elapsed()) else { break };
            let Ok((who, reply, ns)) = told.recv_timeout(left) else { break };
            if !aside[who] {
                waiting_for -= 1;
            }
            match reply {
                Err(_) => failures.push(who),
                Ok(reply) => match wire::answer(&reply).filter(|read| wire::answers(&reply, read, &question, q)) {
                    Some(read) => {
                        let reply = wire::without_padding(reply, &read);
                        let kind = read.kind;
                        said.push(Said { who, ns, reply, read });
                        if said.len() == 1 {
                            let first = started.elapsed();
                            deadline = deadline.min((first * AFTER_THE_FIRST).max(first + AFTER_THE_FIRST_LEAST));
                        }
                        if said.iter().filter(|s| s.read.kind == kind).count() >= enough {
                            // The first to have said it: the fastest of those who agree.
                            chosen = said.iter().position(|s| s.read.kind == kind);
                        }
                    }
                    None => unusable.push(who),
                },
            }
            // Everyone waited for has spoken: no waiting on for the rest.
            if chosen.is_none() && waiting_for == 0 && !said.is_empty() {
                break;
            }
        }
        let how = match (chosen, said.len()) {
            (Some(_), _) => How::Agreed,
            (None, 0) => How::Nobody,
            (None, 1) => {
                chosen = Some(0);
                How::Alone
            }
            (None, _) => {
                // No two alike. The most cautious: a refusal (which is
                // what a resolver that checks DNSSEC says of a forgery,
                // and what one that filters says of a name it blocks)
                // before "no such name", before an answer.
                let caution = |k: Kind| match k {
                    Kind::Failed => 0,
                    Kind::NoName => 1,
                    Kind::Nothing => 2,
                    Kind::Found => 3,
                };
                chosen = (0..said.len()).min_by_key(|&i| caution(said[i].read.kind));
                How::Split
            }
        };
        let ns = started.elapsed().as_nanos() as u64;
        let raw = chosen.map(|i| said[i].reply.clone());
        let mut put_as = None;
        let (reply, kind) = match chosen {
            Some(i) => {
                let s = &said[i];
                if ordinary && s.read.kind == Kind::Failed {
                    // A failure is remembered however it was come by
                    // (RFC 9520): what the resolver said, to be said
                    // again without asking, for a while.
                    self.cache.lock().unwrap().fail(key, &s.reply, false, now);
                } else if ordinary && how == How::Agreed {
                    put_as = self.cache.lock().unwrap().put_as(key, &s.reply, s.read.kind, s.read.keep, now, s.read.through_an_alias);
                }
                (wire::incoming(&s.reply, &s.read, asked, q, wire::Age::fresh(q.kind, s.read.kind)), s.read.kind)
            }
            None => {
                if ordinary {
                    self.cache.lock().unwrap().fail(key, &wire::failed_to_keep(asked, q, wire::NOBODY_ANSWERED), true, now);
                }
                (wire::failed_because(asked, q, wire::NOBODY_ANSWERED), Kind::Failed)
            }
        };
        let mut c = self.counts.lock().unwrap();
        c.questions += 1;
        c.how[how as usize] += 1;
        c.took[how as usize].note(ns);
        if how == How::Agreed {
            c.waited.note(ns.saturating_sub(said[0].ns));
        }
        let mut found = said.iter().filter(|s| s.read.kind == Kind::Found).map(|s| {
            let mut a = s.read.addresses.clone();
            a.sort();
            a
        });
        if let Some(first) = found.next() {
            if found.any(|other| other != first) {
                c.other_addresses += 1;
            }
        }
        // The listener's guard's own idea of it (wire.rs, `not_public`),
        // so that the count and what is refused never disagree.
        if said.iter().any(|s| s.read.addresses.iter().any(wire::not_public)) {
            c.private_answers += 1;
        }
        for s in &said {
            OfASize::note(&mut c.from_resolvers, s.reply.len(), s.ns);
        }
        for (i, s) in said.iter().enumerate() {
            let each = &mut c.each[s.who];
            each.answered += 1;
            each.first += (i == 0) as u64;
            each.ns.note(s.ns);
        }
        for who in failures {
            c.each[who].failed += 1;
        }
        for who in unusable {
            c.each[who].unusable += 1;
        }
        drop(c);
        Outcome { how, reply, kind, said, ns, raw, stamp: put_as.map(|mark| Stamp { mark, vouched: None }) }
    }
}

#[cfg(test)]
mod tests {
    //! Resolvers that lie, answer something else, answer rubbish or do
    //! not answer, and what is decided then. They are stood up at the
    //! point where an answer arrives, not behind TLS: what is tested is
    //! the deciding, which is all that is ours.

    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// An answer to the question as sent: one address, for a minute.
    fn found(sent: &[u8], address: [u8; 4]) -> Vec<u8> {
        let q = wire::question(sent).unwrap();
        let mut m = sent[..q.end].to_vec();
        m[2] = 0x81;
        m[3] = 0x80;
        m[6..12].copy_from_slice(&[0, 1, 0, 0, 0, 0]);
        m.extend_from_slice(&[0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
        m.extend_from_slice(&address);
        m
    }

    fn no_name(sent: &[u8]) -> Vec<u8> {
        wire::no_name(sent, &wire::question(sent).unwrap())
    }

    fn says(reply: fn(&[u8]) -> Result<Vec<u8>>) -> Asker {
        Box::new(reply)
    }

    fn honest(sent: &[u8]) -> Result<Vec<u8>> {
        Ok(found(sent, [192, 0, 2, 7]))
    }
    fn elsewhere(sent: &[u8]) -> Result<Vec<u8>> {
        Ok(found(sent, [198, 51, 100, 66]))
    }
    fn missing(sent: &[u8]) -> Result<Vec<u8>> {
        Ok(no_name(sent))
    }
    fn silent(_: &[u8]) -> Result<Vec<u8>> {
        anyhow::bail!("no answer")
    }
    fn rubbish(_: &[u8]) -> Result<Vec<u8>> {
        Ok(b"<html>sign in to the hotel's network</html>".to_vec())
    }
    /// A well-formed answer, to a question nobody put.
    fn about_another(_: &[u8]) -> Result<Vec<u8>> {
        Ok(found(&wire::make_question("bank.example", wire::A, false), [198, 51, 100, 66]))
    }

    fn ask(core: &Arc<Core>, name: &str) -> Outcome {
        let asked = wire::make_question(name, wire::A, false);
        core.resolve(&asked, &wire::question(&asked).unwrap())
    }

    fn address_in(outcome: &Outcome) -> Option<std::net::IpAddr> {
        wire::answer(&outcome.reply).and_then(|a| a.addresses.first().copied())
    }

    /// **One resolver that does not answer, beside one that does, holds
    /// nothing up** (the hostile resolver in the virtual machine,
    /// 2026-12-03: every question waited the whole 2 s, and no asker had
    /// an answer within 8). Its first questions wait for it a little
    /// (`AFTER_THE_FIRST`), not to the end; after three failures it is
    /// set aside and not waited for at all, the answer then agreed among
    /// those left and kept; at its first usable answer it is taken back
    /// and waited for again.
    #[test]
    fn a_resolver_that_does_not_answer_is_soon_not_waited_for() {
        use std::sync::atomic::AtomicBool;
        let silent = Arc::new(AtomicBool::new(true));
        let quiet = silent.clone();
        let core = Core::of(vec![
            ("answers", Box::new(|sent: &[u8]| Ok(found(sent, [192, 0, 2, 1])))),
            (
                "silent",
                Box::new(move |sent: &[u8]| {
                    if quiet.load(Ordering::SeqCst) {
                        std::thread::sleep(Duration::from_millis(800));
                        anyhow::bail!("no answer")
                    }
                    Ok(found(sent, [192, 0, 2, 1]))
                }),
            ),
        ]);
        for i in 0..3 {
            let began = Instant::now();
            let outcome = ask(&core, &format!("n{i}.example"));
            assert!(began.elapsed() < Duration::from_millis(500), "question {i}: {:?}", began.elapsed());
            assert_eq!(outcome.how, How::Alone, "question {i}");
        }
        std::thread::sleep(Duration::from_millis(1000));
        assert_eq!(core.counts.lock().unwrap().each[1].set_aside, 1);
        // Decided at the first answer (one alone is enough now), where
        // otherwise it would be "alone", after waiting a little.
        assert_eq!(ask(&core, "n3.example").how, How::Agreed, "agreed among those not set aside");
        assert_eq!(ask(&core, "n3.example").how, How::Memory, "and kept");
        // It answers again: taken back at its first answer, and waited
        // for. (Set aside, it is asked one question at a time: the one put
        // to it with n3 ends first, at its 800 ms.)
        silent.store(false, Ordering::SeqCst);
        std::thread::sleep(Duration::from_millis(900));
        ask(&core, "n4.example");
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(core.set_aside(), vec![false, false]);
        let outcome = ask(&core, "n5.example");
        assert_eq!((outcome.how, outcome.said.len()), (How::Agreed, 2));
    }

    /// **A silent resolver holds up its own questions and nobody else's,
    /// and once set aside is asked one at a time.** Ten new names at
    /// once, with two threads for each resolver: the silent one's take
    /// all of its own, and the other's are free (until 2026-12-03 the
    /// threads were shared, and in the virtual machine a burst beside a
    /// silent resolver failed whole at the wait). Then, set aside, it is
    /// sent one question of the next ten, not ten.
    #[test]
    fn a_silent_resolver_holds_up_only_its_own_questions() {
        let asked_of_silent = Arc::new(AtomicUsize::new(0));
        let counting = asked_of_silent.clone();
        let core = Core::of_sized(
            vec![
                ("answers", Box::new(|sent: &[u8]| Ok(found(sent, [192, 0, 2, 1])))),
                (
                    "silent",
                    Box::new(move |_: &[u8]| {
                        counting.fetch_add(1, Ordering::SeqCst);
                        std::thread::sleep(Duration::from_millis(800));
                        anyhow::bail!("no answer")
                    }),
                ),
            ],
            4,
            1,
        );
        let burst = |from: usize| {
            let began = Instant::now();
            let asking: Vec<_> = (from..from + 10)
                .map(|i| {
                    let core = core.clone();
                    std::thread::spawn(move || ask(&core, &format!("b{i}.example")).kind)
                })
                .collect();
            let kinds: Vec<Kind> = asking.into_iter().map(|t| t.join().unwrap()).collect();
            (began.elapsed(), kinds)
        };
        let (took, kinds) = burst(0);
        assert!(kinds.iter().all(|k| *k == Kind::Found), "{kinds:?}");
        assert!(took < Duration::from_millis(600), "ten at once beside a silent resolver: {took:?}");
        // Its own threads work off the ten (800 ms each, two at a time),
        // its failures come in, and it is set aside. The next ten put it
        // one question (counted when its thread takes it up).
        std::thread::sleep(Duration::from_millis(5000));
        assert!(core.set_aside()[1]);
        let before = asked_of_silent.load(Ordering::SeqCst);
        let (_, kinds) = burst(10);
        assert!(kinds.iter().all(|k| *k == Kind::Found), "{kinds:?}");
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(asked_of_silent.load(Ordering::SeqCst) - before, 1, "one question at a time while set aside");
    }

    /// **The validator's own questions take the first usable answer**:
    /// the signatures decide them, not agreement. Beside a resolver that
    /// takes 800 ms, one for the validator is decided at the first
    /// answer and kept; an asker's question waits a little for the
    /// second (`AFTER_THE_FIRST`), and then is decided alone.
    #[test]
    fn the_validators_own_questions_take_the_first_answer() {
        let core = Core::of(vec![
            ("quick", Box::new(|sent: &[u8]| Ok(found(sent, [192, 0, 2, 1])))),
            (
                "slow",
                Box::new(|sent: &[u8]| {
                    std::thread::sleep(Duration::from_millis(800));
                    Ok(found(sent, [192, 0, 2, 1]))
                }),
            ),
        ]);
        let asked = wire::make_question("example.com", 48, true);
        let mut q = wire::question(&asked).unwrap();
        q.ours = true;
        let began = Instant::now();
        assert_eq!(core.resolve(&asked, &q).how, How::Agreed);
        assert!(began.elapsed() < Duration::from_millis(400), "{:?}", began.elapsed());
        let began = Instant::now();
        assert_eq!(ask(&core, "example.org").how, How::Alone);
        assert!(began.elapsed() < Duration::from_millis(400), "{:?}", began.elapsed());
    }

    #[test]
    fn one_liar_is_outvoted() {
        let core = Core::of(vec![("liar", says(elsewhere)), ("a", says(missing)), ("b", says(missing))]);
        let outcome = ask(&core, "example.com");
        assert_eq!((outcome.how, outcome.kind), (How::Agreed, Kind::NoName));
        // The other way about: a name two find and one denies is found,
        // and the address is one of the two's.
        let core = Core::of(vec![("denier", says(missing)), ("a", says(honest)), ("b", says(honest))]);
        let outcome = ask(&core, "example.com");
        assert_eq!((outcome.how, outcome.kind), (How::Agreed, Kind::Found));
        assert_eq!(address_in(&outcome), Some("192.0.2.7".parse().unwrap()));
    }

    /// What asking several cannot do. Two that say the same kind of
    /// thing are believed, and "found" is one kind whatever address is
    /// given: so of two that find a name, the faster one's address goes
    /// back, be it the honest one's or not. Agreement catches a
    /// resolver that denies or refuses what the others find; it does
    /// not catch one that sends the asker elsewhere. Only the name's
    /// own signature does that (`validate.rs`), where the name has one.
    #[test]
    fn a_wrong_address_is_not_caught_by_asking_several() {
        let core = Core::of(vec![("liar", says(elsewhere)), ("honest", says(honest))]);
        let outcome = ask(&core, "example.com");
        assert_eq!((outcome.how, outcome.kind), (How::Agreed, Kind::Found));
        // Counted, at least: the two gave other addresses.
        assert_eq!(core.counts.lock().unwrap().other_addresses, 1);
    }

    #[test]
    fn an_answer_to_another_question_or_rubbish_is_counted_and_not_used() {
        let core = Core::of(vec![("other", says(about_another)), ("rubbish", says(rubbish)), ("a", says(honest)), ("b", says(honest))]);
        let outcome = ask(&core, "example.com");
        assert_eq!((outcome.how, outcome.kind), (How::Agreed, Kind::Found));
        assert_eq!(address_in(&outcome), Some("192.0.2.7".parse().unwrap()));
        // Deciding does not wait for everyone, so the two may not have
        // been heard yet when it was made; but neither was ever used.
        assert!(outcome.said.iter().all(|s| s.who >= 2));
        // With nobody else to decide early, both are heard and counted.
        let core = Core::of(vec![("other", says(about_another)), ("rubbish", says(rubbish)), ("silent", says(silent))]);
        let outcome = ask(&core, "example.com");
        assert_eq!((outcome.how, outcome.kind), (How::Nobody, Kind::Failed));
        let c = core.counts.lock().unwrap();
        assert_eq!((c.each[0].unusable, c.each[1].unusable, c.each[2].failed), (1, 1, 1));
    }

    #[test]
    fn no_two_alike_gives_the_cautious_answer_and_keeps_nothing() {
        static ASKED: AtomicUsize = AtomicUsize::new(0);
        fn counted(sent: &[u8]) -> Result<Vec<u8>> {
            ASKED.fetch_add(1, Ordering::SeqCst);
            honest(sent)
        }
        let core = Core::of(vec![("finds", says(counted)), ("denies", says(missing)), ("silent", says(silent))]);
        let outcome = ask(&core, "example.com");
        assert_eq!((outcome.how, outcome.kind), (How::Split, Kind::NoName));
        // Not kept: the next asker's question is put to them again.
        assert_eq!(ask(&core, "example.com").how, How::Split);
        assert_eq!(ASKED.load(Ordering::SeqCst), 2);
        // One alone is used, and not kept either.
        let core = Core::of(vec![("finds", says(honest)), ("silent", says(silent))]);
        assert_eq!(ask(&core, "example.com").how, How::Alone);
        assert_eq!(ask(&core, "example.com").how, How::Alone);
    }

    #[test]
    fn what_was_agreed_is_served_from_memory_and_nobody_is_asked() {
        static ASKED: AtomicUsize = AtomicUsize::new(0);
        fn counted(sent: &[u8]) -> Result<Vec<u8>> {
            ASKED.fetch_add(1, Ordering::SeqCst);
            honest(sent)
        }
        let core = Core::of(vec![("a", says(counted)), ("b", says(honest))]);
        assert_eq!(ask(&core, "example.com").how, How::Agreed);
        let again = ask(&core, "EXAMPLE.com");
        assert_eq!((again.how, again.kind), (How::Memory, Kind::Found));
        assert_eq!(ASKED.load(Ordering::SeqCst), 1);
    }

    impl Core {
        pub(crate) fn later(&self, by: Duration) {
            *self.ahead.lock().unwrap() += by;
        }
    }

    fn ttl_in(outcome: &Outcome) -> Option<u32> {
        wire::answer(&outcome.reply).and_then(|a| a.keep)
    }

    #[test]
    fn past_its_time_an_answer_is_given_at_once_and_asked_for_again_behind() {
        static ASKED: AtomicUsize = AtomicUsize::new(0);
        fn counted(sent: &[u8]) -> Result<Vec<u8>> {
            ASKED.fetch_add(1, Ordering::SeqCst);
            honest(sent)
        }
        let core = Core::of(vec![("a", says(counted)), ("b", says(honest))]);
        assert_eq!(ask(&core, "example.com").how, How::Agreed);
        // Its minute is up, by ten seconds.
        core.later(Duration::from_secs(70));
        let late = ask(&core, "example.com");
        assert_eq!((late.how, late.kind, ttl_in(&late)), (How::Past, Kind::Found, Some(PAST_TTL)));
        // Behind that answer it was asked for again, once; and the next
        // asker gets the new one, within its time.
        for _ in 0..200 {
            if core.counts.lock().unwrap().how[How::Agreed as usize] == 2 {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(ASKED.load(Ordering::SeqCst), 2);
        let next = ask(&core, "example.com");
        // Its minute, less the moment since it was put (whole seconds,
        // rounded down: an asker is never told a moment too long).
        assert!(next.how == How::Memory && matches!(ttl_in(&next), Some(59 | 60)), "{:?} {:?}", next.how, ttl_in(&next));
        assert_eq!(core.counts.lock().unwrap().asked_behind, 1);
    }

    /// **No asker is told to keep an answer longer than it is kept
    /// here.** The resolvers say a day, for an address and for "no such
    /// name". Through the listener: new, the asker is told a quarter of
    /// an hour (as long as the memory keeps an answer nobody has found
    /// signed); ten minutes on, from memory, what is left of it; "no
    /// such name", five minutes. Before 2026-12-02 the asker was told
    /// the day: Windows' own cache, downstream, would have kept for a
    /// day what this one keeps for a quarter of an hour.
    #[test]
    fn no_asker_is_told_to_keep_an_answer_longer_than_it_is_kept_here() {
        fn a_day(sent: &[u8]) -> Result<Vec<u8>> {
            let q = wire::question(sent).unwrap();
            let mut m = sent[..q.end].to_vec();
            m[2] = 0x81;
            if q.name.starts_with("gone.") {
                // "No such name", with the zone's SOA: a day, and a day
                // as its least.
                m[3] = 0x83;
                m[6..12].copy_from_slice(&[0, 0, 0, 1, 0, 0]);
                m.extend_from_slice(&[0xc0, 12, 0, 6, 0, 1, 0, 1, 0x51, 0x80, 0, 24, 0xc0, 12, 0xc0, 12, 0, 0, 0, 1, 0, 0, 0x0e, 0x10, 0, 0, 0x07, 0x08, 0, 0x09, 0x3a, 0x80, 0, 1, 0x51, 0x80]);
            } else {
                m[3] = 0x80;
                m[6..12].copy_from_slice(&[0, 1, 0, 0, 0, 0]);
                m.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 1, 0x51, 0x80, 0, 4, 192, 0, 2, 9]);
            }
            Ok(m)
        }
        let core = Core::of(vec![("a", says(a_day)), ("b", says(a_day))]);
        let through = |name: &str| {
            let asked = wire::make_question(name, wire::A, false);
            let (outcome, reply, _, _) = crate::serve::answered(&core, false, &asked, &wire::question(&asked).unwrap());
            (outcome.how, wire::answer(&reply).unwrap().keep)
        };
        assert_eq!(through("example.com"), (How::Agreed, Some(900)));
        assert_eq!(through("gone.example"), (How::Agreed, Some(300)));
        core.later(Duration::from_secs(600));
        let (how, keep) = through("example.com");
        assert!(how == How::Memory && matches!(keep, Some(299 | 300)), "{how:?} {keep:?}");
    }

    #[test]
    fn long_past_its_time_an_answer_is_given_only_if_nobody_answers() {
        use std::sync::atomic::AtomicBool;
        static DOWN: AtomicBool = AtomicBool::new(false);
        fn sometimes(sent: &[u8]) -> Result<Vec<u8>> {
            if DOWN.load(Ordering::SeqCst) { silent(sent) } else { honest(sent) }
        }
        let core = Core::of(vec![("a", says(sometimes)), ("b", says(sometimes))]);
        assert_eq!(ask(&core, "example.com").how, How::Agreed);
        // Two hours on, the resolvers there: asked, as if nothing were kept.
        core.later(Duration::from_secs(7200));
        assert_eq!(ask(&core, "example.com").how, How::Agreed);
        // Two hours more, and nobody answers: the old answer, for thirty seconds.
        core.later(Duration::from_secs(7200));
        DOWN.store(true, Ordering::SeqCst);
        let old = ask(&core, "example.com");
        assert_eq!((old.how, old.kind, ttl_in(&old)), (How::Past, Kind::Found, Some(PAST_TTL)));
        // A name never asked for has nothing to fall back on.
        assert_eq!(ask(&core, "example.org").how, How::Nobody);
        // And after a day it is gone.
        core.later(Duration::from_secs(90_000));
        assert_eq!(ask(&core, "example.com").how, How::Nobody);
        DOWN.store(false, Ordering::SeqCst);
    }

    #[test]
    fn a_name_that_stays_here_reaches_no_resolver() {
        static ASKED: AtomicUsize = AtomicUsize::new(0);
        fn counted(sent: &[u8]) -> Result<Vec<u8>> {
            ASKED.fetch_add(1, Ordering::SeqCst);
            honest(sent)
        }
        let core = Core::of(vec![("a", says(counted)), ("b", says(counted))]);
        for name in ["wpad.mshome.net", "printer.local", "nas", "1.1.168.192.in-addr.arpa"] {
            let outcome = ask(&core, name);
            assert_eq!((outcome.how, outcome.kind), (How::Here, Kind::NoName), "{name}");
        }
        assert_eq!(ASKED.load(Ordering::SeqCst), 0);
        let c = core.counts.lock().unwrap();
        assert_eq!((c.questions, c.how[How::Here as usize]), (4, 4));
    }

    #[test]
    fn a_private_address_for_a_public_name_is_counted() {
        fn inward(sent: &[u8]) -> Result<Vec<u8>> {
            Ok(found(sent, [192, 168, 1, 1]))
        }
        let core = Core::of(vec![("a", says(inward)), ("b", says(inward))]);
        assert_eq!(ask(&core, "example.com").kind, Kind::Found);
        assert_eq!(core.counts.lock().unwrap().private_answers, 1);
        let core = Core::of(vec![("a", says(honest)), ("b", says(honest))]);
        ask(&core, "xn--mnchen-3ya.de");
        let c = core.counts.lock().unwrap();
        assert_eq!((c.private_answers, c.international), (0, 1));
    }

    // ---- Added 2026-12-01: askings shared, failures remembered, and
    // what does and does not travel with a question. ----

    type Seen = Arc<Mutex<Vec<Vec<u8>>>>;

    /// A resolver that writes down what it is sent, takes its time, and
    /// answers as told.
    fn watching(seen: &Seen, slow: Duration, reply: fn(&[u8]) -> Result<Vec<u8>>) -> Asker {
        let seen = seen.clone();
        Box::new(move |sent: &[u8]| {
            seen.lock().unwrap().push(sent.to_vec());
            std::thread::sleep(slow);
            reply(sent)
        })
    }

    fn cannot_say(sent: &[u8]) -> Result<Vec<u8>> {
        let q = wire::question(sent).unwrap();
        Ok(wire::failed(sent, &q))
    }

    /// A question as an asker might write it: its own number, its own
    /// capitals, EDNS options of its own, and records after that.
    fn written(number: u16, name: &str, kind: u16, size: u16, options: &[(u16, &[u8])], after: &[u8], extra: u16) -> Vec<u8> {
        let mut m = number.to_be_bytes().to_vec();
        m.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0]);
        m.extend_from_slice(&(1 + extra).to_be_bytes());
        for label in name.split('.') {
            m.push(label.len() as u8);
            m.extend_from_slice(label.as_bytes());
        }
        m.push(0);
        m.extend_from_slice(&kind.to_be_bytes());
        m.extend_from_slice(&[0, 1]);
        let mut data = Vec::new();
        for (code, value) in options {
            data.extend_from_slice(&code.to_be_bytes());
            data.extend_from_slice(&(value.len() as u16).to_be_bytes());
            data.extend_from_slice(value);
        }
        m.push(0);
        m.extend_from_slice(&41u16.to_be_bytes());
        m.extend_from_slice(&size.to_be_bytes());
        m.extend_from_slice(&[0, 0, 0, 0]);
        m.extend_from_slice(&(data.len() as u16).to_be_bytes());
        m.extend_from_slice(&data);
        m.extend_from_slice(after);
        m
    }

    fn put(core: &Arc<Core>, asked: &[u8]) -> Outcome {
        core.resolve(asked, &wire::question(asked).expect("a question"))
    }

    #[test]
    fn forty_at_once_for_one_thing_are_one_asking() {
        let seen: Seen = Default::default();
        let slow = Duration::from_millis(150);
        let core = Core::of(vec![("a", watching(&seen, slow, honest)), ("b", watching(&seen, slow, honest))]);
        let start = Arc::new(std::sync::Barrier::new(40));
        let asking: Vec<_> = (0..40u16)
            .map(|i| {
                let (core, start) = (core.clone(), start.clone());
                std::thread::spawn(move || {
                    // Each with its own number and its own capitals.
                    let name = if i % 2 == 0 { "WWW.Example.COM" } else { "www.eXaMpLe.com" };
                    let asked = written(0x4000 + i, name, wire::A, 1232, &[], &[], 0);
                    start.wait();
                    (asked.clone(), put(&core, &asked))
                })
            })
            .collect();
        let mut ways = [0usize; WAYS];
        for thread in asking {
            let (asked, outcome) = thread.join().unwrap();
            assert_eq!(outcome.kind, Kind::Found);
            ways[outcome.how as usize] += 1;
            // Its own number back, and its own question, byte for byte.
            let q = wire::question(&asked).unwrap();
            assert_eq!(&outcome.reply[..2], &asked[..2]);
            assert_eq!(&outcome.reply[12..q.end], &asked[12..q.end]);
            assert_eq!(address_in(&outcome), Some(std::net::IpAddr::from([192, 0, 2, 7])));
        }
        // One asked (each resolver once); thirty-nine waited for it.
        assert_eq!(seen.lock().unwrap().len(), 2, "each resolver asked once");
        assert_eq!((ways[How::Agreed as usize], ways[How::Shared as usize]), (1, 39));
        // And everybody after is served from memory.
        assert_eq!(ask(&core, "www.example.com").how, How::Memory);
        assert!(core.flights.lock().unwrap().is_empty());
    }

    #[test]
    fn when_nobody_answers_nobody_is_asked_again_for_a_while() {
        let seen: Seen = Default::default();
        let slow = Duration::from_millis(60);
        let core = Core::of(vec![("a", watching(&seen, slow, silent)), ("b", watching(&seen, slow, silent))]);
        let start = Arc::new(std::sync::Barrier::new(10));
        let asking: Vec<_> = (0..10)
            .map(|_| {
                let (core, start) = (core.clone(), start.clone());
                std::thread::spawn(move || {
                    start.wait();
                    ask(&core, "unreachable.example")
                })
            })
            .collect();
        for thread in asking {
            let outcome = thread.join().unwrap();
            assert_eq!((outcome.how, outcome.kind), (How::Nobody, Kind::Failed));
            // Said why, to an asker that can read it.
            assert_eq!(wire::reasons(&outcome.reply), vec![wire::NOBODY_ANSWERED]);
        }
        let asked = |seen: &Seen| seen.lock().unwrap().len();
        assert_eq!(asked(&seen), 2, "ten at once, each resolver asked once");
        // At once again: the failure from memory, nobody asked.
        let again = ask(&core, "unreachable.example");
        assert_eq!((again.how, again.kind), (How::FailedLately, Kind::Failed));
        assert_eq!(wire::reasons(&again.reply), vec![wire::NOBODY_ANSWERED]);
        assert_eq!(asked(&seen), 2);
        // A second later it is tried again; failing again, the wait is two.
        core.later(Duration::from_secs(1));
        assert_eq!(ask(&core, "unreachable.example").how, How::Nobody);
        assert_eq!(asked(&seen), 4);
        core.later(Duration::from_secs(1));
        assert_eq!(ask(&core, "unreachable.example").how, How::FailedLately);
        core.later(Duration::from_secs(1));
        assert_eq!(ask(&core, "unreachable.example").how, How::Nobody);
        assert_eq!(asked(&seen), 6);
        // Another name, another kind of record: not held back by this one.
        assert_eq!(ask(&core, "other.example").how, How::Nobody);
        // The caller says the connection changed: tried at once.
        core.forget_failures();
        assert_eq!(ask(&core, "unreachable.example").how, How::Nobody);
    }

    #[test]
    fn a_resolver_saying_it_cannot_say_is_not_asked_again_for_five_seconds() {
        let seen: Seen = Default::default();
        let none = Duration::ZERO;
        let core = Core::of(vec![("a", watching(&seen, none, cannot_say)), ("b", watching(&seen, none, cannot_say))]);
        let first = ask(&core, "broken.example");
        assert_eq!((first.how, first.kind), (How::Agreed, Kind::Failed));
        for _ in 0..50 {
            assert_eq!(ask(&core, "broken.example").how, How::FailedLately);
        }
        assert_eq!(seen.lock().unwrap().len(), 2, "fifty-one questions, each resolver asked once");
        core.later(Duration::from_secs(4));
        assert_eq!(ask(&core, "broken.example").how, How::FailedLately);
        core.later(Duration::from_secs(1));
        assert_eq!(ask(&core, "broken.example").how, How::Agreed);
        // Failing again: ten seconds now.
        core.later(Duration::from_secs(9));
        assert_eq!(ask(&core, "broken.example").how, How::FailedLately);
        core.later(Duration::from_secs(1));
        assert_eq!(ask(&core, "broken.example").how, How::Agreed);
    }

    #[test]
    fn past_its_time_and_nobody_answering_the_old_answer_is_given_without_waiting_again() {
        use std::sync::atomic::AtomicBool;
        static DOWN: AtomicBool = AtomicBool::new(false);
        static ASKED: AtomicUsize = AtomicUsize::new(0);
        fn sometimes(sent: &[u8]) -> Result<Vec<u8>> {
            ASKED.fetch_add(1, Ordering::SeqCst);
            if DOWN.load(Ordering::SeqCst) { silent(sent) } else { honest(sent) }
        }
        let core = Core::of(vec![("a", says(sometimes)), ("b", says(sometimes))]);
        assert_eq!(ask(&core, "example.com").how, How::Agreed);
        // Two hours on (too old to be given while asking), nobody there.
        core.later(Duration::from_secs(7200));
        DOWN.store(true, Ordering::SeqCst);
        let old = ask(&core, "example.com");
        assert_eq!((old.how, old.kind), (How::Past, Kind::Found));
        // Marked as stale, for an asker that can read the mark.
        assert_eq!(wire::reasons(&old.reply), vec![wire::STALE]);
        let asked = ASKED.load(Ordering::SeqCst);
        // Asked for again at once: the old answer, and nobody is asked
        // (before this, every such question waited out both resolvers).
        let again = ask(&core, "example.com");
        assert_eq!((again.how, ASKED.load(Ordering::SeqCst)), (How::Past, asked));
        DOWN.store(false, Ordering::SeqCst);
    }

    #[test]
    fn what_goes_to_a_resolver_carries_nothing_of_the_askers_own() {
        let seen: Seen = Default::default();
        let none = Duration::ZERO;
        let core = Core::of(vec![("a", watching(&seen, none, honest)), ("b", watching(&seen, none, honest))]);
        // A cookie, the asker's network (client subnet) and "which of
        // your machines are you": options an asker may send.
        let cookie = [1u8, 2, 3, 4, 5, 6, 7, 8];
        let subnet = [0u8, 1, 24, 0, 198, 51, 100];
        let options: [(u16, &[u8]); 3] = [(10, &cookie), (8, &subnet), (3, &[])];
        // Kind 65 (HTTPS): its number is the letter A, which lowering
        // the name's case must not touch.
        let asked = written(0xBEEF, "WwW.ExAmPlE.CoM", 65, 512, &options, &[], 0);
        let outcome = put(&core, &asked);
        assert_eq!(outcome.kind, Kind::Found);
        let sent = seen.lock().unwrap().clone();
        assert_eq!(sent.len(), 2);
        for m in &sent {
            let q = wire::question(m).expect("what we send is a question");
            assert_eq!((&m[..2], q.name.as_str(), q.kind, q.class), (&[0u8, 0][..], "www.example.com", 65, 1));
            assert_eq!(&m[12..29], &b"\x03www\x07example\x03com\x00"[..], "the name in lower case, as written");
            assert_eq!(m.len() % 128, 0);
            // One record after the question: ours. Room for a long
            // answer, and no option but padding.
            assert_eq!((m[11], q.size, q.version), (1, 4096, 0));
            let (record, _) = q.edns.unwrap();
            let mut at = record + 11;
            while at < m.len() {
                assert_eq!(u16::from_be_bytes([m[at], m[at + 1]]), 12, "an option that is not padding went out");
                at += 4 + u16::from_be_bytes([m[at + 2], m[at + 3]]) as usize;
            }
            for needle in [&cookie[..], &subnet[2..]] {
                assert!(!m.windows(needle.len()).any(|w| w == needle), "something of the asker's went out");
            }
        }
        // To both the same bytes; and the same again for another asker
        // with another number, other capitals and no options at all.
        assert_eq!(sent[0], sent[1]);
        let other = written(0x0001, "www.example.com", 65, 4096, &[], &[], 0);
        assert_eq!(wire::outgoing(&other, &wire::question(&other).unwrap()), sent[0]);
        // The asker gets its own number and its own spelling back.
        let q = wire::question(&asked).unwrap();
        assert_eq!((&outcome.reply[..2], &outcome.reply[12..q.end]), (&asked[..2], &asked[12..q.end]));
    }

    #[test]
    fn a_message_with_a_signature_over_it_is_passed_on_as_it_came() {
        fn echo_signed(sent: &[u8]) -> Result<Vec<u8>> {
            // An answer that keeps every record after the question.
            let q = wire::question(sent).unwrap();
            let mut m = sent.to_vec();
            m[2] |= 0x80;
            m[3] |= 0x80;
            let _ = q;
            Ok(m)
        }
        let seen: Seen = Default::default();
        let none = Duration::ZERO;
        let core = Core::of(vec![("a", watching(&seen, none, echo_signed)), ("b", watching(&seen, none, echo_signed))]);
        // After the EDNS record, a record of kind 250 (TSIG): a
        // signature over the whole message, here made-up bytes.
        let mut signature = vec![3, b'k', b'e', b'y', 0, 0, 250, 0, 255, 0, 0, 0, 0, 0, 6];
        signature.extend_from_slice(&[9, 8, 7, 6, 5, 4]);
        let asked = written(0x7777, "Signed.Example", wire::A, 1232, &[(10, &[1, 2, 3, 4, 5, 6, 7, 8])], &signature, 1);
        let q = wire::question(&asked).unwrap();
        assert!(q.verbatim && q.edns.is_none());
        let outcome = put(&core, &asked);
        let sent = seen.lock().unwrap().clone();
        // As it came, but for the number.
        assert_eq!((&sent[0][..2], &sent[0][2..]), (&[0u8, 0][..], &asked[2..]));
        // And the answer as it came, under the asker's number.
        assert_eq!(&outcome.reply[..2], &asked[..2]);
        assert_eq!(&outcome.reply[4..], &asked[4..]);
        // Nothing of it is kept: asked again, it goes out again.
        put(&core, &asked);
        assert_eq!(seen.lock().unwrap().len(), 4);
    }

    /// "No such name" reached through an alias (RFC 6604): the name
    /// asked for exists. It must not be remembered as a name that is
    /// not there whatever is asked of it.
    #[test]
    fn an_alias_to_a_name_that_is_not_there_is_not_itself_forgotten() {
        fn alias_to_nowhere(sent: &[u8]) -> Result<Vec<u8>> {
            let q = wire::question(sent).unwrap();
            let mut m = sent[..q.end].to_vec();
            m[2] = 0x81;
            if q.kind == 5 {
                // Asked for the alias itself: there it is.
                m[3] = 0x80;
            } else {
                m[3] = 0x83;
            }
            m[6..12].copy_from_slice(&[0, 1, 0, 1, 0, 0]);
            // alias.example CNAME gone.example, and the zone's SOA.
            m.extend_from_slice(&[0xC0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 7, 4, b'g', b'o', b'n', b'e', 0xC0, 18]);
            m.extend_from_slice(&[0xC0, 18, 0, 6, 0, 1, 0, 0, 0, 60, 0, 22, 0, 0]);
            // (Its last number is how long "not there" may be kept.)
            m.extend_from_slice(&[0u8; 16]);
            m.extend_from_slice(&60u32.to_be_bytes());
            if q.kind == 5 {
                m.truncate(m.len() - 34);
                m[8..10].copy_from_slice(&[0, 0]);
            }
            Ok(m)
        }
        let seen: Seen = Default::default();
        let none = Duration::ZERO;
        let core = Core::of(vec![("a", watching(&seen, none, alias_to_nowhere)), ("b", watching(&seen, none, alias_to_nowhere))]);
        let first = put(&core, &wire::make_question("alias.example", wire::A, false));
        assert_eq!((first.how, first.kind), (How::Agreed, Kind::NoName));
        // The same question again: from memory.
        assert_eq!(put(&core, &wire::make_question("alias.example", wire::A, false)).how, How::Memory);
        // The alias itself, asked for: it is asked of the resolvers,
        // not answered "no such name" from what was kept, and found.
        let alias = put(&core, &wire::make_question("alias.example", 5, false));
        assert_eq!((alias.how, alias.kind), (How::Agreed, Kind::Found));
        assert_eq!(seen.lock().unwrap().len(), 4);
    }

    /// Asking is done by a set of threads of a fixed size. Twenty
    /// different names asked for in the same moment, of two resolvers
    /// that each take a while: never more askings on their way at once
    /// than there are threads for it, and every one of the twenty is
    /// answered all the same, in its turn.
    #[test]
    fn no_more_are_asked_at_once_than_there_are_threads_for_and_all_are_answered() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let (now, most) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let slow = |now: Arc<AtomicUsize>, most: Arc<AtomicUsize>| -> Asker {
            Box::new(move |sent: &[u8]| {
                most.fetch_max(now.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(30));
                now.fetch_sub(1, Ordering::SeqCst);
                Ok(found(sent, [192, 0, 2, 1]))
            })
        };
        let core = Core::of_sized(vec![("one", slow(now.clone(), most.clone())), ("two", slow(now.clone(), most.clone()))], 4, 2);
        let asking: Vec<_> = (0..20)
            .map(|i| {
                let core = core.clone();
                std::thread::spawn(move || ask(&core, &format!("name{i}.example")).kind)
            })
            .collect();
        let kinds: Vec<Kind> = asking.into_iter().map(|thread| thread.join().unwrap()).collect();
        assert!(kinds.iter().all(|kind| *kind == Kind::Found), "{kinds:?}");
        assert_eq!(most.load(Ordering::SeqCst), 4, "forty askings, four threads for them");
    }
}
