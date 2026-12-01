//! DNSSEC checked here: hickory's validator (`hickory-net`, feature
//! `dnssec-ring`), with our own asking under it.
//!
//! hickory's validator wraps anything that implements its `DnsHandle`:
//! a thing that is given a question and gives back answers. Ours gives
//! the question to `Core::resolve` (memory, then the resolvers, by
//! Windows' HTTP client). The validator then asks, through the same
//! handle, for the keys of each zone on the way up to the root, whose
//! key it carries, and checks every signature with `ring`.
//!
//! None of hickory's networking is compiled in (no feature that brings
//! TLS, HTTP or tokio). Its traits still want a "runtime" named, for
//! opening sockets and for timers; the validator uses neither, only
//! the clock, so the one here has sockets that cannot exist.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::{pin, Pin};
use std::sync::{Arc, Weak};
use std::task::{Context, Poll, Wake, Waker};
use std::time::Duration;

use futures_util::future::{self, Ready};
use futures_util::stream::{self, Once, StreamExt};
use hickory_net::dnssec::DnssecDnsHandle;
use hickory_net::proto::dnssec::Proof;
use hickory_net::proto::op::{DnsRequest, DnsRequestOptions, DnsResponse, Query};
use hickory_net::proto::rr::{Name, RecordType};
use hickory_net::runtime::{DnsTcpStream, DnsUdpSocket, RuntimeProvider, Spawn, Time};
use hickory_net::{DnsHandle, NetError};

use crate::ask::Core;
use crate::wire;

/// Our asking, as hickory wants it. It does not keep the resolver
/// alive: the resolver keeps the validator (`Core::kept`), and two
/// things each keeping the other would never be let go.
#[derive(Clone)]
pub(crate) struct Ours(pub(crate) Weak<Core>);

/// How many checked sets of records the validator remembers. hickory's
/// own default is 1,048,576, sized for a resolver serving the public;
/// this serves one computer, and what it keeps is so many answers
/// (cache.rs, `MOST`), each of a few sets.
const CHECKED_KEPT: usize = 4 * crate::cache::MOST;

/// The validator for this resolver: one, made when first wanted, so
/// that what it has checked (the root's keys, a top zone's keys) is
/// not checked again for every name. Setting RESOLVELAB_FRESH_VALIDATOR
/// makes a new one each time, as this did before 2026-12-01, to
/// measure the difference.
fn validator(core: &Arc<Core>) -> DnssecDnsHandle<Ours> {
    let new = || DnssecDnsHandle::new(Ours(Arc::downgrade(core))).validation_cache_size(CHECKED_KEPT);
    if std::env::var_os("RESOLVELAB_FRESH_VALIDATOR").is_some() {
        return new();
    }
    // A copy shares what the first has checked.
    core.kept.get_or_init(|| Box::new(new())).downcast_ref::<DnssecDnsHandle<Ours>>().expect("only the validator is ever kept there").clone()
}

impl DnsHandle for Ours {
    type Response = Once<Ready<Result<DnsResponse, NetError>>>;
    type Runtime = NoRuntime;

    fn send(&self, request: DnsRequest) -> Self::Response {
        // Asked here and now, on the caller's thread: the stream handed
        // back is already finished. (In the service this would be a task
        // of tokio's; the validator does not care which.)
        let result = (|| {
            let core = self.0.upgrade().ok_or_else(|| NetError::from("the resolver is gone"))?;
            let mut asked = request.to_vec().map_err(|e| NetError::from(e.to_string()))?;
            // "Whether or not the signatures hold" (CD): the resolver's
            // own verdict is not wanted here, the records are, so that
            // the checking is done by us and not taken on its word.
            asked[3] |= 0x10;
            let mut q = wire::question(&asked).ok_or_else(|| NetError::from("not a question we pass on"))?;
            // Straight back to the validator: no packet to fit into.
            // Zone keys with their signatures are often longer than one.
            q.roomy = true;
            q.ours = true;
            let outcome = core.resolve(&asked, &q);
            if std::env::var_os("RESOLVELAB_TRACE").is_some() {
                eprintln!("  validator asks {} type {} (edns {:?}, plain {}): {:?} {:?}, {} bytes, reads as {:?}", q.name, q.kind, q.edns, q.plain, outcome.how, outcome.kind, outcome.reply.len(), DnsResponse::from_buffer(outcome.reply.clone()).map(|r| (r.answers.len(), r.authorities.len())).map_err(|e| e.to_string()));
            }
            DnsResponse::from_buffer(outcome.reply).map_err(|e| NetError::from(e.to_string()))
        })();
        stream::once(future::ready(result))
    }
}

/// What the check came to.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub(crate) enum Checked {
    /// Signed, and every signature holds up to the root's key.
    Signed,
    /// The zone is not signed (proved so by its parent): nothing to check.
    Unsigned,
    /// Signed and wrong: forged, or broken by its owner.
    Wrong,
    /// Could not be settled either way.
    Unsettled,
}

/// Ask for `name` and check what comes back. The words say why, for
/// the log.
pub(crate) fn check(core: &Arc<Core>, name: &str, kind: u16) -> (Checked, String) {
    // With the dot at the end: to hickory a name without it is a
    // different name from the one in the answer, and every answer then
    // looks like an answer to something else.
    let Ok(name) = Name::from_ascii(format!("{}.", name.trim_end_matches('.'))) else {
        return (Checked::Unsettled, "not a name".into());
    };
    // A name that never leaves is answered here and there is nothing
    // to check. Without this the validator, told "no such name" by us,
    // set out to prove it, and asked the resolvers about the private
    // name as a zone (`printer`'s name servers, its keys). The test
    // below, with this line taken out: 3,180 questions reached a
    // resolver, of 2,856 put (2026-12-01).
    if wire::kept_here(&name.to_ascii().trim_end_matches('.').to_ascii_lowercase(), wire::A) {
        return (Checked::Unsigned, "answered here: not a name of the public DNS".into());
    }
    let validator = validator(core);
    let mut options = DnsRequestOptions::default();
    options.use_edns = true;
    options.edns_set_dnssec_ok = true;
    let mut answers = validator.lookup(Query::query(name, RecordType::from(kind)), options);
    match wait(answers.next()) {
        Some(Ok(response)) => {
            let proofs: Vec<Proof> = response.answers.iter().chain(response.authorities.iter()).map(|r| r.proof).collect();
            let all = |p: Proof| !proofs.is_empty() && proofs.iter().all(|&q| q == p);
            let any = |p: Proof| proofs.iter().any(|&q| q == p);
            let verdict = if any(Proof::Bogus) {
                Checked::Wrong
            } else if all(Proof::Secure) {
                Checked::Signed
            } else if any(Proof::Insecure) && !any(Proof::Indeterminate) {
                Checked::Unsigned
            } else {
                Checked::Unsettled
            };
            (verdict, format!("{} records, {:?}", proofs.len(), response.response_code))
        }
        Some(Err(error)) => {
            let words = error.to_string();
            // hickory reports a proof that failed as an error naming it.
            let verdict = if words.contains("Bogus") || words.contains("bogus") {
                Checked::Wrong
            } else if words.contains("Insecure") || words.contains("insecure") {
                Checked::Unsigned
            } else {
                Checked::Unsettled
            };
            (verdict, words)
        }
        None => (Checked::Unsettled, "no answer".into()),
    }
}

/// Run a future to its end on this thread. All of ours are finished
/// the first time they are looked at; this waits properly all the same.
fn wait<F: Future>(future: F) -> F::Output {
    struct Wakes(std::thread::Thread);
    impl Wake for Wakes {
        fn wake(self: Arc<Self>) {
            self.0.unpark();
        }
    }
    let waker = Waker::from(Arc::new(Wakes(std::thread::current())));
    let mut context = Context::from_waker(&waker);
    let mut future = pin!(future);
    loop {
        match future.as_mut().poll(&mut context) {
            Poll::Ready(value) => return value,
            Poll::Pending => std::thread::park(),
        }
    }
}

// ---- The runtime hickory's traits want named ----

#[derive(Clone)]
pub(crate) struct NoRuntime;
#[derive(Clone)]
pub(crate) struct NoSpawn;
pub(crate) struct Clock;
/// A socket that cannot exist: there is no value of this type.
pub(crate) enum Never {}

impl RuntimeProvider for NoRuntime {
    type Handle = NoSpawn;
    type Timer = Clock;
    type Udp = Never;
    type Tcp = Never;

    fn create_handle(&self) -> NoSpawn {
        NoSpawn
    }

    fn connect_tcp(&self, _: SocketAddr, _: Option<SocketAddr>, _: Option<Duration>) -> Pin<Box<dyn Send + Future<Output = io::Result<Never>>>> {
        Box::pin(future::ready(Err(io::ErrorKind::Unsupported.into())))
    }

    fn bind_udp(&self, _: SocketAddr, _: SocketAddr) -> Pin<Box<dyn Send + Future<Output = io::Result<Never>>>> {
        Box::pin(future::ready(Err(io::ErrorKind::Unsupported.into())))
    }
}

impl Spawn for NoSpawn {
    fn spawn_bg(&mut self, _: impl Future<Output = ()> + Send + 'static) {}
}

#[async_trait::async_trait]
impl Time for Clock {
    async fn delay_for(duration: Duration) {
        std::thread::sleep(duration);
    }

    async fn timeout<F: 'static + Future + Send>(_: Duration, future: F) -> io::Result<F::Output> {
        Ok(future.await)
    }
}

impl DnsUdpSocket for Never {
    type Time = Clock;

    fn poll_recv_from(&self, _: &mut Context<'_>, _: &mut [u8]) -> Poll<io::Result<(usize, SocketAddr)>> {
        match *self {}
    }

    fn poll_send_to(&self, _: &mut Context<'_>, _: &[u8], _: SocketAddr) -> Poll<io::Result<usize>> {
        match *self {}
    }
}

impl futures_io::AsyncRead for Never {
    fn poll_read(self: Pin<&mut Self>, _: &mut Context<'_>, _: &mut [u8]) -> Poll<io::Result<usize>> {
        match *self {}
    }
}

impl futures_io::AsyncWrite for Never {
    fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, _: &[u8]) -> Poll<io::Result<usize>> {
        match *self {}
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        match *self {}
    }

    fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        match *self {}
    }
}

impl DnsTcpStream for Never {
    type Time = Clock;
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Over the real network, to real resolvers: `./build.sh test live_ --ignored`.
    /// Run after any change to what is asked or kept. (A rule that kept
    /// one-part names from leaving once also kept the validator's
    /// questions about `org` from leaving, and every signed name was
    /// then called forged; nothing but asking for real showed it.)
    #[test]
    #[ignore]
    fn live_the_verdicts_are_what_they_should_be() {
        let core = Core::new("cloudflare,quad9").unwrap();
        for (name, expected) in [
            ("ietf.org", Checked::Signed),
            ("www.cloudflare.com", Checked::Signed),
            ("no-such-name-zz9.ietf.org", Checked::Signed),
            ("google.com", Checked::Unsigned),
            ("dnssec-failed.org", Checked::Wrong),
            ("brokendnssec.net", Checked::Wrong),
        ] {
            let (verdict, why) = check(&core, name, wire::A);
            println!("{name}: {verdict:?} ({why})");
            assert_eq!(verdict, expected, "{name}");
            // And again, from what is kept.
            assert_eq!(check(&core, name, wire::A).0, expected, "{name}, again");
        }
    }

    /// Two resolvers that write down every question that reaches them,
    /// and say "no such name" to all of them, so that whoever asked
    /// goes on to ask whatever it would ask next.
    fn watched() -> (Arc<Core>, Arc<std::sync::Mutex<Vec<(String, u16)>>>) {
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let watcher = |seen: Arc<std::sync::Mutex<Vec<(String, u16)>>>| -> crate::ask::Asker {
            Box::new(move |sent: &[u8]| {
                let q = wire::question(sent).expect("what we send is a question");
                seen.lock().unwrap().push((q.name.clone(), q.kind));
                Ok(wire::no_name(sent, &q))
            })
        };
        (Core::of(vec![("one", watcher(seen.clone())), ("two", watcher(seen.clone()))]), seen)
    }

    /// Names that belong to this computer or its network, in every
    /// spelling and asked for in every way, with the checking of
    /// signatures on: not one question may reach a resolver. This is
    /// the whole path (the deciding, the memory, the validator and what
    /// the validator asks on its own account), not the rule alone.
    #[test]
    fn what_is_local_never_reaches_a_resolver() {
        let (core, seen) = watched();
        // A, AAAA, PTR, TXT, MX, CNAME, SRV, SVCB, HTTPS, "any", and
        // what is asked of a zone: NS, SOA, DS, DNSKEY.
        let kinds = [1u16, 28, 12, 16, 15, 5, 33, 64, 65, 255, 2, 6, 43, 48];
        let local = [
            "printer", "nas", "desktop-abc123", "wpad", "intranet", "localhost",
            "wpad.example.com", "wpad.corp.example.com",
            "foo.localhost", "a.b.localhost", "nas.local", "_ipp._tcp.local", "x.invalid", "a.test", "abcdefghijklmnop.onion",
            "tv.home.arpa", "db.internal", "pc.lan", "router.home", "intranet.corp", "smtp.mail", "host.mshome.net", "wpad.mshome.net",
            "example.alt", "_dns.resolver.arpa", "resolver.arpa",
            "1.0.0.10.in-addr.arpa", "5.1.168.192.in-addr.arpa", "1.0.16.172.in-addr.arpa", "1.0.0.127.in-addr.arpa", "1.1.254.169.in-addr.arpa",
            "1.0.64.100.in-addr.arpa", "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.e.f.ip6.arpa", "0.0.d.f.ip6.arpa",
        ];
        let mut asked_for = 0;
        for name in local {
            for spelling in [name.to_string(), name.to_uppercase(), format!("{}{}", name[..1].to_uppercase(), &name[1..])] {
                for kind in kinds {
                    for signatures in [false, true] {
                        let asked = wire::make_question(&spelling, kind, signatures);
                        let q = wire::question(&asked).expect("a question");
                        let outcome = core.resolve(&asked, &q);
                        assert_eq!(outcome.how, crate::ask::How::Here, "{spelling} kind {kind}");
                        asked_for += 1;
                    }
                    // And as the program does when it checks signatures.
                    check(&core, &spelling, kind);
                }
            }
        }
        let left = seen.lock().unwrap().clone();
        assert!(left.is_empty(), "{} questions reached a resolver, of {asked_for} put; the first: {:?}", left.len(), &left[..left.len().min(12)]);

        // So that the empty list means something: a public name does
        // reach them, and while it is checked nothing is asked about
        // but that name and the zones above it.
        check(&core, "www.example.com", wire::A);
        let left = seen.lock().unwrap().clone();
        assert!(left.iter().any(|(name, _)| name == "www.example.com"), "{left:?}");
        for (name, kind) in &left {
            assert!(["www.example.com", "example.com", "com", ""].contains(&name.as_str()), "asked about {name} (kind {kind}) while checking www.example.com");
        }
    }
}
