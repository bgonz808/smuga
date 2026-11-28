//! libtelio's own warnings and errors, in our log.
//!
//! Nord's crates describe what they are doing through the `tracing`
//! interface. Until now nothing listened, so when the key exchange or the
//! adapter failed inside libtelio its own account of why was thrown
//! away. This is the listener: about as small as one can be. It takes
//! warnings and errors and writes each as a line of kind `libtelio`.
//! Informational and debugging messages are not in a release build at
//! all (a setting on `tracing` in Cargo.toml): compiled in, they made the
//! service 127 KB larger.
//!
//! It replaces the `tracing-subscriber` library, which does the same
//! with filtering and formatting we have no use for, in six crates.
//!
//! Three cautions, since every user of the computer can read the log and
//! the text is not ours:
//!
//!   - anything shaped like a WireGuard key is replaced by "(key)", and
//!     addresses of private networks by "(local address)";
//!   - a line is cut to 300 printable characters;
//!   - at most 30 lines a minute are written. A fault that repeats must
//!     not fill the log (2 MB, then the older half is dropped).
//!
//! `telio_log=0` in `data\options` switches it off.

use std::{
    fmt::Write as _,
    sync::atomic::{AtomicU64, Ordering},
};

use tracing::{
    field::{Field, Visit},
    span, Event, Level, Metadata, Subscriber,
};

/// Lines written per minute before the rest are counted, not written.
const PER_MINUTE: u64 = 30;

struct Listener {
    most: Level,
    /// The minute (of time since Windows started) being counted, and the
    /// lines seen in it.
    minute: AtomicU64,
    seen: AtomicU64,
}

/// Collects an event's message, then its other fields as `name=value`.
struct Text(String);

impl Visit for Text {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            let _ = write!(self.0, "{value:?}");
        } else {
            let _ = write!(self.0, " {}={value:?}", field.name());
        }
    }
}

impl Subscriber for Listener {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        // "More verbose" is "greater" in tracing's ordering.
        metadata.is_event() && *metadata.level() <= self.most
    }

    fn max_level_hint(&self) -> Option<tracing::level_filters::LevelFilter> {
        Some(self.most.into())
    }

    fn event(&self, event: &Event<'_>) {
        // SAFETY: no arguments.
        let minute = unsafe { windows_sys::Win32::System::SystemInformation::GetTickCount64() } / 60_000;
        if self.minute.swap(minute, Ordering::Relaxed) != minute {
            let dropped = self.seen.swap(0, Ordering::Relaxed).saturating_sub(PER_MINUTE);
            if dropped > 0 {
                crate::log::event("libtelio", &format!("({dropped} more lines in that minute were not written)"));
            }
        }
        if self.seen.fetch_add(1, Ordering::Relaxed) >= PER_MINUTE {
            return;
        }
        let mut text = Text(String::new());
        event.record(&mut text);
        let metadata = event.metadata();
        crate::log::event("libtelio", &format!("{} {}: {}", metadata.level(), metadata.target(), scrub(&text.0)));
    }

    // Spans (libtelio marks some stretches of work with them) are of no
    // use to a log of single lines. Every span gets the same number.
    fn new_span(&self, _: &span::Attributes<'_>) -> span::Id {
        span::Id::from_u64(1)
    }
    fn record(&self, _: &span::Id, _: &span::Record<'_>) {}
    fn record_follows_from(&self, _: &span::Id, _: &span::Id) {}
    fn enter(&self, _: &span::Id) {}
    fn exit(&self, _: &span::Id) {}
}

/// Text that is safe and short enough for the log.
pub(crate) fn scrub(text: &str) -> String {
    let mut out = String::new();
    // Split on anything that cannot be part of a key or an address, and
    // keep the separators.
    let mut word = String::new();
    let flush = |word: &mut String, out: &mut String| {
        if looks_like_key(word) {
            out.push_str("(key)");
        } else if word.trim_end_matches('.').parse::<std::net::Ipv4Addr>().is_ok_and(|ip| local(ip)) {
            out.push_str("(local address)");
        } else {
            out.push_str(word);
        }
        word.clear();
    };
    for c in text.chars() {
        if c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=' | '.') {
            word.push(c);
        } else {
            flush(&mut word, &mut out);
            out.push(c);
        }
    }
    flush(&mut word, &mut out);
    crate::proto::tidy(&out, 300)
}

/// 32 bytes in base64 (44 characters ending in '=') or in hex (64).
fn looks_like_key(word: &str) -> bool {
    (word.len() == 44 && word.ends_with('=') && word[..43].chars().all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '/'))
        || (word.len() == 64 && word.chars().all(|c| c.is_ascii_hexdigit()))
}

/// Addresses that say something about the user's own network.
fn local(ip: std::net::Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_private() || ip.is_link_local() || (o[0] == 100 && o[1] & 0xc0 == 64)
}

/// Start listening. Once, at service start, before libtelio is used.
pub(crate) fn listen() {
    if !crate::net::option("telio_log") {
        return;
    }
    // Nothing more verbose exists in a release build: see Cargo.toml.
    let most = Level::WARN;
    let listener = Listener { most, minute: AtomicU64::new(0), seen: AtomicU64::new(0) };
    match tracing::subscriber::set_global_default(listener) {
        Ok(()) => crate::log::event("libtelio", &format!("its messages of level {most} and worse are written here")),
        Err(e) => crate::log::event("warning", &format!("libtelio's messages will not be logged: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_and_local_addresses_are_not_written() {
        let key = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
        assert_eq!(scrub(&format!("peer {key} at 192.168.1.20:51820, via 198.18.7.1")), "peer (key) at (local address):51820, via 198.18.7.1");
        assert_eq!(scrub(&"ab".repeat(32)), "(key)");
        assert_eq!(scrub("tailnet 100.100.100.100."), "tailnet (local address)");
        // Not keys: too short, or not base64.
        assert_eq!(scrub("handshake took 12.5 ms = fine"), "handshake took 12.5 ms = fine");
        assert!(scrub(&"x".repeat(1000)).chars().count() <= 300);
        assert_eq!(scrub("line one\nline two"), "line oneline two");
    }

    /// Events sent the way libtelio sends them: the listener's own rule
    /// lets warnings and errors through and nothing more verbose.
    #[test]
    fn warnings_reach_the_listener_and_chatter_does_not() {
        let counting = std::sync::Arc::new(AtomicU64::new(0));
        struct Count(std::sync::Arc<AtomicU64>, Listener);
        impl Subscriber for Count {
            fn enabled(&self, m: &Metadata<'_>) -> bool {
                self.1.enabled(m)
            }
            fn event(&self, _: &Event<'_>) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
            fn new_span(&self, a: &span::Attributes<'_>) -> span::Id {
                self.1.new_span(a)
            }
            fn record(&self, _: &span::Id, _: &span::Record<'_>) {}
            fn record_follows_from(&self, _: &span::Id, _: &span::Id) {}
            fn enter(&self, _: &span::Id) {}
            fn exit(&self, _: &span::Id) {}
        }
        let inner = Listener { most: Level::WARN, minute: AtomicU64::new(0), seen: AtomicU64::new(0) };
        tracing::subscriber::with_default(Count(counting.clone(), inner), || {
            tracing::warn!(peer = 3, "something is wrong");
            tracing::error!("something failed");
            tracing::info!("chatter");
            tracing::debug!("more chatter");
        });
        assert_eq!(counting.load(Ordering::Relaxed), 2);
    }
}
