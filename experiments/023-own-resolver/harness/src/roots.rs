//! The root's keys: which the validator trusts, and how that changes
//! while the program is in use (RFC 5011, "Automated Updates of DNS
//! Security (DNSSEC) Trust Anchors").
//!
//! It starts from the keys built into hickory (20326 and 38696), or
//! from what it wrote down last time. Each time the root's key set
//! passes on its way to the validator (validate.rs, `Ours::send`), it is
//! looked at here (`observe`):
//!
//! - **Checked**: the set is signed, in date, by a key held as trusted
//!   that the set lists. Nothing is believed from a set that is not
//!   (RFC 5011, 2.2: a new key is noticed "in a validated trust point
//!   DNSKEY RRSet").
//! - **A new key waits.** A key for signing keys (SEP) that a checked set
//!   lists and nothing here holds waits thirty days, or the set's TTL if
//!   that is longer (2.4.1), and is trusted the first time a checked set
//!   lists it after that (2.2: "MUST NOT treat the new key as a trust
//!   anchor until the hold-down time expires AND it has retrieved and
//!   validated a DNSKEY RRSet after the hold-down time that contains the
//!   new key"). A checked set that does not list it ends the wait; so
//!   does the revoking of every key that vouched for it (2.2).
//! - **A revoked key goes at once and for good**: a key held that the
//!   set lists with its REVOKE flag set, and that signs the set itself
//!   (2.1: "revocation is immediate and permanent"). That needs the
//!   key's own private half, so it is believed from any set.
//! - **A trusted key the set no longer lists stays trusted** (2.2: "MUST
//!   be considered a valid trust anchor by that resolver until
//!   explicitly revoked").
//!
//! The thirty days are counted by the computer's clock, between two
//! sightings: a laptop that is off for weeks in between loses nothing,
//! as long as it runs once in the first thirty days of a new key and
//! once after (new keys have been in the root's set for more than a
//! year before they sign). A clock set wrong can shorten the wait; that
//! is the product's question of a clock to trust.
//!
//! When no key held signs the set, nothing here changes but revocations.
//! Then the root's keys must be learnt anew: from IANA's file (RFC 9718),
//! believed only if both its HTTPS certificate and ICANN's signature
//! hold (the owner, 2026-12-02). Not built yet.

use hickory_net::proto::dnssec::rdata::{DNSSECRData, DNSKEY, RRSIG};
use hickory_net::proto::dnssec::{Algorithm, PublicKey, PublicKeyBuf, TrustAnchors, Verifier};
use hickory_net::proto::op::Message;
use hickory_net::proto::rr::{DNSClass, Name, RData, Record, RecordType};

/// RFC 5011, 2.4.1: "The add hold-down time is 30 days or the expiration
/// time of the original TTL of the first trust point DNSKEY RRSet that
/// contained the new key, whichever is greater."
pub(crate) const ADD_HOLD_DOWN: u64 = 30 * DAY;

const DAY: u64 = 86_400;
pub(crate) const HOUR: u64 = 3_600;

/// The DNSKEY flags (RFC 4034, 2.1.1; RFC 5011, 7).
const ZONE: u16 = 0x0100;
const REVOKE: u16 = 0x0080;
const SEP: u16 = 0x0001;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum State {
    /// A trust anchor (RFC 5011's "Valid").
    Trusted,
    /// A trust anchor the last checked set did not list ("Missing"):
    /// still trusted.
    Missing,
    /// Seen in a checked set, not yet trusted ("AddPend"): trusted when
    /// seen again at `until` or later. `vouched`: the tags of the keys
    /// that checked the set it was first seen in.
    Waiting { until: u64, vouched: Vec<u16> },
    /// Revoked: never again.
    Revoked,
}

/// A key held, by its algorithm and public key (its flags apart: the
/// REVOKE flag changes a key's tag, not the key).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Held {
    pub(crate) algorithm: u8,
    pub(crate) key: Vec<u8>,
    pub(crate) state: State,
    pub(crate) first_seen: u64,
    pub(crate) last_seen: u64,
}

impl Held {
    fn is(&self, k: &DNSKEY) -> bool {
        self.algorithm == u8::from(k.public_key().algorithm()) && self.key == k.public_key().public_bytes()
    }

    fn trusted(&self) -> bool {
        matches!(self.state, State::Trusted | State::Missing)
    }

    /// Its tag as a key for signing keys, unrevoked (what a set it
    /// signed names it by).
    pub(crate) fn tag(&self) -> Option<u16> {
        DNSKEY::with_flags(ZONE | SEP, PublicKeyBuf::new(self.key.clone(), Algorithm::from_u8(self.algorithm))).calculate_key_tag().ok()
    }
}

/// What looking at an answer did.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Seen {
    /// It held the root's key set.
    pub(crate) set: bool,
    /// A key held as trusted signs it, in date.
    pub(crate) checked: bool,
    /// Which keys are trusted changed.
    pub(crate) trusted_changed: bool,
    /// What is held changed (and so is to be written down).
    pub(crate) changed: bool,
    /// Checked: when to ask for the root's key set again at the latest,
    /// in seconds (RFC 5011, 2.3: "queryInterval = MAX(1 hr, MIN (15
    /// days, 1/2*OrigTTL, 1/2*RRSigExpirationInterval))"). Otherwise 0.
    pub(crate) look_again_in: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RootKeys {
    pub(crate) held: Vec<Held>,
}

impl RootKeys {
    /// The keys built into hickory, trusted.
    pub(crate) fn built_in() -> Self {
        let anchors = TrustAnchors::default();
        let held = (0..anchors.len())
            .filter_map(|i| anchors.get(i))
            .map(|k| Held { algorithm: u8::from(k.algorithm()), key: k.public_bytes().to_vec(), state: State::Trusted, first_seen: 0, last_seen: 0 })
            .collect();
        Self { held }
    }

    /// The keys the validator is to trust.
    pub(crate) fn trusted(&self) -> TrustAnchors {
        let mut anchors = TrustAnchors::empty();
        for h in self.held.iter().filter(|h| h.trusted()) {
            anchors.insert(&PublicKeyBuf::new(h.key.clone(), Algorithm::from_u8(h.algorithm)));
        }
        anchors
    }

    fn trusted_keys(&self) -> Vec<(u8, Vec<u8>)> {
        self.held.iter().filter(|h| h.trusted()).map(|h| (h.algorithm, h.key.clone())).collect()
    }

    fn states(&self) -> Vec<(u8, Vec<u8>, State)> {
        self.held.iter().map(|h| (h.algorithm, h.key.clone(), h.state.clone())).collect()
    }

    /// Look at an answer that may hold the root's key set, at `now`
    /// (seconds since 1970), and change what is held as RFC 5011 says.
    pub(crate) fn observe(&mut self, answer: &Message, now: u64) -> Seen {
        let root = Name::root();
        let records: Vec<Record> = answer
            .answers
            .iter()
            .filter(|r| r.name == root && r.dns_class == DNSClass::IN && r.record_type() == RecordType::DNSKEY)
            .cloned()
            .collect();
        let keys: Vec<&DNSKEY> = records
            .iter()
            .filter_map(|r| match &r.data {
                RData::DNSSEC(DNSSECRData::DNSKEY(k)) => Some(k),
                _ => None,
            })
            .collect();
        if keys.is_empty() {
            return Seen::default();
        }
        let signatures: Vec<&RRSIG> = answer
            .answers
            .iter()
            .filter(|r| r.name == root)
            .filter_map(|r| match &r.data {
                RData::DNSSEC(DNSSECRData::RRSIG(s)) if s.input().type_covered == RecordType::DNSKEY && s.input().signer_name == root => Some(s),
                _ => None,
            })
            .collect();
        // Whether this key, as the set lists it, signs the set, in date:
        // the original TTL of the signature that holds, and its end.
        let signs = |k: &DNSKEY| -> Option<(u32, u64)> {
            let tag = k.calculate_key_tag().ok()?;
            signatures
                .iter()
                .filter(|s| s.input().key_tag == tag && s.input().algorithm == k.public_key().algorithm())
                .filter(|s| s.input().sig_inception.get() as u64 <= now && now <= s.input().sig_expiration.get() as u64)
                .find(|s| k.verify_rrsig(&root, DNSClass::IN, s, records.iter()).is_ok())
                .map(|s| (s.input().original_ttl, s.input().sig_expiration.get() as u64))
        };
        let (trusted_before, states_before) = (self.trusted_keys(), self.states());
        let mut seen = Seen { set: true, ..Seen::default() };

        // Revoked: a key held, listed with its REVOKE flag, signing the
        // set itself.
        for k in keys.iter().filter(|k| k.flags() & REVOKE != 0) {
            if signs(k).is_some() {
                if let Some(h) = self.held.iter_mut().find(|h| h.is(k) && h.state != State::Revoked) {
                    h.state = State::Revoked;
                    h.last_seen = now;
                }
            }
        }

        // Checked: by a key held as trusted, listed without REVOKE.
        let vouchers: Vec<(u16, (u32, u64))> = keys
            .iter()
            .filter(|k| k.flags() & REVOKE == 0 && self.held.iter().any(|h| h.is(k) && h.trusted()))
            .filter_map(|k| Some((k.calculate_key_tag().ok()?, signs(k)?)))
            .collect();
        if !vouchers.is_empty() {
            seen.checked = true;
            let ttl = vouchers.iter().map(|&(_, (ttl, _))| ttl as u64).max().unwrap_or(0);
            let half_ttl = vouchers.iter().map(|&(_, (ttl, _))| ttl as u64 / 2).min().unwrap_or(0);
            let half_left = vouchers.iter().map(|&(_, (_, ends))| ends.saturating_sub(now) / 2).min().unwrap_or(0);
            seen.look_again_in = HOUR.max((15 * DAY).min(half_ttl).min(half_left));
            let listed: Vec<&DNSKEY> = keys.iter().copied().filter(|k| k.flags() & (REVOKE | SEP | ZONE) == SEP | ZONE).collect();
            for k in &listed {
                match self.held.iter_mut().find(|h| h.is(k)) {
                    Some(h) => {
                        match &h.state {
                            State::Trusted | State::Missing => h.state = State::Trusted,
                            State::Waiting { until, .. } if now >= *until => h.state = State::Trusted,
                            State::Waiting { .. } | State::Revoked => {}
                        }
                        h.last_seen = now;
                    }
                    None => self.held.push(Held {
                        algorithm: u8::from(k.public_key().algorithm()),
                        key: k.public_key().public_bytes().to_vec(),
                        state: State::Waiting { until: now + ADD_HOLD_DOWN.max(ttl), vouched: vouchers.iter().map(|&(tag, _)| tag).collect() },
                        first_seen: now,
                        last_seen: now,
                    }),
                }
            }
            // Not listed: a trusted key is missing, and still trusted; a
            // waiting key's wait is over, and starts again if it comes back.
            self.held.retain_mut(|h| {
                if listed.iter().any(|k| h.is(k)) {
                    return true;
                }
                match h.state {
                    State::Trusted => {
                        h.state = State::Missing;
                        true
                    }
                    State::Waiting { .. } => false,
                    State::Missing | State::Revoked => true,
                }
            });
        }

        // A wait every one of whose vouchers has since been revoked ends.
        let revoked: Vec<u16> = self.held.iter().filter(|h| h.state == State::Revoked).filter_map(Held::tag).collect();
        self.held.retain(|h| !matches!(&h.state, State::Waiting { vouched, .. } if vouched.iter().all(|tag| revoked.contains(tag))));

        seen.trusted_changed = self.trusted_keys() != trusted_before;
        seen.changed = self.states() != states_before;
        seen
    }

    /// Written down, one key to a line.
    pub(crate) fn written(&self) -> String {
        let mut out = String::from(
            "# The root's keys as this resolver holds them (RFC 5011). Written by\n\
             # resolvelab, read when it starts. One key to a line: state, algorithm,\n\
             # first seen, last seen (seconds since 1970), trusted from and the tags\n\
             # that vouched for it (while waiting), the public key in hex.\n",
        );
        for h in &self.held {
            let (state, until, vouched) = match &h.state {
                State::Trusted => ("trusted", "-".to_string(), "-".to_string()),
                State::Missing => ("missing", "-".to_string(), "-".to_string()),
                State::Waiting { until, vouched } => ("waiting", until.to_string(), vouched.iter().map(u16::to_string).collect::<Vec<_>>().join(",")),
                State::Revoked => ("revoked", "-".to_string(), "-".to_string()),
            };
            let hex: String = h.key.iter().map(|b| format!("{b:02x}")).collect();
            out.push_str(&format!("{state} {} {} {} {until} {vouched} {hex}\n", h.algorithm, h.first_seen, h.last_seen));
        }
        out
    }

    /// Read back what `written` wrote. `None` if any line is not one.
    pub(crate) fn read(text: &str) -> Option<Self> {
        let mut held = Vec::new();
        for line in text.lines().filter(|l| !l.starts_with('#') && !l.trim().is_empty()) {
            let words: Vec<&str> = line.split(' ').collect();
            let [state, algorithm, first_seen, last_seen, until, vouched, hex] = words.as_slice() else { return None };
            let state = match *state {
                "trusted" => State::Trusted,
                "missing" => State::Missing,
                "revoked" => State::Revoked,
                "waiting" => State::Waiting {
                    until: until.parse().ok()?,
                    vouched: vouched.split(',').map(|t| t.parse().ok()).collect::<Option<Vec<u16>>>()?,
                },
                _ => return None,
            };
            if hex.len() % 2 != 0 || hex.is_empty() {
                return None;
            }
            let key = (0..hex.len() / 2).map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).ok()).collect::<Option<Vec<u8>>>()?;
            held.push(Held { algorithm: algorithm.parse().ok()?, key, state, first_seen: first_seen.parse().ok()?, last_seen: last_seen.parse().ok()? });
        }
        Some(Self { held })
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use hickory_net::proto::dnssec::crypto::Ed25519SigningKey;
    use hickory_net::proto::dnssec::rdata::sig::SigInput;
    use hickory_net::proto::dnssec::{SigningKey, TBS};
    use hickory_net::proto::op::{MessageType, OpCode};
    use hickory_net::proto::rr::SerialNumber;

    /// When the tests' root signs; any time will do.
    const T0: u64 = 1_800_000_000;

    /// A key of a made-up root, Ed25519.
    pub(crate) struct Key(Ed25519SigningKey);

    impl Key {
        pub(crate) fn new() -> Self {
            Self(Ed25519SigningKey::from_pkcs8(&Ed25519SigningKey::generate_pkcs8().unwrap()).unwrap())
        }

        pub(crate) fn dnskey(&self, revoked: bool) -> DNSKEY {
            DNSKEY::new(true, true, revoked, self.0.to_public_key().unwrap())
        }

        pub(crate) fn held(&self, state: State) -> Held {
            let k = self.dnskey(false);
            Held { algorithm: u8::from(k.public_key().algorithm()), key: k.public_key().public_bytes().to_vec(), state, first_seen: 0, last_seen: 0 }
        }
    }

    /// The root's key set listing `listed` (each revoked or not), signed
    /// by `signers` (as each is listed), good from a day before `at` to
    /// twenty days after, with this TTL.
    pub(crate) fn key_set(listed: &[(&Key, bool)], signers: &[(&Key, bool)], at: u64, ttl: u32) -> Message {
        let root = Name::root();
        let records: Vec<Record> = listed.iter().map(|(k, revoked)| Record::from_rdata(root.clone(), ttl, RData::DNSSEC(DNSSECRData::DNSKEY(k.dnskey(*revoked))))).collect();
        let mut message = Message::new(0, MessageType::Response, OpCode::Query);
        message.answers = records.clone();
        for (k, revoked) in signers {
            let input = SigInput {
                type_covered: RecordType::DNSKEY,
                algorithm: Algorithm::ED25519,
                num_labels: 0,
                original_ttl: ttl,
                sig_expiration: SerialNumber::new((at + 20 * DAY) as u32),
                sig_inception: SerialNumber::new((at - DAY) as u32),
                key_tag: k.dnskey(*revoked).calculate_key_tag().unwrap(),
                signer_name: root.clone(),
            };
            let tbs = TBS::from_input(&root, DNSClass::IN, &input, records.iter()).unwrap();
            let signature = k.0.sign(&tbs).unwrap();
            message.answers.push(Record::from_rdata(root.clone(), ttl, RData::DNSSEC(DNSSECRData::RRSIG(RRSIG::from_sig(input, signature)))));
        }
        message
    }

    fn trusted(keys: &RootKeys) -> usize {
        keys.held.iter().filter(|h| h.trusted()).count()
    }

    /// **A new key is trusted only when seen again thirty days on**, in a
    /// set a trusted key signs (RFC 5011, 2.2 and 2.4.1).
    #[test]
    fn a_new_root_key_is_trusted_when_seen_again_thirty_days_on() {
        let (a, b) = (Key::new(), Key::new());
        let mut keys = RootKeys { held: vec![a.held(State::Trusted)] };
        let both = |at| key_set(&[(&a, false), (&b, false)], &[(&a, false)], at, 172_800);
        let seen = keys.observe(&both(T0), T0);
        assert_eq!(seen, Seen { set: true, checked: true, trusted_changed: false, changed: true, look_again_in: DAY });
        // Asked for again: half the TTL of two days, sooner than half the twenty days the signature has left.
        assert!(matches!(keys.held[1].state, State::Waiting { until, .. } if until == T0 + 30 * DAY));
        // Seen again at 29 days: still waiting.
        keys.observe(&both(T0 + 29 * DAY), T0 + 29 * DAY);
        assert_eq!(trusted(&keys), 1);
        // At 30 days: trusted.
        let seen = keys.observe(&both(T0 + 30 * DAY), T0 + 30 * DAY);
        assert!(seen.trusted_changed);
        assert_eq!(keys.held[1].state, State::Trusted);
        assert_eq!(keys.trusted().len(), 2);
        // A set's TTL longer than thirty days sets the wait instead.
        let mut keys = RootKeys { held: vec![a.held(State::Trusted)] };
        keys.observe(&key_set(&[(&a, false), (&b, false)], &[(&a, false)], T0, 40 * DAY as u32), T0);
        assert!(matches!(keys.held[1].state, State::Waiting { until, .. } if until == T0 + 40 * DAY));
    }

    /// **A checked set without the waiting key ends its wait**, and it
    /// starts again from nothing if the key comes back (2.2).
    #[test]
    fn a_new_key_missing_from_a_checked_set_starts_its_wait_again() {
        let (a, b) = (Key::new(), Key::new());
        let mut keys = RootKeys { held: vec![a.held(State::Trusted)] };
        keys.observe(&key_set(&[(&a, false), (&b, false)], &[(&a, false)], T0, 3600), T0);
        let seen = keys.observe(&key_set(&[(&a, false)], &[(&a, false)], T0 + 10 * DAY, 3600), T0 + 10 * DAY);
        assert!(seen.changed);
        assert_eq!(keys.held.len(), 1, "the wait ended");
        keys.observe(&key_set(&[(&a, false), (&b, false)], &[(&a, false)], T0 + 31 * DAY, 3600), T0 + 31 * DAY);
        assert!(matches!(keys.held[1].state, State::Waiting { until, .. } if until == T0 + 61 * DAY), "{:?}", keys.held[1].state);
    }

    /// **Revoked: at once and for good** (2.1), by the key's own
    /// signature; and a wait it alone vouched for ends with it.
    #[test]
    fn a_revoked_root_key_is_dropped_at_once_and_for_good() {
        let (a, b, c) = (Key::new(), Key::new(), Key::new());
        let mut keys = RootKeys { held: vec![a.held(State::Trusted), b.held(State::Trusted)] };
        // C waits, vouched for by A alone (B listed, not signing).
        keys.observe(&key_set(&[(&a, false), (&b, false), (&c, false)], &[(&a, false)], T0, 3600), T0);
        assert_eq!(keys.held.len(), 3);
        // A revoked, signing with its revoked self; B signs too.
        let seen = keys.observe(&key_set(&[(&a, true), (&b, false), (&c, false)], &[(&a, true), (&b, false)], T0 + DAY, 3600), T0 + DAY);
        assert!(seen.trusted_changed);
        assert_eq!(keys.held[0].state, State::Revoked);
        assert_eq!(keys.held.len(), 2, "C's wait, vouched for by A alone, ended");
        assert_eq!(keys.trusted().len(), 1);
        // A listed again unrevoked and signing: still revoked.
        keys.observe(&key_set(&[(&a, false), (&b, false)], &[(&a, false), (&b, false)], T0 + 2 * DAY, 3600), T0 + 2 * DAY);
        assert_eq!(keys.held[0].state, State::Revoked);
        // Revoked with a signature by another key only: not revoked.
        let mut keys = RootKeys { held: vec![a.held(State::Trusted), b.held(State::Trusted)] };
        keys.observe(&key_set(&[(&a, true), (&b, false)], &[(&b, false)], T0, 3600), T0);
        assert_ne!(keys.held[0].state, State::Revoked);
    }

    /// **Nothing is believed from a set no trusted key signs**: a key
    /// that signs only itself in, or a trusted key's signature out of
    /// date, adds nothing.
    #[test]
    fn a_set_no_trusted_key_signs_changes_nothing() {
        let (a, c) = (Key::new(), Key::new());
        let mut keys = RootKeys { held: vec![a.held(State::Trusted)] };
        let seen = keys.observe(&key_set(&[(&a, false), (&c, false)], &[(&c, false)], T0, 3600), T0);
        assert_eq!(seen, Seen { set: true, ..Seen::default() });
        assert_eq!(keys.held.len(), 1);
        let seen = keys.observe(&key_set(&[(&a, false), (&c, false)], &[(&a, false)], T0, 3600), T0 + 30 * DAY);
        assert!(!seen.checked, "signed by A, but out of date");
        assert_eq!(keys.held.len(), 1);
    }

    /// **A trusted key no longer listed stays trusted** until revoked.
    #[test]
    fn a_trusted_key_no_longer_listed_is_still_trusted() {
        let (a, b) = (Key::new(), Key::new());
        let mut keys = RootKeys { held: vec![a.held(State::Trusted), b.held(State::Trusted)] };
        let seen = keys.observe(&key_set(&[(&b, false)], &[(&b, false)], T0, 3600), T0);
        assert!(seen.changed && !seen.trusted_changed);
        assert_eq!(keys.held[0].state, State::Missing);
        assert_eq!(keys.trusted().len(), 2);
    }

    #[test]
    fn what_is_held_is_written_and_read_back() {
        let (a, b, c, d) = (Key::new(), Key::new(), Key::new(), Key::new());
        let keys = RootKeys {
            held: vec![a.held(State::Trusted), b.held(State::Missing), c.held(State::Waiting { until: T0, vouched: vec![1, 65535] }), d.held(State::Revoked)],
        };
        assert_eq!(RootKeys::read(&keys.written()), Some(keys.clone()));
        assert_eq!(RootKeys::read("trusted 8 0 0 - - zz"), None);
        assert_eq!(RootKeys::read("valid 8 0 0 - - 00"), None);
        assert_eq!(RootKeys::read(&RootKeys::built_in().written()).unwrap(), RootKeys::built_in());
    }

    /// The root's real key set, recorded with `ietf-a` (2026-12-01): the
    /// keys built in check it, and nothing changes. Held with only the
    /// older key (20326, which the set still lists but no longer signs
    /// with): not checked. That is a copy that was never told of the
    /// newer key, and the case IANA's file is for.
    #[test]
    fn the_real_root_key_set_is_checked_by_the_keys_built_in() {
        let text = include_str!("recorded/ietf-a.txt");
        let time: u64 = text.lines().find_map(|l| l.strip_prefix("time ")).unwrap().parse().unwrap();
        let hex = text.lines().find_map(|l| l.strip_prefix(". 48 1 1 ")).unwrap();
        let bytes: Vec<u8> = (0..hex.len() / 2).map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap()).collect();
        let answer = Message::from_vec(&bytes).unwrap();
        let mut keys = RootKeys::built_in();
        let seen = keys.observe(&answer, time);
        assert_eq!((seen.set, seen.checked, seen.trusted_changed, seen.changed), (true, true, false, false));
        assert_eq!(seen.look_again_in, DAY, "the root's set: a TTL of two days");
        assert!(keys.held.iter().all(|h| h.state == State::Trusted && h.last_seen == time));
        let older = RootKeys { held: keys.held.iter().filter(|h| h.tag() == Some(20326)).cloned().collect() };
        assert_eq!(older.held.len(), 1);
        let mut older = older;
        assert!(!older.observe(&answer, time).checked);
    }
}
