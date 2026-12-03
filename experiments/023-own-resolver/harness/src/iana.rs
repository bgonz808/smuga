//! The root's keys learnt anew from IANA's file (RFC 9718), when no key
//! held can check the root's key set any more: a copy that was not run
//! or updated through a whole change of keys, or one whose every key was
//! revoked. The owner (2026-12-02): believe the file only if both the
//! HTTPS certificate of data.iana.org and ICANN's signature on the file
//! hold, take a key from it only if the root's set is signed by that key,
//! and say so.
//!
//! - The file (`root-anchors.xml`) lists the root's keys past, present
//!   and to come, each by its digest (a DS record's), with the dates it
//!   may be used between (RFC 9718, 2; 4.1.1: "SHOULD NOT use a
//!   KeyDigest outside of the time range"), and sometimes the key
//!   itself, in which case the digest must be the key's (4.1.2: "MUST NOT
//!   use that KeyDigest as a trust anchor" otherwise).
//! - Its signature (`root-anchors.p7s`) is CMS (RFC 5652), detached,
//!   chaining to ICANN's own authority, which one must "have received ...
//!   in a trusted out-of-band fashion" (3.2). Ours are built in
//!   (`icann/`): ICANN Root CA (2009 to 2029, which signs the file today)
//!   and ICANN Root CA v2 (2025 to 2045), fetched from IANA on 2026-12-02
//!   and found byte for byte the same as those built into Unbound's
//!   `unbound-anchor` (its source on GitHub, read the same day). Checked
//!   with Windows' own cryptography (crypt32), trusting those two roots
//!   and nothing else on this computer.
//! - A key is taken only from the root's key set as it comes (any
//!   resolver's word for it), only if its digest is one the file gives
//!   for now, and only if that key signs the set itself, in date.

use std::ptr::{null, null_mut};

use hickory_net::proto::dnssec::rdata::{DNSSECRData, DNSKEY};
use hickory_net::proto::dnssec::{Algorithm, DigestType, PublicKey, PublicKeyBuf, Verifier};
use hickory_net::proto::op::Message;
use hickory_net::proto::rr::{DNSClass, Name, RData, Record, RecordType};
use windows_sys::Win32::Security::Cryptography::{
    CertAddEncodedCertificateToStore, CertCloseStore, CertCreateCertificateChainEngine, CertFreeCertificateChain, CertFreeCertificateChainEngine,
    CertFreeCertificateContext, CertGetCertificateChain, CertOpenStore, CertVerifyCertificateChainPolicy, CryptGetMessageCertificates,
    CryptVerifyDetachedMessageSignature, CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL, CERT_CHAIN_CONTEXT, CERT_CHAIN_ENGINE_CONFIG, CERT_CHAIN_PARA,
    CERT_CHAIN_POLICY_BASE, CERT_CHAIN_POLICY_PARA, CERT_CHAIN_POLICY_STATUS, CERT_CONTEXT, CERT_STORE_ADD_ALWAYS, CERT_STORE_PROV_MEMORY,
    CRYPT_VERIFY_MESSAGE_PARA, PKCS_7_ASN_ENCODING, X509_ASN_ENCODING,
};

use crate::roots::{Held, RootKeys, State};

/// ICANN's authorities, the only ones a signature on IANA's file may
/// chain to. SHA-256 of each: `aee89906...603d` (ICANN Root CA) and
/// `d8eee1b7...bfc3` (v2); a test holds them to it.
pub(crate) const ICANN_ROOTS: [&[u8]; 2] = [include_bytes!("icann/icann-root-ca.der"), include_bytes!("icann/icann-root-ca-v2.der")];

pub(crate) const HOST: &str = "data.iana.org";
pub(crate) const FILE: &str = "/root-anchors/root-anchors.xml";
pub(crate) const SIGNATURE: &str = "/root-anchors/root-anchors.p7s";

/// One `KeyDigest` of the file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct KeyDigest {
    pub(crate) valid_from: u64,
    pub(crate) valid_until: Option<u64>,
    pub(crate) key_tag: u16,
    pub(crate) algorithm: u8,
    pub(crate) digest_type: u8,
    pub(crate) digest: Vec<u8>,
    /// The key itself, if the file gives it: (flags, public key).
    pub(crate) key: Option<(u16, Vec<u8>)>,
}

impl KeyDigest {
    pub(crate) fn valid_at(&self, now: u64) -> bool {
        self.valid_from <= now && self.valid_until.is_none_or(|until| now < until)
    }
}

/// The file read: its `KeyDigest`s, for the root (`<Zone>.</Zone>`).
/// `None` if it is not one (another zone, an element missing or not a
/// number, a digest not in hexadecimal, a date not a date).
pub(crate) fn read(xml: &str) -> Option<Vec<KeyDigest>> {
    if element(xml, "Zone")?.trim() != "." {
        return None;
    }
    let mut digests = Vec::new();
    let mut rest = xml;
    while let Some(start) = rest.find("<KeyDigest ") {
        let tail = &rest[start..];
        let end = tail.find("</KeyDigest>")?;
        let block = &tail[..end];
        let opening = &block[..block.find('>')?];
        let key = match (element(block, "PublicKey"), element(block, "Flags")) {
            (Some(key), Some(flags)) => Some((flags.trim().parse().ok()?, base64(key.trim())?)),
            (None, None) => None,
            _ => return None,
        };
        digests.push(KeyDigest {
            valid_from: date(attribute(opening, "validFrom")?)?,
            valid_until: match attribute(opening, "validUntil") {
                Some(until) => Some(date(until)?),
                None => None,
            },
            key_tag: element(block, "KeyTag")?.trim().parse().ok()?,
            algorithm: element(block, "Algorithm")?.trim().parse().ok()?,
            digest_type: element(block, "DigestType")?.trim().parse().ok()?,
            digest: hex(element(block, "Digest")?.trim())?,
            key,
        });
        rest = &tail[end..];
    }
    (!digests.is_empty()).then_some(digests)
}

fn element<'a>(xml: &'a str, name: &str) -> Option<&'a str> {
    let open = format!("<{name}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&format!("</{name}>"))?;
    Some(&xml[start..start + end])
}

fn attribute<'a>(opening: &'a str, name: &str) -> Option<&'a str> {
    let key = format!(" {name}=\"");
    let start = opening.find(&key)? + key.len();
    let end = opening[start..].find('"')?;
    Some(&opening[start..start + end])
}

fn hex(text: &str) -> Option<Vec<u8>> {
    if text.len() % 2 != 0 || text.is_empty() {
        return None;
    }
    (0..text.len() / 2).map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).ok()).collect()
}

fn base64(text: &str) -> Option<Vec<u8>> {
    let value = |c: u8| match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    };
    let text = text.trim_end_matches('=').as_bytes();
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0);
    for &c in text {
        acc = (acc << 6) | value(c)? as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

/// An XML date and time (`2024-07-18T00:00:00+00:00`, or with `Z`) in
/// seconds since 1970.
fn date(text: &str) -> Option<u64> {
    let b = text.as_bytes();
    if b.len() < 20 || b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' || b[16] != b':' {
        return None;
    }
    let number = |from: usize, to: usize| text.get(from..to)?.parse::<i64>().ok();
    let (y, m, d) = (number(0, 4)?, number(5, 7)?, number(8, 10)?);
    let (hh, mm, ss) = (number(11, 13)?, number(14, 16)?, number(17, 19)?);
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) || hh > 23 || mm > 59 || ss > 60 {
        return None;
    }
    let offset = match &text[19..] {
        "Z" => 0,
        zone if zone.len() == 6 && (zone.starts_with('+') || zone.starts_with('-')) && &zone[3..4] == ":" => {
            let minutes = number(20, 22)? * 60 + number(23, 25)?;
            if zone.starts_with('+') { minutes * 60 } else { -minutes * 60 }
        }
        _ => return None,
    };
    // Days from 1970-01-01 to y-m-d (Howard Hinnant's days_from_civil).
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    u64::try_from(days * 86_400 + hh * 3600 + mm * 60 + ss - offset).ok()
}

/// The detached CMS signature `p7s` holds over `content`, and its
/// signer's certificate chains to one of `roots` and to nothing else.
/// Windows' own cryptography (crypt32): the signature with
/// `CryptVerifyDetachedMessageSignature`; the chain with an engine whose
/// only roots are `roots` ("exclusive root"), the certificates carried
/// in the signature as the only others, nothing fetched from the
/// network, and the base policy. Revocation is not looked at.
pub(crate) fn signed_by_icann(content: &[u8], p7s: &[u8], roots: &[&[u8]]) -> Result<(), String> {
    let encoding = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
    // Each handle is let go however this returns.
    struct Signer(*mut CERT_CONTEXT);
    impl Drop for Signer {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { CertFreeCertificateContext(self.0) };
            }
        }
    }
    struct Store(*mut core::ffi::c_void);
    impl Drop for Store {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { CertCloseStore(self.0, 0) };
            }
        }
    }
    struct Engine(*mut core::ffi::c_void);
    impl Drop for Engine {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { CertFreeCertificateChainEngine(self.0) };
            }
        }
    }
    struct Chain(*mut CERT_CHAIN_CONTEXT);
    impl Drop for Chain {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { CertFreeCertificateChain(self.0) };
            }
        }
    }
    let (Ok(content_length), Ok(p7s_length)) = (u32::try_from(content.len()), u32::try_from(p7s.len())) else {
        return Err("too long".into());
    };
    unsafe {
        let para = CRYPT_VERIFY_MESSAGE_PARA {
            cbSize: size_of::<CRYPT_VERIFY_MESSAGE_PARA>() as u32,
            dwMsgAndCertEncodingType: encoding,
            hCryptProv: 0,
            pfnGetSignerCertificate: None,
            pvGetArg: null_mut(),
        };
        let mut signer = Signer(null_mut());
        let parts = [content.as_ptr()];
        let lengths = [content_length];
        if CryptVerifyDetachedMessageSignature(&para, 0, p7s.as_ptr(), p7s_length, 1, parts.as_ptr(), lengths.as_ptr(), &mut signer.0) == 0 {
            return Err(format!("the signature does not hold over the file ({})", std::io::Error::last_os_error()));
        }
        let carried = Store(CryptGetMessageCertificates(encoding, 0, 0, p7s.as_ptr(), p7s_length));
        if carried.0.is_null() {
            return Err("the certificates in the signature cannot be read".into());
        }
        let trusted = Store(CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, null()));
        if trusted.0.is_null() {
            return Err("no store for ICANN's roots".into());
        }
        for root in roots {
            if CertAddEncodedCertificateToStore(trusted.0, X509_ASN_ENCODING, root.as_ptr(), root.len() as u32, CERT_STORE_ADD_ALWAYS, null_mut()) == 0 {
                return Err("one of ICANN's roots cannot be read".into());
            }
        }
        let config = CERT_CHAIN_ENGINE_CONFIG { cbSize: size_of::<CERT_CHAIN_ENGINE_CONFIG>() as u32, hExclusiveRoot: trusted.0, ..Default::default() };
        let mut engine = Engine(null_mut());
        if CertCreateCertificateChainEngine(&config, &mut engine.0) == 0 {
            return Err(format!("no chain engine ({})", std::io::Error::last_os_error()));
        }
        let chain_para = CERT_CHAIN_PARA { cbSize: size_of::<CERT_CHAIN_PARA>() as u32, ..core::mem::zeroed() };
        let mut chain = Chain(null_mut());
        if CertGetCertificateChain(engine.0, signer.0, null(), carried.0, &chain_para, CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL, null(), &mut chain.0) == 0 {
            return Err(format!("no chain for the signer ({})", std::io::Error::last_os_error()));
        }
        let policy = CERT_CHAIN_POLICY_PARA { cbSize: size_of::<CERT_CHAIN_POLICY_PARA>() as u32, ..Default::default() };
        let mut status = CERT_CHAIN_POLICY_STATUS { cbSize: size_of::<CERT_CHAIN_POLICY_STATUS>() as u32, ..Default::default() };
        if CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_BASE, chain.0, &policy, &mut status) == 0 || status.dwError != 0 {
            return Err(format!("the signer's certificate does not chain to ICANN's roots (0x{:08x})", status.dwError));
        }
        // And the chain's last certificate is one of ours, byte for byte.
        let simple = *(*chain.0).rgpChain;
        let count = (*simple).cElement as usize;
        let top = (*(*(*simple).rgpElement.add(count - 1))).pCertContext;
        let encoded = std::slice::from_raw_parts((*top).pbCertEncoded, (*top).cbCertEncoded as usize);
        if !roots.contains(&encoded) {
            return Err("the chain ends at a root that is not ICANN's".into());
        }
    }
    Ok(())
}

/// The keys of the root's key set in `answer` that the file vouches for
/// now and that sign the set themselves, in date, taken on as trusted
/// (and as no longer revoked: the file is the word that replaces the
/// chain). The tags of those taken on.
pub(crate) fn learn(keys: &mut RootKeys, file: &[KeyDigest], answer: &Message, now: u64) -> Vec<u16> {
    let root = Name::root();
    let records: Vec<Record> = answer.answers.iter().filter(|r| r.name == root && r.dns_class == DNSClass::IN && r.record_type() == RecordType::DNSKEY).cloned().collect();
    let mut learnt = Vec::new();
    for record in &records {
        let RData::DNSSEC(DNSSECRData::DNSKEY(k)) = &record.data else { continue };
        // A key for signing keys, not revoked.
        if k.flags() & 0x0181 != 0x0101 {
            continue;
        }
        let Ok(tag) = k.calculate_key_tag() else { continue };
        let vouched = file.iter().any(|d| {
            d.valid_at(now)
                && d.key_tag == tag
                && d.algorithm == u8::from(k.public_key().algorithm())
                && d.digest_type == 2
                && k.to_digest(&root, DigestType::SHA256).is_ok_and(|digest| digest.as_ref() == d.digest.as_slice())
                && match &d.key {
                    // RFC 9718, 4.1.2: a key given must be the one digested.
                    Some((flags, key)) => DNSKEY::with_flags(*flags, PublicKeyBuf::new(key.clone(), Algorithm::from_u8(d.algorithm)))
                        .to_digest(&root, DigestType::SHA256)
                        .is_ok_and(|digest| digest.as_ref() == d.digest.as_slice()),
                    None => true,
                }
        });
        if !vouched {
            continue;
        }
        let signs = answer.answers.iter().filter(|r| r.name == root).any(|r| match &r.data {
            RData::DNSSEC(DNSSECRData::RRSIG(s)) => {
                let i = s.input();
                i.type_covered == RecordType::DNSKEY
                    && i.key_tag == tag
                    && i.algorithm == k.public_key().algorithm()
                    && i.sig_inception.get() as u64 <= now
                    && now <= i.sig_expiration.get() as u64
                    && k.verify_rrsig(&root, DNSClass::IN, s, records.iter()).is_ok()
            }
            _ => false,
        });
        if !signs {
            continue;
        }
        let (algorithm, key) = (u8::from(k.public_key().algorithm()), k.public_key().public_bytes().to_vec());
        match keys.held.iter_mut().find(|h| h.algorithm == algorithm && h.key == key) {
            Some(h) => {
                h.state = State::Trusted;
                h.last_seen = now;
            }
            None => keys.held.push(Held { algorithm, key, state: State::Trusted, first_seen: now, last_seen: now }),
        }
        learnt.push(tag);
    }
    learnt
}

#[cfg(test)]
mod tests {
    use super::*;

    const XML: &str = include_str!("recorded/iana/root-anchors.xml");
    const P7S: &[u8] = include_bytes!("recorded/iana/root-anchors.p7s");

    /// The root's key set recorded with `ietf-a` (2026-12-01), and when.
    fn real_root_set() -> (Message, u64) {
        let text = include_str!("recorded/ietf-a.txt");
        let time: u64 = text.lines().find_map(|l| l.strip_prefix("time ")).unwrap().parse().unwrap();
        let hex_text = text.lines().find_map(|l| l.strip_prefix(". 48 1 1 ")).unwrap();
        (Message::from_vec(&hex(hex_text).unwrap()).unwrap(), time)
    }

    #[test]
    fn icanns_roots_are_the_ones_checked_against_two_sources() {
        let sha256 = |b: &[u8]| hickory_net::proto::dnssec::crypto::Digest::from_iter([b], DigestType::SHA256).unwrap().as_ref().iter().map(|x| format!("{x:02x}")).collect::<String>();
        assert_eq!(sha256(ICANN_ROOTS[0]), "aee89906d7cc60c5e151f3bb923abf8a1b28dc855d5e2127cb524ead4aad603d");
        assert_eq!(sha256(ICANN_ROOTS[1]), "d8eee1b74208b8163e1c2b990f82dd9f752236ba130c92939e7728ea464ebfc3");
    }

    /// IANA's file as published on 2026-12-02: 19036 until 2019, 20326
    /// and 38696 from 2017 and 2024 with no end, the last two with their
    /// keys, whose digests are theirs.
    #[test]
    fn ianas_file_is_read_with_its_dates() {
        let file = read(XML).unwrap();
        assert_eq!(file.iter().map(|d| d.key_tag).collect::<Vec<_>>(), vec![19036, 20326, 38696]);
        assert_eq!(file[0].valid_until, Some(date("2019-01-11T00:00:00+00:00").unwrap()));
        assert_eq!(date("2019-01-11T00:00:00+00:00"), Some(1_547_164_800));
        assert_eq!(date("2019-01-11T01:00:00+01:00"), Some(1_547_164_800));
        assert_eq!(date("2019-01-11T00:00:00Z"), Some(1_547_164_800));
        assert!(file[1].valid_until.is_none() && file[2].valid_until.is_none());
        assert!(file[1].key.is_some() && file[2].key.is_some());
        assert!(!file[0].valid_at(1_800_000_000) && file[2].valid_at(1_800_000_000) && !file[2].valid_at(1_700_000_000));
        assert_eq!(read(&XML.replace("<Zone>.</Zone>", "<Zone>example.</Zone>")), None);
        assert_eq!(read(&XML.replace("<KeyTag>20326</KeyTag>", "<KeyTag>twenty</KeyTag>")), None);
    }

    /// **ICANN's signature, checked with Windows' own cryptography against
    /// ICANN's roots alone.** The file as published holds; one hex digit
    /// changed does not; nor with the v2 root alone (today's chains to
    /// the first), nor with no root of ICANN's at all (none of this
    /// computer's own roots may stand in). The same as OpenSSL said.
    #[test]
    fn ianas_file_holds_with_icanns_signature_and_nothing_else_does() {
        assert_eq!(signed_by_icann(XML.as_bytes(), P7S, &ICANN_ROOTS), Ok(()));
        let changed = XML.replace("683D2D0A", "683D2D0B");
        assert!(signed_by_icann(changed.as_bytes(), P7S, &ICANN_ROOTS).is_err());
        assert!(signed_by_icann(XML.as_bytes(), P7S, &ICANN_ROOTS[1..]).is_err());
        assert!(signed_by_icann(XML.as_bytes(), P7S, &[]).is_err());
        let mut broken = P7S.to_vec();
        let at = broken.len() - 40;
        broken[at] ^= 1;
        assert!(signed_by_icann(XML.as_bytes(), &broken, &ICANN_ROOTS).is_err());
    }

    /// **A copy never told of the newer key learns it from the file.**
    /// Held: 20326 alone, which the root's set lists but no longer signs
    /// with. From the file: 38696, which signs the set; not 20326, which
    /// does not. Then the set is checked.
    #[test]
    fn a_copy_never_told_of_the_newer_key_learns_it_from_ianas_file() {
        let (answer, time) = real_root_set();
        let file = read(XML).unwrap();
        let mut keys = RootKeys::built_in();
        keys.held.retain(|h| h.tag() == Some(20326));
        assert!(!keys.clone().observe(&answer, time).checked);
        assert_eq!(learn(&mut keys, &file, &answer, time), vec![38696]);
        assert!(keys.observe(&answer, time).checked);
        // Holding nothing at all: the same, 38696 alone.
        let mut keys = RootKeys { held: Vec::new() };
        assert_eq!(learn(&mut keys, &file, &answer, time), vec![38696]);
    }

    /// **Only what the file vouches for now, and only a key that signs
    /// the set.** Dates moved so that 38696 is not yet valid, or no
    /// longer; its digest changed; its key in the file not the one
    /// digested; or the set out of date: nothing is learnt.
    #[test]
    fn nothing_is_learnt_that_the_file_does_not_vouch_for_now() {
        let (answer, time) = real_root_set();
        let learnt = |file: Vec<KeyDigest>, at: u64| learn(&mut RootKeys { held: Vec::new() }, &file, &answer, at);
        let file = read(XML).unwrap();
        let with = |f: &dyn Fn(&mut KeyDigest)| {
            let mut file = file.clone();
            f(&mut file[2]);
            file
        };
        assert_eq!(learnt(file.clone(), time), vec![38696]);
        assert!(learnt(with(&|d| d.valid_from = time + 1), time).is_empty(), "not yet valid");
        assert!(learnt(with(&|d| d.valid_until = Some(time)), time).is_empty(), "no longer valid");
        assert!(learnt(with(&|d| d.digest[0] ^= 1), time).is_empty(), "another digest");
        // Where the file gives no key, the digest alone stands between.
        assert_eq!(learnt(with(&|d| d.key = None), time), vec![38696]);
        assert!(
            learnt(
                with(&|d| {
                    d.key = None;
                    d.digest[0] ^= 1;
                }),
                time
            )
            .is_empty(),
            "another digest, and no key given"
        );
        assert!(learnt(with(&|d| d.key.as_mut().unwrap().1[10] ^= 1), time).is_empty(), "a key that is not the one digested");
        assert!(learnt(file, time + 365 * 86_400).is_empty(), "the set's signature out of date");
    }
}
