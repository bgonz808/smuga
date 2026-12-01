//! The stand-in against the real ring, on the same inputs.
//!
//! `ring` here is the stand-in (this crate); `real` is ring 0.17.14
//! from crates.io. Each test makes inputs (good ones, and good ones
//! damaged in the ways a forger or a broken zone would), puts each to
//! both, and fails unless both say the same. Where what should be said
//! is known beforehand (a good signature holds, one changed bit does
//! not), that is asserted too, so that two libraries refusing
//! everything would not pass.
//!
//! The inputs come from a generator with a fixed seed, so a failure
//! repeats.

use real::signature::KeyPair as _;

/// A small generator of repeatable numbers (xorshift64*). Not for
/// secrets: for test inputs.
struct Numbers(u64);

impl Numbers {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next() as u8).collect()
    }

    /// Bytes, fewer than `below` of them.
    fn some(&mut self, below: usize) -> Vec<u8> {
        let len = self.below(below);
        self.bytes(len)
    }
}

fn hex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    digits.chunks(2).map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap()).collect()
}

/// One bit of `bytes` changed.
fn with_a_bit_changed(bytes: &[u8], numbers: &mut Numbers) -> Vec<u8> {
    let mut out = bytes.to_vec();
    let at = numbers.below(out.len() * 8);
    out[at / 8] ^= 1 << (at % 8);
    out
}

/// `a - b`, both most significant byte first and equally long.
fn minus(a: &[u8], b: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; a.len()];
    let mut borrow = 0i16;
    for i in (0..a.len()).rev() {
        let d = a[i] as i16 - b[i] as i16 - borrow;
        out[i] = d.rem_euclid(256) as u8;
        borrow = (d < 0) as i16;
    }
    assert_eq!(borrow, 0);
    out
}

/// What both said, counted.
#[derive(Default)]
struct Said {
    held: u32,
    refused: u32,
}

impl Said {
    /// Both must say the same; and `expected`, where it is known.
    fn both(&mut self, what: &str, ours: bool, reals: bool, expected: Option<bool>) -> bool {
        assert_eq!(ours, reals, "{what}: the stand-in says {ours}, ring says {reals}");
        if let Some(expected) = expected {
            assert_eq!(ours, expected, "{what}");
        }
        if ours { self.held += 1 } else { self.refused += 1 }
        ours
    }
}

#[test]
fn digests_are_the_same() {
    let mut numbers = Numbers(0x5eed_0001);
    let pairs: [(&'static ring::digest::Algorithm, &'static real::digest::Algorithm); 4] = [
        (&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, &real::digest::SHA1_FOR_LEGACY_USE_ONLY),
        (&ring::digest::SHA256, &real::digest::SHA256),
        (&ring::digest::SHA384, &real::digest::SHA384),
        (&ring::digest::SHA512, &real::digest::SHA512),
    ];
    for (ours, reals) in pairs {
        assert_eq!(ours.output_len(), reals.output_len());
        for round in 0..300 {
            // Lengths around the hashes' block sizes, and some long.
            let len = match round {
                0..=140 => round,
                141..=280 => numbers.below(600),
                _ => numbers.below(70_000),
            };
            let data = numbers.bytes(len);
            let expected = real::digest::digest(reals, &data);
            assert_eq!(ring::digest::digest(ours, &data).as_ref(), expected.as_ref(), "{ours:?} of {len} bytes");
            // And fed in pieces.
            let mut context = ring::digest::Context::new(ours);
            let mut rest = &data[..];
            while !rest.is_empty() {
                let (piece, after) = rest.split_at(1 + numbers.below(rest.len()));
                context.update(piece);
                rest = after;
            }
            assert_eq!(context.finish().as_ref(), expected.as_ref(), "{ours:?} of {len} bytes, in pieces");
        }
    }
    // The empty input, which everybody knows the SHA-256 of.
    assert_eq!(
        ring::digest::digest(&ring::digest::SHA256, b"").as_ref(),
        hex("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
    );
}

#[test]
fn keyed_hashes_are_the_same() {
    let mut numbers = Numbers(0x5eed_0002);
    let pairs = [
        (ring::hmac::HMAC_SHA256, real::hmac::HMAC_SHA256),
        (ring::hmac::HMAC_SHA384, real::hmac::HMAC_SHA384),
        (ring::hmac::HMAC_SHA512, real::hmac::HMAC_SHA512),
        (ring::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, real::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY),
    ];
    for (ours, reals) in pairs {
        for round in 0..200 {
            // Keys shorter than, as long as and longer than a block.
            let secret_len = match round % 4 {
                0 => 0,
                1 => 1 + numbers.below(64),
                2 => 64 + numbers.below(70),
                _ => 128 + numbers.below(200),
            };
            let secret = numbers.bytes(secret_len);
            let data = numbers.some(1000);
            let our_key = ring::hmac::Key::new(ours, &secret);
            let real_key = real::hmac::Key::new(reals, &secret);
            let tag = ring::hmac::sign(&our_key, &data);
            assert_eq!(tag.as_ref(), real::hmac::sign(&real_key, &data).as_ref(), "key of {} bytes", secret.len());
            assert!(ring::hmac::verify(&our_key, &data, tag.as_ref()).is_ok());
            let wrong = with_a_bit_changed(tag.as_ref(), &mut numbers);
            assert!(ring::hmac::verify(&our_key, &data, &wrong).is_err());
            assert!(ring::hmac::verify(&our_key, &data, &tag.as_ref()[1..]).is_err());
        }
    }
}

/// The order of each curve's group, most significant byte first.
const P256_ORDER: &str = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551";
const P384_ORDER: &str = "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973";

#[test]
fn ecdsa_is_judged_the_same() {
    let rng = real::rand::SystemRandom::new();
    let mut numbers = Numbers(0x5eed_0003);
    let curves: [(_, &'static ring::signature::EcdsaVerificationAlgorithm, &'static real::signature::EcdsaVerificationAlgorithm, usize, &str); 2] = [
        (&real::signature::ECDSA_P256_SHA256_FIXED_SIGNING, &ring::signature::ECDSA_P256_SHA256_FIXED, &real::signature::ECDSA_P256_SHA256_FIXED, 32, P256_ORDER),
        (&real::signature::ECDSA_P384_SHA384_FIXED_SIGNING, &ring::signature::ECDSA_P384_SHA384_FIXED, &real::signature::ECDSA_P384_SHA384_FIXED, 48, P384_ORDER),
    ];
    for (signing, ours, reals, each, order) in curves {
        let order = hex(order);
        let mut said = Said::default();
        let mut put = |what: &str, key: &[u8], message: &[u8], signature: &[u8], expected: Option<bool>| {
            let o = ring::signature::UnparsedPublicKey::new(ours, key).verify(message, signature).is_ok();
            let r = real::signature::UnparsedPublicKey::new(reals, key).verify(message, signature).is_ok();
            said.both(&format!("P-{}: {what}", each * 8), o, r, expected)
        };
        for _ in 0..150 {
            let document = real::signature::EcdsaKeyPair::generate_pkcs8(signing, &rng).unwrap();
            let pair = real::signature::EcdsaKeyPair::from_pkcs8(signing, document.as_ref(), &rng).unwrap();
            let key = pair.public_key().as_ref().to_vec();
            let message = numbers.some(400);
            let signature = pair.sign(&rng, &message).unwrap().as_ref().to_vec();
            let (r, s) = signature.split_at(each);

            put("as signed", &key, &message, &signature, Some(true));
            put("a bit of the signature changed", &key, &message, &with_a_bit_changed(&signature, &mut numbers), Some(false));
            put("a bit of the key changed", &with_a_bit_changed(&key, &mut numbers), &message, &signature, Some(false));
            let mut other = message.clone();
            other.push(0);
            put("a byte added to the message", &key, &other, &signature, Some(false));
            // The other `s` that fits the same signature: order - s.
            // Both take it (DNSSEC does not ask for the lower one).
            put("the other s", &key, &message, &[r, &minus(&order, s)[..]].concat(), Some(true));
            put("r nought", &key, &message, &[&vec![0; each][..], s].concat(), Some(false));
            put("s nought", &key, &message, &[r, &vec![0; each][..]].concat(), Some(false));
            put("r the order", &key, &message, &[&order[..], s].concat(), Some(false));
            put("s the order", &key, &message, &[r, &order[..]].concat(), Some(false));
            put("r all ones", &key, &message, &[&vec![0xff; each][..], s].concat(), Some(false));
            put("a byte short", &key, &message, &signature[1..], Some(false));
            put("a byte long", &key, &message, &[&signature[..], &[0]].concat(), Some(false));
            put("no signature", &key, &message, &[], Some(false));
            // Keys that are not keys.
            put("the key without its first byte", &key[1..], &message, &signature, Some(false));
            let mut squeezed = key[..1 + each].to_vec();
            squeezed[0] = 2 + (key[2 * each] & 1);
            put("the key in its short form", &squeezed, &message, &signature, Some(false));
            let mut marked = key.clone();
            marked[0] = 6;
            put("the key marked otherwise", &marked, &message, &signature, Some(false));
            put("a point not on the curve", &[&[4u8][..], &numbers.bytes(2 * each)].concat(), &message, &signature, Some(false));
            put("the point of nothing but noughts", &[&[4u8][..], &vec![0; 2 * each]].concat(), &message, &signature, Some(false));
            put("no key", &[], &message, &signature, Some(false));
            // The other curve's key and signature lengths.
            put("lengths of the other curve", &[&[4u8][..], &numbers.bytes(2 * (80 - each))].concat(), &message, &numbers.bytes(2 * (80 - each)), Some(false));
        }
        println!("P-{}: {} held, {} refused, by both", each * 8, said.held, said.refused);
        assert_eq!((said.held, said.refused), (300, 2700));
    }
}

/// The order of Ed25519's group, least significant byte first.
const ED25519_ORDER: &str = "edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010";

#[test]
fn ed25519_is_judged_the_same() {
    let rng = real::rand::SystemRandom::new();
    let mut numbers = Numbers(0x5eed_0004);
    let mut said = Said::default();
    let mut put = |what: &str, key: &[u8], message: &[u8], signature: &[u8], expected: Option<bool>| {
        let o = ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, key).verify(message, signature).is_ok();
        let r = real::signature::UnparsedPublicKey::new(&real::signature::ED25519, key).verify(message, signature).is_ok();
        said.both(&format!("Ed25519: {what}"), o, r, expected)
    };

    // RFC 8032, section 7.1, the first two tests.
    put(
        "RFC 8032 test 1",
        &hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"),
        b"",
        &hex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155 5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"),
        Some(true),
    );
    put(
        "RFC 8032 test 2",
        &hex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"),
        &[0x72],
        &hex("92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da 085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"),
        Some(true),
    );

    let order = hex(ED25519_ORDER);
    for _ in 0..150 {
        let document = real::signature::Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let pair = real::signature::Ed25519KeyPair::from_pkcs8(document.as_ref()).unwrap();
        let key = pair.public_key().as_ref().to_vec();
        let message = numbers.some(400);
        let signature = pair.sign(&message).as_ref().to_vec();
        let (r, s) = signature.split_at(32);

        put("as signed", &key, &message, &signature, Some(true));
        put("a bit of the signature changed", &key, &message, &with_a_bit_changed(&signature, &mut numbers), Some(false));
        put("a bit of the key changed", &with_a_bit_changed(&key, &mut numbers), &message, &signature, Some(false));
        let mut other = message.clone();
        other.push(0);
        put("a byte added to the message", &key, &other, &signature, Some(false));
        // s plus the order: the same number to the arithmetic, another
        // spelling of the signature. Refused by both.
        let mut more = s.to_vec();
        let mut carry = 0u16;
        for i in 0..32 {
            let sum = more[i] as u16 + order[i] as u16 + carry;
            more[i] = sum as u8;
            carry = sum >> 8;
        }
        if carry == 0 {
            put("s plus the order", &key, &message, &[r, &more[..]].concat(), Some(false));
        }
        put("s the order", &key, &message, &[r, &order[..]].concat(), Some(false));
        put("s nought", &key, &message, &[r, &[0; 32][..]].concat(), Some(false));
        put("a byte short", &key, &message, &signature[1..], Some(false));
        put("a byte long", &key, &message, &[&signature[..], &[0]].concat(), Some(false));
        put("the key a byte short", &key[1..], &message, &signature, Some(false));
        put("the key a byte long", &[&key[..], &[0]].concat(), &message, &signature, Some(false));
        // Any 32 bytes as a key: about half are points at all.
        put("noise for a key", &numbers.bytes(32), &message, &signature, Some(false));
        put("noise for a signature", &key, &message, &numbers.bytes(64), None);
    }

    // Keys of small order, and keys spelt in ways that are not the one
    // proper way: nobody's real key, but what somebody might publish to
    // see what a validator does. With R the neutral point and s nought,
    // the check comes to "is [h]A the neutral point", which a key of
    // order 1, 2, 4 or 8 can pass. What matters here is that the two
    // libraries say the same of each.
    let neutral = hex("0100000000000000000000000000000000000000000000000000000000000000");
    let odd_keys = [
        ("the neutral point", "0100000000000000000000000000000000000000000000000000000000000000"),
        ("order 2", "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
        ("order 4", "0000000000000000000000000000000000000000000000000000000000000000"),
        ("order 4, the other", "0000000000000000000000000000000000000000000000000000000000000080"),
        ("order 8", "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"),
        ("order 8, the other", "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"),
        ("the neutral point with its sign bit set", "0100000000000000000000000000000000000000000000000000000000000080"),
        ("the neutral point spelt as the modulus plus one", "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
        ("order 2 spelt with its sign bit set", "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
        ("the modulus itself", "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
        ("all ones", "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
    ];
    let mut odd = Vec::new();
    for (what, key) in odd_keys {
        let key = hex(key);
        for message in [&b""[..], b"a", b"ab", b"abc", b"abcd", b"abcde", b"abcdef", b"abcdefg"] {
            for r in [&neutral[..], &key[..]] {
                let signature = [r, &[0u8; 32][..]].concat();
                if put(what, &key, message, &signature, None) && !odd.contains(&what) {
                    odd.push(what);
                }
            }
        }
    }
    println!("Ed25519: {} held, {} refused, by both; odd keys that passed some check, by both: {odd:?}", said.held, said.refused);
}

mod rsa_by_windows {
    //! RSA keys and signatures for the test, made by Windows (ring
    //! makes no RSA keys). Private keys never leave Windows' handle.

    use std::ptr;
    use windows_sys::Win32::Security::Cryptography as c;

    pub struct Pair {
        handle: c::BCRYPT_KEY_HANDLE,
        pub n: Vec<u8>,
        pub e: Vec<u8>,
    }

    impl Pair {
        pub fn new(bits: u32) -> Self {
            let mut handle = ptr::null_mut();
            unsafe {
                assert_eq!(c::BCryptGenerateKeyPair(c::BCRYPT_RSA_ALG_HANDLE, &mut handle, bits, 0), 0);
                assert_eq!(c::BCryptFinalizeKeyPair(handle, 0), 0);
                let mut blob = vec![0u8; 24 + 16 + bits as usize / 8 + 16];
                let mut len = 0u32;
                assert_eq!(c::BCryptExportKey(handle, ptr::null_mut(), c::BCRYPT_RSAPUBLIC_BLOB, blob.as_mut_ptr(), blob.len() as u32, &mut len, 0), 0);
                let field = |i: usize| u32::from_le_bytes(blob[i * 4..i * 4 + 4].try_into().unwrap()) as usize;
                let (e_len, n_len) = (field(2), field(3));
                let e = blob[24..24 + e_len].to_vec();
                let n = blob[24 + e_len..24 + e_len + n_len].to_vec();
                Self { handle, n, e }
            }
        }

        /// PKCS#1 v1.5 over `hash`. With a name, Windows writes the
        /// usual record of which hash before it; with none, `hash` is
        /// padded as it stands, so the caller can write that record
        /// itself, properly or not.
        pub fn sign(&self, name: Option<&[u16]>, hash: &[u8]) -> Vec<u8> {
            let info = c::BCRYPT_PKCS1_PADDING_INFO { pszAlgId: name.map_or(ptr::null(), |n| n.as_ptr()) };
            let mut out = vec![0u8; self.n.len()];
            let mut len = 0u32;
            let status = unsafe {
                c::BCryptSignHash(self.handle, &info as *const _ as *const _, hash.as_ptr(), hash.len() as u32, out.as_mut_ptr(), out.len() as u32, &mut len, c::BCRYPT_PAD_PKCS1)
            };
            assert_eq!(status, 0, "Windows would not sign: {status:#x}");
            out.truncate(len as usize);
            out
        }

        /// The other padding (PSS), which must not pass as PKCS#1 v1.5.
        pub fn sign_pss(&self, name: &[u16], hash: &[u8]) -> Vec<u8> {
            // A salt as long as the hash, or as long as the key has room for.
            let salt = hash.len().min(self.n.len() - hash.len() - 2);
            let info = c::BCRYPT_PSS_PADDING_INFO { pszAlgId: name.as_ptr(), cbSalt: salt as u32 };
            let mut out = vec![0u8; self.n.len()];
            let mut len = 0u32;
            let status = unsafe {
                c::BCryptSignHash(self.handle, &info as *const _ as *const _, hash.as_ptr(), hash.len() as u32, out.as_mut_ptr(), out.len() as u32, &mut len, c::BCRYPT_PAD_PSS)
            };
            assert_eq!(status, 0, "Windows would not sign: {status:#x}");
            out.truncate(len as usize);
            out
        }
    }

    impl Drop for Pair {
        fn drop(&mut self) {
            unsafe { c::BCryptDestroyKey(self.handle) };
        }
    }
}

fn wide(name: &str) -> Vec<u16> {
    name.encode_utf16().chain([0]).collect()
}

#[test]
fn rsa_is_judged_the_same() {
    let mut numbers = Numbers(0x5eed_0005);
    let hashes: [(&str, &'static ring::digest::Algorithm, &'static ring::signature::RsaParameters, &'static real::signature::RsaParameters); 3] = [
        ("SHA1", &ring::digest::SHA1_FOR_LEGACY_USE_ONLY, &ring::signature::RSA_PKCS1_1024_8192_SHA1_FOR_LEGACY_USE_ONLY, &real::signature::RSA_PKCS1_1024_8192_SHA1_FOR_LEGACY_USE_ONLY),
        ("SHA256", &ring::digest::SHA256, &ring::signature::RSA_PKCS1_1024_8192_SHA256_FOR_LEGACY_USE_ONLY, &real::signature::RSA_PKCS1_1024_8192_SHA256_FOR_LEGACY_USE_ONLY),
        ("SHA512", &ring::digest::SHA512, &ring::signature::RSA_PKCS1_1024_8192_SHA512_FOR_LEGACY_USE_ONLY, &real::signature::RSA_PKCS1_1024_8192_SHA512_FOR_LEGACY_USE_ONLY),
    ];
    // The record of which hash that goes before a SHA-256 digest in a
    // signature (RFC 8017, section 9.2), as it should be and with its
    // empty parameter left out.
    let proper = hex("3031300d060960864801650304020105000420");
    let without_null = hex("302f300b0609608648016503040201 0420");

    let mut said = Said::default();
    let mut differing: Vec<String> = Vec::new();
    let mut plus_modulus = 0;
    for bits in [1024u32, 1280, 1536, 2048, 2048, 3072, 4096] {
        let pair = rsa_by_windows::Pair::new(bits);
        assert_eq!(pair.n.len() * 8, bits as usize);
        for (name, hash, ours, reals) in hashes {
            let mut put = |what: &str, n: &[u8], e: &[u8], message: &[u8], signature: &[u8], expected: Option<bool>| {
                let o = ring::signature::RsaPublicKeyComponents { n, e }.verify(ours, message, signature).is_ok();
                let r = real::signature::RsaPublicKeyComponents { n, e }.verify(reals, message, signature).is_ok();
                said.both(&format!("RSA {bits} {name}: {what}"), o, r, expected)
            };
            for _ in 0..6 {
                let message = numbers.some(400);
                let digest = ring::digest::digest(hash, &message);
                let signature = pair.sign(Some(&wide(name)), digest.as_ref());
                let (n, e) = (&pair.n[..], &pair.e[..]);

                put("as signed", n, e, &message, &signature, Some(true));
                put("a bit of the signature changed", n, e, &message, &with_a_bit_changed(&signature, &mut numbers), Some(false));
                put("a bit of the modulus changed", &with_a_bit_changed(n, &mut numbers), e, &message, &signature, Some(false));
                let mut other = message.clone();
                other.push(0);
                put("a byte added to the message", n, e, &other, &signature, Some(false));
                put("a byte short", n, e, &message, &signature[1..], Some(false));
                put("a nought before the signature", n, e, &message, &[&[0u8][..], &signature].concat(), Some(false));
                put("a nought before the modulus", &[&[0u8][..], n].concat(), e, &message, &signature, Some(false));
                put("a nought before the exponent", n, &[&[0u8][..], e].concat(), &message, &signature, Some(false));
                put("the exponent 3", n, &[3], &message, &signature, Some(false));
                put("the exponent 1", n, &[1], &message, &signature, Some(false));
                put("an even exponent", n, &[1, 0, 0], &message, &signature, Some(false));
                put("the signature the modulus", n, e, &message, n, Some(false));
                // The signature plus the modulus: the same number to
                // the arithmetic. Only where it still fits the length.
                let mut more = signature.clone();
                let mut carry = 0u16;
                for i in (0..more.len()).rev() {
                    let sum = more[i] as u16 + n[i] as u16 + carry;
                    more[i] = sum as u8;
                    carry = sum >> 8;
                }
                if carry == 0 {
                    plus_modulus += 1;
                    put("the signature plus the modulus", n, e, &message, &more, Some(false));
                }
                put("the signature all ones", n, e, &message, &vec![0xff; n.len()], Some(false));
                put("the signature nought", n, e, &message, &vec![0; n.len()], Some(false));
                put("the signature one", n, e, &message, &[&vec![0; n.len() - 1][..], &[1]].concat(), Some(false));
                put("the other padding (PSS)", n, e, &message, &pair.sign_pss(&wide(name), digest.as_ref()), Some(false));
                // Signed for another hash than it is checked by.
                let another = if name == "SHA256" { ("SHA512", &ring::digest::SHA512) } else { ("SHA256", &ring::digest::SHA256) };
                let signed_otherwise = pair.sign(Some(&wide(another.0)), ring::digest::digest(another.1, &message).as_ref());
                put("signed with another hash", n, e, &message, &signed_otherwise, Some(false));
            }
        }

        // The record of which hash, written by hand (SHA-256 only).
        let message = numbers.bytes(100);
        let digest = ring::digest::digest(&ring::digest::SHA256, &message);
        let (n, e) = (&pair.n[..], &pair.e[..]);
        let cases: [(&str, Vec<u8>, Option<bool>); 4] = [
            ("the record written by hand, properly", [&proper[..], digest.as_ref()].concat(), Some(true)),
            ("bytes after the digest", [&proper[..], digest.as_ref(), &numbers.bytes(8)].concat(), Some(false)),
            ("no record at all", digest.as_ref().to_vec(), Some(false)),
            // Windows' own check of the padding takes this one; ring
            // does not, and so neither does the stand-in (src/rsa.rs).
            ("the record without its empty parameter", [&without_null[..], digest.as_ref()].concat(), Some(false)),
        ];
        for (what, padded, expected) in cases {
            let signature = pair.sign(None, &padded);
            let o = ring::signature::RsaPublicKeyComponents { n, e }.verify(&ring::signature::RSA_PKCS1_1024_8192_SHA256_FOR_LEGACY_USE_ONLY, &message, &signature).is_ok();
            let r = real::signature::RsaPublicKeyComponents { n, e }.verify(&real::signature::RSA_PKCS1_1024_8192_SHA256_FOR_LEGACY_USE_ONLY, &message, &signature).is_ok();
            if let Some(expected) = expected {
                assert_eq!((o, r), (expected, expected), "RSA {bits}: {what}");
            } else if o != r {
                differing.push(format!("RSA {bits}: {what}: the stand-in {o}, ring {r}"));
            }
        }
    }
    println!("RSA: {} held, {} refused, by both ({plus_modulus} of them a signature plus the modulus)", said.held, said.refused);
    assert!(differing.is_empty());
    println!("RSA, where the two differ: {differing:#?}");
    // Keys of sizes outside ring's limits: no signature can be made to
    // fit, so only that both refuse.
    for bytes in [64usize, 127, 1025] {
        let n = [&[0xc1u8][..], &numbers.bytes(bytes - 2), &[0x01]].concat();
        let signature = vec![1u8; bytes];
        let o = ring::signature::RsaPublicKeyComponents { n: &n[..], e: &[1u8, 0, 1][..] }.verify(&ring::signature::RSA_PKCS1_1024_8192_SHA256_FOR_LEGACY_USE_ONLY, b"m", &signature).is_ok();
        let r = real::signature::RsaPublicKeyComponents { n: &n[..], e: &[1u8, 0, 1][..] }.verify(&real::signature::RSA_PKCS1_1024_8192_SHA256_FOR_LEGACY_USE_ONLY, b"m", &signature).is_ok();
        assert_eq!((o, r), (false, false), "a modulus of {bytes} bytes");
    }
}

#[test]
fn nothing_signs() {
    let rng = ring::rand::SystemRandom::new();
    assert!(ring::signature::EcdsaKeyPair::generate_pkcs8(&ring::signature::ECDSA_P256_SHA256_FIXED_SIGNING, &rng).is_err());
    assert!(ring::signature::Ed25519KeyPair::generate_pkcs8(&rng).is_err());
    // A real private key, made by the real ring, is refused all the same.
    let real_rng = real::rand::SystemRandom::new();
    let document = real::signature::Ed25519KeyPair::generate_pkcs8(&real_rng).unwrap();
    assert!(ring::signature::Ed25519KeyPair::from_pkcs8(document.as_ref()).is_err());
    let document = real::signature::EcdsaKeyPair::generate_pkcs8(&real::signature::ECDSA_P256_SHA256_FIXED_SIGNING, &real_rng).unwrap();
    assert!(ring::signature::EcdsaKeyPair::from_pkcs8(&ring::signature::ECDSA_P256_SHA256_FIXED_SIGNING, document.as_ref(), &rng).is_err());
    assert!(ring::signature::RsaKeyPair::from_pkcs8(document.as_ref()).is_err());
    assert!(ring::signature::RsaKeyPair::from_der(document.as_ref()).is_err());
}

/// How long one check takes, the stand-in beside ring. Not a test of
/// anything: run with `cargo test --release -- --ignored --nocapture`.
#[test]
#[ignore]
fn timing_of_one_check() {
    use std::time::Instant;
    fn each(rounds: u32, mut check: impl FnMut() -> bool) -> u64 {
        assert!(check());
        let started = Instant::now();
        for _ in 0..rounds {
            assert!(std::hint::black_box(check()));
        }
        started.elapsed().as_nanos() as u64 / rounds as u64
    }
    let rng = real::rand::SystemRandom::new();
    let message = vec![0x5au8; 300];

    for (what, signing, ours, reals) in [
        ("ECDSA P-256", &real::signature::ECDSA_P256_SHA256_FIXED_SIGNING, &ring::signature::ECDSA_P256_SHA256_FIXED, &real::signature::ECDSA_P256_SHA256_FIXED),
        ("ECDSA P-384", &real::signature::ECDSA_P384_SHA384_FIXED_SIGNING, &ring::signature::ECDSA_P384_SHA384_FIXED, &real::signature::ECDSA_P384_SHA384_FIXED),
    ] {
        let document = real::signature::EcdsaKeyPair::generate_pkcs8(signing, &rng).unwrap();
        let pair = real::signature::EcdsaKeyPair::from_pkcs8(signing, document.as_ref(), &rng).unwrap();
        let (key, signature) = (pair.public_key().as_ref().to_vec(), pair.sign(&rng, &message).unwrap());
        let o = each(2000, || ring::signature::UnparsedPublicKey::new(ours, &key).verify(&message, signature.as_ref()).is_ok());
        let r = each(2000, || real::signature::UnparsedPublicKey::new(reals, &key).verify(&message, signature.as_ref()).is_ok());
        println!("{what}: the stand-in {o} ns, ring {r} ns");
    }

    let document = real::signature::Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let pair = real::signature::Ed25519KeyPair::from_pkcs8(document.as_ref()).unwrap();
    let (key, signature) = (pair.public_key().as_ref().to_vec(), pair.sign(&message));
    let o = each(2000, || ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, &key).verify(&message, signature.as_ref()).is_ok());
    let r = each(2000, || real::signature::UnparsedPublicKey::new(&real::signature::ED25519, &key).verify(&message, signature.as_ref()).is_ok());
    println!("Ed25519: the stand-in {o} ns, ring {r} ns");

    for bits in [1024u32, 2048, 4096] {
        let pair = rsa_by_windows::Pair::new(bits);
        let digest = ring::digest::digest(&ring::digest::SHA256, &message);
        let signature = pair.sign(Some(&wide("SHA256")), digest.as_ref());
        let (n, e) = (&pair.n[..], &pair.e[..]);
        let o = each(2000, || ring::signature::RsaPublicKeyComponents { n, e }.verify(&ring::signature::RSA_PKCS1_1024_8192_SHA256_FOR_LEGACY_USE_ONLY, &message, &signature).is_ok());
        let r = each(2000, || real::signature::RsaPublicKeyComponents { n, e }.verify(&real::signature::RSA_PKCS1_1024_8192_SHA256_FOR_LEGACY_USE_ONLY, &message, &signature).is_ok());
        println!("RSA {bits}: the stand-in {o} ns, ring {r} ns");
    }

    let o = each(20000, || ring::digest::digest(&ring::digest::SHA256, &message).as_ref()[0] < 255 || true);
    let r = each(20000, || real::digest::digest(&real::digest::SHA256, &message).as_ref()[0] < 255 || true);
    println!("SHA-256 of 300 bytes: the stand-in {o} ns, ring {r} ns");
}

/// How many checks a second, with so many threads at it at once. Not a
/// test of anything: run with
/// `cargo test --release --target x86_64-pc-windows-msvc -- --ignored --nocapture many_at_once`.
#[test]
#[ignore]
fn many_at_once() {
    use std::sync::Arc;
    use std::time::Instant;
    let rng = real::rand::SystemRandom::new();
    let message = Arc::new(vec![0x5au8; 300]);
    let signing = &real::signature::ECDSA_P256_SHA256_FIXED_SIGNING;
    let document = real::signature::EcdsaKeyPair::generate_pkcs8(signing, &rng).unwrap();
    let pair = real::signature::EcdsaKeyPair::from_pkcs8(signing, document.as_ref(), &rng).unwrap();
    let key = Arc::new(pair.public_key().as_ref().to_vec());
    let signature = Arc::new(pair.sign(&rng, &message).unwrap().as_ref().to_vec());
    const EACH: u32 = 3000;
    println!("threads: checks a second by the stand-in, by ring (ECDSA P-256)");
    for threads in [1u32, 2, 4, 8, 12, 16, 20, 40] {
        let mut rates = Vec::new();
        for ours in [true, false] {
            let started = Instant::now();
            let running: Vec<_> = (0..threads)
                .map(|_| {
                    let (key, message, signature) = (key.clone(), message.clone(), signature.clone());
                    std::thread::spawn(move || {
                        for _ in 0..EACH {
                            let held = if ours {
                                ring::signature::UnparsedPublicKey::new(&ring::signature::ECDSA_P256_SHA256_FIXED, &key[..]).verify(&message, &signature).is_ok()
                            } else {
                                real::signature::UnparsedPublicKey::new(&real::signature::ECDSA_P256_SHA256_FIXED, &key[..]).verify(&message, &signature).is_ok()
                            };
                            assert!(std::hint::black_box(held));
                        }
                    })
                })
                .collect();
            for thread in running {
                thread.join().unwrap();
            }
            rates.push((threads * EACH) as u64 * 1_000_000_000 / started.elapsed().as_nanos() as u64);
        }
        println!("{threads:>2}: {:>7} {:>7}", rates[0], rates[1]);
    }
}

