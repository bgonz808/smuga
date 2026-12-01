//! `ring::rsa`: an RSA public key as its two numbers, and the checking
//! of a PKCS#1 v1.5 signature under it.
//!
//! **Windows does the arithmetic and nothing else.** The signature is
//! raised to the public exponent by Windows (`BCryptEncrypt`, no
//! padding). What comes out is then compared, byte for byte, with the
//! one padded message that a proper signature of this message under
//! this key must open to: 0, 1, bytes of 255, 0, the record of which
//! hash, the digest. Nothing is parsed, so there is nothing to parse
//! leniently. That is how ring checks too, and it is the way that has
//! no history of forgeries (the ones known, from 2006 on, were all in
//! checkers that read the padding instead of rebuilding it).
//!
//! Windows' own check of the padding (`BCryptVerifySignature`) was
//! tried first and is correct but more forgiving than ring's: it takes
//! a record of which hash that leaves out its empty parameter
//! (tests/against_ring.rs made such signatures; all seven keys). Only
//! the holder of the key can make one, so it is no forgery; but this
//! was to accept nothing that ring refuses.
//!
//! Before Windows is asked, the key is held to ring's own rules
//! (ring 0.17.14, `rsa/public_exponent.rs`, `rsa/public_modulus.rs`,
//! `rsa/verification.rs`):
//!
//! - neither number begins with a zero byte;
//! - the modulus is 1,024 to 8,192 bits (rounded up to whole bytes for
//!   the lower limit, as ring does) and odd;
//! - the exponent is at most five bytes, odd, at least 3 and at most
//!   2^33 - 1;
//! - the signature is exactly as long as the modulus, and as a number
//!   is below it.

use crate::{digest, error::Unspecified, windows};

/// The limits ring's `RSA_PKCS1_1024_8192_*_FOR_LEGACY_USE_ONLY` set.
const LEAST_BITS: usize = 1024;
const MOST_BYTES: usize = 8192 / 8;

/// How a signature is to be checked: which hash.
pub struct RsaParameters {
    pub(crate) hash: &'static digest::Algorithm,
}

/// An RSA public key: the modulus and the exponent, each as bytes with
/// the most significant first.
#[derive(Clone, Copy, Debug)]
pub struct PublicKeyComponents<B> {
    pub n: B,
    pub e: B,
}

impl<B: AsRef<[u8]>> PublicKeyComponents<B> {
    /// Whether `signature` is that of `message` under this key.
    pub fn verify(&self, params: &RsaParameters, message: &[u8], signature: &[u8]) -> Result<(), Unspecified> {
        let (n, e) = (self.n.as_ref(), self.e.as_ref());
        let bits = modulus_bits(n).ok_or(Unspecified)?;
        if !exponent_allowed(e) || signature.len() != n.len() {
            return Err(Unspecified);
        }
        // Below the modulus: bytes of the same length, most significant
        // first, compare as the numbers do.
        if signature >= n {
            return Err(Unspecified);
        }
        let key = windows::rsa_key(n, e, bits).ok_or(Unspecified)?;
        let opened = windows::rsa_opened(&key, signature).ok_or(Unspecified)?;
        let hash = digest::digest(params.hash, message);
        let expected = padded(params.hash, hash.as_ref(), n.len()).ok_or(Unspecified)?;
        // Nothing here is secret: a plain comparison.
        if opened == expected { Ok(()) } else { Err(Unspecified) }
    }
}

/// The one message a PKCS#1 v1.5 signature of `hash` opens to, for a
/// modulus of `len` bytes (RFC 8017, section 9.2): 0, 1, at least eight
/// bytes of 255, 0, the record of which hash, the hash.
fn padded(algorithm: &digest::Algorithm, hash: &[u8], len: usize) -> Option<Vec<u8>> {
    let fill = len.checked_sub(3 + algorithm.record.len() + hash.len()).filter(|fill| *fill >= 8)?;
    let mut out = Vec::with_capacity(len);
    out.extend_from_slice(&[0, 1]);
    out.resize(2 + fill, 0xff);
    out.push(0);
    out.extend_from_slice(algorithm.record);
    out.extend_from_slice(hash);
    Some(out)
}

/// The length of the modulus in bits, if ring would have it.
fn modulus_bits(n: &[u8]) -> Option<u32> {
    let (&first, &last) = (n.first()?, n.last()?);
    if first == 0 || last & 1 == 0 || n.len() * 8 < LEAST_BITS || n.len() > MOST_BYTES {
        return None;
    }
    Some(n.len() as u32 * 8 - first.leading_zeros())
}

fn exponent_allowed(e: &[u8]) -> bool {
    if e.is_empty() || e.len() > 5 || e[0] == 0 {
        return false;
    }
    let value = e.iter().fold(0u64, |so_far, &byte| (so_far << 8) | byte as u64);
    value >= 3 && value <= (1 << 33) - 1 && value & 1 == 1
}

/// The public half of a private key. There are no private keys here,
/// so there is never one of these.
#[derive(Debug)]
pub struct PublicKey(pub(crate) crate::signature::Never);

impl PublicKey {
    pub fn modulus_len(&self) -> usize {
        match self.0 {}
    }
}

impl AsRef<[u8]> for PublicKey {
    fn as_ref(&self) -> &[u8] {
        match self.0 {}
    }
}

impl From<&PublicKey> for PublicKeyComponents<Vec<u8>> {
    fn from(key: &PublicKey) -> Self {
        match key.0 {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_key_is_held_to_rings_rules() {
        let mut n = vec![0xff; 256];
        assert_eq!(modulus_bits(&n), Some(2048));
        n[0] = 0x7f;
        assert_eq!(modulus_bits(&n), Some(2047));
        n[0] = 0x01;
        assert_eq!(modulus_bits(&n), Some(2041));
        n[0] = 0;
        assert_eq!(modulus_bits(&n), None, "a leading zero");
        n[0] = 0xff;
        n[255] = 0xfe;
        assert_eq!(modulus_bits(&n), None, "even");
        assert_eq!(modulus_bits(&[0xff; 127]), None, "under 1,024 bits");
        assert_eq!(modulus_bits(&[0xff; 128]), Some(1024));
        assert_eq!(modulus_bits(&[0xff; 1024]), Some(8192));
        assert_eq!(modulus_bits(&[0xff; 1025]), None, "over 8,192 bits");
        assert_eq!(modulus_bits(&[]), None);

        // The padded message: RFC 8017's layout, to the byte.
        let hash = [0xabu8; 32];
        let made = padded(&digest::SHA256, &hash, 128).unwrap();
        assert_eq!(made.len(), 128);
        assert_eq!(&made[..2], &[0, 1]);
        assert!(made[2..128 - 52].iter().all(|b| *b == 0xff));
        assert_eq!(made[128 - 52], 0);
        assert_eq!(&made[128 - 51..128 - 32], digest::SHA256.record);
        assert_eq!(&made[128 - 32..], &hash);
        // No room for eight bytes of fill: no signature fits.
        assert!(padded(&digest::SHA512, &[0; 64], 93).is_none());
        assert!(padded(&digest::SHA512, &[0; 64], 94).is_some());
        // Each record ends with the length of its own digest.
        for algorithm in [&digest::SHA1_FOR_LEGACY_USE_ONLY, &digest::SHA256, &digest::SHA384, &digest::SHA512] {
            let record = algorithm.record;
            assert_eq!(*record.last().unwrap() as usize, algorithm.output_len());
            assert_eq!(record[1] as usize, record.len() - 2 + algorithm.output_len());
        }

        for (e, allowed) in [
            (&[3u8][..], true),
            (&[1, 0, 1], true),
            (&[1, 0xff, 0xff, 0xff, 0xff], true),
            (&[2, 0, 0, 0, 1], false),
            (&[1], false),
            (&[4], false),
            (&[0, 3], false),
            (&[1, 0, 0, 0, 0, 1], false),
            (&[], false),
        ] {
            assert_eq!(exponent_allowed(e), allowed, "{e:?}");
        }
    }
}
