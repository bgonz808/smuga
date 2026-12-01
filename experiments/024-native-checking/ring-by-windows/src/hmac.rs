//! `ring::hmac`: keyed hashes, by Windows. hickory uses them for TSIG
//! (signed messages between servers), which nothing of ours does; they
//! are here because hickory's file names them, and done properly
//! because a keyed hash that only pretended would be a trap.

use crate::{digest, error::Unspecified, windows};

/// A keyed-hash algorithm: HMAC over one of the hashes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Algorithm(&'static digest::Algorithm);

impl Algorithm {
    pub fn digest_algorithm(&self) -> &'static digest::Algorithm {
        self.0
    }
}

pub static HMAC_SHA1_FOR_LEGACY_USE_ONLY: Algorithm = Algorithm(&digest::SHA1_FOR_LEGACY_USE_ONLY);
pub static HMAC_SHA256: Algorithm = Algorithm(&digest::SHA256);
pub static HMAC_SHA384: Algorithm = Algorithm(&digest::SHA384);
pub static HMAC_SHA512: Algorithm = Algorithm(&digest::SHA512);

/// A key. The secret is overwritten when the key is dropped.
pub struct Key {
    algorithm: Algorithm,
    secret: Vec<u8>,
}

impl Key {
    pub fn new(algorithm: Algorithm, key_value: &[u8]) -> Self {
        Self { algorithm, secret: key_value.to_vec() }
    }

    pub fn algorithm(&self) -> Algorithm {
        self.algorithm
    }
}

impl Drop for Key {
    fn drop(&mut self) {
        for byte in &mut self.secret {
            // SAFETY: a valid byte of ours; written so that the
            // compiler may not decide the write is not needed.
            unsafe { std::ptr::write_volatile(byte, 0) };
        }
    }
}

/// A keyed hash of something.
#[derive(Clone, Copy)]
pub struct Tag(digest::Digest);

impl AsRef<[u8]> for Tag {
    fn as_ref(&self) -> &[u8] {
        self.0.as_ref()
    }
}

pub fn sign(key: &Key, data: &[u8]) -> Tag {
    let algorithm = key.algorithm.0;
    Tag(digest::Digest::of(algorithm, |out| windows::keyed(algorithm.keyed, &key.secret, data, out)))
}

/// Whether `tag` is the keyed hash of `data`. The comparison takes the
/// same time wherever the first difference is.
pub fn verify(key: &Key, data: &[u8], tag: &[u8]) -> Result<(), Unspecified> {
    let made = sign(key, data);
    let made = made.as_ref();
    if made.len() != tag.len() {
        return Err(Unspecified);
    }
    let differing = made.iter().zip(tag).fold(0u8, |so_far, (a, b)| so_far | (a ^ b));
    if std::hint::black_box(differing) == 0 { Ok(()) } else { Err(Unspecified) }
}
