//! `ring::digest`: hashes, by Windows.

use std::fmt;

use crate::windows;

/// The longest digest here: SHA-512's.
const LONGEST: usize = 64;

/// A hash algorithm. Compared by which one it is.
pub struct Algorithm {
    /// Windows' fixed handle for it, and for the keyed (HMAC) kind.
    pub(crate) plain: usize,
    pub(crate) keyed: usize,
    /// What goes before a digest of this kind in an RSA signature, to
    /// say which hash it is (RFC 8017, section 9.2, note 1; the same
    /// bytes are in RFC 5702 for DNSSEC).
    pub(crate) record: &'static [u8],
    len: usize,
}

impl Algorithm {
    /// The length of a digest, in bytes.
    pub fn output_len(&self) -> usize {
        self.len
    }
}

impl PartialEq for Algorithm {
    fn eq(&self, other: &Self) -> bool {
        self.plain == other.plain
    }
}

impl Eq for Algorithm {}

impl fmt::Debug for Algorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SHA-{}", if self.len == 20 { 1 } else { self.len * 8 })
    }
}

/// SHA-1: for old zones' DS records, NSEC3 names and RSA/SHA-1.
pub static SHA1_FOR_LEGACY_USE_ONLY: Algorithm = Algorithm {
    plain: windows::SHA1,
    keyed: windows::HMAC_SHA1,
    record: &[0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04, 0x14],
    len: 20,
};
pub static SHA256: Algorithm = Algorithm {
    plain: windows::SHA256,
    keyed: windows::HMAC_SHA256,
    record: &[0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20],
    len: 32,
};
pub static SHA384: Algorithm = Algorithm {
    plain: windows::SHA384,
    keyed: windows::HMAC_SHA384,
    record: &[0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x05, 0x00, 0x04, 0x30],
    len: 48,
};
pub static SHA512: Algorithm = Algorithm {
    plain: windows::SHA512,
    keyed: windows::HMAC_SHA512,
    record: &[0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05, 0x00, 0x04, 0x40],
    len: 64,
};

/// A finished digest.
#[derive(Clone, Copy)]
pub struct Digest {
    value: [u8; LONGEST],
    algorithm: &'static Algorithm,
}

impl Digest {
    pub(crate) fn of(algorithm: &'static Algorithm, fill: impl FnOnce(&mut [u8])) -> Self {
        let mut value = [0u8; LONGEST];
        fill(&mut value[..algorithm.len]);
        Self { value, algorithm }
    }

    pub fn algorithm(&self) -> &'static Algorithm {
        self.algorithm
    }
}

impl AsRef<[u8]> for Digest {
    fn as_ref(&self) -> &[u8] {
        &self.value[..self.algorithm.len]
    }
}

impl fmt::Debug for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}:", self.algorithm)?;
        self.as_ref().iter().try_for_each(|byte| write!(f, "{byte:02x}"))
    }
}

/// A digest being made, piece by piece.
pub struct Context {
    hashing: windows::Hashing,
    algorithm: &'static Algorithm,
}

impl Context {
    pub fn new(algorithm: &'static Algorithm) -> Self {
        Self { hashing: windows::Hashing::new(algorithm.plain), algorithm }
    }

    pub fn update(&mut self, data: &[u8]) {
        self.hashing.feed(data);
    }

    pub fn finish(self) -> Digest {
        Digest::of(self.algorithm, |out| self.hashing.finish(out))
    }

    pub fn algorithm(&self) -> &'static Algorithm {
        self.algorithm
    }
}

/// The digest of `data`, all at once.
pub fn digest(algorithm: &'static Algorithm, data: &[u8]) -> Digest {
    let mut context = Context::new(algorithm);
    context.update(data);
    context.finish()
}
