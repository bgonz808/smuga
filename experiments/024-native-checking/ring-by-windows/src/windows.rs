//! The calls to Windows' cryptography (bcrypt.dll), and nothing else.
//!
//! The algorithms are named by the fixed handles Windows offers for
//! them (`BCRYPT_SHA256_ALG_HANDLE` and the rest), so nothing is opened
//! and nothing needs closing. Kept here as plain numbers, because a
//! pointer may not sit in a `static` that threads share.

use std::ptr;

use windows_sys::Win32::Security::Cryptography as c;

/// What Windows answers when all is well. A check counts only on
/// exactly this, never on "not an error".
const WELL: i32 = 0;

// The numbers of those handles (bcrypt.h; a pointer cannot be turned
// into a number while compiling, so they are written out, and a test
// below holds each to the bindings' own).
pub(crate) const SHA1: usize = 0x31;
pub(crate) const SHA256: usize = 0x41;
pub(crate) const SHA384: usize = 0x51;
pub(crate) const SHA512: usize = 0x61;
pub(crate) const HMAC_SHA1: usize = 0xa1;
pub(crate) const HMAC_SHA256: usize = 0xb1;
pub(crate) const HMAC_SHA384: usize = 0xc1;
pub(crate) const HMAC_SHA512: usize = 0xd1;

/// A hash being fed.
pub(crate) struct Hashing(c::BCRYPT_HASH_HANDLE);

impl Hashing {
    pub(crate) fn new(algorithm: usize) -> Self {
        let mut handle = ptr::null_mut();
        // SAFETY: the handle is one of Windows' fixed ones; `handle` is
        // written to; no buffer of ours is given (Windows keeps its own).
        let status = unsafe { c::BCryptCreateHash(algorithm as _, &mut handle, ptr::null_mut(), 0, ptr::null(), 0, 0) };
        assert!(status == WELL && !handle.is_null(), "Windows would not start a hash: {status:#x}");
        Self(handle)
    }

    pub(crate) fn feed(&mut self, data: &[u8]) {
        // Windows takes a 32-bit length.
        for part in data.chunks(u32::MAX as usize) {
            // SAFETY: `part` is `part.len()` readable bytes.
            let status = unsafe { c::BCryptHashData(self.0, part.as_ptr(), part.len() as u32, 0) };
            assert!(status == WELL, "Windows would not hash: {status:#x}");
        }
    }

    /// `out` must be exactly as long as the algorithm's digest.
    pub(crate) fn finish(self, out: &mut [u8]) {
        // SAFETY: `out` is `out.len()` writable bytes.
        let status = unsafe { c::BCryptFinishHash(self.0, out.as_mut_ptr(), out.len() as u32, 0) };
        assert!(status == WELL, "Windows would not finish a hash: {status:#x}");
    }
}

impl Drop for Hashing {
    fn drop(&mut self) {
        // SAFETY: the handle is ours and is not used again.
        unsafe { c::BCryptDestroyHash(self.0) };
    }
}

/// A keyed hash (HMAC) of `data`, all at once.
pub(crate) fn keyed(algorithm: usize, secret: &[u8], data: &[u8], out: &mut [u8]) {
    assert!(secret.len() <= u32::MAX as usize && data.len() <= u32::MAX as usize);
    // SAFETY: each pointer is given with its own length.
    let status = unsafe {
        c::BCryptHash(algorithm as _, secret.as_ptr(), secret.len() as u32, data.as_ptr(), data.len() as u32, out.as_mut_ptr(), out.len() as u32)
    };
    assert!(status == WELL, "Windows would not make a keyed hash: {status:#x}");
}

/// A public key Windows has taken in.
pub(crate) struct Key(c::BCRYPT_KEY_HANDLE);

impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: the handle is ours and is not used again.
        unsafe { c::BCryptDestroyKey(self.0) };
    }
}

fn taken_in(algorithm: c::BCRYPT_ALG_HANDLE, kind: *const u16, blob: &[u8]) -> Option<Key> {
    let mut handle = ptr::null_mut();
    // No flags: so Windows checks the key itself (that a point is on
    // its curve), which `BCRYPT_NO_KEY_VALIDATION` would switch off.
    // SAFETY: `blob` is `blob.len()` readable bytes; `handle` is written to.
    let status = unsafe { c::BCryptImportKeyPair(algorithm, ptr::null_mut(), kind, &mut handle, blob.as_ptr(), blob.len() as u32, 0) };
    (status == WELL && !handle.is_null()).then_some(Key(handle))
}

/// An ECDSA public key from its two coordinates, each `x_y.len() / 2`
/// bytes: 32 for P-256, 48 for P-384. Anything else is no key.
pub(crate) fn ecdsa_key(x_y: &[u8]) -> Option<Key> {
    let (algorithm, magic, each) = match x_y.len() {
        64 => (c::BCRYPT_ECDSA_P256_ALG_HANDLE, c::BCRYPT_ECDSA_PUBLIC_P256_MAGIC, 32u32),
        96 => (c::BCRYPT_ECDSA_P384_ALG_HANDLE, c::BCRYPT_ECDSA_PUBLIC_P384_MAGIC, 48),
        _ => return None,
    };
    // BCRYPT_ECCKEY_BLOB: the kind, the length of a coordinate, then X and Y.
    let mut blob = Vec::with_capacity(8 + x_y.len());
    blob.extend_from_slice(&magic.to_le_bytes());
    blob.extend_from_slice(&each.to_le_bytes());
    blob.extend_from_slice(x_y);
    taken_in(algorithm, c::BCRYPT_ECCPUBLIC_BLOB, &blob)
}

/// An RSA public key: `bits` is the length of the modulus `n` in bits.
/// The caller has already applied ring's rules to `n` and `e`.
pub(crate) fn rsa_key(n: &[u8], e: &[u8], bits: u32) -> Option<Key> {
    // BCRYPT_RSAKEY_BLOB: the kind, the bits, the lengths of the
    // exponent, the modulus and (none here) the two primes; then the
    // exponent and the modulus, most significant byte first.
    let mut blob = Vec::with_capacity(24 + e.len() + n.len());
    for field in [c::BCRYPT_RSAPUBLIC_MAGIC, bits, e.len() as u32, n.len() as u32, 0, 0] {
        blob.extend_from_slice(&field.to_le_bytes());
    }
    blob.extend_from_slice(e);
    blob.extend_from_slice(n);
    taken_in(c::BCRYPT_RSA_ALG_HANDLE, c::BCRYPT_RSAPUBLIC_BLOB, &blob)
}

/// Whether `signature` is the ECDSA signature of `hash` under `key`:
/// `r` then `s`, each as long as a coordinate.
pub(crate) fn ecdsa_verified(key: &Key, hash: &[u8], signature: &[u8]) -> bool {
    // SAFETY: each pointer is given with its own length; no padding.
    let status = unsafe { c::BCryptVerifySignature(key.0, ptr::null(), hash.as_ptr(), hash.len() as u32, signature.as_ptr(), signature.len() as u32, 0) };
    status == WELL
}

/// `signature` raised to the key's public exponent, modulo its
/// modulus: what the signer padded and signed, if it is a signature at
/// all. Only the arithmetic is Windows'; what the result should look
/// like is decided by the caller (rsa.rs). `signature` must be as long
/// as the modulus.
pub(crate) fn rsa_opened(key: &Key, signature: &[u8]) -> Option<Vec<u8>> {
    let mut out = vec![0u8; signature.len()];
    let mut len = 0u32;
    // SAFETY: each pointer is given with its own length; `len` is
    // written to. No padding is asked for and no IV is used.
    let status = unsafe {
        c::BCryptEncrypt(key.0, signature.as_ptr(), signature.len() as u32, ptr::null(), ptr::null_mut(), 0, out.as_mut_ptr(), out.len() as u32, &mut len, c::BCRYPT_PAD_NONE)
    };
    (status == WELL && len as usize == out.len()).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_handles_are_the_ones_windows_names() {
        for (ours, theirs) in [
            (SHA1, c::BCRYPT_SHA1_ALG_HANDLE),
            (SHA256, c::BCRYPT_SHA256_ALG_HANDLE),
            (SHA384, c::BCRYPT_SHA384_ALG_HANDLE),
            (SHA512, c::BCRYPT_SHA512_ALG_HANDLE),
            (HMAC_SHA1, c::BCRYPT_HMAC_SHA1_ALG_HANDLE),
            (HMAC_SHA256, c::BCRYPT_HMAC_SHA256_ALG_HANDLE),
            (HMAC_SHA384, c::BCRYPT_HMAC_SHA384_ALG_HANDLE),
            (HMAC_SHA512, c::BCRYPT_HMAC_SHA512_ALG_HANDLE),
        ] {
            assert_eq!(ours, theirs as usize);
        }
    }

    /// Where the time of one check goes: taking the key in, or the
    /// check itself. Not a test of anything:
    /// `cargo test --release --target x86_64-pc-windows-msvc -- --ignored --nocapture where_the_time`.
    #[test]
    #[ignore]
    fn where_the_time_of_a_check_goes() {
        use real::signature::KeyPair as _;
        use std::time::Instant;
        fn each(rounds: u32, mut work: impl FnMut()) -> u64 {
            work();
            let started = Instant::now();
            for _ in 0..rounds {
                work();
            }
            started.elapsed().as_nanos() as u64 / rounds as u64
        }
        let rng = real::rand::SystemRandom::new();
        let message = [0x5au8; 300];
        for (what, signing, hash_handle, hash_len) in [
            ("P-256", &real::signature::ECDSA_P256_SHA256_FIXED_SIGNING, SHA256, 32usize),
            ("P-384", &real::signature::ECDSA_P384_SHA384_FIXED_SIGNING, SHA384, 48),
        ] {
            let document = real::signature::EcdsaKeyPair::generate_pkcs8(signing, &rng).unwrap();
            let pair = real::signature::EcdsaKeyPair::from_pkcs8(signing, document.as_ref(), &rng).unwrap();
            let x_y = pair.public_key().as_ref()[1..].to_vec();
            let signature = pair.sign(&rng, &message).unwrap();
            let mut hash = vec![0u8; hash_len];
            let mut hashing = Hashing::new(hash_handle);
            hashing.feed(&message);
            hashing.finish(&mut hash);
            let taking_in = each(2000, || drop(std::hint::black_box(ecdsa_key(&x_y).unwrap())));
            let key = ecdsa_key(&x_y).unwrap();
            let checking = each(2000, || assert!(ecdsa_verified(&key, &hash, signature.as_ref())));
            println!("{what}: taking the key in {taking_in} ns, the check {checking} ns");
        }
    }
}
