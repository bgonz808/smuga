//! `ring::signature`: checking signatures. ECDSA and RSA by Windows,
//! Ed25519 by curve25519-dalek. The signing half is here in name only.

use curve25519_dalek::{
    edwards::{CompressedEdwardsY, EdwardsPoint},
    scalar::Scalar,
};

use crate::{
    digest,
    error::{KeyRejected, Unspecified},
    rand::SecureRandom,
    windows,
};

pub use crate::rsa::{PublicKeyComponents as RsaPublicKeyComponents, RsaParameters};

/// A way of checking a signature.
pub trait VerificationAlgorithm: Sync + 'static {
    fn verify(&self, public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), Unspecified>;
}

/// A public key as bytes, not yet looked at, with how it is to be used.
#[derive(Clone, Copy)]
pub struct UnparsedPublicKey<B> {
    algorithm: &'static dyn VerificationAlgorithm,
    bytes: B,
}

impl<B: AsRef<[u8]>> UnparsedPublicKey<B> {
    pub fn new(algorithm: &'static dyn VerificationAlgorithm, bytes: B) -> Self {
        Self { algorithm, bytes }
    }

    pub fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), Unspecified> {
        self.algorithm.verify(self.bytes.as_ref(), message, signature)
    }
}

/// ECDSA with the signature as `r` then `s`, each as long as a
/// coordinate: the form DNSSEC uses (RFC 6605), and the form Windows
/// takes.
pub struct EcdsaVerificationAlgorithm {
    /// Bytes in a coordinate: 32 for P-256, 48 for P-384.
    each: usize,
    hash: &'static digest::Algorithm,
}

pub static ECDSA_P256_SHA256_FIXED: EcdsaVerificationAlgorithm = EcdsaVerificationAlgorithm { each: 32, hash: &digest::SHA256 };
pub static ECDSA_P384_SHA384_FIXED: EcdsaVerificationAlgorithm = EcdsaVerificationAlgorithm { each: 48, hash: &digest::SHA384 };

impl VerificationAlgorithm for EcdsaVerificationAlgorithm {
    fn verify(&self, public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), Unspecified> {
        // The key as ring takes it: 4, then X, then Y (not compressed).
        let x_y = match public_key.split_first() {
            Some((4, x_y)) if x_y.len() == 2 * self.each => x_y,
            _ => return Err(Unspecified),
        };
        if signature.len() != 2 * self.each {
            return Err(Unspecified);
        }
        let key = windows::ecdsa_key(x_y).ok_or(Unspecified)?;
        let hash = digest::digest(self.hash, message);
        if windows::ecdsa_verified(&key, hash.as_ref(), signature) { Ok(()) } else { Err(Unspecified) }
    }
}

pub static RSA_PKCS1_1024_8192_SHA1_FOR_LEGACY_USE_ONLY: RsaParameters = RsaParameters { hash: &digest::SHA1_FOR_LEGACY_USE_ONLY };
pub static RSA_PKCS1_1024_8192_SHA256_FOR_LEGACY_USE_ONLY: RsaParameters = RsaParameters { hash: &digest::SHA256 };
pub static RSA_PKCS1_1024_8192_SHA512_FOR_LEGACY_USE_ONLY: RsaParameters = RsaParameters { hash: &digest::SHA512 };

pub const ED25519_PUBLIC_KEY_LEN: usize = 32;

/// Ed25519 (RFC 8032), checked the way ring checks it
/// (ring 0.17.14, `ec/curve25519/ed25519/verification.rs`).
pub struct EdDSAParameters;

pub static ED25519: EdDSAParameters = EdDSAParameters;

impl VerificationAlgorithm for EdDSAParameters {
    fn verify(&self, public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), Unspecified> {
        let public_key: &[u8; 32] = public_key.try_into().map_err(|_| Unspecified)?;
        let signature: &[u8; 64] = signature.try_into().map_err(|_| Unspecified)?;
        let (r_given, s) = signature.split_at(32);
        // `s` must be below the order of the group: otherwise one
        // signature could be written in more than one way.
        let s: [u8; 32] = s.try_into().map_err(|_| Unspecified)?;
        let s = Option::<Scalar>::from(Scalar::from_canonical_bytes(s)).ok_or(Unspecified)?;
        let a = CompressedEdwardsY(*public_key).decompress().ok_or(Unspecified)?;

        // h = SHA-512(R, A, message), as a number below the order.
        let mut context = digest::Context::new(&digest::SHA512);
        context.update(r_given);
        context.update(public_key);
        context.update(message);
        let h: [u8; 64] = context.finish().as_ref().try_into().map_err(|_| Unspecified)?;
        let h = Scalar::from_bytes_mod_order_wide(&h);

        // R = [s]B - [h]A, and its bytes must be the R that was given.
        // Nothing here is secret, so neither step need hide its timing.
        let r = EdwardsPoint::vartime_double_scalar_mul_basepoint(&h, &-a, &s);
        if r.compress().as_bytes() == r_given { Ok(()) } else { Err(Unspecified) }
    }
}

// ---------------------------------------------------------------------
// Signing. hickory's `dnssec/crypto.rs` names these types, so they
// exist; none can be made, so none of their methods can be reached.
// ---------------------------------------------------------------------

/// A type with no values: what a private key here would be made of.
#[derive(Clone, Copy, Debug)]
pub enum Never {}

pub trait KeyPair {
    type PublicKey: AsRef<[u8]>;
    fn public_key(&self) -> &Self::PublicKey;
}

/// What a made key or signature would be handed back as.
pub struct Bytes(Never);

impl AsRef<[u8]> for Bytes {
    fn as_ref(&self) -> &[u8] {
        match self.0 {}
    }
}

pub struct EcdsaSigningAlgorithm(());
pub static ECDSA_P256_SHA256_FIXED_SIGNING: EcdsaSigningAlgorithm = EcdsaSigningAlgorithm(());
pub static ECDSA_P384_SHA384_FIXED_SIGNING: EcdsaSigningAlgorithm = EcdsaSigningAlgorithm(());

#[derive(Debug)]
pub struct EcdsaKeyPair(Never);

impl EcdsaKeyPair {
    pub fn from_pkcs8(_: &'static EcdsaSigningAlgorithm, _: &[u8], _: &dyn SecureRandom) -> Result<Self, KeyRejected> {
        Err(KeyRejected::nothing_signs())
    }

    pub fn generate_pkcs8(_: &'static EcdsaSigningAlgorithm, _: &dyn SecureRandom) -> Result<Bytes, Unspecified> {
        Err(Unspecified)
    }

    pub fn sign(&self, _: &dyn SecureRandom, _: &[u8]) -> Result<Bytes, Unspecified> {
        match self.0 {}
    }
}

impl KeyPair for EcdsaKeyPair {
    type PublicKey = Bytes;
    fn public_key(&self) -> &Bytes {
        match self.0 {}
    }
}

#[derive(Debug)]
pub struct Ed25519KeyPair(Never);

impl Ed25519KeyPair {
    pub fn from_pkcs8(_: &[u8]) -> Result<Self, KeyRejected> {
        Err(KeyRejected::nothing_signs())
    }

    pub fn generate_pkcs8(_: &dyn SecureRandom) -> Result<Bytes, Unspecified> {
        Err(Unspecified)
    }

    pub fn sign(&self, _: &[u8]) -> Bytes {
        match self.0 {}
    }
}

impl KeyPair for Ed25519KeyPair {
    type PublicKey = Bytes;
    fn public_key(&self) -> &Bytes {
        match self.0 {}
    }
}

pub struct RsaSigningEncoding(());
pub static RSA_PKCS1_SHA256: RsaSigningEncoding = RsaSigningEncoding(());
pub static RSA_PKCS1_SHA512: RsaSigningEncoding = RsaSigningEncoding(());

#[derive(Debug)]
pub struct RsaKeyPair(Never);

impl RsaKeyPair {
    pub fn from_pkcs8(_: &[u8]) -> Result<Self, KeyRejected> {
        Err(KeyRejected::nothing_signs())
    }

    pub fn from_der(_: &[u8]) -> Result<Self, KeyRejected> {
        Err(KeyRejected::nothing_signs())
    }

    pub fn sign(&self, _: &'static RsaSigningEncoding, _: &dyn SecureRandom, _: &[u8], _: &mut [u8]) -> Result<(), Unspecified> {
        match self.0 {}
    }
}

impl KeyPair for RsaKeyPair {
    type PublicKey = crate::rsa::PublicKey;
    fn public_key(&self) -> &crate::rsa::PublicKey {
        match self.0 {}
    }
}
