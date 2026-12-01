//! A stand-in for `ring`, as much of it as hickory's DNSSEC code names
//! (hickory-proto 0.26.4, `src/dnssec/mod.rs`, `ring_impl`), with the
//! checking done by Windows.
//!
//! | What hickory asks of ring | Done here by |
//! |---|---|
//! | SHA-1, SHA-256, SHA-384, SHA-512 | Windows (`BCryptCreateHash`) |
//! | HMAC (TSIG; not used by us) | Windows (`BCryptHash` with a key) |
//! | ECDSA P-256 and P-384, checking | Windows (`BCryptVerifySignature`) |
//! | RSA PKCS#1 v1.5, checking | Windows, after ring's own rules for the key |
//! | Ed25519, checking | curve25519-dalek and Windows' SHA-512 |
//! | Signing, making keys | Nothing: every way of making a key refuses |
//!
//! Windows has no Ed25519 (asked on build 26300, 2026-12-01: its
//! signature algorithms are DSA, ECDSA, RSA and ML-DSA, and ECDSA
//! refuses the curve). hickory counts Ed25519 as an algorithm it
//! supports whatever is underneath, so a stand-in that refused it would
//! make every zone signed that way look forged, not unsigned.
//!
//! Where a call to Windows that cannot be answered wrongly fails (no
//! memory for a hash), this panics: ring's hashing cannot fail either,
//! and a made-up digest would be worse. A check that fails for any
//! reason at all is "not verified".

#[cfg(not(windows))]
compile_error!("this stand-in for ring is for Windows; elsewhere build with the real ring (no [patch])");

// The curve library's plain arithmetic, and no other. Left to itself
// it also builds versions for AVX2 and (with a nightly compiler, which
// the product uses) AVX-512, and picks one when it runs. The AVX-512
// one can multiply wrongly (RUSTSEC-2026-0620, versions up to 5.0.0),
// and the multiplication it gets wrong is the one a signature check
// here does, with a point the other side chose. The advisory's own
// answer for 4.1.3 is this setting; here the compiler holds us to it.
// (The AVX2 one, built for smallest size as the product is, was also
// measured fifty times slower than the plain one: 2.39 ms a check.)
#[cfg(not(curve25519_dalek_backend = "serial"))]
compile_error!("build with --cfg curve25519_dalek_backend=\"serial\" (see .cargo/config.toml): RUSTSEC-2026-0620");

pub mod digest;
pub mod error;
pub mod hmac;
pub mod rand;
pub mod rsa;
pub mod signature;
mod windows;

/// Not ring's: a way for a program to say in its own output which
/// cryptography it was built with.
pub const STAND_IN: &str = "Windows' own (bcrypt.dll), Ed25519 by curve25519-dalek";
