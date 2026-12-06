//! Is the wireguard.dll in front of us the one we chose?
//!
//! The service loads one library that is not ours and not Windows':
//! wireguard.dll, WireGuard's own, which then installs and talks to the
//! kernel driver. It is loaded into a SYSTEM process, so a different file
//! under that name would run as SYSTEM.
//!
//! The check is the file's SHA-256 against the constant below: this exact
//! file and no other, signed or not. That is narrower than "any file
//! WireGuard signed", on purpose: an older, validly signed wireguard.dll
//! with a known flaw would pass a signature check and fails this one.
//!
//! Checked twice: by `install` on the file it is about to copy, and by
//! the service on the installed file before loading it. Between the
//! service's check and its load the file could in principle be swapped,
//! but only by someone who can write to the install folder, which is
//! administrators and SYSTEM.
//!
//! Changing the library means changing this constant, in a commit someone
//! reads. `build.sh` refuses to build if third_party's copy does not
//! match it, and checks there (where PowerShell is available) that the
//! file carries a valid signature by WireGuard LLC.

use std::path::Path;

use anyhow::{bail, Context, Result};
use windows_sys::Win32::Security::Cryptography::{BCryptHash, BCRYPT_SHA256_ALG_HANDLE};

/// wireguard.dll 0.10.1 for x64, as WireGuard LLC signed it (signature
/// timestamped; read 2026-11-27). October 2021.
#[allow(dead_code)]
const WIREGUARD_DLL_0_10_1: &str = "d2ad6ce25634776f5067fd9d5750a5e3d2add1adde98eb1f56a2df194d0e9cbb";
/// wireguard.dll 1.1 for x64, likewise (read 2026-11-29). May 2026: 73
/// commits on from 0.10.1, most of them fixes in the kernel driver.
#[allow(dead_code)]
const WIREGUARD_DLL_1_1: &str = "b1b85e072c45d81358be29d94c599dc76652f912be8c0f0a41e2d5d89a6461d3";

/// The one this build accepts. One or the other, never either: a build
/// is tested with one library, and a service that took both would let
/// whoever can write the install folder choose.
///
/// 1.1 since 2026-11-29 (owner's decision, after the run in the test
/// machine). 0.10.1 is five years older and stays buildable for
/// comparison.
#[cfg(not(feature = "wireguard-nt-0-10-1"))]
pub(crate) const WIREGUARD_DLL_SHA256: &str = WIREGUARD_DLL_1_1;
#[cfg(feature = "wireguard-nt-0-10-1")]
pub(crate) const WIREGUARD_DLL_SHA256: &str = WIREGUARD_DLL_0_10_1;

/// SHA-256 of a file, in lowercase hex, by Windows' own implementation.
pub(crate) fn sha256(path: &Path) -> Result<String> {
    let bytes = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    // The length is passed to Windows as 32 bits. The real file is 1.3 MB.
    if bytes.len() > 64 * 1024 * 1024 {
        bail!("{} is far too large to be the library", path.display());
    }
    Ok(sha256_of(&bytes)?.iter().map(|b| format!("{b:02x}")).collect())
}

/// SHA-256 of these bytes (fewer than 4 GB of them).
pub(crate) fn sha256_of(bytes: &[u8]) -> Result<[u8; 32]> {
    let mut digest = [0u8; 32];
    // SAFETY: no key; the input and output buffers are the sizes given
    // and outlive the call.
    let status = unsafe { BCryptHash(BCRYPT_SHA256_ALG_HANDLE, std::ptr::null(), 0, bytes.as_ptr(), bytes.len() as u32, digest.as_mut_ptr(), 32) };
    if status != 0 {
        bail!("Windows could not compute SHA-256 (status {status:#x})");
    }
    Ok(digest)
}

/// Refuse any wireguard.dll but the one named above.
pub(crate) fn wireguard_dll(path: &Path) -> Result<()> {
    let found = sha256(path)?;
    if found != WIREGUARD_DLL_SHA256 {
        bail!("wireguard.dll is not the file this program was built to use (SHA-256 {found}, expected {WIREGUARD_DLL_SHA256})");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The standard test value for "abc", so a wrong call to Windows
    /// cannot pass unnoticed.
    #[test]
    fn sha256_of_abc() {
        let path = std::env::temp_dir().join(format!("smuga-sha-{}", std::process::id()));
        std::fs::write(&path, b"abc").unwrap();
        let got = sha256(&path);
        let _ = std::fs::remove_file(&path);
        assert_eq!(got.unwrap(), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }

    #[test]
    fn another_file_is_refused() {
        let path = std::env::temp_dir().join(format!("smuga-dll-{}", std::process::id()));
        std::fs::write(&path, b"not wireguard").unwrap();
        let got = wireguard_dll(&path);
        let _ = std::fs::remove_file(&path);
        assert!(got.unwrap_err().to_string().contains("not the file"));
    }
}
