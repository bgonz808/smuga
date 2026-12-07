//! The NordLynx private key at rest: where it is kept and how it is
//! protected. Shared by the set-up program, which copies the user's key
//! to where the service can read it, and the service, which reads it.
//!
//! The key is handled here as 32 bytes. Callers wipe their copy.

use anyhow::{anyhow, bail, Context, Result};

/// Where the user's own copy of the NordLynx key lives, encrypted to
/// their Windows account: put there by `smuga key` (and, before that
/// existed, by experiment 007, whose path and name it keeps).
pub(crate) fn key_cache_path() -> Result<std::path::PathBuf> {
    let base = std::env::var_os("LOCALAPPDATA").context("LOCALAPPDATA is not set")?;
    Ok(std::path::Path::new(&base).join("smuga").join("dev").join("nordlynx-key.dpapi"))
}

/// Mixed into the encryption so another program's DPAPI blob cannot be
/// swapped in. It is not a secret.
pub(crate) const DPAPI_ENTROPY: &[u8] = b"smuga experiment 007 nordlynx key";

/// Encrypt (`protect = true`) or decrypt with DPAPI under the current user.
pub(crate) fn dpapi(data: &[u8], protect: bool) -> Result<Vec<u8>> {
    dpapi_scope(data, protect, false)
}

/// Where the service keeps the key: a folder only SYSTEM and
/// administrators can open.
pub(crate) fn machine_key_path() -> std::path::PathBuf {
    crate::data_dir().join("secret").join("nordlynx-key.dpapi")
}

/// The key as the service reads it. It is encrypted to the machine, not
/// to a user, so SYSTEM can decrypt it; any program on this computer
/// could too if it could read the file, so the folder's permissions are
/// what protects it.
pub(crate) fn load_machine_key() -> Result<Option<[u8; 32]>> {
    let path = machine_key_path();
    let blob = match std::fs::read(&path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("cannot read {}", path.display())),
    };
    let mut plain = dpapi_scope(&blob, false, true).context("installed key could not be decrypted")?;
    let bytes: Result<[u8; 32], _> = plain.as_slice().try_into();
    plain.fill(0);
    Ok(Some(bytes.map_err(|_| anyhow!("installed key has the wrong length"))?))
}

pub(crate) fn store_machine_key(key: &[u8; 32]) -> Result<()> {
    let path = machine_key_path();
    let blob = dpapi_scope(key, true, true)?;
    std::fs::write(&path, blob).with_context(|| format!("cannot write {}", path.display()))
}

/// DPAPI under the current user, or (`machine`) under this computer.
pub(crate) fn dpapi_scope(data: &[u8], protect: bool, machine: bool) -> Result<Vec<u8>> {
    const CRYPTPROTECT_LOCAL_MACHINE: u32 = 0x4;
    let scope = if machine { CRYPTPROTECT_LOCAL_MACHINE } else { 0 };
    use windows_sys::Win32::{
        Foundation::LocalFree,
        Security::Cryptography::{
            CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
        },
    };
    let input = CRYPT_INTEGER_BLOB {
        cbData: data.len() as u32,
        pbData: data.as_ptr() as *mut u8,
    };
    let entropy = CRYPT_INTEGER_BLOB {
        cbData: DPAPI_ENTROPY.len() as u32,
        pbData: DPAPI_ENTROPY.as_ptr() as *mut u8,
    };
    let mut output = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };
    // SAFETY: inputs outlive the call; the output buffer is allocated by the
    // API, copied out, and freed once with LocalFree.
    unsafe {
        let ok = if protect {
            CryptProtectData(
                &input,
                std::ptr::null(),
                &entropy,
                std::ptr::null(),
                std::ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN | scope,
                &mut output,
            )
        } else {
            CryptUnprotectData(
                &input,
                std::ptr::null_mut(),
                &entropy,
                std::ptr::null(),
                std::ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        };
        if ok == 0 {
            bail!(
                "DPAPI {} failed: {}",
                if protect { "protect" } else { "unprotect" },
                std::io::Error::last_os_error()
            );
        }
        if output.pbData.is_null() {
            bail!("DPAPI returned nothing");
        }
        let out = std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec();
        if !protect {
            // Wipe the API's plaintext copy before releasing it.
            std::ptr::write_bytes(output.pbData, 0, output.cbData as usize);
        }
        LocalFree(output.pbData as _);
        Ok(out)
    }
}

pub(crate) fn load_cached_key() -> Result<Option<[u8; 32]>> {
    let path = key_cache_path()?;
    let blob = match std::fs::read(&path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("cannot read {}", path.display())),
    };
    let mut plain = dpapi(&blob, false).context("the key kept for this Windows account could not be decrypted; `smuga key` makes a new one")?;
    let bytes: Result<[u8; 32], _> = plain.as_slice().try_into();
    plain.fill(0);
    let bytes = bytes.map_err(|_| anyhow!("the key kept for this Windows account has the wrong length; `smuga key` makes a new one"))?;
    Ok(Some(bytes))
}
