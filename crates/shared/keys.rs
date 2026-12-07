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

// ---- The key in the service's own keeping ----
//
// Two things guard the key, and they are not the same thing.
//
// Who can read it. A file encrypted "to the machine" (above) can be
// decrypted by any program on the computer that can read the file, so
// there the folder's permissions were all that kept the key from a
// user. Encrypted to the account that wrote it, only that account can
// decrypt it: the service, as SYSTEM. An administrator can become
// SYSTEM, and someone with the disk in their hands and no disk
// encryption in the way can get at what DPAPI itself decrypts with;
// neither is kept out by this.
//
// Who can change it. Encryption says nothing about that: whoever can
// write the file can put another key there, properly encrypted, and it
// would be taken. That is the folder's permissions alone: set-up's
// sealing, or in a package the folder Windows makes and guards.

/// Where the service keeps the key once it is in its own keeping.
#[allow(dead_code)]
pub(crate) fn own_key_path() -> std::path::PathBuf {
    crate::data_dir().join("secret").join("nordlynx-key.own")
}

/// Is there a key for the service to use, in either form.
#[allow(dead_code)]
pub(crate) fn key_present() -> bool {
    own_key_path().is_file() || machine_key_path().is_file()
}

/// Keep `key`, encrypted to the account this runs as. For the service.
///
/// In a package the place for it is Windows' to make: if Windows has
/// not made it, the key is not kept. A folder made here instead would
/// outlive the package, the key in it.
#[allow(dead_code)]
pub(crate) fn store_own_key(key: &[u8; 32]) -> Result<()> {
    if let Some(family) = crate::place::package_family() {
        let folder = crate::place::machine_folder(&family);
        if !folder.is_dir() {
            bail!("Windows has not made this package's folder for data kept for the whole computer ({}); the key is not kept anywhere else", folder.display());
        }
    }
    let path = own_key_path();
    if let Some(folder) = path.parent() {
        std::fs::create_dir_all(folder).with_context(|| format!("cannot make {}", folder.display()))?;
    }
    let blob = dpapi_scope(key, true, false)?;
    // Beside, then into place: a key already there is replaced whole or not at all.
    let beside = path.with_extension("new");
    std::fs::write(&beside, blob).and_then(|()| std::fs::rename(&beside, &path)).with_context(|| format!("cannot write {}", path.display()))
}

/// The key for the service to use. One the set-up program left
/// (encrypted to the machine) is taken into the service's own keeping
/// the first time it is read, and set-up's file removed.
#[allow(dead_code)]
pub(crate) fn load_service_key() -> Result<Option<[u8; 32]>> {
    let path = own_key_path();
    match std::fs::read(&path) {
        Ok(blob) => {
            let mut plain = dpapi_scope(&blob, false, false).context("the service's key could not be decrypted")?;
            let bytes: Result<[u8; 32], _> = plain.as_slice().try_into();
            plain.fill(0);
            // The service's own is the one in use: a file of set-up's
            // beside it is an older key, and readable more widely.
            let _ = std::fs::remove_file(machine_key_path());
            return Ok(Some(bytes.map_err(|_| anyhow!("the service's key has the wrong length"))?));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).with_context(|| format!("cannot read {}", path.display())),
    }
    let Some(key) = load_machine_key()? else { return Ok(None) };
    // Kept as it is if it cannot be taken over: the key still works.
    if store_own_key(&key).is_ok() {
        let _ = std::fs::remove_file(machine_key_path());
    }
    Ok(Some(key))
}

/// 64 hexadecimal characters as 32 bytes: how a key travels in a
/// request to the service.
#[allow(dead_code)]
pub(crate) fn from_hex(text: &str) -> Option<[u8; 32]> {
    let text = text.as_bytes();
    if text.len() != 64 {
        return None;
    }
    let digit = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
    let mut out = [0u8; 32];
    for (i, pair) in text.chunks(2).enumerate() {
        out[i] = digit(pair[0])? << 4 | digit(pair[1])?;
    }
    Some(out)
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

/// Tests that write the key's files take this first: they share one
/// folder, and run at the same time.
#[cfg(test)]
pub(crate) static KEY_FILES: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_travels_as_64_hexadecimal_characters() {
        let expected: [u8; 32] = core::array::from_fn(|i| 255 - i as u8);
        let text: String = expected.iter().map(|byte| format!("{byte:02x}")).collect();
        assert_eq!(from_hex(&text), Some(expected));
        assert_eq!(from_hex(&text.to_uppercase()), Some(expected));
        for wrong in ["", &text[..62], &format!("{text}00"), &text.replace('f', "g"), &format!("+{}", &text[1..])] {
            assert_eq!(from_hex(wrong), None, "{wrong}");
        }
    }

    /// **A key the set-up program left is taken into the service's own
    /// keeping, and set-up's file goes**: that file can be decrypted by
    /// any program on the computer that can read it; the service's own
    /// only by the account that wrote it. And one given later takes its
    /// place whole.
    #[test]
    fn the_service_takes_over_a_key_set_up_left() {
        let _held = KEY_FILES.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let _ = crate::place::DATA_DIR.set(std::env::temp_dir().join(format!("smuga-test-data-{}", std::process::id())));
        std::fs::create_dir_all(crate::data_dir().join("secret")).unwrap();
        let _ = std::fs::remove_file(own_key_path());
        let _ = std::fs::remove_file(machine_key_path());
        assert!(!key_present());
        assert_eq!(load_service_key().unwrap(), None);
        let key: [u8; 32] = core::array::from_fn(|i| i as u8 + 1);
        store_machine_key(&key).unwrap();
        assert!(key_present() && !own_key_path().is_file());
        assert_eq!(load_service_key().unwrap(), Some(key));
        assert!(own_key_path().is_file() && !machine_key_path().is_file(), "taken over, and set-up's file gone");
        assert_eq!(load_service_key().unwrap(), Some(key));
        let newer = [9u8; 32];
        store_own_key(&newer).unwrap();
        assert_eq!(load_service_key().unwrap(), Some(newer));
        // An older file of set-up's beside the service's own: not used, and removed.
        store_machine_key(&key).unwrap();
        assert_eq!(load_service_key().unwrap(), Some(newer));
        assert!(!machine_key_path().is_file());
        let _ = std::fs::remove_file(own_key_path());
    }
}
