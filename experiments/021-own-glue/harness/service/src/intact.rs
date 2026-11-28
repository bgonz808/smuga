//! Is the installation as the set-up program left it?
//!
//! The service repairs what it manages (rules, routes, the resolver, the
//! tunnel) and never its own installation: a process that could rewrite
//! the program it runs, or who may open its folders, would hand that to
//! anyone who took it over. So here it only looks, and says what it
//! finds: in the log, and once as a notice the tray shows. Putting it
//! right is the set-up program's work, started by a person.
//!
//! What is looked at, once, at start:
//!
//!   - the folder that holds the key and the saved request may be opened
//!     by SYSTEM and administrators only, with nothing inherited. Whoever
//!     can read it has the key; whoever can write it chooses the server.
//!   - the set-up program is beside this one. Without it there is no
//!     `unblock` and no uninstall.
//!
//! Not looked at: the install folder's own permissions. They are
//! whatever Program Files gives, which the set-up program does not set
//! and this cannot compare with anything. `wireguard.dll` is checked
//! separately, before it is loaded (`verify.rs`).

use std::path::Path;

use windows_sys::Win32::{
    Foundation::LocalFree,
    Security::{
        Authorization::{ConvertSecurityDescriptorToStringSecurityDescriptorW, GetNamedSecurityInfoW, SE_FILE_OBJECT},
        DACL_SECURITY_INFORMATION,
    },
};

/// Who may open a file or folder, as Windows writes it (SDDL), or why
/// that could not be read.
fn permissions(path: &Path) -> Result<String, String> {
    let name = crate::wide(&path.to_string_lossy());
    let mut descriptor = std::ptr::null_mut();
    // SAFETY: NUL-terminated name; the descriptor and the text are
    // allocated by Windows and each freed once below.
    unsafe {
        let status = GetNamedSecurityInfoW(name.as_ptr(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut(), &mut descriptor);
        if status != 0 {
            return Err(format!("Windows error {status}"));
        }
        let mut text = std::ptr::null_mut();
        let ok = ConvertSecurityDescriptorToStringSecurityDescriptorW(descriptor, 1, DACL_SECURITY_INFORMATION, &mut text, std::ptr::null_mut()) != 0;
        let why = std::io::Error::last_os_error();
        LocalFree(descriptor);
        if !ok || text.is_null() {
            return Err(why.to_string());
        }
        let length = (0..).take_while(|i| *text.add(*i) != 0).count();
        let sddl = String::from_utf16_lossy(std::slice::from_raw_parts(text, length));
        LocalFree(text.cast());
        Ok(sddl)
    }
}

/// Whether `sddl` says: SYSTEM and administrators have everything, here
/// and in what is made inside; nobody else has anything; nothing is
/// inherited from the folder above. That is `SECRET_SDDL` as the set-up
/// program sets it. Windows may write it back with further flags after
/// the "P" or with the two entries in the other order.
pub(crate) fn secret_only(sddl: &str) -> bool {
    let Some(rest) = sddl.strip_prefix("D:") else { return false };
    let (flags, entries) = rest.split_at(rest.find('(').unwrap_or(rest.len()));
    let mut entries: Vec<&str> = entries.split_terminator(')').map(|e| e.trim_start_matches('(')).collect();
    entries.sort_unstable();
    flags.contains('P') && entries == ["A;OICI;FA;;;BA", "A;OICI;FA;;;SY"]
}

/// What is wrong, each in a sentence. Empty: nothing found.
pub(crate) fn problems() -> Vec<String> {
    let mut found = Vec::new();
    let secret = crate::data_dir().join("secret");
    match permissions(&secret) {
        Ok(sddl) if secret_only(&sddl) => {}
        Ok(sddl) => found.push(format!("the folder that holds the key can be opened by more than SYSTEM and administrators ({sddl})")),
        Err(why) => found.push(format!("the permissions of the folder that holds the key could not be read ({why})")),
    }
    let setup = std::env::current_exe().ok().and_then(|exe| exe.parent().map(|dir| dir.join("smuga-setup.exe")));
    if !setup.is_some_and(|path| path.is_file()) {
        found.push("smuga-setup.exe is not beside the service: there is no unblock and no uninstall".to_owned());
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_expected_permissions_pass() {
        assert!(secret_only("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"));
        assert!(secret_only("D:PAI(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)"));
        // Inherited from above.
        assert!(!secret_only("D:AI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"));
        assert!(!secret_only("D:(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"));
        // Users can read.
        assert!(!secret_only("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)"));
        // An administrator is missing, or an entry is a denial.
        assert!(!secret_only("D:P(A;OICI;FA;;;SY)"));
        assert!(!secret_only("D:P(D;OICI;FA;;;SY)(A;OICI;FA;;;BA)"));
        assert!(!secret_only(""));
        assert!(!secret_only("O:BAG:SY"));
    }

    /// The text Windows itself gives for a folder with exactly those
    /// permissions, made here with Windows' own `icacls`: so that the
    /// comparison above is against what Windows writes, not against what
    /// I expect it to write. Then a folder as Windows makes it by
    /// default, which must not pass.
    #[test]
    fn a_real_folder_reads_as_expected() {
        let dir = std::env::temp_dir().join(format!("smuga-intact-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let icacls = |args: &[&str]| {
            let system32 = std::path::PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join("System32").join("icacls.exe");
            assert!(std::process::Command::new(system32).arg(&dir).args(args).output().unwrap().status.success(), "icacls {args:?}");
        };
        let ordinary = permissions(&dir).unwrap();
        assert!(!secret_only(&ordinary), "{ordinary}");
        // We made the folder, so we may set who can open it, and read
        // that back, even when the answer no longer includes us.
        icacls(&["/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F"]);
        let read = permissions(&dir);
        icacls(&["/reset"]);
        let _ = std::fs::remove_dir_all(&dir);
        let sddl = read.unwrap();
        println!("ordinary folder: {ordinary}\nSYSTEM and administrators only: {sddl}");
        assert!(secret_only(&sddl), "{sddl}");
    }
}
