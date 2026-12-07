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
//!     by SYSTEM only, with nothing inherited. Whoever can read it has
//!     the key; whoever can write it chooses the server.
//!   - the install folder may be written by SYSTEM only and read by
//!     users, with nothing inherited (since 2026-11-29; before, it had
//!     whatever Program Files gave, administrators' writing included).
//!   - each installed file is the one the set-up program copied, by the
//!     SHA-256 it wrote down beside the key.
//!   - the set-up program is beside this one. Without it there is no
//!     `unblock` and no uninstall.
//!
//! What this is worth: an administrator, or anything running as one,
//! can still change the permissions and then the files; Windows gives
//! the files' owner that. But it can no longer be done by simply
//! writing, and done less than perfectly it shows here. Someone who
//! puts back the permissions and rewrites the record of hashes as well
//! is not seen. `wireguard.dll` is also checked against the hash built
//! into this program, before it is loaded (`verify.rs`).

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

/// Whether `sddl` grants exactly `expected` (sorted), here and in what
/// is made inside, with nothing inherited from the folder above.
/// Windows may write the text back with further flags after the "P" or
/// with the entries in another order.
fn grants_exactly(sddl: &str, expected: &[&str]) -> bool {
    let Some(rest) = sddl.strip_prefix("D:") else { return false };
    let (flags, entries) = rest.split_at(rest.find('(').unwrap_or(rest.len()));
    let mut entries: Vec<&str> = entries.split_terminator(')').map(|e| e.trim_start_matches('(')).collect();
    entries.sort_unstable();
    flags.contains('P') && entries == expected
}

/// SYSTEM has everything and nobody else has anything: `SECRET_SDDL`
/// as the set-up program leaves it.
pub(crate) fn secret_only(sddl: &str) -> bool {
    grants_exactly(sddl, &["A;OICI;FA;;;SY"])
}

/// SYSTEM has everything, users may read and run, and nobody else has
/// anything: `INSTALL_SDDL` as the set-up program leaves it.
pub(crate) fn sealed(sddl: &str) -> bool {
    grants_exactly(sddl, &["A;OICI;0x1200a9;;;BU", "A;OICI;FA;;;SY"])
}

/// The installed files that are not what the record says, given the
/// record's text and a way to hash a file by name. A file the record
/// names and that is gone counts; so does a record that names nothing.
pub(crate) fn changed_files(record: &str, hash_of: impl Fn(&str) -> Option<String>) -> Vec<String> {
    let lines: Vec<(&str, &str)> = record.lines().filter_map(|l| l.split_once("  ")).filter(|(_, name)| crate::place::INSTALLED_FILES.contains(name)).collect();
    if lines.is_empty() {
        return vec!["no record of what was installed".to_owned()];
    }
    lines.into_iter().filter(|(hash, name)| hash_of(name).as_deref() != Some(*hash)).map(|(_, name)| name.to_owned()).collect()
}

/// What is wrong, each in a sentence. Empty: nothing found.
/// In a package there is no set-up program to have sealed anything or
/// written anything down, and none of it is ours to guard: Windows
/// keeps the programs' folder (its installer and SYSTEM may write
/// there, nobody else) and makes and guards the folder for the data
/// (experiments 037 and 038). One thing is looked at: that Windows did
/// make that folder. If not, the service has nowhere to keep a key
/// that would go when the package goes, and keeps none.
fn problems_in_a_package(family: &str) -> Vec<String> {
    let folder = crate::place::machine_folder(family);
    if folder.is_dir() {
        Vec::new()
    } else {
        vec![format!("Windows has not made this package's folder for its data ({}): the service will keep no key", folder.display())]
    }
}

pub(crate) fn problems() -> Vec<String> {
    if let Some(family) = crate::place::package_family() {
        return problems_in_a_package(&family);
    }
    let mut found = Vec::new();
    let secret = crate::data_dir().join("secret");
    match permissions(&secret) {
        Ok(sddl) if secret_only(&sddl) => {}
        Ok(sddl) => found.push(format!("the folder that holds the key can be opened by more than SYSTEM ({sddl})")),
        Err(why) => found.push(format!("the permissions of the folder that holds the key could not be read ({why})")),
    }
    let folder = std::env::current_exe().ok().and_then(|exe| exe.parent().map(Path::to_path_buf));
    if let Some(folder) = &folder {
        match permissions(folder) {
            Ok(sddl) if sealed(&sddl) => {}
            Ok(sddl) => found.push(format!("the install folder can be written by more than SYSTEM ({sddl})")),
            Err(why) => found.push(format!("the permissions of the install folder could not be read ({why})")),
        }
        let record = std::fs::read_to_string(secret.join("installed")).unwrap_or_default();
        let changed = changed_files(&record, |name| crate::verify::sha256(&folder.join(name)).ok());
        if !changed.is_empty() {
            found.push(format!("not as the set-up program installed it: {}", changed.join(", ")));
        }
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
        assert!(secret_only("D:P(A;OICI;FA;;;SY)"));
        assert!(secret_only("D:PAI(A;OICI;FA;;;SY)"));
        // Inherited from above.
        assert!(!secret_only("D:AI(A;OICI;FA;;;SY)"));
        assert!(!secret_only("D:(A;OICI;FA;;;SY)"));
        // Administrators too (as while the set-up program works), or users.
        assert!(!secret_only("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"));
        assert!(!secret_only("D:P(A;OICI;FA;;;SY)(A;OICI;0x1200a9;;;BU)"));
        // A denial, or nothing.
        assert!(!secret_only("D:P(D;OICI;FA;;;SY)"));
        assert!(!secret_only(""));
        assert!(!secret_only("O:BAG:SY"));
        // The install folder: users read, SYSTEM writes, no one else.
        assert!(sealed("D:PAI(A;OICI;0x1200a9;;;BU)(A;OICI;FA;;;SY)"));
        assert!(sealed(crate::place::INSTALL_SDDL) && secret_only(crate::place::SECRET_SDDL));
        assert!(!sealed(crate::place::INSTALL_OPEN_SDDL) && !secret_only(crate::place::SECRET_OPEN_SDDL));
        assert!(!sealed("D:PAI(A;OICI;FA;;;BU)(A;OICI;FA;;;SY)"));
        assert!(!sealed("D:AI(A;OICI;0x1200a9;;;BU)(A;OICI;FA;;;SY)"));
    }

    #[test]
    fn a_changed_or_missing_file_is_named() {
        let record = "aa  smuga-service.exe\nbb  wireguard.dll\ncc  not-ours.exe\n";
        let on_disk = |name: &str| match name {
            "smuga-service.exe" => Some("aa".to_owned()),
            "wireguard.dll" => Some("bb".to_owned()),
            _ => None,
        };
        assert!(changed_files(record, on_disk).is_empty());
        assert_eq!(changed_files(record, |name| (name == "wireguard.dll").then(|| "bb".to_owned())), ["smuga-service.exe"]);
        assert_eq!(changed_files(record, |_| Some("zz".to_owned())), ["smuga-service.exe", "wireguard.dll"]);
        assert_eq!(changed_files("", on_disk), ["no record of what was installed"]);
    }

    /// A protected, empty access list on `dir`: nothing inherited, nobody
    /// let in. Set as the set-up program sets its folders (a descriptor
    /// made from SDDL), not by `icacls /inheritance:r`, which on GitHub's
    /// runner (Windows Server 2025, 10.0.26100, the built-in
    /// Administrator, elevated) kept the inherited entries as explicit
    /// ones instead of removing them, on a new folder in the profile's
    /// TEMP only; in `D:\a\_temp` it removed them (runs 47626669423 and
    /// 47627540401, 2026-12-06). This way read back the same in all three
    /// places tried there.
    fn protect_empty(dir: &Path) {
        use windows_sys::Win32::Security::{
            Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SetNamedSecurityInfoW},
            GetSecurityDescriptorDacl, PROTECTED_DACL_SECURITY_INFORMATION,
        };
        let mut descriptor = std::ptr::null_mut();
        // SAFETY: NUL-terminated strings; the access list points into the
        // descriptor, which is freed after its last use.
        unsafe {
            assert!(ConvertStringSecurityDescriptorToSecurityDescriptorW(crate::wide("D:P").as_ptr(), 1, &mut descriptor, std::ptr::null_mut()) != 0);
            let (mut present, mut defaulted, mut list) = (0, 0, std::ptr::null_mut());
            assert!(GetSecurityDescriptorDacl(descriptor, &mut present, &mut list, &mut defaulted) != 0 && present != 0);
            let status = SetNamedSecurityInfoW(
                crate::wide(&dir.to_string_lossy()).as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                list,
                std::ptr::null(),
            );
            LocalFree(descriptor);
            assert_eq!(status, 0, "protecting {}", dir.display());
        }
    }

    /// The text Windows itself gives for a folder with exactly those
    /// permissions, the two entries written by Windows' own `icacls`: so
    /// that the comparison above is against what Windows writes (the
    /// access masks included), not against what I expect it to write.
    /// Then a folder as Windows makes it by default, which must not pass.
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
        protect_empty(&dir);
        icacls(&["/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-545:(OI)(CI)RX"]);
        let read = permissions(&dir);
        icacls(&["/reset"]);
        let _ = std::fs::remove_dir_all(&dir);
        let sddl = read.unwrap();
        println!("ordinary folder: {ordinary}\nSYSTEM writes, users read: {sddl}");
        assert!(sealed(&sddl) && !secret_only(&sddl), "{sddl}");
    }
}
