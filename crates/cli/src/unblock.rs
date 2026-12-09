//! `smuga unblock`: the way out when the service cannot run.
//!
//! The kill switch's rules are in Windows' firewall and stay when the
//! service dies: that is their point. This takes them away without the
//! service, as an administrator.
//!
//! First the ordinary way: the service is asked to disconnect. One that
//! answers releases its own rules and forgets what it was asked to keep
//! to, and nothing below finds anything left.
//!
//! Where the set-up program installed the product, the rest is that
//! program's, and it is started for it: it also takes away the saved
//! request, which lies where only it has a way in, so that a restart
//! does not put the rules back.
//!
//! In a package there is no set-up program, and this one removes the
//! rules itself: started once more as an administrator if it is not one
//! (Windows asks). The saved request it cannot reach: the folder Windows
//! keeps for the package's data is closed to administrators
//! (`shared/place.rs`). So if the service did not answer, it is still
//! there, and a service that starts again will connect and block again.
//! That is said, with what ends it.

use std::path::{Path, PathBuf};

use windows_sys::Win32::{
    Foundation::{CloseHandle, GetLastError},
    System::Threading::{GetExitCodeProcess, WaitForSingleObject, INFINITE},
    UI::Shell::{IsUserAnAdmin, ShellExecuteExW, SHELLEXECUTEINFOW},
};

use crate::proto::{Request, Response};

const SEE_MASK_NOCLOSEPROCESS: u32 = 0x40;
const ERROR_CANCELLED: u32 = 1223;
const SET_UP: &str = "smuga-setup.exe";

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// The set-up program, if it installed this one: it lies beside it.
fn set_up_beside(own: &Path) -> Option<PathBuf> {
    let beside = own.parent()?.join(SET_UP);
    beside.is_file().then_some(beside)
}

/// Start `file` as an administrator (Windows asks, unless this already
/// is one), wait for it, and say how it ended.
fn as_administrator(file: &Path, arguments: &str) -> Result<u32, String> {
    let (verb, file, arguments) = (wide("runas"), wide(&file.to_string_lossy()), wide(arguments));
    // SAFETY: a zeroed structure is a valid one; the strings outlive the
    // call; the process's handle is closed once, after the wait.
    unsafe {
        let mut start: SHELLEXECUTEINFOW = std::mem::zeroed();
        start.cbSize = size_of::<SHELLEXECUTEINFOW>() as u32;
        start.fMask = SEE_MASK_NOCLOSEPROCESS;
        start.lpVerb = verb.as_ptr();
        start.lpFile = file.as_ptr();
        start.lpParameters = arguments.as_ptr();
        start.nShow = 0;
        if ShellExecuteExW(&mut start) == 0 || start.hProcess.is_null() {
            return Err(match GetLastError() {
                ERROR_CANCELLED => "Windows' question was answered no. Nothing was removed".to_owned(),
                error => format!("it could not be started as an administrator: error {error}. Nothing was removed"),
            });
        }
        WaitForSingleObject(start.hProcess, INFINITE);
        let mut code = 1u32;
        GetExitCodeProcess(start.hProcess, &mut code);
        CloseHandle(start.hProcess);
        Ok(code)
    }
}

/// What is said when the rules are gone. `answered`: whether the service
/// took the request to disconnect; `packaged`: whether there is no
/// set-up program to have taken the saved request away.
fn said(answered: bool, packaged: bool) -> Vec<&'static str> {
    let mut lines = vec!["smuga's firewall rules are removed."];
    if answered {
        lines.push("The service answered and was asked to disconnect: it keeps nothing to go back to.");
    } else if packaged {
        lines.push("The service did not answer. What it was asked to keep to is still written where only it can reach,");
        lines.push("so if it starts again it will connect and block again: `smuga disconnect` then ends that, and so does removing smuga.");
    } else {
        lines.push("The service did not answer. The request it had saved is removed too: a restart does not put the rules back.");
    }
    lines
}

pub(crate) fn run() -> Result<i32, String> {
    let answered = matches!(crate::link::request(&Request::Disconnect), Ok(Response::Accepted));
    let own = std::env::current_exe().map_err(|e| format!("this program's own file could not be found: {e}"))?;
    // SAFETY: no arguments, no side effects.
    let administrator = unsafe { IsUserAnAdmin() != 0 };
    let set_up = set_up_beside(&own);
    if !administrator {
        println!("Windows now asks whether smuga may run as an administrator: that is what removes the rules.");
    }
    let code = match (&set_up, administrator) {
        (Some(set_up), _) => as_administrator(set_up, "unblock")?,
        (None, false) => {
            return match as_administrator(&own, "unblock")? {
                // The elevated copy has said nothing anyone saw.
                0 => {
                    said(answered, true).iter().for_each(|line| println!("{line}"));
                    Ok(0)
                }
                code => Err(format!("the rules were not removed (the elevated copy ended with {code})")),
            };
        }
        (None, true) => match crate::wfp::purge(false) {
            Ok(gone) => {
                println!("{gone} rules found and removed.");
                0
            }
            Err(e) => return Err(format!("the rules were not removed: {e:#}")),
        },
    };
    if code != 0 {
        return Err(format!("the rules were not removed (the set-up program ended with {code}; its reason is in the service's log)"));
    }
    said(answered, set_up.is_none()).iter().for_each(|line| println!("{line}"));
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The set-up program is found only where it lies beside this one.
    #[test]
    fn the_set_up_program_is_found_only_beside_this_one() {
        let folder = std::env::temp_dir().join(format!("smuga-unblock-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let own = folder.join("smuga.exe");
        assert_eq!(set_up_beside(&own), None);
        std::fs::write(folder.join(SET_UP), b"").unwrap();
        assert_eq!(set_up_beside(&own), Some(folder.join(SET_UP)));
        let _ = std::fs::remove_dir_all(&folder);
    }

    /// What is left behind is said, and only where something is: in a
    /// package, when the service did not answer.
    #[test]
    fn what_is_left_is_said() {
        assert!(said(true, true).concat().contains("keeps nothing"));
        assert!(said(true, false).concat().contains("keeps nothing"));
        let left = said(false, true).concat();
        assert!(left.contains("connect and block again") && left.contains("smuga disconnect"), "{left}");
        assert!(said(false, false).concat().contains("does not put the rules back"));
    }
}
