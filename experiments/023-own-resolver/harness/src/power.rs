//! Told by Windows that the computer is about to sleep: both memories
//! (the answers, and the validator's) are emptied first, so that the
//! names looked up are not in what may be written to disk (the
//! hibernation file holds all of memory). The owner, 2026-12-02: empty
//! both memories on sleep and hibernation, "1 yes".
//!
//! Microsoft: `PowerRegisterSuspendResumeNotification` (powrprof.dll,
//! Windows 8 and later), with `DEVICE_NOTIFY_CALLBACK` and a callback;
//! `PBT_APMSUSPEND` (4) "notifies applications that the computer is about
//! to enter a suspended state", and "the system allows approximately two
//! seconds for an application to handle this notification". Emptying
//! both memories takes well under a millisecond. Whether hibernation is
//! announced the same way, the pages read do not say: not taken as
//! known.
//!
//! For the lab's `serve`, which runs as a program; the service the
//! product runs as is told the same through its own handler for
//! service controls.

use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;

use windows_sys::Win32::System::Power::{PowerRegisterSuspendResumeNotification, PowerUnregisterSuspendResumeNotification, DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS};
use windows_sys::Win32::UI::WindowsAndMessaging::{DEVICE_NOTIFY_CALLBACK, PBT_APMSUSPEND};

use crate::ask::Core;

/// How many times both memories were emptied for the computer's sleep.
pub(crate) static EMPTIED_FOR_SLEEP: AtomicU64 = AtomicU64::new(0);

/// Write each event Windows reports, with the time (`resolvelab power`).
pub(crate) static SAY_EVENTS: AtomicBool = AtomicBool::new(false);

/// Seconds since 1970, by the computer's clock.
pub(crate) fn clock() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// While this lives, the memories of this resolver are emptied before
/// the computer sleeps.
pub(crate) struct PowerWatch {
    handle: *mut c_void,
    /// Kept as long as the registration: Windows was given its address.
    _subscribing: Box<DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS>,
    /// A count on the resolver, held for the callback, given back when
    /// the registration ends.
    core: *const Core,
}

impl PowerWatch {
    /// Ask Windows to say when the computer is about to sleep. Nothing
    /// if it would not.
    pub(crate) fn start(core: &Arc<Core>) -> Option<Self> {
        let core = Arc::into_raw(core.clone());
        let mut subscribing = Box::new(DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS { Callback: Some(about_to_sleep), Context: core as *mut c_void });
        let mut handle = std::ptr::null_mut();
        // SAFETY: `subscribing` is a valid structure, kept alive (boxed,
        // in the value returned) for as long as the registration; the
        // context in it is a count on the resolver, given back in `drop`
        // after the registration has ended.
        let failed = unsafe { PowerRegisterSuspendResumeNotification(DEVICE_NOTIFY_CALLBACK, (&mut *subscribing as *mut DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS).cast(), &mut handle) };
        if failed != 0 {
            // SAFETY: the count taken above, not handed to anybody.
            drop(unsafe { Arc::from_raw(core) });
            return None;
        }
        Some(Self { handle, _subscribing: subscribing, core })
    }
}

impl Drop for PowerWatch {
    fn drop(&mut self) {
        // SAFETY: the handle Windows gave; after it is unregistered the
        // callback is not called again, and the count can be given back.
        unsafe {
            PowerUnregisterSuspendResumeNotification(self.handle as _);
            drop(Arc::from_raw(self.core));
        }
    }
}

/// Called by Windows, on a thread of its own, for each change of the
/// computer's power state.
unsafe extern "system" fn about_to_sleep(context: *const c_void, kind: u32, _setting: *const c_void) -> u32 {
    if SAY_EVENTS.load(Ordering::SeqCst) {
        // The three Microsoft names for the callback (the register page);
        // their numbers from the pages of the window message.
        let said = match kind {
            4 => "PBT_APMSUSPEND, about to suspend: both memories emptied",
            7 => "PBT_APMRESUMESUSPEND, resumed, somebody at the computer",
            18 => "PBT_APMRESUMEAUTOMATIC, resumed",
            _ => "another",
        };
        println!("{} power event {kind}: {said}", clock());
    }
    if kind == PBT_APMSUSPEND && !context.is_null() {
        // SAFETY: the context is the count on the resolver that
        // `PowerWatch` holds for as long as it is registered.
        let core = unsafe { &*(context as *const Core) };
        core.forget_everything();
        EMPTIED_FOR_SLEEP.fetch_add(1, Ordering::SeqCst);
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ask::Asker;
    use crate::wire;

    fn reply(sent: &[u8]) -> anyhow::Result<Vec<u8>> {
        let q = wire::question(sent).unwrap();
        let mut m = sent[..q.end].to_vec();
        m[2] = 0x81;
        m[3] = 0x80;
        m[6..12].copy_from_slice(&[0, 1, 0, 0, 0, 0]);
        m.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 9]);
        Ok(m)
    }

    fn remembering_a_name() -> Arc<Core> {
        let core = Core::of(vec![("one", Box::new(reply) as Asker), ("two", Box::new(reply) as Asker)]);
        let asked = wire::make_question("example.com", 1, false);
        core.resolve(&asked, &wire::question(&asked).unwrap());
        assert!(core.memory().0 > 0);
        core
    }

    /// Told the computer is about to suspend: what is remembered is
    /// gone. Told it has woken: nothing is changed.
    #[test]
    fn the_computer_about_to_sleep_empties_the_memories() {
        let core = remembering_a_name();
        let context = Arc::as_ptr(&core).cast::<c_void>();
        for woken in [7, 18] {
            // SAFETY: a count on the resolver is held here throughout.
            unsafe { about_to_sleep(context, woken, std::ptr::null()) };
        }
        assert!(core.memory().0 > 0);
        // SAFETY: as above.
        unsafe { about_to_sleep(context, PBT_APMSUSPEND, std::ptr::null()) };
        assert_eq!(core.memory().0, 0);
    }

    /// Windows takes the registration, and the count on the resolver
    /// held for it is given back when it ends.
    #[test]
    fn windows_is_asked_and_the_resolver_given_back() {
        let core = remembering_a_name();
        let before = Arc::strong_count(&core);
        let watch = PowerWatch::start(&core).expect("Windows says when the computer is about to sleep");
        assert_eq!(Arc::strong_count(&core), before + 1);
        drop(watch);
        assert_eq!(Arc::strong_count(&core), before);
    }
}
