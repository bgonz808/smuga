//! The parts of the kill switch that do not need the tunnel: finding our
//! rules on the Windows Filtering Platform and removing them.
//!
//! In a file of its own because two programs use it. The service builds
//! the rules on top of this (`service/src/wfp.rs`). The set-up program
//! only ever removes them: at uninstall, and for `unblock`, the way out
//! when the service cannot run.
//!
//! Every object of ours carries our provider, so the rules can be found
//! and removed without a list of them.

use std::sync::Mutex;

use anyhow::{bail, Result};
use windows_sys::{
    core::GUID,
    Win32::{Foundation::HANDLE, NetworkManagement::WindowsFilteringPlatform::*},
};

/// Identifies our sublayer. Arbitrary, fixed.
pub(crate) const SUBLAYER: GUID = GUID::from_u128(0x7d0c3a52_91b4_4e0e_a3a8_5d1f6b2c0008);
/// Marks everything we add. Arbitrary, fixed; `netsh wfp show filters`
/// lists it on each filter.
pub(crate) const PROVIDER: GUID = GUID::from_u128(0x7d0c3a52_91b4_4e0e_a3a8_5d1f6b2c0018);
pub(crate) const ALREADY_EXISTS: u32 = 0x8032_0009;
pub(crate) const SUBLAYER_NOT_FOUND: u32 = 0x8032_0007;
pub(crate) const PROVIDER_NOT_FOUND: u32 = 0x8032_0005;
pub(crate) const RPC_C_AUTHN_DEFAULT: u32 = 0xFFFF_FFFF;

/// Ids of the rules this process added and has not itself taken away.
/// See the service's `wfp.rs`, which is told when one is removed.
pub(crate) static OURS: Mutex<Vec<u64>> = Mutex::new(Vec::new());

pub(crate) fn forget(id: Option<u64>) {
    if let Ok(mut ids) = OURS.lock() {
        match id {
            Some(id) => ids.retain(|i| *i != id),
            None => ids.clear(),
        }
    }
}

pub(crate) fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub(crate) fn check(what: &str, status: u32) -> Result<()> {
    if status != 0 {
        bail!("{what} failed with WFP error 0x{status:08X}");
    }
    Ok(())
}

pub(crate) fn same(a: &GUID, b: &GUID) -> bool {
    a.data1 == b.data1 && a.data2 == b.data2 && a.data3 == b.data3 && a.data4 == b.data4
}

/// An ordinary (not dynamic) session: what it adds stays when it closes.
pub(crate) fn open_engine() -> Result<HANDLE> {
    let mut session_name = wide("smuga");
    // SAFETY: plain-data struct; all-zero is valid before we fill it in.
    let mut session: FWPM_SESSION0 = unsafe { std::mem::zeroed() };
    session.displayData.name = session_name.as_mut_ptr();
    let mut engine: HANDLE = std::ptr::null_mut();
    // SAFETY: all pointers outlive the call.
    check("FwpmEngineOpen0", unsafe {
        FwpmEngineOpen0(std::ptr::null(), RPC_C_AUTHN_DEFAULT, std::ptr::null(), &session, &mut engine)
    })?;
    Ok(engine)
}

/// Ids of every filter carrying our provider, whoever added it and
/// whenever: this run, a run that died, or an older version.
pub(crate) fn our_filters(engine: HANDLE) -> Result<Vec<u64>> {
    let mut handle: HANDLE = std::ptr::null_mut();
    // SAFETY: valid engine; a null template enumerates every filter.
    check("FwpmFilterCreateEnumHandle0", unsafe {
        FwpmFilterCreateEnumHandle0(engine, std::ptr::null(), &mut handle)
    })?;
    let mut found = Vec::new();
    let result = loop {
        let mut entries: *mut *mut FWPM_FILTER0 = std::ptr::null_mut();
        let mut count = 0u32;
        // SAFETY: valid handles and out-parameters.
        let status = unsafe { FwpmFilterEnum0(engine, handle, 256, &mut entries, &mut count) };
        if status != 0 {
            break check("FwpmFilterEnum0", status);
        }
        for i in 0..count as usize {
            // SAFETY: the engine returned `count` valid pointers.
            let f = unsafe { &**entries.add(i) };
            // SAFETY: a non-null provider key points at a GUID owned by the entry.
            if !f.providerKey.is_null() && same(unsafe { &*f.providerKey }, &PROVIDER) {
                found.push(f.filterId);
            }
        }
        // SAFETY: the array came from FwpmFilterEnum0.
        unsafe { FwpmFreeMemory0(&mut entries as *mut _ as *mut *mut core::ffi::c_void) };
        if count < 256 {
            break Ok(());
        }
    };
    // SAFETY: valid handles.
    unsafe { FwpmFilterDestroyEnumHandle0(engine, handle) };
    result?;
    Ok(found)
}

/// Delete every filter of ours and our sublayer. Call inside a
/// transaction. Returns how many filters went.
pub(crate) fn purge_in(engine: HANDLE) -> Result<usize> {
    let ids = our_filters(engine)?;
    // These removals are our own.
    forget(None);
    for id in &ids {
        // SAFETY: valid engine handle.
        check("FwpmFilterDeleteById0", unsafe { FwpmFilterDeleteById0(engine, *id) })?;
    }
    // SAFETY: valid engine handle and key.
    match unsafe { FwpmSubLayerDeleteByKey0(engine, &SUBLAYER) } {
        0 | SUBLAYER_NOT_FOUND => Ok(ids.len()),
        status => check("FwpmSubLayerDeleteByKey0", status).map(|()| 0),
    }
}

pub(crate) fn transaction<T>(engine: HANDLE, body: impl FnOnce() -> Result<T>) -> Result<T> {
    // SAFETY: valid engine handle.
    check("FwpmTransactionBegin0", unsafe { FwpmTransactionBegin0(engine, 0) })?;
    match body() {
        Ok(value) => {
            // SAFETY: valid engine handle with an open transaction.
            check("FwpmTransactionCommit0", unsafe { FwpmTransactionCommit0(engine) })?;
            Ok(value)
        }
        Err(e) => {
            // SAFETY: valid engine handle with an open transaction.
            unsafe { FwpmTransactionAbort0(engine) };
            Err(e)
        }
    }
}

/// How many filters of ours are installed right now. More than none at
/// service start means the last run ended without releasing them.
pub(crate) fn leftover() -> Result<usize> {
    let engine = open_engine()?;
    let found = our_filters(engine).map(|ids| ids.len());
    // SAFETY: the handle is valid and closed exactly once.
    unsafe { FwpmEngineClose0(engine) };
    found
}

/// Remove everything of ours, in one transaction: filters, sublayer and,
/// with `provider`, the provider too (uninstall). Safe to run twice.
pub(crate) fn purge(provider: bool) -> Result<usize> {
    let engine = open_engine()?;
    let result = transaction(engine, || {
        let gone = purge_in(engine)?;
        if provider {
            // SAFETY: valid engine handle and key.
            match unsafe { FwpmProviderDeleteByKey0(engine, &PROVIDER) } {
                0 | PROVIDER_NOT_FOUND => {}
                status => check("FwpmProviderDeleteByKey0", status)?,
            }
        }
        Ok(gone)
    });
    // SAFETY: the handle is valid and closed exactly once.
    unsafe { FwpmEngineClose0(engine) };
    result
}
