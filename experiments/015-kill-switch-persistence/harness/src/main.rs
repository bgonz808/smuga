//! Experiment 015: which kill-switch filters outlive the process and a
//! reboot, and can a separate process remove them?
//!
//!   smuga-exp-015 engage static|persistent|boot|persistent+boot
//!   smuga-exp-015 status
//!   smuga-exp-015 off
//!   smuga-exp-015 probe
//!   smuga-exp-015 bootprobe IP:PORT LOGFILE [SECS] [leave-safe-mode] [wg=DLL]   (as a service; see bootprobe.rs)
//!
//! `engage` installs a "block everything but loopback" policy at the four
//! layers used since experiment 008 and EXITS, leaving it in place. Unlike
//! the earlier experiments the session is not dynamic, so nothing is
//! removed when the process ends. Only `off` removes it.
//!
//! This can leave a machine without a network across reboots. Run it in
//! the virtual machine from experiment 013, not on a machine you need.

mod bootprobe;
mod wg;

use std::{
    net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream},
    time::Duration,
};

use anyhow::{bail, Context, Result};
use windows_sys::{
    core::GUID,
    Win32::{Foundation::HANDLE, NetworkManagement::WindowsFilteringPlatform::*},
};

/// Fixed identifiers: `off` finds our objects by these.
const PROVIDER: GUID = GUID::from_u128(0x7d0c3a52_91b4_4e0e_a3a8_5d1f6b2c0015);
const SUBLAYER: GUID = GUID::from_u128(0x7d0c3a52_91b4_4e0e_a3a8_5d1f6b2c1015);

const WEIGHT_BLOCK: u8 = 1;
const WEIGHT_PERMIT: u8 = 10;
const RPC_C_AUTHN_DEFAULT: u32 = 0xFFFF_FFFF;

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn check(what: &str, status: u32) -> Result<()> {
    if status != 0 {
        bail!("{what} failed with WFP error 0x{status:08X}");
    }
    Ok(())
}

fn same(a: &GUID, b: &GUID) -> bool {
    a.data1 == b.data1 && a.data2 == b.data2 && a.data3 == b.data3 && a.data4 == b.data4
}

/// An ordinary (not dynamic) session with the filtering engine.
struct Engine(HANDLE);

impl Engine {
    fn open() -> Result<Self> {
        let mut name = wide("smuga experiment 015");
        // SAFETY: plain-data struct; all-zero is valid before we fill it in.
        let mut session: FWPM_SESSION0 = unsafe { std::mem::zeroed() };
        session.displayData.name = name.as_mut_ptr();
        let mut engine: HANDLE = std::ptr::null_mut();
        // SAFETY: all pointers outlive the call.
        check("FwpmEngineOpen0", unsafe {
            FwpmEngineOpen0(std::ptr::null(), RPC_C_AUTHN_DEFAULT, std::ptr::null(), &session, &mut engine)
        })?;
        Ok(Engine(engine))
    }

    /// Run `body` in one transaction: all of it takes effect, or none.
    fn transaction(&self, body: impl FnOnce() -> Result<()>) -> Result<()> {
        // SAFETY: valid engine handle.
        check("FwpmTransactionBegin0", unsafe { FwpmTransactionBegin0(self.0, 0) })?;
        match body() {
            // SAFETY: valid engine handle with an open transaction.
            Ok(()) => check("FwpmTransactionCommit0", unsafe { FwpmTransactionCommit0(self.0) }),
            Err(e) => {
                // SAFETY: as above.
                unsafe { FwpmTransactionAbort0(self.0) };
                Err(e)
            }
        }
    }

    fn add_filter(&self, name: &str, layer: GUID, action: FWP_ACTION_TYPE, weight: u8, flags: u32, loopback: bool) -> Result<()> {
        let mut wname = wide(name);
        let mut provider = PROVIDER;
        // SAFETY: plain-data structs; all-zero is valid before we fill them in.
        let mut cond: FWPM_FILTER_CONDITION0 = unsafe { std::mem::zeroed() };
        cond.fieldKey = FWPM_CONDITION_FLAGS;
        cond.matchType = FWP_MATCH_FLAGS_ALL_SET;
        cond.conditionValue.r#type = FWP_UINT32;
        cond.conditionValue.Anonymous.uint32 = FWP_CONDITION_FLAG_IS_LOOPBACK;
        // SAFETY: as above.
        let mut f: FWPM_FILTER0 = unsafe { std::mem::zeroed() };
        f.displayData.name = wname.as_mut_ptr();
        f.flags = flags;
        f.providerKey = &mut provider;
        f.layerKey = layer;
        f.subLayerKey = SUBLAYER;
        f.weight.r#type = FWP_UINT8;
        f.weight.Anonymous.uint8 = weight;
        if loopback {
            f.numFilterConditions = 1;
            f.filterCondition = &mut cond;
        }
        f.action.r#type = action;
        let mut id = 0u64;
        // SAFETY: every pointer in the filter outlives the call.
        check(&format!("FwpmFilterAdd0({name})"), unsafe {
            FwpmFilterAdd0(self.0, &f, std::ptr::null_mut(), &mut id)
        })
    }

    /// Our filters: (id, flags, name).
    fn our_filters(&self) -> Result<Vec<(u64, u32, String)>> {
        let mut handle: HANDLE = std::ptr::null_mut();
        // SAFETY: valid engine; a null template enumerates every filter.
        check("FwpmFilterCreateEnumHandle0", unsafe {
            FwpmFilterCreateEnumHandle0(self.0, std::ptr::null(), &mut handle)
        })?;
        let mut found = Vec::new();
        let result = loop {
            let mut entries: *mut *mut FWPM_FILTER0 = std::ptr::null_mut();
            let mut count = 0u32;
            // SAFETY: valid handles and out-parameters.
            let status = unsafe { FwpmFilterEnum0(self.0, handle, 256, &mut entries, &mut count) };
            if status != 0 {
                break check("FwpmFilterEnum0", status);
            }
            for i in 0..count as usize {
                // SAFETY: the engine returned `count` valid pointers.
                let f = unsafe { &**entries.add(i) };
                // SAFETY: a non-null provider key points at a GUID owned by the entry.
                if !f.providerKey.is_null() && same(unsafe { &*f.providerKey }, &PROVIDER) {
                    let name = if f.displayData.name.is_null() {
                        String::new()
                    } else {
                        // SAFETY: NUL-terminated string owned by the entry.
                        unsafe {
                            let mut len = 0;
                            while *f.displayData.name.add(len) != 0 {
                                len += 1;
                            }
                            String::from_utf16_lossy(std::slice::from_raw_parts(f.displayData.name, len))
                        }
                    };
                    found.push((f.filterId, f.flags, name));
                }
            }
            // SAFETY: the array came from FwpmFilterEnum0.
            unsafe { FwpmFreeMemory0(&mut entries as *mut _ as *mut *mut core::ffi::c_void) };
            if count < 256 {
                break Ok(());
            }
        };
        // SAFETY: valid handles.
        unsafe { FwpmFilterDestroyEnumHandle0(self.0, handle) };
        result?;
        Ok(found)
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        // Not a dynamic session: closing it removes nothing.
        // SAFETY: the handle is valid and closed exactly once.
        unsafe { FwpmEngineClose0(self.0) };
    }
}

fn engage(kind: &str) -> Result<()> {
    let (persistent, boot) = match kind {
        "static" => (false, false),
        "persistent" => (true, false),
        "boot" => (false, true),
        "persistent+boot" => (true, true),
        other => bail!("unknown kind {other}; use static, persistent, boot or persistent+boot"),
    };
    // Boot-time filters live in the persistent store too, so their
    // provider and sublayer are made persistent as well.
    let stored = persistent || boot;
    let engine = Engine::open()?;
    let mut count = 0;
    engine.transaction(|| {
        let mut pname = wide("smuga (experiment 015)");
        // SAFETY: plain-data struct; all-zero is valid before we fill it in.
        let mut provider: FWPM_PROVIDER0 = unsafe { std::mem::zeroed() };
        provider.providerKey = PROVIDER;
        provider.displayData.name = pname.as_mut_ptr();
        provider.flags = if stored { FWPM_PROVIDER_FLAG_PERSISTENT } else { 0 };
        // No service name: see docs/dev/design/kill-switch-wfp-research.md.
        // SAFETY: pointers outlive the call.
        check("FwpmProviderAdd0", unsafe { FwpmProviderAdd0(engine.0, &provider, std::ptr::null_mut()) })?;

        let mut sname = wide("smuga kill switch (experiment 015)");
        let mut provider_key = PROVIDER;
        // SAFETY: as above.
        let mut sublayer: FWPM_SUBLAYER0 = unsafe { std::mem::zeroed() };
        sublayer.subLayerKey = SUBLAYER;
        sublayer.displayData.name = sname.as_mut_ptr();
        sublayer.flags = if stored { FWPM_SUBLAYER_FLAG_PERSISTENT } else { 0 };
        sublayer.providerKey = &mut provider_key;
        sublayer.weight = 0xF000;
        // SAFETY: pointers outlive the call.
        check("FwpmSubLayerAdd0", unsafe { FwpmSubLayerAdd0(engine.0, &sublayer, std::ptr::null_mut()) })?;

        let layers = [
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
            FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
        ];
        for layer in layers {
            // While the filtering service runs: static or persistent.
            if persistent || !boot {
                let flags = if persistent { FWPM_FILTER_FLAG_PERSISTENT } else { 0 };
                engine.add_filter("block all", layer, FWP_ACTION_BLOCK, WEIGHT_BLOCK, flags, false)?;
                engine.add_filter("permit loopback", layer, FWP_ACTION_PERMIT, WEIGHT_PERMIT, flags, true)?;
                count += 2;
            }
            // Before the filtering service starts: unconditional, as Mullvad's are.
            if boot {
                engine.add_filter("block all (boot)", layer, FWP_ACTION_BLOCK, WEIGHT_BLOCK, FWPM_FILTER_FLAG_BOOTTIME, false)?;
                count += 1;
            }
        }
        Ok(())
    })?;
    println!("engaged {kind}: {count} filters added");
    Ok(())
}

fn status() -> Result<()> {
    let filters = Engine::open()?.our_filters()?;
    let persistent = filters.iter().filter(|f| f.1 & FWPM_FILTER_FLAG_PERSISTENT != 0).count();
    let boot = filters.iter().filter(|f| f.1 & FWPM_FILTER_FLAG_BOOTTIME != 0).count();
    println!(
        "filters: {} (persistent flag {persistent}, boot-time flag {boot}, neither {})",
        filters.len(),
        filters.iter().filter(|f| f.1 & (FWPM_FILTER_FLAG_PERSISTENT | FWPM_FILTER_FLAG_BOOTTIME) == 0).count()
    );
    Ok(())
}

/// What a recovery command must do: a separate process, an ordinary
/// session, our objects found by provider.
fn off() -> Result<()> {
    let engine = Engine::open()?;
    let filters = engine.our_filters()?;
    engine.transaction(|| {
        for (id, _, name) in &filters {
            // SAFETY: valid engine handle.
            check(&format!("FwpmFilterDeleteById0({name})"), unsafe { FwpmFilterDeleteById0(engine.0, *id) })?;
        }
        Ok(())
    })?;
    // Absent is fine here: `off` must be safe to run twice.
    // SAFETY: valid engine handle and key pointers.
    let sublayer = unsafe { FwpmSubLayerDeleteByKey0(engine.0, &SUBLAYER) };
    // SAFETY: as above.
    let provider = unsafe { FwpmProviderDeleteByKey0(engine.0, &PROVIDER) };
    println!("off: {} filters deleted; sublayer delete 0x{sublayer:08X}; provider delete 0x{provider:08X}", filters.len());
    Ok(())
}

fn probe() -> Result<()> {
    let outside: SocketAddr = (Ipv4Addr::new(1, 1, 1, 1), 443).into();
    let out = TcpStream::connect_timeout(&outside, Duration::from_secs(3)).is_ok();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).context("cannot listen on loopback")?;
    let loopback = TcpStream::connect_timeout(&listener.local_addr()?, Duration::from_secs(3)).is_ok();
    println!("probe: outside={out} loopback={loopback}");
    Ok(())
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        ["engage", kind] => engage(kind),
        ["status"] => status(),
        ["off"] => off(),
        ["probe"] => probe(),
        ["bootprobe", target, log, rest @ ..] => bootprobe::run(bootprobe::Args {
            target: target.parse().context("target must be IP:PORT")?,
            log: (*log).to_owned(),
            hold: Duration::from_secs(rest.iter().find_map(|a| a.parse().ok()).unwrap_or(15)),
            leave_safe_mode: rest.contains(&"leave-safe-mode"),
            wg_dll: rest.iter().find_map(|a| a.strip_prefix("wg=")).map(str::to_owned),
        }),
        ["wgtest", dll] => {
            wg::test(dll).iter().for_each(|l| println!("{l}"));
            Ok(())
        }
        _ => bail!("use: engage static|persistent|boot|persistent+boot, status, off, probe"),
    }
}
