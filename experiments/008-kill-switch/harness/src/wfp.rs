//! Kill-switch prototype on the Windows Filtering Platform (WFP).
//!
//! One sublayer, outbound connection layers only (ALE_AUTH_CONNECT v4/v6):
//! a low-weight "block everything" filter, plus higher-weight permits.
//!
//! The session is DYNAMIC: Windows removes every object when the engine
//! handle closes or the process dies. That makes this safe to experiment
//! with. The product needs the opposite (rules that outlive a crash).

use std::{net::SocketAddrV4, os::windows::ffi::OsStrExt, path::PathBuf};

use anyhow::{bail, Result};
use windows_sys::{
    core::GUID,
    Win32::{
        Foundation::HANDLE,
        NetworkManagement::WindowsFilteringPlatform::*,
    },
};

/// Identifies our sublayer. Arbitrary, fixed.
const SUBLAYER: GUID = GUID::from_u128(0x7d0c3a52_91b4_4e0e_a3a8_5d1f6b2c0008);

const WEIGHT_BLOCK: u8 = 1;
const WEIGHT_PERMIT: u8 = 10;
const IPPROTO_UDP: u8 = 17;
const RPC_C_AUTHN_DEFAULT: u32 = 0xFFFF_FFFF;

/// What is allowed out while the kill switch is engaged.
#[derive(Default)]
pub(crate) struct Policy {
    /// Adapters whose traffic is permitted (the tunnel, Tailscale).
    pub(crate) interfaces: Vec<(String, u64)>,
    /// UDP endpoints permitted on any adapter (the VPN server).
    pub(crate) udp_endpoints: Vec<SocketAddrV4>,
    /// Programs permitted on any adapter (the Tailscale daemon).
    pub(crate) apps: Vec<PathBuf>,
    /// Permit DHCP so the machine keeps its address.
    pub(crate) dhcp: bool,
}

pub(crate) struct KillSwitch {
    engine: HANDLE,
    /// Number of filters installed, for the report.
    pub(crate) filters: usize,
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn check(what: &str, status: u32) -> Result<()> {
    if status != 0 {
        bail!("{what} failed with WFP error 0x{status:08X}");
    }
    Ok(())
}

fn cond_u8(field: GUID, v: u8) -> FWPM_FILTER_CONDITION0 {
    // SAFETY: plain-data struct; all-zero is valid before we fill it in.
    let mut c: FWPM_FILTER_CONDITION0 = unsafe { std::mem::zeroed() };
    c.fieldKey = field;
    c.matchType = FWP_MATCH_EQUAL;
    c.conditionValue.r#type = FWP_UINT8;
    c.conditionValue.Anonymous.uint8 = v;
    c
}

fn cond_u16(field: GUID, v: u16) -> FWPM_FILTER_CONDITION0 {
    // SAFETY: as above.
    let mut c: FWPM_FILTER_CONDITION0 = unsafe { std::mem::zeroed() };
    c.fieldKey = field;
    c.matchType = FWP_MATCH_EQUAL;
    c.conditionValue.r#type = FWP_UINT16;
    c.conditionValue.Anonymous.uint16 = v;
    c
}

fn cond_u32(field: GUID, match_type: FWP_MATCH_TYPE, v: u32) -> FWPM_FILTER_CONDITION0 {
    // SAFETY: as above.
    let mut c: FWPM_FILTER_CONDITION0 = unsafe { std::mem::zeroed() };
    c.fieldKey = field;
    c.matchType = match_type;
    c.conditionValue.r#type = FWP_UINT32;
    c.conditionValue.Anonymous.uint32 = v;
    c
}

impl KillSwitch {
    /// Install the policy atomically. Dropping the value removes it.
    pub(crate) fn engage(policy: &Policy) -> Result<Self> {
        let mut session_name = wide("smuga experiment 008");
        // SAFETY: plain-data struct; all-zero is valid before we fill it in.
        let mut session: FWPM_SESSION0 = unsafe { std::mem::zeroed() };
        session.displayData.name = session_name.as_mut_ptr();
        session.flags = FWPM_SESSION_FLAG_DYNAMIC;

        let mut engine: HANDLE = std::ptr::null_mut();
        // SAFETY: all pointers outlive the call.
        check("FwpmEngineOpen0", unsafe {
            FwpmEngineOpen0(
                std::ptr::null(),
                RPC_C_AUTHN_DEFAULT,
                std::ptr::null(),
                &session,
                &mut engine,
            )
        })?;
        let mut ks = KillSwitch { engine, filters: 0 };

        // SAFETY: valid engine handle.
        check("FwpmTransactionBegin0", unsafe { FwpmTransactionBegin0(engine, 0) })?;
        match ks.install(policy) {
            Ok(()) => {
                // SAFETY: valid engine handle with an open transaction.
                check("FwpmTransactionCommit0", unsafe { FwpmTransactionCommit0(engine) })?;
                Ok(ks)
            }
            Err(e) => {
                // SAFETY: valid engine handle with an open transaction.
                unsafe { FwpmTransactionAbort0(engine) };
                Err(e)
            }
        }
    }

    fn install(&mut self, policy: &Policy) -> Result<()> {
        let mut name = wide("smuga kill switch (experiment)");
        // SAFETY: plain-data struct; all-zero is valid before we fill it in.
        let mut sublayer: FWPM_SUBLAYER0 = unsafe { std::mem::zeroed() };
        sublayer.subLayerKey = SUBLAYER;
        sublayer.displayData.name = name.as_mut_ptr();
        sublayer.weight = 0xF000;
        // SAFETY: pointers outlive the call.
        check("FwpmSubLayerAdd0", unsafe {
            FwpmSubLayerAdd0(self.engine, &sublayer, std::ptr::null_mut())
        })?;

        let v4 = FWPM_LAYER_ALE_AUTH_CONNECT_V4;
        let v6 = FWPM_LAYER_ALE_AUTH_CONNECT_V6;

        for layer in [v4, v6] {
            self.add("block all outbound", layer, FWP_ACTION_BLOCK, WEIGHT_BLOCK, &mut [])?;
            self.add(
                "permit loopback",
                layer,
                FWP_ACTION_PERMIT,
                WEIGHT_PERMIT,
                &mut [cond_u32(
                    FWPM_CONDITION_FLAGS,
                    FWP_MATCH_FLAGS_ALL_SET,
                    FWP_CONDITION_FLAG_IS_LOOPBACK,
                )],
            )?;
        }

        for (alias, luid) in &policy.interfaces {
            let mut luid = *luid;
            for layer in [v4, v6] {
                // SAFETY: plain-data struct; all-zero is valid before we fill it in.
                let mut c: FWPM_FILTER_CONDITION0 = unsafe { std::mem::zeroed() };
                c.fieldKey = FWPM_CONDITION_IP_LOCAL_INTERFACE;
                c.matchType = FWP_MATCH_EQUAL;
                c.conditionValue.r#type = FWP_UINT64;
                c.conditionValue.Anonymous.uint64 = &mut luid;
                self.add(
                    &format!("permit adapter {alias}"),
                    layer,
                    FWP_ACTION_PERMIT,
                    WEIGHT_PERMIT,
                    &mut [c],
                )?;
            }
        }

        for ep in &policy.udp_endpoints {
            self.add(
                "permit VPN server endpoint",
                v4,
                FWP_ACTION_PERMIT,
                WEIGHT_PERMIT,
                &mut [
                    cond_u8(FWPM_CONDITION_IP_PROTOCOL, IPPROTO_UDP),
                    cond_u32(FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_MATCH_EQUAL, u32::from(*ep.ip())),
                    cond_u16(FWPM_CONDITION_IP_REMOTE_PORT, ep.port()),
                ],
            )?;
        }

        if policy.dhcp {
            self.add(
                "permit DHCP",
                v4,
                FWP_ACTION_PERMIT,
                WEIGHT_PERMIT,
                &mut [
                    cond_u8(FWPM_CONDITION_IP_PROTOCOL, IPPROTO_UDP),
                    cond_u16(FWPM_CONDITION_IP_LOCAL_PORT, 68),
                    cond_u16(FWPM_CONDITION_IP_REMOTE_PORT, 67),
                ],
            )?;
        }

        for app in &policy.apps {
            let path: Vec<u16> = app.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
            let mut blob: *mut FWP_BYTE_BLOB = std::ptr::null_mut();
            // SAFETY: path is NUL-terminated; blob is allocated by the API
            // and freed below.
            check("FwpmGetAppIdFromFileName0", unsafe {
                FwpmGetAppIdFromFileName0(path.as_ptr(), &mut blob)
            })?;
            let mut result = Ok(());
            for layer in [v4, v6] {
                // SAFETY: plain-data struct; all-zero is valid before we fill it in.
                let mut c: FWPM_FILTER_CONDITION0 = unsafe { std::mem::zeroed() };
                c.fieldKey = FWPM_CONDITION_ALE_APP_ID;
                c.matchType = FWP_MATCH_EQUAL;
                c.conditionValue.r#type = FWP_BYTE_BLOB_TYPE;
                c.conditionValue.Anonymous.byteBlob = blob;
                result = self.add(
                    &format!("permit program {}", app.display()),
                    layer,
                    FWP_ACTION_PERMIT,
                    WEIGHT_PERMIT,
                    &mut [c],
                );
                if result.is_err() {
                    break;
                }
            }
            // SAFETY: blob came from FwpmGetAppIdFromFileName0.
            unsafe { FwpmFreeMemory0(&mut blob as *mut _ as *mut *mut core::ffi::c_void) };
            result?;
        }
        Ok(())
    }

    fn add(
        &mut self,
        name: &str,
        layer: GUID,
        action: FWP_ACTION_TYPE,
        weight: u8,
        conditions: &mut [FWPM_FILTER_CONDITION0],
    ) -> Result<()> {
        let mut wname = wide(name);
        // SAFETY: plain-data struct; all-zero is valid before we fill it in.
        let mut f: FWPM_FILTER0 = unsafe { std::mem::zeroed() };
        f.displayData.name = wname.as_mut_ptr();
        f.layerKey = layer;
        f.subLayerKey = SUBLAYER;
        f.weight.r#type = FWP_UINT8;
        f.weight.Anonymous.uint8 = weight;
        f.numFilterConditions = conditions.len() as u32;
        f.filterCondition = if conditions.is_empty() {
            std::ptr::null_mut()
        } else {
            conditions.as_mut_ptr()
        };
        f.action.r#type = action;
        let mut id = 0u64;
        // SAFETY: every pointer in the filter outlives the call.
        check(&format!("FwpmFilterAdd0({name})"), unsafe {
            FwpmFilterAdd0(self.engine, &f, std::ptr::null_mut(), &mut id)
        })?;
        self.filters += 1;
        Ok(())
    }
}

impl Drop for KillSwitch {
    fn drop(&mut self) {
        // Closing a dynamic session deletes its sublayer and filters.
        // SAFETY: the handle is valid and closed exactly once.
        unsafe { FwpmEngineClose0(self.engine) };
    }
}

/// Look up an adapter's LUID by its friendly name; `None` if absent.
pub(crate) fn luid_by_alias(alias: &str) -> Option<u64> {
    use windows_sys::Win32::NetworkManagement::{IpHelper::ConvertInterfaceAliasToLuid, Ndis::NET_LUID_LH};
    let w = wide(alias);
    // SAFETY: NUL-terminated input, plain out-parameter.
    unsafe {
        let mut luid: NET_LUID_LH = std::mem::zeroed();
        (ConvertInterfaceAliasToLuid(w.as_ptr(), &mut luid) == 0).then(|| luid.Value)
    }
}
