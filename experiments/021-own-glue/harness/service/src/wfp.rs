//! Kill-switch prototype on the Windows Filtering Platform (WFP).
//!
//! One sublayer at the four layers WireGuard, Mullvad and Tailscale all
//! use: outbound connect (ALE_AUTH_CONNECT v4/v6) and inbound accept
//! (ALE_AUTH_RECV_ACCEPT v4/v6). A low-weight "block everything" filter,
//! plus higher-weight permits. See docs/dev/design/kill-switch-wfp-research.md.
//!
//! `Policy::outbound_only` reproduces the first version of this prototype.
//!
//! The rules are PERSISTENT (experiment 018): they stay if this process
//! dies and across a reboot, until something deletes them. Every object
//! carries our provider, so they can be found and removed without a list
//! (`purge`). Experiment 015 measured that persistent filters block from
//! the moment the filtering service starts at boot.
//!
//! Releasing is deliberate: `KillSwitch` deletes its rules when dropped,
//! except while a panic is unwinding, when it leaves them.

use std::{
    net::{Ipv4Addr, SocketAddrV4},
    os::windows::ffi::OsStrExt,
    path::PathBuf,
    sync::{atomic::{AtomicBool, Ordering}, Mutex},
};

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
/// Marks everything we add. Arbitrary, fixed; `netsh wfp show filters`
/// lists it on each filter.
const PROVIDER: GUID = GUID::from_u128(0x7d0c3a52_91b4_4e0e_a3a8_5d1f6b2c0018);
const ALREADY_EXISTS: u32 = 0x8032_0009;
const SUBLAYER_NOT_FOUND: u32 = 0x8032_0007;
const PROVIDER_NOT_FOUND: u32 = 0x8032_0005;

const WEIGHT_BLOCK: u8 = 1;
const WEIGHT_PERMIT: u8 = 10;
/// DNS rules sit above every other permit, as in WireGuard for Windows:
/// port 53 is blocked everywhere, then allowed to the listed resolvers.
const WEIGHT_DNS_BLOCK: u8 = 12;
const WEIGHT_DNS_PERMIT: u8 = 13;
const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;
const IPPROTO_ICMPV6: u8 = 58;
/// At ALE layers the ICMP type is matched through the local-port field
/// and the code through the remote-port field (FWPM_CONDITION_ICMP_TYPE
/// and _CODE are aliases of these in the Windows headers).
const ICMP_TYPE: GUID = FWPM_CONDITION_IP_LOCAL_PORT;
const ICMP_CODE: GUID = FWPM_CONDITION_IP_REMOTE_PORT;
const RPC_C_AUTHN_DEFAULT: u32 = 0xFFFF_FFFF;

// Being told when a rule of ours is removed
//
// Our rules can be removed by anything with administrator rights: another
// VPN product tidying up, a security tool, a person with a firewall
// utility. Windows reports removals to whoever subscribes, giving only
// the rule's id. `OURS` holds the ids of the rules this process added and
// has not itself taken away: an id leaves the list before we delete the
// rule, so the only removals that match are somebody else's.

static OURS: Mutex<Vec<u64>> = Mutex::new(Vec::new());
static DISTURBED: AtomicBool = AtomicBool::new(false);

/// Called by Windows, on a thread of its own, for every filter removed
/// anywhere on the computer. It must be quick: it sets a flag and wakes
/// the worker, which does the counting and the repair.
unsafe extern "system" fn filter_changed(_context: *mut core::ffi::c_void, change: *const FWPM_FILTER_CHANGE0) {
    // SAFETY: Windows passes a valid record for the length of the call.
    let Some(change) = (unsafe { change.as_ref() }) else { return };
    if change.changeType != FWPM_CHANGE_DELETE {
        return;
    }
    let ours = OURS.lock().is_ok_and(|ids| ids.contains(&change.filterId));
    if ours && !DISTURBED.swap(true, Ordering::SeqCst) {
        crate::worker::wake();
    }
}

/// Whether a rule of ours was reported removed since the last call.
pub(crate) fn disturbed() -> bool {
    DISTURBED.swap(false, Ordering::SeqCst)
}

fn forget(id: Option<u64>) {
    if let Ok(mut ids) = OURS.lock() {
        match id {
            Some(id) => ids.retain(|i| *i != id),
            None => ids.clear(),
        }
    }
}

/// What is allowed out while the kill switch is engaged.
#[derive(Default)]
pub(crate) struct Policy {
    /// Adapters whose traffic is permitted (the tunnel, Tailscale).
    pub(crate) interfaces: Vec<(String, u64)>,
    /// UDP endpoints permitted on any adapter (the VPN server).
    pub(crate) udp_endpoints: Vec<SocketAddrV4>,
    /// Programs permitted on any adapter (the Tailscale daemon).
    pub(crate) apps: Vec<PathBuf>,
    /// Permit DHCP so the machine keeps its address. With inbound
    /// filtering this also covers DHCP replies, DHCPv6, and IPv6
    /// neighbour and router discovery.
    pub(crate) dhcp: bool,
    /// If not empty, port 53 is blocked everywhere except to these
    /// resolvers, each only through the adapter given (its LUID). Without
    /// the adapter condition a query to the resolver's address leaves by
    /// the normal network once the tunnel is down: seen in the first run.
    pub(crate) dns_servers: Vec<(Ipv4Addr, u64)>,
    /// Block port 53 even with no resolver to permit yet: the hold put
    /// in place before any tunnel exists.
    pub(crate) block_dns: bool,
    /// Filter outbound connections only, as the first prototype did.
    pub(crate) outbound_only: bool,
}

pub(crate) struct KillSwitch {
    engine: HANDLE,
    /// Number of filters installed, for the report.
    pub(crate) filters: usize,
    /// Id of the filter added last.
    last: u64,
    /// Whether inbound layers are filtered too.
    inbound: bool,
    /// Set once the rules are committed. Until then dropping the value
    /// removes nothing, so a failed attempt leaves an earlier run's rules.
    armed: bool,
    /// The subscription to removals; null if it could not be made.
    watch: HANDLE,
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

fn same(a: &GUID, b: &GUID) -> bool {
    a.data1 == b.data1 && a.data2 == b.data2 && a.data3 == b.data3 && a.data4 == b.data4
}

/// An ordinary (not dynamic) session: what it adds stays when it closes.
fn open_engine() -> Result<HANDLE> {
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
fn our_filters(engine: HANDLE) -> Result<Vec<u64>> {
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
fn purge_in(engine: HANDLE) -> Result<usize> {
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

fn transaction<T>(engine: HANDLE, body: impl FnOnce() -> Result<T>) -> Result<T> {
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

impl KillSwitch {
    /// Install the policy in one transaction, replacing whatever of ours
    /// was there (rules left by a run that died): at no point is there
    /// neither the old set nor the new. Dropping the value removes it.
    pub(crate) fn engage(policy: &Policy) -> Result<Self> {
        let engine = open_engine()?;
        let mut ks = KillSwitch { engine, filters: 0, last: 0, inbound: !policy.outbound_only, armed: false, watch: std::ptr::null_mut() };

        // SAFETY: valid engine handle.
        check("FwpmTransactionBegin0", unsafe { FwpmTransactionBegin0(engine, 0) })?;
        match purge_in(engine).and_then(|_| ks.install(policy)) {
            Ok(()) => {
                // SAFETY: valid engine handle with an open transaction.
                check("FwpmTransactionCommit0", unsafe { FwpmTransactionCommit0(engine) })?;
                ks.armed = true;
                ks.watch();
                Ok(ks)
            }
            Err(e) => {
                // SAFETY: valid engine handle with an open transaction.
                unsafe { FwpmTransactionAbort0(engine) };
                Err(e)
            }
        }
    }

    /// Ask Windows to report removed filters. Without this the slow
    /// recount still finds a missing rule, only later.
    fn watch(&mut self) {
        if crate::net::deaf() {
            crate::log::event("warning", "no reports of removed rules: no_reports is set in data\\options (a test)");
            return;
        }
        // No template: a template wants one layer, and ours are on four.
        // SAFETY: plain-data struct; all-zero is valid before we fill it in.
        let mut subscription: FWPM_FILTER_SUBSCRIPTION0 = unsafe { std::mem::zeroed() };
        subscription.flags = FWPM_SUBSCRIPTION_FLAG_NOTIFY_ON_DELETE;
        // SAFETY: valid engine; the callback is a plain function that
        // lives as long as the program; the subscription ends in `drop`.
        let status = unsafe {
            FwpmFilterSubscribeChanges0(self.engine, &subscription, Some(filter_changed), std::ptr::null(), &mut self.watch)
        };
        if status != 0 {
            self.watch = std::ptr::null_mut();
            crate::log::event("warning", &format!("no reports of removed rules (WFP error 0x{status:08X}); the slow recount still runs"));
        }
    }

    /// How many of the rules we installed are no longer there.
    pub(crate) fn missing(&self) -> Result<usize> {
        Ok(self.filters.saturating_sub(our_filters(self.engine)?.len()))
    }

    /// Replace the whole set with this policy, in one transaction: at no
    /// point is there neither the old set nor the new.
    pub(crate) fn rebuild(&mut self, policy: &Policy) -> Result<()> {
        let (engine, before) = (self.engine, self.filters);
        self.filters = 0;
        self.inbound = !policy.outbound_only;
        let done = transaction(engine, || purge_in(engine).and_then(|_| self.install(policy)));
        if done.is_err() {
            // Nothing changed, so the count to compare against is the old one.
            self.filters = before;
        }
        done
    }

    fn install(&mut self, policy: &Policy) -> Result<()> {
        let mut provider_name = wide("smuga");
        // SAFETY: plain-data struct; all-zero is valid before we fill it in.
        let mut provider: FWPM_PROVIDER0 = unsafe { std::mem::zeroed() };
        provider.providerKey = PROVIDER;
        provider.displayData.name = provider_name.as_mut_ptr();
        provider.flags = FWPM_PROVIDER_FLAG_PERSISTENT;
        // SAFETY: pointers outlive the call. It stays between runs.
        match unsafe { FwpmProviderAdd0(self.engine, &provider, std::ptr::null_mut()) } {
            0 | ALREADY_EXISTS => {}
            status => check("FwpmProviderAdd0", status)?,
        }

        let mut name = wide("smuga kill switch");
        let mut provider_key = PROVIDER;
        // SAFETY: plain-data struct; all-zero is valid before we fill it in.
        let mut sublayer: FWPM_SUBLAYER0 = unsafe { std::mem::zeroed() };
        sublayer.subLayerKey = SUBLAYER;
        sublayer.displayData.name = name.as_mut_ptr();
        sublayer.providerKey = &mut provider_key;
        sublayer.flags = FWPM_SUBLAYER_FLAG_PERSISTENT;
        sublayer.weight = 0xF000;
        // SAFETY: pointers outlive the call.
        check("FwpmSubLayerAdd0", unsafe {
            FwpmSubLayerAdd0(self.engine, &sublayer, std::ptr::null_mut())
        })?;

        let out4 = FWPM_LAYER_ALE_AUTH_CONNECT_V4;
        let out6 = FWPM_LAYER_ALE_AUTH_CONNECT_V6;
        let in4 = FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4;
        let in6 = FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6;
        let inbound = !policy.outbound_only;
        let mut layers = vec![out4, out6];
        if inbound {
            layers.extend([in4, in6]);
        }

        for &layer in &layers {
            self.add("block all", layer, FWP_ACTION_BLOCK, WEIGHT_BLOCK, &mut [])?;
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
            for &layer in &layers {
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

        // Outbound only: replies belong to the flow this authorises.
        for ep in &policy.udp_endpoints {
            self.add(
                "permit VPN server endpoint",
                out4,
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
            // (name, layer, local port, remote port)
            let mut udp = vec![("permit DHCP request", out4, 68, 67)];
            if inbound {
                udp.push(("permit DHCP reply", in4, 68, 67));
                udp.push(("permit DHCPv6 request", out6, 546, 547));
                udp.push(("permit DHCPv6 reply", in6, 546, 547));
            }
            for (name, layer, local, remote) in udp {
                self.add(
                    name,
                    layer,
                    FWP_ACTION_PERMIT,
                    WEIGHT_PERMIT,
                    &mut [
                        cond_u8(FWPM_CONDITION_IP_PROTOCOL, IPPROTO_UDP),
                        cond_u16(FWPM_CONDITION_IP_LOCAL_PORT, local),
                        cond_u16(FWPM_CONDITION_IP_REMOTE_PORT, remote),
                    ],
                )?;
            }
            // IPv6 neighbour and router discovery, as the three reference
            // clients permit it. Looser than theirs: no address conditions.
            // 133 router solicitation, 134 router advertisement,
            // 135 neighbour solicitation, 136 neighbour advertisement,
            // 137 redirect.
            if inbound {
                let ndp: [(u8, GUID); 7] = [
                    (133, out6), (135, out6), (136, out6),
                    (134, in6), (135, in6), (136, in6), (137, in6),
                ];
                for (kind, layer) in ndp {
                    self.add(
                        &format!("permit IPv6 discovery type {kind}"),
                        layer,
                        FWP_ACTION_PERMIT,
                        WEIGHT_PERMIT,
                        &mut [
                            cond_u8(FWPM_CONDITION_IP_PROTOCOL, IPPROTO_ICMPV6),
                            cond_u16(ICMP_TYPE, kind.into()),
                            cond_u16(ICMP_CODE, 0),
                        ],
                    )?;
                }
            }
        }

        if policy.block_dns || !policy.dns_servers.is_empty() {
            for layer in [out4, out6] {
                for proto in [IPPROTO_UDP, IPPROTO_TCP] {
                    self.add(
                        "block DNS",
                        layer,
                        FWP_ACTION_BLOCK,
                        WEIGHT_DNS_BLOCK,
                        &mut [
                            cond_u8(FWPM_CONDITION_IP_PROTOCOL, proto),
                            cond_u16(FWPM_CONDITION_IP_REMOTE_PORT, 53),
                        ],
                    )?;
                    // A resolver on this machine stays usable.
                    self.add(
                        "permit DNS on loopback",
                        layer,
                        FWP_ACTION_PERMIT,
                        WEIGHT_DNS_PERMIT,
                        &mut [
                            cond_u8(FWPM_CONDITION_IP_PROTOCOL, proto),
                            cond_u16(FWPM_CONDITION_IP_REMOTE_PORT, 53),
                            cond_u32(
                                FWPM_CONDITION_FLAGS,
                                FWP_MATCH_FLAGS_ALL_SET,
                                FWP_CONDITION_FLAG_IS_LOOPBACK,
                            ),
                        ],
                    )?;
                }
            }
            for (server, luid) in &policy.dns_servers {
                self.permit_dns(*server, *luid)?;
            }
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
            for &layer in &layers {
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

    /// Also permit UDP to one more VPN server, in the same session.
    /// Returns the filter's id, for `remove`.
    pub(crate) fn permit_endpoint(&mut self, ep: SocketAddrV4) -> Result<u64> {
        self.add(
            "permit VPN server endpoint",
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            FWP_ACTION_PERMIT,
            WEIGHT_PERMIT,
            &mut [
                cond_u8(FWPM_CONDITION_IP_PROTOCOL, IPPROTO_UDP),
                cond_u32(FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_MATCH_EQUAL, u32::from(*ep.ip())),
                cond_u16(FWPM_CONDITION_IP_REMOTE_PORT, ep.port()),
            ],
        )?;
        Ok(self.last)
    }

    /// Take back one filter added with `permit_endpoint`.
    pub(crate) fn remove(&mut self, id: u64) {
        forget(Some(id));
        // SAFETY: valid engine handle; an unknown id only fails.
        if unsafe { FwpmFilterDeleteById0(self.engine, id) } == 0 {
            self.filters -= 1;
        }
    }

    /// Admit a tunnel that came up after the rules were installed: its
    /// adapter on every layer, and the given resolvers through it only.
    pub(crate) fn permit_tunnel(&mut self, alias: &str, luid: u64, resolvers: &[Ipv4Addr]) -> Result<()> {
        let mut value = luid;
        let mut layers = vec![FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6];
        if self.inbound {
            layers.extend([FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6]);
        }
        for layer in layers {
            // SAFETY: plain-data struct; all-zero is valid before we fill it in.
            let mut c: FWPM_FILTER_CONDITION0 = unsafe { std::mem::zeroed() };
            c.fieldKey = FWPM_CONDITION_IP_LOCAL_INTERFACE;
            c.matchType = FWP_MATCH_EQUAL;
            c.conditionValue.r#type = FWP_UINT64;
            c.conditionValue.Anonymous.uint64 = &mut value;
            self.add(&format!("permit adapter {alias}"), layer, FWP_ACTION_PERMIT, WEIGHT_PERMIT, &mut [c])?;
        }
        for server in resolvers {
            self.permit_dns(*server, luid)?;
        }
        Ok(())
    }

    /// Port 53 to one resolver, only through one adapter.
    fn permit_dns(&mut self, server: Ipv4Addr, luid: u64) -> Result<()> {
        let mut luid = luid;
        for proto in [IPPROTO_UDP, IPPROTO_TCP] {
            // SAFETY: plain-data struct; all-zero is valid before we fill it in.
            let mut on_adapter: FWPM_FILTER_CONDITION0 = unsafe { std::mem::zeroed() };
            on_adapter.fieldKey = FWPM_CONDITION_IP_LOCAL_INTERFACE;
            on_adapter.matchType = FWP_MATCH_EQUAL;
            on_adapter.conditionValue.r#type = FWP_UINT64;
            on_adapter.conditionValue.Anonymous.uint64 = &mut luid;
            self.add(
                &format!("permit DNS to {server}"),
                FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                FWP_ACTION_PERMIT,
                WEIGHT_DNS_PERMIT,
                &mut [
                    cond_u8(FWPM_CONDITION_IP_PROTOCOL, proto),
                    cond_u16(FWPM_CONDITION_IP_REMOTE_PORT, 53),
                    cond_u32(FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_MATCH_EQUAL, u32::from(server)),
                    on_adapter,
                ],
            )?;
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
        let mut wname = wide(&format!("smuga: {name}"));
        let mut provider_key = PROVIDER;
        // SAFETY: plain-data struct; all-zero is valid before we fill it in.
        let mut f: FWPM_FILTER0 = unsafe { std::mem::zeroed() };
        f.displayData.name = wname.as_mut_ptr();
        f.providerKey = &mut provider_key;
        f.flags = FWPM_FILTER_FLAG_PERSISTENT;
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
        self.last = id;
        if let Ok(mut ids) = OURS.lock() {
            ids.push(id);
        }
        Ok(())
    }
}

impl Drop for KillSwitch {
    fn drop(&mut self) {
        if !self.watch.is_null() {
            // SAFETY: our subscription on our engine, ended once.
            unsafe { FwpmFilterUnsubscribeChanges0(self.engine, self.watch) };
        }
        // A panic is not a decision to release: leave the rules, so the
        // internet stays held until the service is back.
        if self.armed && !std::thread::panicking() {
            let engine = self.engine;
            if let Err(e) = transaction(engine, || purge_in(engine)) {
                crate::log::event("warning", &format!("kill switch rules not removed: {e:#}"));
            }
        }
        // SAFETY: the handle is valid and closed exactly once.
        unsafe { FwpmEngineClose0(self.engine) };
    }
}

/// A test, for an administrator: delete one of our rules from outside
/// the service, as another program might. Returns the rule's id.
pub(crate) fn drop_one() -> Result<Option<u64>> {
    let engine = open_engine()?;
    let result = our_filters(engine).and_then(|ids| match ids.first() {
        // SAFETY: valid engine handle.
        Some(id) => check("FwpmFilterDeleteById0", unsafe { FwpmFilterDeleteById0(engine, *id) }).map(|()| Some(*id)),
        None => Ok(None),
    });
    // SAFETY: the handle is valid and closed exactly once.
    unsafe { FwpmEngineClose0(engine) };
    result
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
