//! Kill-switch prototype on the Windows Filtering Platform (WFP).
//!
//! One sublayer at the four layers WireGuard, Mullvad and Tailscale all
//! use: outbound connect (ALE_AUTH_CONNECT v4/v6) and inbound accept
//! (ALE_AUTH_RECV_ACCEPT v4/v6). A low-weight "block everything" filter,
//! plus higher-weight permits. See docs/dev/design/kill-switch-wfp-research.md.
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
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Mutex,
    },
};

use anyhow::Result;
use windows_sys::{
    core::GUID,
    Win32::{Foundation::HANDLE, NetworkManagement::WindowsFilteringPlatform::*},
};

// Finding and removing our rules is in a file shared with the set-up
// program (`shared/wfp_engine.rs`).
pub(crate) use crate::wfp_engine::{leftover, purge};
use crate::wfp_engine::{check, forget, open_engine, our_filters, purge_in, transaction, wide, OURS, PROVIDER, PROVIDER_NOT_FOUND, SUBLAYER};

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
// Being told when a rule of ours is removed
//
// Our rules can be removed by anything with administrator rights: another
// VPN product tidying up, a security tool, a person with a firewall
// utility. Windows reports removals to whoever subscribes, giving only
// the rule's id. `OURS` holds the ids of the rules this process added and
// has not itself taken away: an id leaves the list before we delete the
// rule, so the only removals that match are somebody else's.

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

// Widening a narrowed permit while the hold stands
//
// A lookup made while the hold stands may find Nord's API at an address
// the narrowed permit does not name. `widen` lets this program reach it,
// by the same narrow means, in a filter of its own: at most
// `MOST_WIDENED` addresses while one set of rules is in force. Its
// filters are ours like the rest (removed with them, reported if someone
// else removes them), and counted in `missing`, so that one of them
// cannot stand in for a removed rule.

/// The narrowed permit of the rules in force: its program, the addresses
/// it reaches, and how many of those `widen` added. None when the rules in
/// force have no narrowed permit (the engaged rules, or none).
static NARROWED: Mutex<Option<(PathBuf, Vec<Ipv4Addr>, usize)>> = Mutex::new(None);
/// Filters `widen` added since the rules in force were installed.
static WIDENED: AtomicUsize = AtomicUsize::new(0);
/// The most addresses `widen` adds while one set of rules is in force.
const MOST_WIDENED: usize = 8;

/// What is allowed out while the kill switch is engaged.
#[derive(Default)]
pub(crate) struct Policy {
    /// Adapters whose traffic is permitted (the tunnel, Tailscale).
    pub(crate) interfaces: Vec<(String, u64)>,
    /// UDP endpoints permitted on any adapter (the VPN server).
    pub(crate) udp_endpoints: Vec<SocketAddrV4>,
    /// Programs permitted on any adapter (the Tailscale daemon).
    pub(crate) apps: Vec<PathBuf>,
    /// Programs permitted only outbound, by TCP to port 443, at these
    /// addresses: this program while the hold stands (Nord's API, and the
    /// resolvers it is looked up with), where it had been let reach
    /// anything (experiment 026 saw DoH and DoQ leave by that name, in the
    /// virtual machine). One filter each, the addresses alternatives in
    /// it. An empty list lets nothing through.
    pub(crate) narrow_apps: Vec<(PathBuf, Vec<Ipv4Addr>)>,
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
    /// With `block_dns`: DNS over TLS and over QUIC (port 853, TCP and
    /// UDP) blocked the same way, on every adapter, the tunnel's too, for
    /// every program (asked 2026-12-04: "Strict"). Programs that
    /// bring their own DNS then fall back to Windows' resolver, or fail
    /// where it can be seen; none is rerouted (Windows has no address
    /// translation for its own traffic without a kernel driver).
    pub(crate) strict_dns: bool,
}

pub(crate) struct KillSwitch {
    engine: HANDLE,
    /// Number of filters installed, for the report.
    pub(crate) filters: usize,
    /// Id of the filter added last.
    last: u64,
    /// Set once the rules are committed. Until then dropping the value
    /// removes nothing, so a failed attempt leaves an earlier run's rules.
    armed: bool,
    /// The subscription to removals; null if it could not be made.
    watch: HANDLE,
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

/// Traffic of this computer to itself.
fn loopback() -> FWPM_FILTER_CONDITION0 {
    cond_u32(FWPM_CONDITION_FLAGS, FWP_MATCH_FLAGS_ALL_SET, FWP_CONDITION_FLAG_IS_LOOPBACK)
}

/// Traffic through one adapter. The condition points at `luid`, which
/// must stay where it is until the filter has been added.
fn on_adapter(luid: &mut u64) -> FWPM_FILTER_CONDITION0 {
    // SAFETY: plain-data struct; all-zero is valid before we fill it in.
    let mut c: FWPM_FILTER_CONDITION0 = unsafe { std::mem::zeroed() };
    c.fieldKey = FWPM_CONDITION_IP_LOCAL_INTERFACE;
    c.matchType = FWP_MATCH_EQUAL;
    c.conditionValue.r#type = FWP_UINT64;
    c.conditionValue.Anonymous.uint64 = luid;
    c
}

// The four places a connection is decided: leaving and arriving, IPv4
// and IPv6. Rules are added in this order.
const OUT4: GUID = FWPM_LAYER_ALE_AUTH_CONNECT_V4;
const OUT6: GUID = FWPM_LAYER_ALE_AUTH_CONNECT_V6;
const IN4: GUID = FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4;
const IN6: GUID = FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6;
const LAYERS: [GUID; 4] = [OUT4, OUT6, IN4, IN6];

impl KillSwitch {
    /// Install the policy in one transaction, replacing whatever of ours
    /// was there (rules left by a run that died): at no point is there
    /// neither the old set nor the new. Dropping the value removes it.
    pub(crate) fn engage(policy: &Policy) -> Result<Self> {
        let engine = open_engine()?;
        let mut ks = KillSwitch { engine, filters: 0, last: 0, armed: false, watch: std::ptr::null_mut() };
        transaction(engine, || purge_in(engine).and_then(|_| ks.install(policy)))?;
        note(policy);
        ks.armed = true;
        ks.watch();
        Ok(ks)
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
        Ok((self.filters + WIDENED.load(Ordering::SeqCst)).saturating_sub(our_filters(self.engine)?.len()))
    }

    /// Replace the whole set with this policy, in one transaction: at no
    /// point is there neither the old set nor the new.
    pub(crate) fn rebuild(&mut self, policy: &Policy) -> Result<()> {
        let (engine, before) = (self.engine, self.filters);
        self.filters = 0;
        let done = transaction(engine, || purge_in(engine).and_then(|_| self.install(policy)));
        if done.is_ok() {
            note(policy);
        }
        if done.is_err() {
            // Nothing changed, so the count to compare against is the old one.
            self.filters = before;
        }
        done
    }

    /// Every rule of the policy. Inside a transaction, after `purge_in`.
    fn install(&mut self, policy: &Policy) -> Result<()> {
        self.add_provider_and_sublayer()?;
        for layer in LAYERS {
            self.add("block all", layer, FWP_ACTION_BLOCK, WEIGHT_BLOCK, &mut [])?;
            self.permit("permit loopback", layer, &mut [loopback()])?;
        }
        for (alias, luid) in &policy.interfaces {
            self.permit_adapter(alias, *luid)?;
        }
        for endpoint in &policy.udp_endpoints {
            self.permit_endpoint(*endpoint)?;
        }
        if policy.dhcp {
            self.permit_addressing()?;
        }
        if policy.block_dns || !policy.dns_servers.is_empty() {
            self.block_dns(policy.strict_dns)?;
            for (server, luid) in &policy.dns_servers {
                self.permit_dns(*server, *luid)?;
            }
        }
        for app in &policy.apps {
            self.permit_program(app)?;
        }
        for (app, addresses) in &policy.narrow_apps {
            self.permit_program_to(app, addresses)?;
        }
        Ok(())
    }

    /// Our provider (it stays between runs) and the sublayer the rules
    /// go in.
    fn add_provider_and_sublayer(&mut self) -> Result<()> {
        provide(self.engine, service_named())?;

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
        check("FwpmSubLayerAdd0", unsafe { FwpmSubLayerAdd0(self.engine, &sublayer, std::ptr::null_mut()) })
    }

    /// What a computer needs to get and keep an address: DHCP both ways
    /// for IPv4 and IPv6, and IPv6 neighbour and router discovery.
    fn permit_addressing(&mut self) -> Result<()> {
        // (name, layer, local port, remote port)
        let dhcp = [
            ("permit DHCP request", OUT4, 68, 67),
            ("permit DHCP reply", IN4, 68, 67),
            ("permit DHCPv6 request", OUT6, 546, 547),
            ("permit DHCPv6 reply", IN6, 546, 547),
        ];
        for (name, layer, local, remote) in dhcp {
            let mut conditions =
                [cond_u8(FWPM_CONDITION_IP_PROTOCOL, IPPROTO_UDP), cond_u16(FWPM_CONDITION_IP_LOCAL_PORT, local), cond_u16(FWPM_CONDITION_IP_REMOTE_PORT, remote)];
            self.permit(name, layer, &mut conditions)?;
        }
        // As the three reference clients permit it. Looser than theirs:
        // no address conditions. 133 router solicitation, 134 router
        // advertisement, 135 neighbour solicitation, 136 neighbour
        // advertisement, 137 redirect.
        let discovery: [(u8, GUID); 7] = [(133, OUT6), (135, OUT6), (136, OUT6), (134, IN6), (135, IN6), (136, IN6), (137, IN6)];
        for (kind, layer) in discovery {
            let mut conditions = [cond_u8(FWPM_CONDITION_IP_PROTOCOL, IPPROTO_ICMPV6), cond_u16(ICMP_TYPE, kind.into()), cond_u16(ICMP_CODE, 0)];
            self.permit(&format!("permit IPv6 discovery type {kind}"), layer, &mut conditions)?;
        }
        Ok(())
    }

    /// Port 53 blocked on every adapter, above the ordinary permits, but
    /// not to a resolver on this computer; with `strict`, port 853 (DNS
    /// over TLS, over QUIC) the same way.
    fn block_dns(&mut self, strict: bool) -> Result<()> {
        let ports: &[u16] = if strict { &[53, 853] } else { &[53] };
        for &dns_port in ports {
            for layer in [OUT4, OUT6] {
                for proto in [IPPROTO_UDP, IPPROTO_TCP] {
                    let to_port = || [cond_u8(FWPM_CONDITION_IP_PROTOCOL, proto), cond_u16(FWPM_CONDITION_IP_REMOTE_PORT, dns_port)];
                    self.add(&format!("block DNS (port {dns_port})"), layer, FWP_ACTION_BLOCK, WEIGHT_DNS_BLOCK, &mut to_port())?;
                    let [protocol, port] = to_port();
                    self.add(&format!("permit DNS on loopback (port {dns_port})"), layer, FWP_ACTION_PERMIT, WEIGHT_DNS_PERMIT, &mut [protocol, port, loopback()])?;
                }
            }
        }
        Ok(())
    }

    /// One program, on every adapter and layer.
    fn permit_program(&mut self, app: &std::path::Path) -> Result<()> {
        let path: Vec<u16> = app.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
        let mut blob: *mut FWP_BYTE_BLOB = std::ptr::null_mut();
        // SAFETY: path is NUL-terminated; blob is allocated by the API
        // and freed below.
        check("FwpmGetAppIdFromFileName0", unsafe { FwpmGetAppIdFromFileName0(path.as_ptr(), &mut blob) })?;
        // SAFETY: plain-data struct; all-zero is valid before we fill it in.
        let mut is_program: FWPM_FILTER_CONDITION0 = unsafe { std::mem::zeroed() };
        is_program.fieldKey = FWPM_CONDITION_ALE_APP_ID;
        is_program.matchType = FWP_MATCH_EQUAL;
        is_program.conditionValue.r#type = FWP_BYTE_BLOB_TYPE;
        is_program.conditionValue.Anonymous.byteBlob = blob;
        let name = format!("permit program {}", app.display());
        // Stops at the first layer that fails; the blob is freed either way.
        let result = LAYERS.into_iter().try_for_each(|layer| self.permit(&name, layer, &mut [is_program]));
        // SAFETY: blob came from FwpmGetAppIdFromFileName0.
        unsafe { FwpmFreeMemory0(&mut blob as *mut _ as *mut *mut core::ffi::c_void) };
        result
    }

    /// One program, outbound only, by TCP to port 443, at these addresses.
    fn permit_program_to(&mut self, app: &std::path::Path, addresses: &[Ipv4Addr]) -> Result<()> {
        if addresses.is_empty() {
            return Ok(());
        }
        self.last = add_program_to(self.engine, app, addresses)?;
        self.filters += 1;
        Ok(())
    }

    /// One adapter, on every layer.
    fn permit_adapter(&mut self, alias: &str, luid: u64) -> Result<()> {
        let mut luid = luid;
        for layer in LAYERS {
            self.permit(&format!("permit adapter {alias}"), layer, &mut [on_adapter(&mut luid)])?;
        }
        Ok(())
    }

    /// Permit UDP to a VPN server, on any adapter. Outbound only: replies
    /// belong to the flow this authorises. Also used to add one more
    /// server in the same session; returns the filter's id, for `remove`.
    pub(crate) fn permit_endpoint(&mut self, ep: SocketAddrV4) -> Result<u64> {
        let mut conditions = [
            cond_u8(FWPM_CONDITION_IP_PROTOCOL, IPPROTO_UDP),
            cond_u32(FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_MATCH_EQUAL, u32::from(*ep.ip())),
            cond_u16(FWPM_CONDITION_IP_REMOTE_PORT, ep.port()),
        ];
        self.permit("permit VPN server endpoint", OUT4, &mut conditions)?;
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
        self.permit_adapter(alias, luid)?;
        for server in resolvers {
            self.permit_dns(*server, luid)?;
        }
        Ok(())
    }

    /// Port 53 to one resolver, only through one adapter.
    fn permit_dns(&mut self, server: Ipv4Addr, luid: u64) -> Result<()> {
        let mut luid = luid;
        for proto in [IPPROTO_UDP, IPPROTO_TCP] {
            let mut conditions = [
                cond_u8(FWPM_CONDITION_IP_PROTOCOL, proto),
                cond_u16(FWPM_CONDITION_IP_REMOTE_PORT, 53),
                cond_u32(FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_MATCH_EQUAL, u32::from(server)),
                on_adapter(&mut luid),
            ];
            self.add(&format!("permit DNS to {server}"), OUT4, FWP_ACTION_PERMIT, WEIGHT_DNS_PERMIT, &mut conditions)?;
        }
        Ok(())
    }

    /// An ordinary permit: above "block all", below the DNS rules.
    fn permit(&mut self, name: &str, layer: GUID, conditions: &mut [FWPM_FILTER_CONDITION0]) -> Result<()> {
        self.add(name, layer, FWP_ACTION_PERMIT, WEIGHT_PERMIT, conditions)
    }

    fn add(
        &mut self,
        name: &str,
        layer: GUID,
        action: FWP_ACTION_TYPE,
        weight: u8,
        conditions: &mut [FWPM_FILTER_CONDITION0],
    ) -> Result<()> {
        self.last = add_filter(self.engine, name, layer, action, weight, conditions)?;
        self.filters += 1;
        Ok(())
    }
}

/// One filter of ours (persistent, our provider and sublayer), its id
/// kept in `OURS`.
fn add_filter(engine: HANDLE, name: &str, layer: GUID, action: FWP_ACTION_TYPE, weight: u8, conditions: &mut [FWPM_FILTER_CONDITION0]) -> Result<u64> {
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
    check(&format!("FwpmFilterAdd0({name})"), unsafe { FwpmFilterAdd0(engine, &f, std::ptr::null_mut(), &mut id) })?;
    if let Ok(mut ids) = OURS.lock() {
        ids.push(id);
    }
    Ok(id)
}

/// The filter of a narrowed permit: the program, outbound, TCP, port
/// 443, and the addresses as alternatives (the filtering platform takes
/// conditions on the same field as alternatives, and on different fields
/// as all required; experiment 026 tests it in the virtual machine).
fn add_program_to(engine: HANDLE, app: &std::path::Path, addresses: &[Ipv4Addr]) -> Result<u64> {
    let path: Vec<u16> = app.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    let mut blob: *mut FWP_BYTE_BLOB = std::ptr::null_mut();
    // SAFETY: path is NUL-terminated; blob is allocated by the API and
    // freed below.
    check("FwpmGetAppIdFromFileName0", unsafe { FwpmGetAppIdFromFileName0(path.as_ptr(), &mut blob) })?;
    // SAFETY: plain-data struct; all-zero is valid before we fill it in.
    let mut is_program: FWPM_FILTER_CONDITION0 = unsafe { std::mem::zeroed() };
    is_program.fieldKey = FWPM_CONDITION_ALE_APP_ID;
    is_program.matchType = FWP_MATCH_EQUAL;
    is_program.conditionValue.r#type = FWP_BYTE_BLOB_TYPE;
    is_program.conditionValue.Anonymous.byteBlob = blob;
    let mut conditions = vec![is_program, cond_u8(FWPM_CONDITION_IP_PROTOCOL, IPPROTO_TCP), cond_u16(FWPM_CONDITION_IP_REMOTE_PORT, 443)];
    conditions.extend(addresses.iter().map(|a| cond_u32(FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_MATCH_EQUAL, u32::from(*a))));
    let name = format!("permit program {} by TCP 443 to {} addresses", app.display(), addresses.len());
    let result = add_filter(engine, &name, OUT4, FWP_ACTION_PERMIT, WEIGHT_PERMIT, &mut conditions);
    // SAFETY: blob came from FwpmGetAppIdFromFileName0.
    unsafe { FwpmFreeMemory0(&mut blob as *mut _ as *mut *mut core::ffi::c_void) };
    result
}

// Whose the rules are
//
// A provider may name a Windows service. Windows then keeps the
// provider's rules in force only while that service is registered to
// start with Windows: otherwise, at its own next start, it marks the
// provider and its rules disabled, and they block nothing (experiment
// 033, Windows build 26300; seen of the product itself, both ways, in
// experiment 040).
//
// - Named, which is how it is unless asked otherwise: when smuga is
//   removed, by whatever means, the block ends at the next restart, and
//   nothing of ours is needed to end it. A package is removed by Windows
//   without any program of ours running, so nothing else could. The
//   cost: an administrator who keeps the service from starting ends the
//   block the same way.
// - Not named (`block_outlives_service=1` in `data\options`): the rules
//   hold whatever becomes of the service, until something deletes them.
//   With smuga gone that is `netsh wfp` or another firewall tool, by
//   someone who knows our provider.
//
// Until 2026-12-07 the provider named no service.

/// The service our provider is to name, if any.
fn service_named() -> Option<&'static str> {
    service_named_when(crate::net::flag("block_outlives_service"))
}

fn service_named_when(block_outlives_service: bool) -> Option<&'static str> {
    (!block_outlives_service).then_some(crate::place::SERVICE_NAME)
}

/// Whether a provider found in the engine is the one wanted: it names
/// that service (Windows takes service names without regard to case) or
/// none, as asked, and Windows has not marked it disabled. Rules added
/// under a disabled provider are not to be counted on.
fn will_do(names: Option<&str>, flags: u32, wanted: Option<&str>) -> bool {
    let same = match (names.filter(|n| !n.is_empty()), wanted) {
        (None, None) => true,
        (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
        _ => false,
    };
    same && flags & FWPM_PROVIDER_FLAG_DISABLED == 0
}

/// A NUL-terminated string of Windows', or none.
///
/// # Safety
/// `p` is null or points at a NUL-terminated UTF-16 string.
unsafe fn text(p: *const u16) -> Option<String> {
    if p.is_null() {
        return None;
    }
    let mut n = 0;
    // SAFETY: by the contract above, every unit up to the NUL is readable.
    unsafe {
        while *p.add(n) != 0 {
            n += 1;
        }
        Some(String::from_utf16_lossy(std::slice::from_raw_parts(p, n)))
    }
}

/// Our provider as the engine has it now: the service it names and its
/// flags, or none.
fn provider_now(engine: HANDLE) -> Result<Option<(Option<String>, u32)>> {
    let mut found: *mut FWPM_PROVIDER0 = std::ptr::null_mut();
    // SAFETY: valid engine and key; `found` receives memory of the engine's.
    match unsafe { FwpmProviderGetByKey0(engine, &PROVIDER, &mut found) } {
        0 if !found.is_null() => {
            // SAFETY: the engine returned one valid provider, whose
            // service name is null or a string it owns; freed once.
            let seen = unsafe {
                let seen = (text((*found).serviceName), (*found).flags);
                FwpmFreeMemory0(&mut found as *mut _ as *mut *mut core::ffi::c_void);
                seen
            };
            Ok(Some(seen))
        }
        PROVIDER_NOT_FOUND => Ok(None),
        status => check("FwpmProviderGetByKey0", status).map(|()| None),
    }
}

/// See that our provider is there and names `wanted`. Inside a
/// transaction, after `purge_in`: nothing of ours refers to the provider
/// then, so one that will not do is deleted and added again. If that
/// cannot be done the rules are not installed: they would be held, or
/// let go, on other terms than were asked for.
fn provide(engine: HANDLE, wanted: Option<&str>) -> Result<()> {
    let before = provider_now(engine)?;
    if let Some((names, flags)) = &before {
        if will_do(names.as_deref(), *flags, wanted) {
            return Ok(());
        }
        // SAFETY: valid engine handle and key.
        match unsafe { FwpmProviderDeleteByKey0(engine, &PROVIDER) } {
            0 | PROVIDER_NOT_FOUND => {}
            status => check("FwpmProviderDeleteByKey0 (a provider that names another service than asked, or is disabled)", status)?,
        }
    }
    let mut provider_name = wide("smuga");
    let mut service = wanted.map(wide);
    // SAFETY: plain-data struct; all-zero is valid before we fill it in.
    let mut provider: FWPM_PROVIDER0 = unsafe { std::mem::zeroed() };
    provider.providerKey = PROVIDER;
    provider.displayData.name = provider_name.as_mut_ptr();
    provider.flags = FWPM_PROVIDER_FLAG_PERSISTENT;
    if let Some(service) = service.as_mut() {
        provider.serviceName = service.as_mut_ptr();
    }
    // SAFETY: pointers outlive the call.
    check("FwpmProviderAdd0", unsafe { FwpmProviderAdd0(engine, &provider, std::ptr::null_mut()) })?;
    let was = match &before {
        None => String::new(),
        Some((names, flags)) => format!(
            " (before: {}{})",
            names.as_deref().filter(|n| !n.is_empty()).map_or("in no service's name".to_owned(), |n| format!("in the name of {n}")),
            if flags & FWPM_PROVIDER_FLAG_DISABLED != 0 { ", and marked disabled by Windows" } else { "" }
        ),
    };
    crate::log::event(
        "kill-switch",
        &match wanted {
            Some(service) => format!("the rules are in the name of the service {service}: Windows lets them go at the restart after smuga is removed, or after the service is kept from starting with Windows{was}"),
            None => format!("the rules are in no service's name (block_outlives_service=1): they hold whatever becomes of smuga, until something deletes them{was}"),
        },
    );
    Ok(())
}

#[cfg(test)]
mod provider_tests {
    use super::*;

    #[test]
    fn the_rules_are_in_the_services_name_unless_asked_otherwise() {
        assert_eq!(service_named_when(false), Some(crate::place::SERVICE_NAME));
        assert_eq!(service_named_when(true), None);
    }

    #[test]
    fn a_provider_naming_what_was_asked_and_not_disabled_is_kept() {
        assert!(will_do(Some("smuga-poc"), FWPM_PROVIDER_FLAG_PERSISTENT, Some("smuga-poc")));
        assert!(will_do(Some("SMUGA-POC"), FWPM_PROVIDER_FLAG_PERSISTENT, Some("smuga-poc")));
        assert!(will_do(None, FWPM_PROVIDER_FLAG_PERSISTENT, None));
        assert!(will_do(Some(""), FWPM_PROVIDER_FLAG_PERSISTENT, None));
    }

    #[test]
    fn a_provider_naming_otherwise_than_asked_is_replaced() {
        // As every installation's was until 2026-12-07.
        assert!(!will_do(None, FWPM_PROVIDER_FLAG_PERSISTENT, Some("smuga-poc")));
        assert!(!will_do(Some(""), FWPM_PROVIDER_FLAG_PERSISTENT, Some("smuga-poc")));
        // The stricter choice, made after rules were first installed.
        assert!(!will_do(Some("smuga-poc"), FWPM_PROVIDER_FLAG_PERSISTENT, None));
        assert!(!will_do(Some("another"), FWPM_PROVIDER_FLAG_PERSISTENT, Some("smuga-poc")));
    }

    #[test]
    fn a_provider_windows_marked_disabled_is_replaced_whatever_it_names() {
        let disabled = FWPM_PROVIDER_FLAG_PERSISTENT | FWPM_PROVIDER_FLAG_DISABLED;
        assert!(!will_do(Some("smuga-poc"), disabled, Some("smuga-poc")));
        assert!(!will_do(None, disabled, None));
    }

    #[test]
    fn a_string_of_windows_is_read_to_its_end() {
        let wide: Vec<u16> = "smuga-poc\0left over".encode_utf16().collect();
        // SAFETY: a NUL-terminated string we own, and null.
        unsafe {
            assert_eq!(text(wide.as_ptr()).as_deref(), Some("smuga-poc"));
            assert_eq!(text(std::ptr::null()), None);
        }
    }
}

/// After rules are installed: what their narrowed permit names, so that
/// `widen` adds to it, and nothing widened yet.
fn note(policy: &Policy) {
    WIDENED.store(0, Ordering::SeqCst);
    if let Ok(mut narrowed) = NARROWED.lock() {
        *narrowed = policy.narrow_apps.first().map(|(app, addresses)| (app.clone(), addresses.clone(), 0));
    }
}

/// While rules with a narrowed permit are in force: let its program reach
/// these addresses too, by the same narrow means, in one more filter. For
/// addresses of Nord's API found by a lookup while the hold stands. At
/// most `MOST_WIDENED` while one set of rules is in force. Returns how
/// many were added: none when no narrowed permit is in force, or when all
/// are already reached.
pub(crate) fn widen(addresses: &[Ipv4Addr]) -> Result<usize> {
    let mut narrowed = NARROWED.lock().map_err(|_| anyhow::anyhow!("the narrowed permit's record is poisoned"))?;
    let Some((app, reached, widened)) = narrowed.as_mut() else {
        return Ok(0);
    };
    let room = MOST_WIDENED.saturating_sub(*widened);
    let mut new: Vec<Ipv4Addr> = addresses.iter().copied().filter(|a| !reached.contains(a)).collect();
    new.dedup();
    new.truncate(room);
    if new.is_empty() {
        return Ok(0);
    }
    let engine = open_engine()?;
    let added = transaction(engine, || add_program_to(engine, app, &new));
    // SAFETY: the handle is valid and closed exactly once.
    unsafe { FwpmEngineClose0(engine) };
    added?;
    WIDENED.fetch_add(1, Ordering::SeqCst);
    reached.extend(&new);
    *widened += new.len();
    Ok(new.len())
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
            WIDENED.store(0, Ordering::SeqCst);
            if let Ok(mut narrowed) = NARROWED.lock() {
                *narrowed = None;
            }
        }
        // SAFETY: the handle is valid and closed exactly once.
        unsafe { FwpmEngineClose0(self.engine) };
    }
}

/// A test, for an administrator: delete one of our rules from outside
/// the service, as another program might. Returns the rule's id.
#[cfg(feature = "tamper-test")]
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
