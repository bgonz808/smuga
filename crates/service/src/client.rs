//! Our own small WireGuard client, in place of libtelio's `telio-core`.
//!
//! `telio-core` is Nord's whole client: meshnet, relays, NAT traversal, a
//! DNS server, telemetry, and the part we use, a VPN connection. This
//! file is that last part alone, on two of Nord's crates used directly:
//!
//!   telio-wg   the WireGuard adapter (WireGuardNT) and link detection
//!   telio-pq   the post-quantum key exchange with the server
//!
//! What is ours here is the glue, about a hundred lines of logic: keep
//! the adapter's key and its one peer equal to what is wanted, given
//! what the post-quantum exchange has produced so far. It follows what
//! `telio-core` does (`wg_controller.rs`, v8.1.3), point for point:
//!
//!   - With the exchange asked for and no keys yet, the server is NOT
//!     added as a peer. There is never a tunnel without the extra key
//!     when one was asked for.
//!   - When keys arrive, the adapter's private key becomes the fresh one
//!     from the exchange and the peer is added with the shared secret as
//!     WireGuard's preshared key.
//!   - When the secret is renewed (every 90 s), the peer is updated.
//!   - If no keys have arrived for 180 s, the exchange is started again.
//!     Before that, a renewal not done within 98 s of the last is asked
//!     for at once (`telio-pq`, from v8.1.3): the timer that asks for
//!     it can be up to a minute late after the computer has slept.
//!
//! The exchange itself (the packets, Kyber, the authentication) is all
//! in `telio-pq`, untouched. It has two versions, and which is asked of
//! the server is ours to say: `exchange_version`.

use std::{net::SocketAddr, sync::Arc, time::Duration};

use anyhow::{anyhow, Result};
use telio_crypto::{PublicKey, SecretKey};
use telio_model::{
    constants::{VPN_EXTERNAL_IPV4, VPN_INTERNAL_IPV4},
    features::{FeatureLinkDetection, FeaturePolling, FeaturePostQuantumVPN},
    mesh::{LinkState, NodeState},
};
use telio_pq::PostQuantum;
use telio_sockets::{NativeProtector, SocketPool};
use telio_task::io::Chan;
use telio_wg::{uapi::Peer, AdapterType, DynamicWg, LinkDetection, LinkDetectionObserver, WireGuard};
use tokio::sync::mpsc;

/// Seconds between keepalives to the server; `telio-core`'s default.
const KEEPALIVE_S: u32 = 25;
/// How often to look whether the exchange has gone stale, while one runs.
const STALE_CHECK: Duration = Duration::from_secs(10);

/// Which version of the post-quantum exchange to ask of the server: 2
/// where `post_quantum_version=2` is in `data\options`, and 1 otherwise,
/// whatever libtelio's default becomes.
///
/// Version 2 signs the first request with our own key as well as the
/// session's, and puts the time and a tag on each renewal (in version 1
/// a renewal is eight bytes that rest on being sent inside the tunnel).
/// The key agreed is made the same way in both. Nord's own Windows app
/// asks for version 2 from its 8.18.0 (docs/dev/nord-compare.md).
///
/// Why 1 as it comes: version 1 is what we have seen work. `telio-pq`
/// does not fall back from one version to the other, so with a server
/// that did not answer version 2 every connection would wait out its
/// first attempt and then be made without the exchange at all.
pub(crate) fn exchange_version(asked: Option<&str>) -> u32 {
    match asked {
        Some("2") => 2,
        _ => 1,
    }
}

enum Ask {
    Connect { endpoint: SocketAddr, server: PublicKey, post_quantum: bool },
    Disconnect,
    Stop,
}

pub(crate) struct Client {
    runtime: Option<tokio::runtime::Runtime>,
    asks: mpsc::Sender<Ask>,
    pub(crate) luid: u64,
    /// Link detection's "the network changed" flag, when it is on.
    network_change: Option<Arc<LinkDetectionObserver>>,
    /// The task that looks after the adapter, to wait for at the end.
    task: Option<tokio::task::JoinHandle<()>>,
}

impl Client {
    /// Create the adapter and start the task that looks after it. `news`
    /// gets true when the server is connected and answering, false when
    /// it is not. `exchange`: see `exchange_version`.
    pub(crate) fn start(key: SecretKey, name: &str, link_detection: bool, exchange: u32, news: std::sync::mpsc::Sender<bool>) -> Result<Self> {
        // Two threads: the adapter's own polling and ours. libtelio's
        // core starts one per processor.
        let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).thread_name("wg").enable_all().build()?;
        let (asks, asked) = mpsc::channel(8);
        let name = name.to_owned();
        let (luid, network_change, task) = runtime.block_on(async {
            let pool = Arc::new(SocketPool::new(NativeProtector::new()?));
            let observer = if link_detection { Some(Arc::new(LinkDetectionObserver::new(false, pool.clone())?)) } else { None };
            let link = observer.clone().map(|observer| LinkDetection::new(FeatureLinkDetection::default(), observer));
            let wg_events = Chan::default();
            let ports = Chan::default();
            let polling = FeaturePolling::default();
            let wg = DynamicWg::start(
                telio_wg::Io {
                    events: wg_events.tx,
                    analytics_tx: None,
                    libtelio_wide_event_publisher: None,
                    listen_port_events: ports.tx,
                },
                telio_wg::Config {
                    adapter: AdapterType::WindowsNativeWg,
                    name: Some(name),
                    tun: None,
                    socket_pool: pool.clone(),
                    firewall_process_inbound_callback: None,
                    firewall_process_outbound_callback: None,
                    firewall_reset_connections: None,
                    enable_dynamic_wg_nt_control: None,
                    enable_wg_nt_guid_rotation: false,
                    mtu: None,
                    skt_buffer_size: None,
                    inter_thread_channel_size: None,
                    max_inter_thread_batched_pkts: None,
                },
                link,
                Duration::from_millis(polling.wireguard_polling_period.into()),
                Duration::from_millis(polling.wireguard_polling_period_after_state_change.into()),
            )
            .await
            .map_err(|e| anyhow!("the adapter did not start (is wireguard.dll beside the exe?): {e:?}"))?;
            wg.set_secret_key(key.clone()).await.map_err(|e| anyhow!("setting the key: {e:?}"))?;
            let luid = wg.get_adapter_luid().await.map_err(|e| anyhow!("reading the adapter's LUID: {e:?}"))?;
            let pq_events = Chan::default();
            let pq = telio_pq::Entity::new(FeaturePostQuantumVPN { version: exchange, ..Default::default() }, pool, pq_events.tx);
            let task = tokio::spawn(look_after(wg, pq, exchange, key, asked, wg_events.rx, pq_events.rx, ports.rx, news));
            anyhow::Ok((luid, observer, task))
        })?;
        Ok(Self { runtime: Some(runtime), asks, luid, network_change, task: Some(task) })
    }

    /// Tell link detection that the network changed.
    ///
    /// Link detection reports the link down when we have sent and nothing
    /// has come back. A disabled adapter sends nothing, so its counters
    /// stand still and the link would look up for ever. libtelio's answer
    /// (its issue LLT-5073): on a change of network, start the countdown
    /// as if something had been sent, and ping the server's inner
    /// addresses. A reply stops the countdown; with none, the link is
    /// reported down after about 25 s (10 + 15) and 3 more.
    ///
    /// In Nord's client the network monitor of libtelio's core sets this
    /// flag. We do not run the core, so until this was written nothing
    /// set it. False: link detection is off.
    pub(crate) fn network_changed(&self) -> bool {
        match &self.network_change {
            Some(observer) => {
                observer.occurred.store(true, std::sync::atomic::Ordering::Release);
                true
            }
            None => false,
        }
    }

    pub(crate) fn connect(&self, endpoint: SocketAddr, server: PublicKey, post_quantum: bool) -> Result<()> {
        self.asks.blocking_send(Ask::Connect { endpoint, server, post_quantum }).map_err(|_| anyhow!("the tunnel task has ended"))
    }

    pub(crate) fn disconnect(&self) {
        let _ = self.asks.blocking_send(Ask::Disconnect);
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        let _ = self.asks.blocking_send(Ask::Stop);
        if let Some(runtime) = self.runtime.take() {
            // The task stops the exchange and the adapter as it ends:
            // wait for it. Shutting the runtime down does not wait for a
            // task, it drops it where it stands, and libtelio then
            // removed the adapter anyway but said so in the log: "Task
            // [Wg] was not stopped" (first seen 2026-11-28, once its
            // warnings were listened to).
            if let Some(task) = self.task.take() {
                let _ = runtime.block_on(async { tokio::time::timeout(Duration::from_secs(10), task).await });
            }
            runtime.shutdown_timeout(Duration::from_secs(10));
        }
    }
}

/// The one task: takes requests, hears from the adapter and from the
/// exchange, and after each keeps the adapter as it should be.
#[allow(clippy::too_many_arguments)]
async fn look_after(
    wg: DynamicWg,
    pq: telio_pq::Entity,
    exchange: u32,
    key: SecretKey,
    mut asked: mpsc::Receiver<Ask>,
    mut wg_events: mpsc::Receiver<Box<telio_wg::uapi::Event>>,
    mut pq_events: mpsc::Receiver<telio_pq::Event>,
    mut ports: mpsc::Receiver<Option<u16>>,
    news: std::sync::mpsc::Sender<bool>,
) {
    let mut wanted: Option<(SocketAddr, PublicKey)> = None;
    let mut stale_check = tokio::time::interval(STALE_CHECK);
    loop {
        tokio::select! {
            ask = asked.recv() => match ask {
                None | Some(Ask::Stop) => break,
                Some(Ask::Connect { endpoint, server, post_quantum }) => {
                    pq.stop().await;
                    if post_quantum {
                        // Our own key authenticates the exchange; the
                        // tunnel then runs on a fresh key it produces.
                        pq.start(endpoint, key.clone(), server, None).await;
                    }
                    wanted = Some((endpoint, server));
                }
                Some(Ask::Disconnect) => {
                    pq.stop().await;
                    wanted = None;
                }
            },
            Some(event) = wg_events.recv() => {
                if wanted.is_some_and(|(_, server)| server == event.peer.public_key) {
                    // With link detection on, "connected but nothing
                    // coming back" counts as not connected.
                    let up = event.state == NodeState::Connected && event.link_state != Some(LinkState::Down);
                    let _ = news.send(up);
                    crate::worker::wake();
                }
                continue;
            }
            Some(event) = pq_events.recv() => {
                match &event {
                    telio_pq::Event::KeyFetch(..) => crate::log::event("post-quantum", &format!("keys agreed with the server (exchange version {exchange}); tunnel key and preshared key set")),
                    telio_pq::Event::Rekey(..) => crate::log::event("post-quantum", "preshared key renewed"),
                    _ => {}
                }
                pq.on_event(event);
            }
            // Not interested, but the channel must not fill.
            Some(_) = ports.recv() => continue,
            // Every ten seconds while there should be a tunnel: look at
            // the adapter again (below), whatever else is or is not
            // happening. Until 2026-11-29 this ran only while the key
            // exchange was renewing keys, so a tunnel made without it
            // was never looked at again. What it is for: something else
            // changing the adapter under us. Seen in the test machine: a
            // newer WireGuard library replacing the shared driver left
            // an adapter that was up with its peer and no allowed
            // address, "connected" and carrying nothing.
            _ = stale_check.tick(), if wanted.is_some() => {
                if pq.is_rotating_keys() {
                    pq.maybe_restart().await;
                }
            }
        }
        if let Err(e) = reconcile(&wg, &pq, &key, wanted).await {
            crate::log::event("warning", &format!("adapter not brought into line: {e:#}"));
        }
    }
    pq.stop().await;
    wg.stop().await;
}

/// Make the adapter's key and peer what they should be now.
async fn reconcile(wg: &DynamicWg, pq: &telio_pq::Entity, key: &SecretKey, wanted: Option<(SocketAddr, PublicKey)>) -> Result<()> {
    let keys = pq.keys();
    let private = keys.as_ref().map_or_else(|| key.clone(), |k| k.wg_secret.clone());
    let actual = wg.get_interface().await.map_err(|e| anyhow!("reading the adapter: {e:?}"))?;
    if actual.private_key.as_ref() != Some(&private) {
        wg.set_secret_key(private).await.map_err(|e| anyhow!("setting the key: {e:?}"))?;
    }
    let peer = match (wanted, pq.is_rotating_keys(), keys) {
        (None, _, _) => None,
        // Asked for and not ready: no peer, so no tunnel without it.
        (Some(_), true, None) => None,
        (Some((endpoint, server)), _, keys) => Some(Peer {
            public_key: server,
            endpoint: Some(endpoint),
            ip_addresses: vec![VPN_INTERNAL_IPV4.into(), VPN_EXTERNAL_IPV4.into()],
            persistent_keepalive_interval: Some(KEEPALIVE_S),
            allowed_ips: vec!["0.0.0.0/0".parse()?],
            preshared_key: keys.map(|k| k.pq_shared),
            ..Default::default()
        }),
    };
    for present in actual.peers.keys() {
        if peer.as_ref().map(|p| p.public_key) != Some(*present) {
            wg.del_peer(*present).await.map_err(|e| anyhow!("removing a peer: {e:?}"))?;
        }
    }
    if let Some(peer) = peer {
        let same = actual.peers.get(&peer.public_key).is_some_and(|a| {
            a.endpoint == peer.endpoint
                && a.allowed_ips == peer.allowed_ips
                && a.preshared_key == peer.preshared_key
                && a.persistent_keepalive_interval == peer.persistent_keepalive_interval
        });
        if actual.peers.get(&peer.public_key).is_some_and(|a| a.allowed_ips != peer.allowed_ips) {
            crate::log::event("warning", "adapter: the server's entry no longer had the allowed addresses we set (something else changed the adapter, or the WireGuard driver was replaced under it); set again");
        }
        if !same {
            wg.add_peer(peer).await.map_err(|e| anyhow!("adding the server: {e:?}"))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Version 2 at its exact word only. Anything else is version 1,
    /// and that is ours to say, not libtelio's default.
    #[test]
    fn the_exchange_is_version_1_unless_2_is_asked_for() {
        assert_eq!(exchange_version(Some("2")), 2);
        for other in [None, Some("1"), Some(""), Some("0"), Some("3"), Some("02"), Some("2 "), Some("two")] {
            assert_eq!(exchange_version(other), 1, "{other:?}");
        }
        // What the exchange is started with is what was said: every
        // other setting of it stays libtelio's.
        let asked = FeaturePostQuantumVPN { version: exchange_version(Some("2")), ..Default::default() };
        let usual = FeaturePostQuantumVPN::default();
        assert_eq!(asked.version, 2);
        assert_eq!((asked.rekey_interval_s, asked.handshake_retry_interval_s), (usual.rekey_interval_s, usual.handshake_retry_interval_s));
    }
}
