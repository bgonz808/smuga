//! Nord's public server API and the tunnel itself. The tunnel code is
//! experiment 011's, unchanged in substance.

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{mpsc, Arc},
    time::{Duration, Instant},
};

use anyhow::{anyhow, bail, Context, Result};
use serde::Deserialize;
use telio_core::{
    connection_config::VpnConnectionConfigBuilder,
    crypto::{PublicKey, SecretKey},
    defaults_builder::FeaturesDefaultsBuilder,
    device::{Device, DeviceConfig},
    telio_model::{constants::LOCAL_TUNNEL_IPV4, event::Event, mesh::NodeState},
    telio_wg::AdapterType,
};

use crate::helpers::*;

pub(crate) const ADAPTER_NAME: &str = "smuga";
pub(crate) const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(45);
/// Nord's resolvers, as hard-coded in nordvpnlite's `config.rs`.
pub(crate) const NORD_DNS: [Ipv4Addr; 2] = [Ipv4Addr::new(103, 86, 96, 100), Ipv4Addr::new(103, 86, 99, 100)];

#[derive(Deserialize, Clone)]
pub(crate) struct CityInfo {
    pub(crate) id: u64,
    pub(crate) name: String,
    #[serde(default)]
    pub(crate) latitude: f64,
    #[serde(default)]
    pub(crate) longitude: f64,
}

#[derive(Deserialize, Clone)]
pub(crate) struct Country {
    pub(crate) id: u64,
    pub(crate) name: String,
    pub(crate) code: String,
    #[serde(default)]
    pub(crate) cities: Vec<CityInfo>,
    /// Index into `REGIONS`; ours, not Nord's (see `fetch_countries`).
    #[serde(skip)]
    pub(crate) region: usize,
}

/// The four regions Nord's API names.
pub(crate) const REGIONS: [&str; 4] = ["Europe", "Americas", "Asia Pacific", "Africa, Middle East, India"];
/// Countries the rule in `fetch_countries` misplaces, by Nord's own tags:
/// Seychelles (tagged Europe), Bahrain and Kuwait (tagged Asia Pacific).
const REGION_FIXES: [(&str, usize); 3] = [("SC", 3), ("BH", 3), ("KW", 3)];
/// Shorter names than the API's formal ones.
const NAME_FIXES: [(&str, &str); 3] = [("LY", "Libya"), ("LA", "Laos"), ("BN", "Brunei")];
const GROUP_ASIA_PACIFIC: u64 = 23;
const GROUP_AFRICA_MIDDLE_EAST_INDIA: u64 = 25;

/// What the user asked to connect to.
#[derive(Clone, PartialEq)]
pub(crate) enum Target {
    Fastest,
    /// Nord's recommendation within a country (its id).
    Country(u64),
    /// Nord's recommendation within a city (its id).
    City(u64),
    /// Nord's recommendation within a server category (its identifier).
    Group(String),
}

fn countries(group: Option<u64>) -> Result<Vec<Country>> {
    let mut request = client(None)?.get(format!("{API_BASE}/servers/countries"));
    if let Some(id) = group {
        request = request.query(&[("filters[servers_groups][id]", id.to_string())]);
    }
    Ok(request.send()?.error_for_status()?.json()?)
}

/// Nord's country list, sorted by name, each country placed in a region.
///
/// Nord tags servers with regions, not countries, and the tags overlap
/// (Canada appears under Europe). So: anything west of 25 degrees west is
/// the Americas; otherwise Nord's "Africa, the Middle East and India" tag
/// wins, then "Asia Pacific", and the rest is Europe. A heuristic, with
/// the exceptions in `REGION_FIXES`.
pub(crate) fn fetch_countries() -> Result<Vec<Country>> {
    let mut list = countries(None)?;
    let codes = |group| -> Result<std::collections::HashSet<String>> {
        Ok(countries(Some(group))?.into_iter().map(|c| c.code).collect())
    };
    let (amei, apac) = (codes(GROUP_AFRICA_MIDDLE_EAST_INDIA)?, codes(GROUP_ASIA_PACIFIC)?);
    for c in &mut list {
        let west = c.cities.first().is_some_and(|city| city.longitude < -25.0);
        c.region = if west {
            1
        } else if amei.contains(&c.code) {
            3
        } else if apac.contains(&c.code) {
            2
        } else {
            0
        };
        if let Some((_, region)) = REGION_FIXES.iter().find(|(code, _)| *code == c.code) {
            c.region = *region;
        }
        if let Some((_, name)) = NAME_FIXES.iter().find(|(code, _)| *code == c.code) {
            c.name = (*name).to_owned();
        }
        c.cities.sort_by(|a, b| a.name.cmp(&b.name));
    }
    list.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(list)
}

#[derive(Deserialize)]
struct Recommended {
    station: IpAddr,
    hostname: String,
    #[serde(default)]
    load: u32,
    technologies: Vec<Technology>,
    #[serde(default)]
    locations: Vec<Location>,
}
#[derive(Deserialize)]
struct Location {
    #[serde(default)]
    latitude: f64,
    #[serde(default)]
    longitude: f64,
    country: LocationCountry,
}
#[derive(Deserialize)]
struct LocationCountry {
    #[serde(default)]
    id: u64,
    name: String,
    city: City,
}
#[derive(Deserialize)]
struct City {
    #[serde(default)]
    id: u64,
    name: String,
}

#[derive(Clone)]
pub(crate) struct Pick {
    pub(crate) hostname: String,
    pub(crate) station: Ipv4Addr,
    pub(crate) key: PublicKey,
    /// "Country, City".
    pub(crate) place: String,
    /// Nord's ids for the server's country and city; 0 when not given.
    pub(crate) country_id: u64,
    pub(crate) city_id: u64,
    pub(crate) load: u32,
    /// Latitude and longitude of the server's city.
    pub(crate) at: Option<(f64, f64)>,
    /// The API server's clock minus ours, in seconds, from its `Date` header.
    pub(crate) clock_offset: Option<i64>,
}

/// "Wed, 25 Nov 2026 09:12:33 GMT" as seconds since 1970.
fn http_date(s: &str) -> Option<i64> {
    let p: Vec<&str> = s.split_whitespace().collect();
    let [_, day, month, year, time, "GMT"] = p.as_slice() else { return None };
    let month = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]
        .iter()
        .position(|m| m == month)? as i64
        + 1;
    let t: Vec<i64> = time.split(':').filter_map(|x| x.parse().ok()).collect();
    let [h, m, sec] = t.as_slice() else { return None };
    Some(crate::log::days_from_civil(year.parse().ok()?, month, day.parse().ok()?) * 86_400 + h * 3600 + m * 60 + sec)
}

/// The server Nord recommends for the target.
pub(crate) fn fetch_server(target: &Target) -> Result<Pick> {
    fetch_servers(target, 1)?.into_iter().next().context("no server recommended")
}

/// Round trip through the tunnel, roughly: how long a TCP connection to
/// Nord's resolver takes to open. None when it does not open in 2 s.
pub(crate) fn tunnel_round_trip() -> Option<Duration> {
    let started = Instant::now();
    std::net::TcpStream::connect_timeout(&SocketAddr::new(NORD_DNS[0].into(), 53), Duration::from_secs(2)).ok()?;
    Some(started.elapsed())
}

/// Nord's recommendations for the target, best first. Servers the tunnel
/// cannot use (no WireGuard key, no IPv4 address) are left out.
pub(crate) fn fetch_servers(target: &Target, limit: u32) -> Result<Vec<Pick>> {
    let mut query = vec![
        ("filters[servers_technologies][id]", WIREGUARD_TECH_ID.to_string()),
        ("filters[servers_technologies][pivot][status]", "online".to_string()),
        ("limit", limit.to_string()),
    ];
    match target {
        Target::Fastest => {}
        Target::Country(id) => query.push(("filters[country_id]", id.to_string())),
        Target::City(id) => query.push(("filters[country_city_id]", id.to_string())),
        Target::Group(identifier) => query.push(("filters[servers_groups][identifier]", identifier.clone())),
    }
    let resp = client(None)?
        .get(format!("{API_BASE}/servers/recommendations"))
        .query(&query)
        .send()?
        .error_for_status()?;
    let clock_offset = resp
        .headers()
        .get("date")
        .and_then(|d| d.to_str().ok())
        .and_then(http_date)
        .map(|server| server - crate::log::unix_now());
    let servers: Vec<Recommended> = resp.json()?;
    let mut picks = Vec::new();
    for s in servers {
        let key = s
            .technologies
            .iter()
            .filter(|t| t.id == WIREGUARD_TECH_ID)
            .flat_map(|t| &t.metadata)
            .find(|m| m.name == "public_key")
            .and_then(|m| m.value.parse::<PublicKey>().ok());
        let (Some(key), IpAddr::V4(station)) = (key, s.station) else { continue };
        let place = s
            .locations
            .first()
            .map(|l| format!("{}, {}", l.country.name, l.country.city.name))
            .unwrap_or_else(|| s.hostname.clone());
        let at = s.locations.first().map(|l| (l.latitude, l.longitude));
        let (country_id, city_id) = s.locations.first().map(|l| (l.country.id, l.country.city.id)).unwrap_or((0, 0));
        picks.push(Pick { hostname: s.hostname, station, key, place, country_id, city_id, load: s.load, at, clock_offset });
    }
    Ok(picks)
}

pub(crate) struct Tunnel {
    device: Device,
    borrowed: Option<Borrowed>,
    pub(crate) luid: u64,
    pub(crate) events: mpsc::Receiver<Box<Event>>,
}

impl Tunnel {
    pub(crate) fn create(key: SecretKey) -> Result<Self> {
        let (tx, rx) = mpsc::channel::<Box<Event>>();
        let features = Arc::new(FeaturesDefaultsBuilder::new()).build();
        let mut device = Device::new(
            features,
            move |event: Box<Event>| {
                let _ = tx.send(event);
            },
            None,
        )
        .map_err(|e| anyhow!("Device::new failed: {e:?}"))?;
        device
            .start(DeviceConfig {
                private_key: key,
                name: Some(ADAPTER_NAME.to_owned()),
                adapter: AdapterType::WindowsNativeWg,
                ..Default::default()
            })
            .map_err(|e| anyhow!("device start failed (is wireguard.dll beside the exe?): {e:?}"))?;

        let luid = device.get_adapter_luid();
        let mut tunnel = Tunnel { device, borrowed: None, luid, events: rx };
        if luid == 0 {
            bail!("could not get the adapter's LUID");
        }
        tunnel.borrowed = free_address(luid, LOCAL_TUNNEL_IPV4)?;
        retry(|| add_address(luid, LOCAL_TUNNEL_IPV4, 16))?;
        Ok(tunnel)
    }

    pub(crate) fn connect(&mut self, station: Ipv4Addr, server_key: PublicKey, limit: Duration) -> Result<()> {
        let config = Arc::new(VpnConnectionConfigBuilder::new(
            server_key,
            SocketAddr::new(station.into(), WIREGUARD_PORT),
        ))
        .build();
        let started = Instant::now();
        self.device
            .connect_exit_node(config)
            .map_err(|e| anyhow!("connect failed: {e:?}"))?;
        loop {
            let left = limit
                .checked_sub(started.elapsed())
                .context("no handshake within the timeout")?;
            match self.events.recv_timeout(left) {
                Ok(event) => {
                    if let Event::Node { body } = *event {
                        if body.is_exit && body.state == NodeState::Connected {
                            return Ok(());
                        }
                    }
                }
                Err(_) => bail!("no handshake within {} s", limit.as_secs()),
            }
        }
    }

    /// Move to another server on the same adapter, so routes and firewall
    /// rules stay in place throughout.
    pub(crate) fn switch(&mut self, station: Ipv4Addr, server_key: PublicKey, limit: Duration) -> Result<()> {
        let _ = self.device.disconnect_exit_nodes();
        // Forget news about the old server.
        while self.events.try_recv().is_ok() {}
        self.connect(station, server_key, limit)
    }

    /// Send everything through the tunnel: two half-default routes, which
    /// outrank the normal default route without replacing it.
    pub(crate) fn take_all_traffic(&mut self) -> Result<()> {
        let luid = self.luid;
        retry(|| add_route(luid, Ipv4Addr::new(0, 0, 0, 0), 1))?;
        retry(|| add_route(luid, Ipv4Addr::new(128, 0, 0, 0), 1))?;
        set_dns(luid, &NORD_DNS)
    }

    /// Changes of the exit node's state since the last call:
    /// Some(true) connected, Some(false) not, None no news.
    pub(crate) fn poll(&self) -> Option<bool> {
        let mut latest = None;
        while let Ok(event) = self.events.try_recv() {
            if let Event::Node { body } = *event {
                if body.is_exit {
                    latest = Some(body.state == NodeState::Connected);
                }
            }
        }
        latest
    }
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        let _ = self.device.disconnect_exit_nodes();
        self.device.stop();
        if let Some(b) = self.borrowed.take() {
            if let Err(e) = retry(|| add_address(b.luid, LOCAL_TUNNEL_IPV4, b.prefix)) {
                crate::log::event("warning", &format!("tunnel address not returned to the idle adapter: {e:#}"));
            }
        }
    }
}
