//! Nord's public country and city list, for the menu and the map. Read
//! and parsed here, in the unprivileged program.

use std::time::Duration;

use anyhow::Result;
use serde::Deserialize;

pub(crate) use crate::proto::Target;

const API_BASE: &str = "https://api.nordvpn.com/v1";

fn client() -> Result<reqwest::blocking::Client> {
    Ok(reqwest::blocking::Client::builder().timeout(Duration::from_secs(15)).pool_max_idle_per_host(0).build()?)
}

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

fn countries(group: Option<u64>) -> Result<Vec<Country>> {
    let mut request = client()?.get(format!("{API_BASE}/servers/countries"));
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

