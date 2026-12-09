//! What the service and the tray say to each other. One request, one
//! reply, each a single line of JSON, over a named pipe; or, for `Watch`,
//! one request and a reply line each time the status changes. Compiled
//! into both programs.
//!
//! The unprivileged side can only name a target: "fastest", a country or
//! city by Nord's number, or one of two specialty groups. It can never
//! name a server address or key; the service asks Nord for those itself.

use serde::{Deserialize, Serialize};

pub(crate) const PIPE: &str = r"\\.\pipe\smuga-poc";
/// A second pipe only administrators and SYSTEM can open, so requests
/// that need an administrator cannot be crowded out by other programs.
pub(crate) const PIPE_ADMIN: &str = r"\\.\pipe\smuga-poc-admin";
/// Longest request line the service reads.
pub(crate) const MAX_REQUEST: usize = 1024;
/// Longest reply line the tray reads.
pub(crate) const MAX_REPLY: usize = 8192;
/// The only specialty groups the service accepts.
pub(crate) const GROUPS: [&str; 2] = ["legacy_double_vpn", "legacy_onion_over_vpn"];

/// What the user asked to connect to.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub(crate) enum Target {
    Fastest,
    /// Nord's recommendation within a country (its id).
    Country(u64),
    /// Nord's recommendation within a city (its id).
    City(u64),
    /// Nord's recommendation within a server category (its identifier).
    Group(String),
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) enum Request {
    Status,
    /// The label is only for display and the log. `fresh`: ask Nord's
    /// API for the server even if one is kept for the place (after
    /// travelling, say). Absent means no, so an older tray still works.
    Connect {
        target: Target,
        label: String,
        #[serde(default)]
        fresh: bool,
    },
    Disconnect,
    /// Whether to move to a similar server when this one stops answering.
    Recover { on: bool },
    /// Refused unless the caller is an elevated administrator.
    KillSwitch { on: bool },
    /// Keep the connection: the service sends the status now, and again
    /// each time it changes, until the client goes away. One per sign-in
    /// session; a later one takes the earlier one's place.
    Watch,
    /// Someone is looking at the figures: measure the tunnel's round trip
    /// now. The service does so at most every two seconds, whoever asks.
    Probe,
    /// Change which DNS servers the tunnel's adapter is given: a word of
    /// `DNS_CHOICES`. Refused unless the caller is an elevated
    /// administrator, as Windows itself asks of whoever changes an
    /// adapter's DNS servers.
    Dns { choice: String },
    /// Say which of Nord's cities answers soonest from this network, as
    /// found by timing them (`service/src/locate.rs`). What comes of it
    /// shows in later statuses, as `located`. The caller names no
    /// address: the service times servers from its own copy of Nord's
    /// list, and at most every twenty seconds, whoever asks. `list`:
    /// first fetch Nord's list from this computer's own address, if
    /// there is no copy of it yet. Absent means no. With it, refused
    /// unless the caller is an elevated administrator.
    Locate {
        how: Seek,
        #[serde(default)]
        list: bool,
    },
    /// The account's NordLynx key, as 64 hexadecimal characters, for the
    /// service to keep and use from now on. Refused unless the caller
    /// is an elevated administrator: whoever gives the key says whose
    /// account this computer's VPN is.
    Key { key: String },
    /// One line of the service's settings, `name=value`, or `name=` to
    /// take a line out. Only a setting the service knows, with a value
    /// it takes (`shared/settings.rs`). Refused unless the caller is an
    /// elevated administrator. The service writes the line itself: in a
    /// package nobody else can.
    Option { line: String },
    /// Have WireGuard's library remove its driver from the computer, if
    /// no adapter of anyone's is using it. The reply says whether it
    /// went: `Accepted`, or `Refused` with why it was left. Refused
    /// unless the caller is an elevated administrator. Whatever uses
    /// WireGuard next, ours included, installs its driver again.
    RemoveDriver,
}

/// The DNS choices a request can name: the word, and what a menu calls
/// it. What each word means in addresses is the service's alone
/// (`service/src/dns.rs`): a client can name a choice, never a
/// resolver. The first is Nord's own two, asked in the clear through
/// the VPN; the others are asked over HTTPS and no other way.
pub(crate) const DNS_CHOICES: [(&str, &str); 6] = [
    ("nord", "Nord's own (not encrypted)"),
    ("cloudflare", "Cloudflare, over HTTPS"),
    ("quad9", "Quad9, over HTTPS (blocks known-bad names)"),
    ("dnssb", "DNS.SB, over HTTPS"),
    ("quad9+cloudflare", "Quad9, and Cloudflare if it is silent"),
    ("cloudflare+quad9", "Cloudflare, and Quad9 if it is silent"),
];
/// What the status says the choice is when an administrator has
/// written a resolver into `data\options`: nothing a request can name.
pub(crate) const DNS_CUSTOM: &str = "custom";

/// How names are looked up, for the menu and `smuga dns`.
#[derive(Clone, PartialEq, Debug, Default, Serialize, Deserialize)]
pub(crate) struct DnsStatus {
    /// The choice in force: a word of `DNS_CHOICES`, or `DNS_CUSTOM`.
    pub(crate) choice: String,
    /// While a tunnel is up: how its adapter asks, in a few words.
    pub(crate) asked: Option<String>,
    /// How many servers port 53 is open to (none when asked over HTTPS).
    pub(crate) plain_to: u8,
    /// How long a connection to the resolver takes to open, through
    /// the tunnel: one trip there and back.
    pub(crate) resolver_ms: Option<u32>,
    /// Whether Windows found a name when asked, since the tunnel came
    /// up; None until it has been tried.
    pub(crate) names_found: Option<bool>,
    /// Whether a name whose DNSSEC signature is wrong on purpose was
    /// refused: the resolver checks signatures. None until tried.
    pub(crate) validates: Option<bool>,
}

impl DnsStatus {
    /// What a menu or a prompt says of it, a line each. Always the
    /// same lines while connected, so an open menu keeps its shape.
    pub(crate) fn rows(&self, kill_switch_engaged: bool) -> Vec<String> {
        let Some(asked) = &self.asked else { return vec!["Not connected: no names are asked through the VPN".to_owned()] };
        let yes_no = |known: Option<bool>| match known {
            Some(true) => "yes",
            Some(false) => "no",
            None => "not tried yet",
        };
        vec![
            format!("Asked {}", tidy(asked, 60)),
            match (kill_switch_engaged, self.plain_to) {
                (false, _) => "Port 53: not shut (the kill switch is off)".to_owned(),
                (true, 0) => "Port 53: shut everywhere".to_owned(),
                (true, n) => format!("Port 53: open to those {n} only, through the VPN"),
            },
            match self.resolver_ms {
                Some(ms) => format!("Resolver reached in {ms} ms"),
                None => "Resolver not timed yet".to_owned(),
            },
            format!("Names are found: {}", yes_no(self.names_found)),
            format!("Forged answers refused (DNSSEC): {}", yes_no(self.validates)),
        ]
    }
}

/// How far a `Locate` goes.
#[derive(Clone, Copy, PartialEq, Debug, Serialize, Deserialize)]
pub(crate) enum Seek {
    /// Show what is kept for this network. Nothing is timed unless
    /// there is nothing kept and an administrator has set `find_city=timing`:
    /// for a window that is merely opened.
    Kept,
    /// Time the cities if nothing is kept for this network: for
    /// someone who asked.
    IfNone,
    /// Time them now, whatever is kept.
    Anew,
}

/// One search for the near city: what the map and `smuga locate` show.
/// Numbers only. A place is Nord's number for a city and where the
/// list puts it; what crosses the pipe names no server.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub(crate) struct Located {
    /// When, in seconds since 1970.
    pub(crate) when: i64,
    /// The cities timed, in the order they were.
    pub(crate) timed: Vec<TimedCity>,
    /// Which of them answered soonest: its place in `timed`.
    pub(crate) soonest: u16,
    /// No city left untimed could have answered sooner.
    pub(crate) proven: bool,
    /// How many cities there were to time.
    pub(crate) of: u16,
    /// Older than a search is kept good for (thirty days, unless the
    /// setting says otherwise): shown, and marked as old; where the
    /// near city is found by timing, it is found again when next
    /// needed. Said by the service, which knows the setting.
    #[serde(default)]
    pub(crate) stale: bool,
}

/// "3 days ago", for so many seconds: to the minute, the hour, the day.
pub(crate) fn ago(seconds: i64) -> String {
    let unit = |n: i64, name: &str| format!("{n} {name}{} ago", if n == 1 { "" } else { "s" });
    match seconds.max(0) {
        s if s < 120 => "just now".to_owned(),
        s if s < 7200 => unit(s / 60, "minute"),
        s if s < 172_800 => unit(s / 3600, "hour"),
        s => unit(s / 86_400, "day"),
    }
}

#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub(crate) struct TimedCity {
    /// Nord's number for the city.
    pub(crate) city: u64,
    /// Latitude and longitude, in hundredths of a degree.
    pub(crate) lat: i16,
    pub(crate) lon: i16,
    /// Its quickest answer, in tenths of a millisecond.
    pub(crate) tenths: u32,
    /// How many times it was tried.
    pub(crate) tries: u8,
    /// The round of the search it was first timed in, from 1.
    pub(crate) round: u8,
}

/// The most cities one search times, and so the most a `Located` holds.
pub(crate) const MOST_TIMED: usize = 40;

impl Located {
    /// As it came off the pipe or the disk, made safe to draw and to
    /// print: no more cities than a search can time, places on the
    /// globe, and `soonest` one of them. None if nothing is left.
    pub(crate) fn checked(mut self) -> Option<Self> {
        self.timed.truncate(MOST_TIMED);
        for t in &mut self.timed {
            t.lat = t.lat.clamp(-9000, 9000);
            t.lon = t.lon.clamp(-18000, 18000);
            t.tenths = t.tenths.min(100_000);
        }
        (usize::from(self.soonest) < self.timed.len()).then_some(self)
    }
}

#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub(crate) enum Phase {
    Disconnected,
    Connecting(String),
    /// Asked to connect, not connected, trying again shortly.
    Waiting(String),
    Connected(String),
    /// The tunnel stopped answering; libtelio keeps trying.
    Reconnecting(String),
    Failed(String),
    /// Only ever set by the tray: the service did not answer.
    NoService(String),
}

impl Phase {
    pub(crate) fn text(&self) -> String {
        match self {
            Phase::Disconnected => "Not connected".into(),
            Phase::Connecting(what) => format!("Connecting: {what}"),
            Phase::Waiting(what) => format!("Waiting to connect: {what}"),
            Phase::Connected(place) => format!("Connected: {place}"),
            Phase::Reconnecting(place) => format!("Reconnecting: {place}"),
            Phase::Failed(why) => format!("Failed: {why}"),
            Phase::NoService(why) => format!("No service: {why}"),
        }
    }
}

/// What the menu ticks: the server's country and city ids, and the
/// specialty group when that is how it was chosen.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub(crate) struct Current {
    pub(crate) country: u64,
    pub(crate) city: u64,
    pub(crate) group: Option<String>,
}

/// Figures about the server in use, for the menu.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub(crate) struct Stats {
    /// The server's short name ("pt138").
    pub(crate) host: String,
    /// The last echo through the tunnel, ms; none if it went unanswered.
    pub(crate) ping_ms: Option<u32>,
    /// Nord's figure for the server, percent.
    pub(crate) load: Option<u32>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct Status {
    pub(crate) phase: Phase,
    /// A tunnel adapter exists (connected, reconnecting, or a failed switch).
    pub(crate) session: bool,
    /// Where the current server is: latitude, longitude.
    pub(crate) at: Option<(f64, f64)>,
    pub(crate) current: Option<Current>,
    /// The setting.
    pub(crate) kill_switch: bool,
    /// Whether filters are installed right now.
    pub(crate) kill_switch_engaged: bool,
    pub(crate) recover: bool,
    /// The latest message for the user and its number; the tray shows a
    /// message once, when the number changes.
    pub(crate) notice: Option<(u64, String)>,
    pub(crate) service_version: String,
    /// While connecting: what is being waited for.
    #[serde(default)]
    pub(crate) step: Option<String>,
    /// While a tunnel is up.
    #[serde(default)]
    pub(crate) stats: Option<Stats>,
    /// The search for the near city last made or shown, if any.
    #[serde(default)]
    pub(crate) located: Option<Located>,
    /// Goes up each time a `Locate` has been dealt with, whatever came
    /// of it: how the one who asked knows to look.
    #[serde(default)]
    pub(crate) locates: u64,
    /// How names are looked up.
    #[serde(default)]
    pub(crate) dns: Option<DnsStatus>,
    /// The service has a key to connect with. Absent from an older
    /// service, which could not run without one: so absent means yes.
    #[serde(default = "yes")]
    pub(crate) has_key: bool,
}

fn yes() -> bool {
    true
}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) enum Response {
    Status(Status),
    /// The request was accepted; its effect shows in later statuses.
    Accepted,
    Refused(String),
}

/// Characters that print nothing but change how the text around them is
/// shown: zero-width ones, and the ones that reverse reading direction
/// (which can make a log line or a menu row read as something else).
pub(crate) fn hidden(c: char) -> bool {
    matches!(c, '\u{ad}' | '\u{61c}' | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}')
}

/// Keep a string that crossed the pipe short and printable.
pub(crate) fn tidy(text: &str, max: usize) -> String {
    text.chars().filter(|c| !c.is_control() && !hidden(*c)).take(max).collect()
}
