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
}

/// How far a `Locate` goes.
#[derive(Clone, Copy, PartialEq, Debug, Serialize, Deserialize)]
pub(crate) enum Seek {
    /// Show what is kept for this network. Nothing is timed unless
    /// there is nothing kept and the owner has set `find_city=timing`:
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
