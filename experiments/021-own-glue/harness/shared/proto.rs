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
