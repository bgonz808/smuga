//! The settings kept in `options`, and what each may be set to.
//!
//! One file, because three programs must agree: the service, which
//! reads the settings and since 2026-12-08 writes one at an
//! administrator's word (`smuga option`); the set-up program, which
//! writes them where it installed the product; and the command-line
//! program, which says what there is to set.
//!
//! Only these are written, and only to these values: a line of
//! `options` is never text of someone's own choosing, with one
//! exception, `OWN_RESOLVER`, whose value the service judges itself.

/// The settings, and the values each takes.
pub(crate) const SETTINGS: [(&str, &[&str]); 10] = [
    // Ask Nord's API for a server at every connect, as before the kept list.
    ("ask_nord_first", &["0", "1"]),
    // How old the copy of Nord's whole server list may grow; 0: keep none up to date.
    ("server_list_days", &["0", "1", "7", "30"]),
    // Who may read the service's log.
    ("log_readers", &["admins", "users"]),
    // Servers registered in a country but not in it: used and marked, or refused.
    ("virtual_locations", &["use", "refuse"]),
    // How old the tray's saved country list may be before Nord is asked again.
    ("list_refresh_days", &["0", "1", "7", "30", "90"]),
    ("post_quantum", &["0", "1"]),
    // Which version of the post-quantum exchange is asked of the server.
    // As it comes, 1 (service/src/client.rs, `exchange_version`).
    ("post_quantum_version", &["1", "2"]),
    ("link_on_network_change", &["0", "1"]),
    ("no_reports", &["0", "1"]),
    // 1: the kill switch's rules hold whatever becomes of the service,
    // until something deletes them. Otherwise Windows lets them go at
    // the restart after smuga is removed (service/src/wfp.rs).
    ("block_outlives_service", &["0", "1"]),
];

/// A resolver of the user's own: one or two addresses, a space, and an
/// `https://` address (`service/src/dns.rs` says what is accepted).
#[allow(dead_code)]
pub(crate) const OWN_RESOLVER: &str = "dns_over_https";

/// `name=value`, if it is one of the settings above with a value it takes.
pub(crate) fn setting(argument: &str) -> Option<(&'static str, &'static str)> {
    let (name, value) = argument.split_once('=')?;
    let (name, values) = SETTINGS.iter().find(|(n, _)| *n == name)?;
    values.iter().find(|v| **v == value).map(|value| (*name, *value))
}

/// The name in `name=`, if it is a setting: the line is to be taken
/// out, so that the setting is as it comes.
#[allow(dead_code)]
pub(crate) fn cleared(argument: &str) -> Option<&'static str> {
    let name = argument.strip_suffix('=')?;
    SETTINGS.iter().map(|(n, _)| *n).chain([OWN_RESOLVER]).find(|n| *n == name)
}

/// Every setting with its values, for a person to read.
#[allow(dead_code)]
pub(crate) fn known() -> String {
    SETTINGS.iter().map(|(n, v)| format!("{n}={}", v.join("|"))).chain([format!("{OWN_RESOLVER}=ADDRESS[,ADDRESS] https://NAME/PATH")]).collect::<Vec<_>>().join(", ")
}

/// The text of `options` with the line for `name` set to `value`, or
/// taken out. Every other line is kept as it is and in its place among
/// the others; the new line goes last.
#[allow(dead_code)]
pub(crate) fn with_line(old: &str, name: &str, value: Option<&str>) -> String {
    let mut lines: Vec<String> = old.lines().filter(|l| l.split('=').next().map(str::trim) != Some(name)).map(str::to_owned).collect();
    if let Some(value) = value {
        lines.push(format!("{name}={value}"));
    }
    if lines.is_empty() {
        return String::new();
    }
    lines.join("\n") + "\n"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_listed_setting_with_a_value_it_takes() {
        assert_eq!(setting("post_quantum=0"), Some(("post_quantum", "0")));
        assert_eq!(setting("block_outlives_service=1"), Some(("block_outlives_service", "1")));
        // A name that begins another's is not that other, and takes its own values.
        assert_eq!(setting("post_quantum_version=2"), Some(("post_quantum_version", "2")));
        for wrong in ["", "post_quantum", "post_quantum=", "post_quantum=2", "post_quantum_version=0", "post_quantum_version=3", "post_quantum =0", "POST_QUANTUM=0", "nothing=1", "dns_over_https=9.9.9.9 https://dns.quad9.net/dns-query", "post_quantum=0\nno_reports=1"] {
            assert_eq!(setting(wrong), None, "{wrong:?}");
        }
    }

    #[test]
    fn a_line_is_cleared_only_by_its_own_name() {
        assert_eq!(cleared("post_quantum="), Some("post_quantum"));
        assert_eq!(cleared("dns_over_https="), Some(OWN_RESOLVER));
        for wrong in ["", "=", "post_quantum", "post_quantum=0", "nothing=", "post_quantum= "] {
            assert_eq!(cleared(wrong), None, "{wrong:?}");
        }
    }

    #[test]
    fn one_line_changes_and_the_rest_stay() {
        let old = "post_quantum=0\ndns_over_https=9.9.9.9 https://dns.quad9.net/dns-query\nno_reports=1\n";
        assert_eq!(with_line(old, "post_quantum", Some("1")), "dns_over_https=9.9.9.9 https://dns.quad9.net/dns-query\nno_reports=1\npost_quantum=1\n");
        assert_eq!(with_line(old, "no_reports", None), "post_quantum=0\ndns_over_https=9.9.9.9 https://dns.quad9.net/dns-query\n");
        assert_eq!(with_line("", "post_quantum", Some("0")), "post_quantum=0\n");
        assert_eq!(with_line("post_quantum=0\n", "post_quantum", None), "");
        // A name that begins another's is not that other.
        assert_eq!(with_line("no_reports=1\n", "no", None), "no_reports=1\n");
    }

    #[test]
    fn the_list_for_a_person_names_every_setting() {
        let text = known();
        for (name, _) in SETTINGS {
            assert!(text.contains(name), "{name}");
        }
        assert!(text.contains(OWN_RESOLVER));
    }
}
