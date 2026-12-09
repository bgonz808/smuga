//! One line of `options` changed at an administrator's word.
//!
//! The file is the service's to write. Where the set-up program
//! installed the product it writes there too, as itself. In a package
//! nothing else can: the folder Windows keeps for the package's data is
//! closed to administrators (`shared/place.rs`), so `smuga option` asks
//! here, over the administrators' pipe (`main.rs`, `Request::Option`).
//!
//! What may be written is in `shared/settings.rs`: a listed name with
//! one of its values, or the user's own resolver, which is judged here
//! by the same reading the service gives it when it connects.

use std::path::Path;

use crate::settings::{cleared, known, setting, with_line, OWN_RESOLVER};

/// What `line` asks for, if it may be asked here: the name, and its
/// value or none (the line is to go). `packaged`: whether Windows
/// installed the product as a package.
fn asked(line: &str, packaged: bool) -> Result<(&'static str, Option<String>), String> {
    let name = line.split('=').next().unwrap_or_default();
    // Who may read the log is also who may open its folder. The set-up
    // program changes both together; in a package the folder is
    // Windows' to say.
    if name == "log_readers" {
        return Err(if packaged {
            "log_readers cannot be set in a package: who may open the folder the log is in is Windows' to say (administrators may read it).".to_owned()
        } else {
            "log_readers also changes who may open the log's folder, which the set-up program does: smuga-setup option log_readers=admins|users".to_owned()
        });
    }
    if let Some(name) = cleared(line) {
        return Ok((name, None));
    }
    if let Some((name, value)) = setting(line) {
        return Ok((name, Some(value.to_owned())));
    }
    if let Some(value) = line.strip_prefix(OWN_RESOLVER).and_then(|rest| rest.strip_prefix('=')) {
        crate::dns::understood(value).map_err(|why| format!("{OWN_RESOLVER} is not understood: {why}"))?;
        // As the service reads it back: the words with one space between.
        return Ok((OWN_RESOLVER, Some(value.split_whitespace().collect::<Vec<_>>().join(" "))));
    }
    Err(format!("not a setting, or not a value it takes. The settings: {}. `name=` takes a line out.", known()))
}

/// Change the one line in the file at `path`. Written beside it first
/// and then put in its place, so that the file is never half written.
fn set_in(path: &Path, line: &str, packaged: bool) -> Result<String, String> {
    let (name, value) = asked(line, packaged)?;
    let old = std::fs::read_to_string(path).unwrap_or_default();
    let new = with_line(&old, name, value.as_deref());
    let beside = path.with_extension("new");
    std::fs::write(&beside, &new).and_then(|()| std::fs::rename(&beside, path)).map_err(|e| {
        let _ = std::fs::remove_file(&beside);
        format!("the settings could not be written: {e}")
    })?;
    Ok(match value {
        Some(value) => format!("{name}={value}"),
        None => format!("{name} is as it comes (its line is taken out)"),
    })
}

/// Change one line of the service's own `options`. Says what is now so.
pub(crate) fn set(line: &str) -> Result<String, String> {
    set_in(&crate::data_dir().join("options"), line, crate::place::package_family().is_some())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(name: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!("smuga-options-{name}-{}", std::process::id()))
    }

    /// Only a listed setting with a value it takes is written, or the
    /// user's own resolver as the service would read it; and nothing a
    /// caller words can add a second line.
    #[test]
    fn only_what_the_list_allows_is_written() {
        let path = file("allowed");
        let _ = std::fs::remove_file(&path);
        assert_eq!(set_in(&path, "post_quantum=0", false).unwrap(), "post_quantum=0");
        assert_eq!(set_in(&path, "block_outlives_service=1", true).unwrap(), "block_outlives_service=1");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "post_quantum=0\nblock_outlives_service=1\n");
        for wrong in [
            "",
            "post_quantum",
            "post_quantum=2",
            "nothing=1",
            "post_quantum=0\nno_reports=1",
            "post_quantum=0\r\nno_reports=1",
            "dns_over_https=192.168.1.1 https://dns.example/dns-query",
            "dns_over_https=9.9.9.9",
            "dns_over_https=9.9.9.9 http://dns.quad9.net/dns-query",
            "dns_over_https=9.9.9.9 https://dns.quad9.net/dns-query\nno_reports=1",
            "dns_over_https=9.9.9.9 https://dns.quad9.net/dns-query extra",
        ] {
            assert!(set_in(&path, wrong, false).is_err(), "{wrong:?}");
            assert_eq!(std::fs::read_to_string(&path).unwrap(), "post_quantum=0\nblock_outlives_service=1\n", "{wrong:?}");
        }
        assert!(!path.with_extension("new").exists(), "nothing is left beside the file");
        let _ = std::fs::remove_file(&path);
    }

    /// The user's own resolver: written as one line with one space, and
    /// taken out again by its name alone.
    #[test]
    fn a_resolver_of_ones_own_is_set_and_taken_out() {
        let path = file("resolver");
        let _ = std::fs::remove_file(&path);
        assert_eq!(set_in(&path, "dns_over_https=9.9.9.9,149.112.112.112   https://dns.quad9.net/dns-query", true).unwrap(), "dns_over_https=9.9.9.9,149.112.112.112 https://dns.quad9.net/dns-query");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "dns_over_https=9.9.9.9,149.112.112.112 https://dns.quad9.net/dns-query\n");
        assert!(set_in(&path, "dns_over_https=", true).unwrap().contains("as it comes"));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "");
        let _ = std::fs::remove_file(&path);
    }

    /// Who may read the log is not changed from here: it would say one
    /// thing in the file and leave the folder as it was.
    #[test]
    fn who_reads_the_log_is_not_changed_here() {
        let path = file("log");
        let _ = std::fs::remove_file(&path);
        assert!(set_in(&path, "log_readers=users", false).unwrap_err().contains("smuga-setup"));
        assert!(set_in(&path, "log_readers=users", true).unwrap_err().contains("package"));
        assert!(set_in(&path, "log_readers=", true).is_err());
        assert!(!path.exists());
    }
}
