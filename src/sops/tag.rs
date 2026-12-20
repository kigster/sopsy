//! age "tag" recipients and the sops release that reads them.
//!
//! A post-quantum Secure Enclave key (`age-plugin-se keygen --pq`) is an
//! `age1tagpq1…` tag recipient: age 1.3+ encrypts to it without the plugin.
//! sops 3.13.3 does not parse tag recipients. It hands `age1tag1…` and
//! `age1tagpq1…` to the plugin loader, which looks for a nonexistent
//! `age-plugin-tag` / `age-plugin-tagpq` binary. getsops/sops#2266 added
//! parsing on sops `main` (merged 2026-12-13), and no release had it when this
//! was written.

use super::version;

/// The first sops release that reads age tag recipients: set it to the first
/// release whose `age/keysource.go` `parseRecipient` parses `age1tagpq1`.
///
/// `None` keeps every Secure Enclave key classic (`age1se1…`).
pub const TAG_RECIPIENTS_SINCE: Option<(u32, u32, u32)> = None;

/// Whether sops `found` reads age tag recipients, given the first release
/// that does (`since`, [`TAG_RECIPIENTS_SINCE`] outside tests).
pub fn version_reads_tag_recipients(
    found: (u32, u32, u32),
    since: Option<(u32, u32, u32)>,
) -> bool {
    since.is_some_and(|since| found >= since)
}

/// Whether the installed sops reads age tag recipients. A missing or
/// unreadable sops counts as `false`: a key it cannot read would lock the
/// member out.
pub fn installed_reads_tag_recipients() -> bool {
    version()
        .ok()
        .is_some_and(|found| version_reads_tag_recipients(found, TAG_RECIPIENTS_SINCE))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tag_recipients_need_a_known_release() {
        assert!(
            !version_reads_tag_recipients((99, 0, 0), None),
            "no release yet"
        );
        assert!(!version_reads_tag_recipients((3, 13, 3), Some((3, 14, 0))));
        assert!(version_reads_tag_recipients((3, 14, 0), Some((3, 14, 0))));
        assert!(version_reads_tag_recipients((4, 0, 0), Some((3, 14, 0))));
    }

    /// Flip this test when [`TAG_RECIPIENTS_SINCE`] is set: it is what keeps
    /// the Secure Enclave classic until a sops release reads `age1tagpq1`.
    #[test]
    fn no_released_sops_reads_tag_recipients_yet() {
        assert_eq!(TAG_RECIPIENTS_SINCE, None);
        assert!(!installed_reads_tag_recipients());
    }
}
