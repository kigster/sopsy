//! The versions sopsy's features need, and whether the installed tools meet
//! them.

use super::tool::{Tool, Version};
use crate::hardware::vaults::one_password;
use crate::hardware::{enclave_pq, tag, yubikey};
use crate::sops::{POST_QUANTUM_SINCE, display_version};

/// The binary sops runs to encrypt to an `age1tag1…` recipient.
const TAG_HELPER: &str = "age-plugin-tag";
/// The binary sops runs to encrypt to an `age1tagpq1…` recipient.
const POST_QUANTUM_TAG_HELPER: &str = "age-plugin-tagpq";

/// A feature that needs a tool at some version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Requirement {
    /// The tool.
    pub tool: Tool,
    /// The first version that will do.
    pub minimum: Version,
    /// What needs it, verb included: `post-quantum age keys need`.
    pub needed_by: &'static str,
    /// The binaries sops looks up on `PATH`. When there are any, they decide,
    /// not the version: sops never runs `age` itself, and the same age release
    /// came with and without them (Homebrew added them in a rebuild of 1.3.2).
    /// `minimum` is then only the version to upgrade to when one is missing.
    helpers: &'static [&'static str],
}

/// `age1pq1…` recipients, read by sops.
pub const SOPS_POST_QUANTUM: Requirement = Requirement {
    tool: Tool::Sops,
    minimum: POST_QUANTUM_SINCE,
    needed_by: "post-quantum age keys need",
    helpers: &[],
};

/// `age1pq1…` keys, made by `age-keygen`.
pub const AGE_POST_QUANTUM: Requirement = Requirement {
    tool: Tool::Age,
    minimum: (1, 3, 0),
    needed_by: "post-quantum age keys need",
    helpers: &[],
};

/// Encrypting to both kinds of tag recipient, with the helpers age ships.
///
/// They are in age's source since 1.3.0 and in its release archives since
/// 1.3.2; 1.4.0 is the first version Homebrew always built with them.
/// <https://github.com/FiloSottile/age/releases/tag/v1.3.2>
pub const AGE_TAG_HELPERS: Requirement = Requirement {
    tool: Tool::Age,
    minimum: (1, 4, 0),
    needed_by: "encrypting to `age1tag1…` and `age1tagpq1…` keys needs",
    helpers: &[TAG_HELPER, POST_QUANTUM_TAG_HELPER],
};

/// `age1tag1…` and `age1tagpq1…` keys on a YubiKey: making and using them.
pub const YUBIKEY_TAG: Requirement = Requirement {
    tool: Tool::YubikeyPlugin,
    minimum: yubikey::TAG_RECIPIENTS_SINCE,
    needed_by: "`age1tag1…` and `age1tagpq1…` YubiKey keys need",
    helpers: &[],
};

/// The key store in 1Password.
pub const ONE_PASSWORD_STORE: Requirement = Requirement {
    tool: Tool::OnePasswordCli,
    minimum: one_password::MINIMUM_VERSION,
    needed_by: "the 1Password key store needs",
    helpers: &[],
};

/// `age1tag1…` and `age1tagpq1…` keys in the Secure Enclave: making them, and
/// decrypting whatever version of age encrypted to them.
pub const ENCLAVE_TAG: Requirement = Requirement {
    tool: Tool::EnclavePlugin,
    minimum: enclave_pq::TAG_KEYS_SINCE,
    needed_by: "`age1tag1…` and `age1tagpq1…` Secure Enclave keys need",
    helpers: &[],
};

/// What every kind of key sopsy makes on this machine needs, strictest first
/// for each tool, and age before the plugins whose keys depend on it.
pub fn key_requirements() -> Vec<Requirement> {
    let mut needed = vec![
        SOPS_POST_QUANTUM,
        AGE_TAG_HELPERS,
        AGE_POST_QUANTUM,
        YUBIKEY_TAG,
    ];
    if enclave_pq::unsupported_here().is_none() {
        needed.push(ENCLAVE_TAG);
    }
    needed
}

/// What encrypting to the tag recipients in `text` (a `.sops.yaml`, a public
/// key) needs; `None` when it names none.
pub fn tag_helpers_for(text: &str) -> Option<Requirement> {
    let lists = |prefix| text.contains(prefix);
    let helpers: &[&str] = match (lists(tag::CLASSIC_PREFIX), lists(tag::POST_QUANTUM_PREFIX)) {
        (true, true) => return Some(AGE_TAG_HELPERS),
        (true, false) => &[TAG_HELPER],
        (false, true) => &[POST_QUANTUM_TAG_HELPER],
        (false, false) => return None,
    };
    Some(Requirement {
        helpers,
        ..AGE_TAG_HELPERS
    })
}

/// Whether the installed tools meet a [`Requirement`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Status {
    /// They do.
    Met,
    /// The tool is not installed.
    Missing,
    /// The tool is this version, older than the minimum, and does not do.
    Outdated(Version),
    /// The tool is new enough, but this helper it ships is not on `PATH`.
    HelperMissing(&'static str, Version),
    /// The tool is there, but its version cannot be read, for this reason.
    Unreadable(String),
}

impl Requirement {
    /// Check the installed tool: at most one `--version` run, and none when
    /// the helpers are on `PATH`.
    pub fn status(&self) -> Status {
        if self.is_decided_by_helpers() && self.helpers_on_path() {
            return Status::Met;
        }
        let missing_helper = self.missing_helper();
        if self.tool.path().is_none() {
            return Status::Missing;
        }
        match (self.tool.version(), missing_helper) {
            (Err(err), _) => Status::Unreadable(err.to_string()),
            (Ok(found), _) if found < self.minimum => Status::Outdated(found),
            (Ok(found), Some(helper)) => Status::HelperMissing(helper, found),
            (Ok(_), None) => Status::Met,
        }
    }

    /// Whether helpers on `PATH`, not the version, decide.
    pub fn is_decided_by_helpers(&self) -> bool {
        !self.helpers.is_empty()
    }

    /// Whether every helper is on `PATH` (true without any). Runs nothing.
    pub fn helpers_on_path(&self) -> bool {
        self.missing_helper().is_none()
    }

    /// The first helper not on `PATH`.
    fn missing_helper(&self) -> Option<&'static str> {
        self.helpers
            .iter()
            .copied()
            .find(|helper| which::which(helper).is_err())
    }

    /// `sops 3.11.0 is older than 3.12.0, which post-quantum age keys need`, or
    /// the missing helper and the version that ships it.
    pub fn outdated_message(&self, found: Version) -> String {
        if let Some(helper) = self.missing_helper().or(self.helpers.first().copied()) {
            return format!(
                "`{helper}` is not on PATH, and {} it; {} {} is installed, and {} ships it",
                self.needed_by,
                self.tool.name(),
                display_version(found),
                display_version(self.minimum)
            );
        }
        format!(
            "{} {} is older than {}, which {}",
            self.tool.name(),
            display_version(found),
            display_version(self.minimum),
            self.needed_by
        )
    }

    /// Why the requirement is not met, for the user; `None` when it is.
    pub fn problem(&self, status: &Status) -> Option<String> {
        let tool = self.tool.name();
        let minimum = display_version(self.minimum);
        let missing_helper = self.missing_helper().or(self.helpers.first().copied());
        match (status, missing_helper) {
            (Status::Met, _) => None,
            (Status::Missing, Some(helper)) => Some(format!(
                "`{helper}` is not on PATH, and {} it; install {tool} {minimum} or newer, which \
                 ships it (`sopsy deps`)",
                self.needed_by
            )),
            (Status::Unreadable(reason), Some(helper)) => Some(format!(
                "`{helper}` is not on PATH, and {} it; {tool} {minimum} and newer ship it, but \
                 the version of {} could not be read ({reason})",
                self.needed_by,
                self.location()
            )),
            (Status::Missing, None) => Some(format!(
                "{tool} is not installed, and {} {tool} {minimum} or newer (`sopsy deps`)",
                self.needed_by
            )),
            (Status::Outdated(found), _) => Some(self.outdated_message(*found)),
            (Status::HelperMissing(helper, found), _) => Some(format!(
                "`{helper}`, which {tool} {minimum} and newer ship, is not on PATH, and {} it \
                 ({tool} {} is at {})",
                self.needed_by,
                display_version(*found),
                self.location()
            )),
            (Status::Unreadable(reason), None) => Some(format!(
                "could not read the {tool} version of {} ({reason}); {} {tool} {minimum} or newer",
                self.location(),
                self.needed_by
            )),
        }
    }

    /// Where the tool is, for messages.
    pub(super) fn location(&self) -> String {
        self.tool.path().map_or_else(
            || self.tool.name().to_string(),
            |path| path.display().to_string(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tag_recipients_name_the_helpers_they_need() {
        let helpers = |text| tag_helpers_for(text).map(|needed| needed.helpers);
        assert_eq!(helpers("age: age1qplain,age1se1qx,age1yubikey1qx"), None);
        assert_eq!(helpers("age1tag1qx"), Some(&["age-plugin-tag"][..]));
        assert_eq!(helpers("age1tagpq1qx"), Some(&["age-plugin-tagpq"][..]));
        assert_eq!(
            helpers("age1tagpq1qx,age1tag1qx"),
            Some(&["age-plugin-tag", "age-plugin-tagpq"][..])
        );
    }

    #[test]
    #[serial_test::serial]
    fn every_unmet_status_is_explained() {
        assert_eq!(SOPS_POST_QUANTUM.problem(&Status::Met), None);
        let explain = |status| AGE_TAG_HELPERS.problem(&status).unwrap();
        assert!(explain(Status::Missing).contains("install age 1.4.0 or newer, which ships it"));
        let sops = |status| SOPS_POST_QUANTUM.problem(&status).unwrap();
        assert!(sops(Status::Missing).starts_with("sops is not installed"));
        assert!(sops(Status::Unreadable("garbled".into())).contains("could not read the sops"));
        assert!(
            explain(Status::Outdated((1, 3, 2)))
                .contains("age 1.3.2 is installed, and 1.4.0 ships it")
        );
        assert!(
            explain(Status::HelperMissing("age-plugin-tag", (1, 4, 0)))
                .contains("`age-plugin-tag`, which age 1.4.0 and newer ship, is not on PATH")
        );
        assert!(explain(Status::Unreadable("garbled".into())).contains("(garbled)"));
    }
}
