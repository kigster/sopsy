//! Serde model for `.sopsy.yml`, sopsy's internal configuration file.
//!
//! This file records the state sopsy needs to manage a repository: the list of
//! recipients (name + age public key), which recipient is the break-glass
//! emergency key, the globs that identify encrypted files, and the `sops`
//! version the repo was initialised with. It is committed to the repository so
//! the whole team shares the same view.
//!
//! `.sopsy.yml` is sopsy's own metadata; it is distinct from `.sops.yaml`,
//! which is consumed by `sops` itself (its `creation_rules`). Keeping them
//! separate lets sopsy store richer information (human-readable names, the
//! break-glass marker) than `sops` understands.
//!
//! Settings this version does not know are kept when the file is saved (see
//! `unknown`), because a newer sopsy may have written them.

use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_yaml_ng::{Mapping, Value};

use crate::env_policy::EnvironmentLists;
use crate::error::{Error, Result};
use crate::hardware::retired::{self, RecordedStore};
use crate::hardware::{self, Store, tag};

mod unknown;

pub use unknown::UnknownSettings;

/// Default file name for sopsy's internal configuration.
pub const CONFIG_FILE_NAME: &str = ".sopsy.yml";

/// Sidecar file holding the SHA-256 integrity checksum of `.sopsy.yml`
/// (see [`Config::compute_checksum`]). Committed alongside the config so a
/// hand-edit shows up as a mismatch. This is tamper *evidence*, not proof —
/// anyone can recompute it (Enclave age keys cannot sign); git history remains
/// the real audit trail.
pub const CHECKSUM_FILE_NAME: &str = ".sopsy.sha";

/// Fallback join-request validity window when `.sopsy.yml` does not set one.
const DEFAULT_REQUEST_TTL: Duration = Duration::from_secs(72 * 3600);

/// Lifecycle state of a member listed in `.sopsy.yml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MemberState {
    /// Requested access via `sopsy join` but not yet approved. A pending member
    /// is **not** in `.sops.yaml`, so it grants no decryption ability.
    Pending,
    /// Approved: present in `.sops.yaml` and able to decrypt. This is the
    /// default so legacy entries (written before states existed) read as active.
    #[default]
    Active,
}

/// Whether a member state is the default (`Active`), used to omit it on save.
fn is_active(state: &MemberState) -> bool {
    matches!(state, MemberState::Active)
}

/// A single recipient able to decrypt the repository's secrets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Recipient {
    /// Human-readable name (e.g. `"alice"` or `"break-glass"`).
    pub name: String,
    /// The age public key, e.g. `age1...` or `age1se1...` for Secure Enclave.
    pub public_key: String,
    /// Username of who generated this key (e.g. `"kig"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// Lifecycle state. Omitted from the file when `Active` (the default).
    #[serde(default, skip_serializing_if = "is_active")]
    pub state: MemberState,
    /// RFC3339 timestamp of when a pending join request was made. Used by
    /// `sopsy approve` to reject stale requests, then kept after approval as
    /// the audit record of when access was requested.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_at: Option<String>,
    /// RFC3339 timestamp of when access was granted (`sopsy approve`). Kept as
    /// the audit record of when this member became able to decrypt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved_at: Option<String>,
    /// Who granted access, as `"Full Name (username)"` (or a bare username when
    /// the approver has no recipient entry). A provenance record, not an
    /// enforcement mechanism — like roles, it is a soft guardrail.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved_by: Option<String>,
    /// Whether this recipient is the emergency "break-glass" key that is stored
    /// offline (e.g. in 1Password) rather than on a developer's machine.
    #[serde(default)]
    pub break_glass: bool,
    /// Where this member's private key lives (`enclave`, `yubikey`, `keychain`,
    /// or the removed `file`). Informational and omitted when unknown (legacy
    /// entries, keys registered by public key alone). Break-glass and CI keys
    /// have none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub store: Option<RecordedStore>,
    /// This member's settings that this version of sopsy does not know.
    #[serde(skip)]
    pub unknown: Mapping,
}

impl Recipient {
    /// Construct a normal, active (non break-glass) recipient.
    pub fn new(name: impl Into<String>, public_key: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            public_key: public_key.into(),
            username: None,
            state: MemberState::Active,
            requested_at: None,
            approved_at: None,
            approved_by: None,
            break_glass: false,
            store: None,
            unknown: Mapping::new(),
        }
    }

    /// Construct an active recipient with a username.
    pub fn with_username(
        name: impl Into<String>,
        public_key: impl Into<String>,
        username: impl Into<String>,
    ) -> Self {
        Self {
            username: Some(username.into()),
            ..Self::new(name, public_key)
        }
    }

    /// Construct a *pending* member (a join request awaiting approval).
    pub fn pending(
        name: impl Into<String>,
        public_key: impl Into<String>,
        requested_at: impl Into<String>,
    ) -> Self {
        Self {
            state: MemberState::Pending,
            requested_at: Some(requested_at.into()),
            ..Self::new(name, public_key)
        }
    }

    /// This recipient with its key store recorded.
    pub fn with_store(self, store: Option<Store>) -> Self {
        Self {
            store: store.map(RecordedStore::from),
            ..self
        }
    }

    /// The store implied by the key's prefix, else the recorded one when the
    /// key could have come from it (a recorded store is self-reported).
    pub fn effective_store(&self) -> Option<Store> {
        Store::from_recipient(&self.public_key).or(self
            .store
            .and_then(RecordedStore::usable)
            .filter(|s| Store::admits(&self.public_key, *s)))
    }

    /// Whether this member's key was made in the removed `file` store: recorded
    /// so, and not contradicted by a public key only hardware makes.
    pub fn has_file_key(&self) -> bool {
        self.store == Some(RecordedStore::File)
            && Store::from_recipient(&self.public_key).is_none()
            && !tag::is_recipient(&self.public_key)
    }

    /// Whether this member is awaiting approval.
    pub fn is_pending(&self) -> bool {
        matches!(self.state, MemberState::Pending)
    }
}

/// The repository's rules for member keys, set by `sopsy init`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyPolicy {
    /// The allowed set: member keys must live in any one of these stores or
    /// groups (`onchip`, `exthardware`, `software`, or a store name). It filters
    /// stores, and its order is the default `--store auto` order within each
    /// tier (hardware first); `SOPSY_PRIVATE_KEY_STORE_PRIORITY` overrides it.
    /// Empty means no restriction (`sopsy init --allow-stores any`); without
    /// `--allow-stores`, `sopsy init` records hardware only (`onchip`,
    /// `exthardware`). Break-glass and CI keys are exempt. A soft guardrail like
    /// the rest of `.sopsy.yml`: crypto cannot enforce it. Read from the legacy
    /// `required` key that earlier sopsy versions wrote.
    #[serde(default, alias = "required", skip_serializing_if = "Vec::is_empty")]
    pub allowed: Vec<String>,
}

/// How `sopsy dotenv` reads values, committed so the whole team agrees.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DotenvPolicy {
    /// Which inherited variables reach `sopsy dotenv run`'s command and a
    /// `${NAME}` in a value (`allowlist`), and which never do
    /// (`disallowlist`). See [`crate::env_policy`].
    #[serde(default)]
    pub environment: EnvironmentLists,
}

/// The full deserialized contents of `.sopsy.yml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Config {
    /// All recipients, including the break-glass key if configured.
    #[serde(default)]
    pub recipients: Vec<Recipient>,

    /// Globs identifying files that sopsy treats as encrypted artifacts
    /// (defaults `*.encrypted` and `.env.encrypted`; a nested layout adds one
    /// such as `config/*.encrypted`). Encrypted artifacts should end in
    /// `.encrypted`, the suffix the generated creation rule covers.
    /// A config without the key predates #35 and keeps that release's
    /// defaults ([`legacy_encrypted_globs`]); [`Config::default`] writes the
    /// current ones.
    #[serde(default = "legacy_encrypted_globs")]
    pub encrypted_globs: Vec<String>,

    /// The `sops` version present when the repo was initialised, recorded for
    /// diagnostics and reproducibility.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sops_version: Option<String>,

    /// How long a pending join request stays valid, as a human duration string
    /// (e.g. `"72h"`, `"3d"`). `sopsy approve` refuses older requests unless
    /// `--allow-expired` is given; it doubles as a plain-text "approve me promptly"
    /// reminder. Falls back to 72h when unset or unparseable.
    #[serde(
        default = "default_request_ttl",
        skip_serializing_if = "Option::is_none"
    )]
    pub join_request_ttl: Option<String>,

    /// Which key stores members may use. Omitted when unrestricted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_policy: Option<KeyPolicy>,

    /// How `sopsy dotenv` reads values. Absent in configs written before it
    /// existed, which get [`DotenvPolicy::default`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dotenv: Option<DotenvPolicy>,

    /// Settings outside `recipients` that this version of sopsy does not know.
    #[serde(skip)]
    pub unknown: UnknownSettings,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            recipients: Vec::new(),
            encrypted_globs: default_encrypted_globs(),
            sops_version: None,
            join_request_ttl: default_request_ttl(),
            key_policy: None,
            dotenv: Some(DotenvPolicy::default()),
            unknown: UnknownSettings::default(),
        }
    }
}

/// Default join-request validity window written into fresh configs.
fn default_request_ttl() -> Option<String> {
    Some("72h".to_string())
}

/// Default set of globs treated as encrypted artifacts.
fn default_encrypted_globs() -> Vec<String> {
    vec!["*.encrypted".to_string(), ".env.encrypted".to_string()]
}

/// The globs a `.sopsy.yml` without an `encrypted_globs` key gets: the
/// current defaults plus the `config/*.encrypted.yaml` layout those configs
/// were written for, so upgrading does not drop files from re-keying.
fn legacy_encrypted_globs() -> Vec<String> {
    let mut globs = default_encrypted_globs();
    globs.push("config/*.encrypted.yaml".to_string());
    globs
}

/// Why `pattern` cannot be one of `encrypted_globs`, or `None` when it can.
///
/// Globs are expanded under the repository root and every file they select is
/// handed to `sops` to rewrite, so a glob must name paths inside the
/// repository: no `..` (which climbs out of it), no `.`, and nothing absolute.
pub fn encrypted_glob_problem(pattern: &str) -> Option<&'static str> {
    if pattern.starts_with('/') || Path::new(pattern).is_absolute() {
        return Some("is absolute");
    }
    let segments = || pattern.split('/');
    if segments().any(|segment| segment == "..") {
        return Some("climbs out of the repository with `..`");
    }
    if segments().any(|segment| segment == ".") {
        return Some("has a `.` segment");
    }
    None
}

/// What a policy of only the removed `file` store means and how to repair it.
/// An owner must not just take `file` out: an empty list allows every store.
pub(crate) fn only_file_allowed_message() -> String {
    format!(
        "key_policy.allowed in {CONFIG_FILE_NAME} allows only `{}`, a key store sopsy removed, so \
         no member key can be made or added here. Existing keys still decrypt. Replace it with \
         the stores members may use ({}), then run `sopsy doctor` to accept the edit. Do not \
         leave the list empty: that allows every key store",
        retired::FILE,
        hardware::names(&Store::ALL)
    )
}

impl Config {
    /// Refuse any of `encrypted_globs` that could select a file outside the
    /// repository (see [`encrypted_glob_problem`]).
    pub fn validate_encrypted_globs(&self) -> Result<()> {
        for pattern in &self.encrypted_globs {
            if let Some(problem) = encrypted_glob_problem(pattern) {
                return Err(Error::Validation(format!(
                    "{CONFIG_FILE_NAME} encrypted_globs: `{pattern}` {problem}; \
                     globs must name paths inside the repository"
                )));
            }
        }
        Ok(())
    }

    /// Refuse `dotenv.environment` lists with a malformed entry, or with a
    /// variable name both lists match (see [`EnvironmentLists::validate`]).
    pub fn validate_dotenv_environment(&self) -> Result<()> {
        match &self.dotenv {
            Some(policy) => policy
                .environment
                .validate()
                .map_err(|problem| Error::Validation(format!("{CONFIG_FILE_NAME} {problem}"))),
            None => Ok(()),
        }
    }

    /// Return the break-glass recipient, if one is configured.
    pub fn break_glass_recipient(&self) -> Option<&Recipient> {
        self.recipients.iter().find(|r| r.break_glass)
    }

    /// The stores members may use, or `None` when the repo sets no restriction.
    ///
    /// The removed `file` store is left out of the list and changes nothing
    /// about the others. A list of only `file` is an error, not an empty list,
    /// which would lift the restriction: no new member key can be made or added
    /// until the policy names a store sopsy has. Nothing that reads secrets
    /// asks for this, so members keep decrypting.
    pub fn allowed_stores(&self) -> Result<Option<Vec<Store>>> {
        let Some(policy) = self.key_policy.as_ref().filter(|p| !p.allowed.is_empty()) else {
            return Ok(None);
        };
        let mut usable = hardware::normalize_selectors(&policy.allowed);
        usable.retain(|name| !retired::is_file(name));
        if usable.is_empty() && self.allows_file_store() {
            return Err(Error::Validation(only_file_allowed_message()));
        }
        hardware::expand_selectors(&usable)
            .map(Some)
            .map_err(|err| Error::Validation(format!("{CONFIG_FILE_NAME} key_policy: {err}")))
    }

    /// Whether `key_policy.allowed` still lists the removed `file` store.
    pub fn allows_file_store(&self) -> bool {
        self.key_policy.as_ref().is_some_and(|policy| {
            hardware::normalize_selectors(&policy.allowed)
                .iter()
                .any(|name| retired::is_file(name))
        })
    }

    /// Whether `key_policy.allowed` lists the removed `file` store and nothing
    /// else, so that no store is left.
    pub fn allows_only_file_store(&self) -> bool {
        self.allows_file_store()
            && self.key_policy.as_ref().is_some_and(|policy| {
                hardware::normalize_selectors(&policy.allowed)
                    .iter()
                    .all(|name| retired::is_file(name))
            })
    }

    /// Whether a `key_policy` is there but its list is empty. It allows every
    /// store, which is rarely what whoever emptied it meant.
    pub fn has_empty_key_policy(&self) -> bool {
        self.key_policy
            .as_ref()
            .is_some_and(|policy| policy.allowed.is_empty())
    }

    /// Look up a recipient by name.
    pub fn recipient(&self, name: &str) -> Option<&Recipient> {
        self.recipients.iter().find(|r| r.name == name)
    }

    /// The configured join-request validity window, falling back to the default
    /// when unset or unparseable.
    pub fn resolved_request_ttl(&self) -> Duration {
        self.join_request_ttl
            .as_deref()
            .and_then(|s| humantime::parse_duration(s).ok())
            .unwrap_or(DEFAULT_REQUEST_TTL)
    }

    /// The public key the integrity checksum is bound to: the repository's
    /// admin — by convention the first recipient recorded (the one `sopsy init`
    /// creates, named `admin` by default).
    pub fn admin_public_key(&self) -> Option<&str> {
        self.recipients.first().map(|r| r.public_key.as_str())
    }

    /// Compute the integrity checksum for `raw` (the exact on-disk bytes of a
    /// `.sopsy.yml`): the SHA-256, in lowercase hex, of
    /// `raw + "\n" + admin public key`.
    ///
    /// The result lives in the sidecar file [`CHECKSUM_FILE_NAME`], never
    /// inside `.sopsy.yml` itself — hashing the raw bytes avoids any
    /// self-reference and catches *every* edit, formatting included.
    pub fn compute_checksum(&self, raw: &str) -> String {
        use sha2::{Digest, Sha256};
        let admin_key = self.admin_public_key().unwrap_or("");
        let digest = Sha256::digest(format!("{raw}\n{admin_key}").as_bytes());
        digest.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// The sidecar checksum path for the config at `config_path`
    /// (`.sopsy.sha` in the same directory).
    pub fn checksum_path(config_path: &Path) -> PathBuf {
        config_path.with_file_name(CHECKSUM_FILE_NAME)
    }

    /// Parse the contents of a `.sopsy.yml`, unknown settings included.
    fn from_yaml(raw: &str) -> std::result::Result<Self, serde_yaml_ng::Error> {
        // Straight from the text first, so that an error names its line.
        let mut config: Self = serde_yaml_ng::from_str(raw)?;
        let document: Value = serde_yaml_ng::from_str(raw)?;
        config.unknown = UnknownSettings::of_document(&document);
        let members = document.get("recipients").and_then(Value::as_sequence);
        for (recipient, member) in config
            .recipients
            .iter_mut()
            .zip(members.into_iter().flatten())
        {
            recipient.unknown = unknown::of_member(member);
        }
        Ok(config)
    }

    /// The contents to write to `.sopsy.yml`, unknown settings included.
    fn to_yaml(&self) -> std::result::Result<String, serde_yaml_ng::Error> {
        let mut document = serde_yaml_ng::to_value(self)?;
        self.unknown.restore_to(&mut document);
        for (index, recipient) in self.recipients.iter().enumerate() {
            unknown::restore(&recipient.unknown, &mut document["recipients"][index]);
        }
        serde_yaml_ng::to_string(&document)
    }

    /// The name of every setting this version of sopsy does not know, with the
    /// section it is in and without its value.
    pub fn unknown_setting_names(&self) -> Vec<String> {
        unknown::names(self)
    }

    /// Load configuration from `path`, verifying it against the `.sopsy.sha`
    /// sidecar when one exists.
    ///
    /// Returns [`Error::FileNotFound`] if the file does not exist,
    /// [`Error::Parse`] if it cannot be deserialized, and [`Error::Validation`]
    /// if the sidecar checksum does not match (tamper evidence), an
    /// `encrypted_globs` entry reaches outside the repository, or the
    /// `dotenv.environment` lists are malformed or overlap, and
    /// [`Error::Symlink`] when either file is a symlink. A missing
    /// sidecar is accepted — repos initialised by older sopsy versions have
    /// none; `sopsy doctor` writes it.
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let (config, raw) = Self::load_unverified(path)?;
        let checksum_path = Self::checksum_path(path);
        crate::fs_guard::require_real_repo_file(&checksum_path)?;
        // Only a missing sidecar is accepted: one that cannot be read may hold
        // the checksum that gives an edit away.
        let stored = match crate::regular_file::read_text(&checksum_path) {
            Ok(stored) => Some(stored),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
            Err(err) => return Err(unreadable(&checksum_path, &err)),
        };
        if stored.is_some_and(|stored| stored.trim() != config.compute_checksum(&raw)) {
            return Err(Error::Validation(format!(
                "{} failed its integrity check against {CHECKSUM_FILE_NAME} — \
                 it was edited outside sopsy. If the changes are intentional, \
                 run `sopsy doctor` to repair the checksum; otherwise inspect \
                 `git diff {CONFIG_FILE_NAME}`",
                path.display()
            )));
        }
        config.validate_encrypted_globs()?;
        config.validate_dotenv_environment()?;
        Ok(config)
    }

    /// Load configuration from `path` **without** checksum verification,
    /// returning the parsed config together with the raw file contents.
    ///
    /// Reserved for `sopsy doctor`, which must be able to read a tampered or
    /// legacy file in order to repair its checksum. Everything else goes
    /// through [`Config::load`].
    pub fn load_unverified(path: impl AsRef<Path>) -> Result<(Self, String)> {
        let path = path.as_ref();
        crate::fs_guard::require_real_repo_file(path)?;
        let raw = crate::regular_file::read_text(path).map_err(|err| match err.kind() {
            std::io::ErrorKind::NotFound => Error::FileNotFound(path.to_path_buf()),
            _ => unreadable(path, &err),
        })?;
        let config = Self::from_yaml(&raw).map_err(|source| Error::Parse {
            path: path.to_path_buf(),
            source,
        })?;
        Ok((config, raw))
    }

    /// Load configuration from the conventional `.sopsy.yml` inside `dir`.
    pub fn load_from_dir(dir: impl AsRef<Path>) -> Result<Self> {
        Self::load(dir.as_ref().join(CONFIG_FILE_NAME))
    }

    /// Serialize and write the configuration to `path`, then recompute and
    /// write the `.sopsy.sha` sidecar from the exact bytes written — every
    /// save refreshes both files together. Refuses, writing nothing, when
    /// either is a symlink; each is opened without following a link swapped
    /// in after that check, and keeps its mode.
    pub fn save(&self, path: impl AsRef<Path>) -> Result<()> {
        let path = path.as_ref();
        let checksum_path = Self::checksum_path(path);
        crate::fs_guard::require_real_repo_file(path)?;
        crate::fs_guard::require_real_repo_file(&checksum_path)?;
        let yaml = self.to_yaml()?;
        crate::fs_guard::write_real_repo_file(path, &yaml)?;
        self.save_checksum(path, &yaml)
    }

    /// Write the `.sopsy.sha` sidecar of the config at `path`, whose contents
    /// are `raw`.
    pub(crate) fn save_checksum(&self, path: &Path, raw: &str) -> Result<()> {
        crate::fs_guard::write_real_repo_file(
            &Self::checksum_path(path),
            format!("{}\n", self.compute_checksum(raw)),
        )
    }

    /// Write the configuration to the conventional `.sopsy.yml` inside `dir`.
    pub fn save_to_dir(&self, dir: impl AsRef<Path>) -> Result<PathBuf> {
        let path = dir.as_ref().join(CONFIG_FILE_NAME);
        self.save(&path)?;
        Ok(path)
    }
}

/// The error for a file that is there but cannot be read.
fn unreadable(path: &Path, err: &std::io::Error) -> Error {
    Error::Validation(format!("cannot read {}: {err}", path.display()))
}

#[cfg(test)]
mod unknown_settings_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_have_encrypted_globs() {
        let cfg = Config::default();
        assert!(cfg.encrypted_globs.iter().any(|g| g == "*.encrypted"));
        assert!(cfg.break_glass_recipient().is_none());
    }

    /// #35, kept compatible: a `.sopsy.yml` without an `encrypted_globs` key
    /// still re-keys the pre-#35 `config/*.encrypted.yaml` layout.
    #[test]
    fn a_config_without_globs_keeps_the_legacy_layout() {
        let cfg: Config = serde_yaml_ng::from_str("recipients: []\n").unwrap();
        assert_eq!(
            cfg.encrypted_globs,
            ["*.encrypted", ".env.encrypted", "config/*.encrypted.yaml"]
        );
    }

    /// An explicit `encrypted_globs` key means exactly what it lists.
    #[test]
    fn a_config_with_globs_uses_only_those() {
        let cfg: Config =
            serde_yaml_ng::from_str("recipients: []\nencrypted_globs:\n  - \"*.encrypted\"\n")
                .unwrap();
        assert_eq!(cfg.encrypted_globs, ["*.encrypted"]);
    }

    /// A fresh config, as `init` writes it, records only the current defaults.
    #[test]
    fn a_fresh_config_writes_no_legacy_glob() {
        let dir = assert_fs::TempDir::new().unwrap();
        let mut cfg = Config::default();
        cfg.recipients.push(Recipient::new("alice", "age1alice"));
        cfg.save_to_dir(dir.path()).unwrap();
        let written = std::fs::read_to_string(dir.path().join(CONFIG_FILE_NAME)).unwrap();
        assert!(written.contains("encrypted_globs"), "{written}");
        assert!(!written.contains("config/*.encrypted.yaml"), "{written}");
    }

    /// #35: `sopsy init` writes creation rules that cover names ending in
    /// `.encrypted`. A default glob for any other suffix selects files that no
    /// generated rule covers, which re-keying and `check` then fail on.
    #[test]
    fn default_globs_all_end_in_the_encrypted_suffix() {
        for glob in Config::default().encrypted_globs {
            assert!(
                glob.ends_with(".encrypted"),
                "default glob `{glob}` does not end in `.encrypted`"
            );
        }
    }

    #[test]
    fn round_trips_through_yaml() {
        let mut cfg = Config::default();
        cfg.recipients.push(Recipient::new("alice", "age1alice"));
        cfg.recipients.push(Recipient {
            break_glass: true,
            ..Recipient::new("break-glass", "age1emergency")
        });
        cfg.sops_version = Some("3.9.0".into());

        let dir = assert_fs::TempDir::new().unwrap();
        let path = cfg.save_to_dir(dir.path()).unwrap();
        let loaded = Config::load(&path).unwrap();

        assert_eq!(cfg, loaded);
        assert_eq!(loaded.break_glass_recipient().unwrap().name, "break-glass");
        assert_eq!(loaded.recipient("alice").unwrap().public_key, "age1alice");
    }

    #[test]
    fn username_round_trips_and_is_omitted_when_absent() {
        let mut cfg = Config::default();
        cfg.recipients
            .push(Recipient::with_username("alice", "age1alice", "kig"));
        cfg.recipients.push(Recipient::new("bob", "age1bob"));

        let dir = assert_fs::TempDir::new().unwrap();
        let path = cfg.save_to_dir(dir.path()).unwrap();

        // The `username` is serialized for alice but skipped entirely for bob.
        let raw = std::fs::read_to_string(&path).unwrap();
        assert!(raw.contains("username: kig"));
        assert_eq!(raw.matches("username:").count(), 1);

        let loaded = Config::load(&path).unwrap();
        assert_eq!(cfg, loaded);
        assert_eq!(
            loaded.recipient("alice").unwrap().username.as_deref(),
            Some("kig")
        );
        assert!(loaded.recipient("bob").unwrap().username.is_none());
    }

    #[test]
    fn pending_member_round_trips_and_state_defaults_to_active() {
        let mut cfg = Config::default();
        cfg.recipients.push(Recipient::new("alice", "age1alice"));
        cfg.recipients
            .push(Recipient::pending("bob", "age1bob", "2026-06-27T00:00:00Z"));

        let dir = assert_fs::TempDir::new().unwrap();
        let path = cfg.save_to_dir(dir.path()).unwrap();

        // Active state is omitted; pending state + timestamp are written.
        let raw = std::fs::read_to_string(&path).unwrap();
        assert!(raw.contains("state: pending"));
        assert!(raw.contains("requested_at: 2026-06-27T00:00:00Z"));
        assert_eq!(
            raw.matches("state:").count(),
            1,
            "active state must be omitted"
        );

        let loaded = Config::load(&path).unwrap();
        assert_eq!(cfg, loaded);
        assert!(!loaded.recipient("alice").unwrap().is_pending());
        assert!(loaded.recipient("bob").unwrap().is_pending());
    }

    #[test]
    fn approval_provenance_round_trips_and_is_omitted_when_absent() {
        let mut cfg = Config::default();
        cfg.recipients.push(Recipient {
            requested_at: Some("2026-06-27T00:00:00Z".into()),
            approved_at: Some("2026-06-28T10:00:00Z".into()),
            approved_by: Some("Konstantin Gredeskoul (kig)".into()),
            ..Recipient::new("annie", "age1annie")
        });
        cfg.recipients.push(Recipient::new("bob", "age1bob"));

        let dir = assert_fs::TempDir::new().unwrap();
        let path = cfg.save_to_dir(dir.path()).unwrap();

        // Provenance is written for annie and skipped entirely for bob.
        let raw = std::fs::read_to_string(&path).unwrap();
        assert!(raw.contains("approved_at: 2026-06-28T10:00:00Z"));
        assert!(raw.contains("approved_by: Konstantin Gredeskoul (kig)"));
        assert!(raw.contains("requested_at: 2026-06-27T00:00:00Z"));
        assert_eq!(raw.matches("approved_by:").count(), 1);

        let loaded = Config::load(&path).unwrap();
        assert_eq!(cfg, loaded);
        assert!(loaded.recipient("bob").unwrap().approved_by.is_none());
    }

    #[test]
    fn resolved_request_ttl_parses_and_falls_back() {
        let mut cfg = Config {
            join_request_ttl: Some("2h".into()),
            ..Config::default()
        };
        assert_eq!(cfg.resolved_request_ttl(), Duration::from_secs(7200));

        // Unparseable or missing → 72h default.
        cfg.join_request_ttl = Some("not-a-duration".into());
        assert_eq!(cfg.resolved_request_ttl(), Duration::from_secs(72 * 3600));
        cfg.join_request_ttl = None;
        assert_eq!(cfg.resolved_request_ttl(), Duration::from_secs(72 * 3600));
    }

    #[test]
    fn save_writes_checksum_sidecar_that_load_verifies() {
        let mut cfg = Config::default();
        cfg.recipients.push(Recipient::new("admin", "age1admin"));

        let dir = assert_fs::TempDir::new().unwrap();
        let path = cfg.save_to_dir(dir.path()).unwrap();

        // The sidecar exists and holds the checksum of the exact bytes written
        // bound to the admin (first) recipient's public key.
        let sha_path = Config::checksum_path(&path);
        let stored = std::fs::read_to_string(&sha_path).unwrap();
        let raw = std::fs::read_to_string(&path).unwrap();
        assert_eq!(stored.trim(), cfg.compute_checksum(&raw));

        // A clean round-trip verifies.
        assert_eq!(Config::load(&path).unwrap(), cfg);
    }

    #[test]
    fn key_policy_reads_legacy_required_and_writes_allowed() {
        let legacy: KeyPolicy = serde_yaml_ng::from_str("required: [onchip]").unwrap();
        assert_eq!(legacy.allowed, ["onchip"]);
        let written = serde_yaml_ng::to_string(&legacy).unwrap();
        assert!(
            written.contains("allowed:") && !written.contains("required"),
            "{written}"
        );
    }

    /// `file` neither opens nor closes the other stores, and a list of only
    /// `file` is not the empty list that lifts the restriction.
    #[test]
    fn a_policy_that_lists_the_removed_file_store_keeps_its_meaning() {
        let stores = |allowed: &[&str]| {
            let config = Config {
                key_policy: Some(KeyPolicy {
                    allowed: allowed.iter().map(|s| s.to_string()).collect(),
                }),
                ..Config::default()
            };
            (config.allowed_stores(), config.allows_file_store())
        };
        let (allowed, lists_file) = stores(&["onchip", "File,keychain"]);
        assert_eq!(allowed.unwrap().unwrap(), [Store::Enclave, Store::KEYCHAIN]);
        assert!(lists_file);
        // The group never meant to name `file`, so there is nothing to clean up.
        let (allowed, lists_file) = stores(&["software"]);
        assert_eq!(
            allowed.unwrap().unwrap(),
            [Store::KEYCHAIN, Store::ONE_PASSWORD]
        );
        assert!(!lists_file);
        let only_file = stores(&["file"]).0.unwrap_err().to_string();
        assert!(only_file.contains("Do not leave the list empty"));
        // As before: an empty list is no restriction, a blank entry an error.
        assert_eq!(stores(&[]).0.unwrap(), None);
        assert!(stores(&[" "]).0.is_err());
    }

    #[test]
    fn only_a_software_key_can_be_a_file_key() {
        let recorded = |public_key: &str, store| {
            let recipient = Recipient {
                store: Some(store),
                ..Recipient::new("ada", public_key)
            };
            (recipient.has_file_key(), recipient.effective_store())
        };
        assert_eq!(recorded("age1qada", RecordedStore::File), (true, None));
        assert_eq!(recorded("age1pq1ada", RecordedStore::File), (true, None));
        assert_eq!(recorded("age1tag1qada", RecordedStore::File), (false, None));
        assert_eq!(
            recorded("age1se1qada", RecordedStore::File),
            (false, Some(Store::Enclave))
        );
        assert_eq!(
            recorded("age1qada", Store::KEYCHAIN.into()),
            (false, Some(Store::KEYCHAIN))
        );
    }

    #[test]
    fn tampered_config_fails_integrity_check() {
        let mut cfg = Config::default();
        cfg.recipients.push(Recipient::new("admin", "age1admin"));
        let dir = assert_fs::TempDir::new().unwrap();
        let path = cfg.save_to_dir(dir.path()).unwrap();

        // Simulate a hand edit swapping in an attacker's key.
        let raw = std::fs::read_to_string(&path).unwrap();
        std::fs::write(&path, raw.replace("age1admin", "age1attacker")).unwrap();

        let err = Config::load(&path).unwrap_err();
        assert!(
            matches!(&err, Error::Validation(m) if m.contains("integrity")),
            "tampering must fail the integrity check: {err}"
        );

        // `load_unverified` (doctor's path) still reads it.
        let (unverified, _raw) = Config::load_unverified(&path).unwrap();
        assert_eq!(
            unverified.recipient("admin").unwrap().public_key,
            "age1attacker"
        );
    }

    #[test]
    fn missing_checksum_sidecar_is_accepted_as_legacy() {
        let mut cfg = Config::default();
        cfg.recipients.push(Recipient::new("admin", "age1admin"));
        let dir = assert_fs::TempDir::new().unwrap();
        let path = cfg.save_to_dir(dir.path()).unwrap();
        std::fs::remove_file(Config::checksum_path(&path)).unwrap();

        // Repos written before the sidecar existed must keep loading.
        assert_eq!(Config::load(&path).unwrap(), cfg);
    }

    #[test]
    fn missing_file_is_reported() {
        let err = Config::load("/nonexistent/.sopsy.yml").unwrap_err();
        assert!(matches!(err, Error::FileNotFound(_)));
    }

    #[test]
    fn load_from_dir_reads_conventional_file() {
        let dir = assert_fs::TempDir::new().unwrap();
        let mut cfg = Config::default();
        cfg.recipients.push(Recipient::new("alice", "age1alice"));
        cfg.save_to_dir(dir.path()).unwrap();

        let loaded = Config::load_from_dir(dir.path()).unwrap();
        assert_eq!(loaded.recipient("alice").unwrap().public_key, "age1alice");
    }

    #[test]
    fn encrypted_globs_must_stay_inside_the_repository() {
        for ok in [
            "*.encrypted",
            ".env.encrypted",
            "config/*.yaml.encrypted",
            "a..b/*.enc",
        ] {
            assert_eq!(encrypted_glob_problem(ok), None, "{ok}");
        }
        for (bad, problem) in [
            ("../victim/*.encrypted", "climbs out"),
            ("config/../../x.encrypted", "climbs out"),
            ("./*.encrypted", "`.` segment"),
            ("config/./db.yaml.encrypted", "`.` segment"),
            ("/etc/*.encrypted", "absolute"),
        ] {
            assert!(
                encrypted_glob_problem(bad).is_some_and(|p| p.contains(problem)),
                "{bad}"
            );
        }
    }

    /// Review of #39: a committed config whose glob climbs out of the
    /// repository fails to load, rather than selecting another project's files.
    #[test]
    fn load_refuses_a_glob_that_leaves_the_repository() {
        let dir = assert_fs::TempDir::new().unwrap();
        let mut cfg = Config::default();
        cfg.recipients.push(Recipient::new("alice", "age1alice"));
        cfg.encrypted_globs.push("../victim/*.encrypted".into());
        cfg.save_to_dir(dir.path()).unwrap();

        let err = Config::load_from_dir(dir.path()).unwrap_err();
        assert!(
            matches!(&err, Error::Validation(m) if m.contains("../victim/*.encrypted")),
            "{err}"
        );
    }

    #[test]
    fn load_from_dir_missing_file_is_reported() {
        let dir = assert_fs::TempDir::new().unwrap();
        let err = Config::load_from_dir(dir.path()).unwrap_err();
        assert!(matches!(err, Error::FileNotFound(_)));
    }

    #[test]
    fn malformed_yaml_is_a_parse_error() {
        let dir = assert_fs::TempDir::new().unwrap();
        let path = dir.path().join(CONFIG_FILE_NAME);
        // `recipients` must be a sequence; a scalar makes deserialization fail.
        std::fs::write(&path, "recipients: not-a-list\n").unwrap();
        let err = Config::load(&path).unwrap_err();
        assert!(matches!(err, Error::Parse { .. }));
    }

    #[test]
    fn recipient_lookup_misses_return_none() {
        let mut cfg = Config::default();
        cfg.recipients.push(Recipient::new("alice", "age1alice"));
        assert!(cfg.recipient("nobody").is_none());
        assert!(cfg.break_glass_recipient().is_none());
    }

    /// Issue #100: `.sopsy.yml` and `.sopsy.sha` are committed, so a save
    /// keeps their mode, and creates them with the mode `std::fs::write`
    /// gives, never 0600.
    #[cfg(unix)]
    #[test]
    fn save_keeps_each_files_mode() {
        use std::os::unix::fs::PermissionsExt;
        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        let mut cfg = Config::default();
        cfg.recipients.push(Recipient::new("alice", "age1alice"));
        let dir = assert_fs::TempDir::new().unwrap();
        let path = cfg.save_to_dir(dir.path()).unwrap();
        let sha = Config::checksum_path(&path);
        let reference = dir.path().join("reference");
        std::fs::write(&reference, "").unwrap();
        assert_eq!(mode(&path), mode(&reference));
        assert_eq!(mode(&sha), mode(&reference));

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::fs::set_permissions(&sha, std::fs::Permissions::from_mode(0o640)).unwrap();
        cfg.recipients.push(Recipient::new("bob", "age1bob"));
        cfg.save(&path).unwrap();
        assert_eq!(mode(&path), 0o644);
        assert_eq!(mode(&sha), 0o640);
        assert!(Config::load(&path).is_ok());
    }

    /// Review of #102: both files are opened without following a link swapped
    /// in after `save`'s own checks.
    #[cfg(unix)]
    #[test]
    #[serial_test::serial]
    fn save_refuses_a_link_swapped_in_before_the_open() {
        use crate::fs_guard::race::swap_in_link;
        let mut cfg = Config::default();
        cfg.recipients.push(Recipient::new("alice", "age1alice"));
        let dir = assert_fs::TempDir::new().unwrap();
        let path = cfg.save_to_dir(dir.path()).unwrap();
        let victim = dir.path().join("victim");
        for target in [path.clone(), Config::checksum_path(&path)] {
            std::fs::write(&victim, "KEEP").unwrap();
            let (result, swapped) = swap_in_link(&target, &victim, || cfg.save(&path));
            assert!(swapped, "{} did not go through fs_guard", target.display());
            assert!(matches!(result, Err(Error::Symlink(_))), "{result:?}");
            assert_eq!(std::fs::read(&victim).unwrap(), b"KEEP");
            std::fs::remove_file(&target).unwrap();
            cfg.save(&path).unwrap();
        }
    }

    /// Issue #95: sopsy works on real files only, its own metadata included.
    #[cfg(unix)]
    #[test]
    #[serial_test::serial]
    fn a_symlinked_config_or_checksum_is_refused() {
        use std::os::unix::fs::symlink;
        let mut cfg = Config::default();
        cfg.recipients.push(Recipient::new("alice", "age1alice"));

        let dir = assert_fs::TempDir::new().unwrap();
        cfg.save(dir.path().join("shared.yml")).unwrap();
        let link = dir.path().join(CONFIG_FILE_NAME);
        symlink("shared.yml", &link).unwrap();
        let err = Config::load(&link).unwrap_err();
        assert!(err.to_string().contains("is a symlink to"), "{err}");
        assert!(Config::load_unverified(&link).is_err());
        assert!(cfg.save(&link).is_err());

        let dir = assert_fs::TempDir::new().unwrap();
        let path = cfg.save_to_dir(dir.path()).unwrap();
        let sha = Config::checksum_path(&path);
        std::fs::rename(&sha, dir.path().join("shared.sha")).unwrap();
        symlink("shared.sha", &sha).unwrap();
        let before = std::fs::read(dir.path().join("shared.sha")).unwrap();
        let err = Config::load(&path).unwrap_err();
        assert!(err.to_string().contains("is a symlink to"), "{err}");
        cfg.recipients.push(Recipient::new("bob", "age1bob"));
        assert!(cfg.save(&path).is_err());
        assert_eq!(
            std::fs::read(dir.path().join("shared.sha")).unwrap(),
            before
        );
    }

    #[test]
    fn a_tag_key_has_the_store_it_declares_if_that_can_make_it() {
        let effective = |key: &str, store| {
            Recipient::new("carol", key)
                .with_store(store)
                .effective_store()
        };
        for key in ["age1tag1qx", "age1tagpq1qx"] {
            for store in [Store::Enclave, Store::YubiKey] {
                assert_eq!(effective(key, Some(store)), Some(store));
            }
            assert_eq!(effective(key, Some(Store::KEYCHAIN)), None);
            assert_eq!(effective(key, None), None);
        }
    }

    #[test]
    fn a_fresh_config_writes_both_dotenv_environment_lists() {
        let yaml = serde_yaml_ng::to_string(&Config::default()).unwrap();
        assert!(yaml.contains("allowlist:"), "{yaml}");
        assert!(yaml.contains("disallowlist: []"), "{yaml}");
        let back: Config = serde_yaml_ng::from_str(&yaml).unwrap();
        assert_eq!(back.dotenv, Some(DotenvPolicy::default()));
    }

    #[test]
    fn missing_lists_get_the_defaults() {
        let config: Config =
            serde_yaml_ng::from_str("dotenv:\n  environment:\n    disallowlist: [GH_TOKEN]\n")
                .unwrap();
        let lists = config.dotenv.unwrap().environment;
        assert!(lists.allows("PATH"));
        assert!(lists.disallows("GH_TOKEN"));
    }

    #[test]
    fn overlapping_lists_fail_validation() {
        let config = Config {
            dotenv: Some(DotenvPolicy {
                environment: EnvironmentLists {
                    allowlist: vec!["GH_TOKEN".into()],
                    disallowlist: vec!["GH_*".into()],
                },
            }),
            ..Config::default()
        };
        let err = config.validate_dotenv_environment().unwrap_err();
        assert!(
            matches!(&err, Error::Validation(m) if m.contains("only one list")),
            "{err}"
        );
    }
}
