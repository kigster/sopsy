//! Private-key stores: where a member's age identity lives.
//!
//! Each store wraps an external tool (sopsy never reimplements the crypto) and
//! yields a [`GeneratedIdentity`]: the public recipient that gets committed to
//! `.sops.yaml`, plus the local identity `sops` needs to decrypt. For hardware
//! stores that identity is a non-secret handle — the private key never leaves
//! the device, except the ML-KEM half of a post-quantum YubiKey key ([`yubikey`]).
//! For a software vault ([`vaults`]) it is the secret key itself, which never
//! touches the disk in plaintext.
//!
//! Stores fall into three groups, ranked most secure first:
//!
//! | Group         | Stores                  |
//! | ------------- | ----------------------- |
//! | `onchip`      | `enclave`               |
//! | `exthardware` | `yubikey`               |
//! | `software`    | `keychain`, `1password` |
//!
//! `auto` walks that order (or `SOPSY_PRIVATE_KEY_STORE_PRIORITY`), filtered by
//! the repository's `key_policy.allowed` allowed set, and picks the first store
//! this machine can use. It never picks `1password`: only `--store` does. See `.plans/001-yubikey-support/plan.md`.

pub mod enclave;
pub mod enclave_pq;
pub mod retired;
pub mod tag;
pub mod vaults;
pub mod yubikey;
pub mod yubikey_touch;

use std::fmt;
use std::str::FromStr;

use self::vaults::{NewKey, Placement, VaultKind};

use crate::error::{Error, Result};
use crate::{age, keystore};

/// Environment variable holding a member's personal store order for `auto`.
pub const PRIORITY_ENV: &str = "SOPSY_PRIVATE_KEY_STORE_PRIORITY";

/// A place a member's private key can live.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Store {
    /// Apple Secure Enclave via `age-plugin-se`.
    Enclave,
    /// YubiKey PIV slot via `age-plugin-yubikey`.
    YubiKey,
    /// A software vault, such as the OS keyring or 1Password.
    Vault(VaultKind),
}

/// How strongly a store protects the private key, used to rank stores.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum StoreKind {
    /// Held by a device. Never exportable, except the ML-KEM half of a
    /// post-quantum YubiKey key.
    Hardware,
    /// Software key encrypted at rest (e.g. an OS keychain).
    Software,
}

impl StoreKind {
    /// Lowercase label shown in listings.
    pub fn as_str(self) -> &'static str {
        match self {
            StoreKind::Hardware => "hardware",
            StoreKind::Software => "software",
        }
    }
}

/// The stores a group name stands for, accepted wherever a store name is.
fn group(name: &str) -> Option<Vec<Store>> {
    match name {
        "onchip" => Some(vec![Store::Enclave]),
        "exthardware" => Some(vec![Store::YubiKey]),
        "software" => Some(VaultKind::ALL.map(Store::Vault).to_vec()),
        _ => None,
    }
}

impl Store {
    /// The OS keyring.
    pub const KEYCHAIN: Store = Store::Vault(VaultKind::Keychain);

    /// 1Password.
    pub const ONE_PASSWORD: Store = Store::Vault(VaultKind::OnePassword);

    /// Every store, most secure first. The default `auto` order is this one,
    /// without the stores `auto` never picks.
    pub const ALL: [Store; 2 + VaultKind::ALL.len()] = {
        let mut stores = [Store::Enclave; 2 + VaultKind::ALL.len()];
        stores[1] = Store::YubiKey;
        let mut vault = 0;
        while vault < VaultKind::ALL.len() {
            stores[2 + vault] = Store::Vault(VaultKind::ALL[vault]);
            vault += 1;
        }
        stores
    };

    /// The store's protection class.
    pub fn kind(self) -> StoreKind {
        match self {
            Store::Enclave | Store::YubiKey => StoreKind::Hardware,
            Store::Vault(_) => StoreKind::Software,
        }
    }

    /// The name used on the command line and in `.sopsy.yml`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Store::Enclave => "enclave",
            Store::YubiKey => "yubikey",
            Store::Vault(vault) => vault.id(),
        }
    }

    /// Human-readable name for messages.
    pub fn display_name(self) -> &'static str {
        match self {
            Store::Enclave => "Secure Enclave",
            Store::YubiKey => "YubiKey",
            Store::Vault(vault) => vault.display_name(),
        }
    }

    /// Infer the store from an age recipient's prefix, where it is unambiguous.
    ///
    /// Plain `age1…` keys (keychain, break-glass) cannot be told apart
    /// from their prefix, and [`tag`] recipients come from either hardware
    /// store, so both return `None`.
    pub fn from_recipient(public_key: &str) -> Option<Self> {
        if public_key.starts_with(enclave::RECIPIENT_PREFIX) {
            Some(Store::Enclave)
        } else if public_key.starts_with(yubikey::LEGACY_RECIPIENT_PREFIX) {
            Some(Store::YubiKey)
        } else {
            None
        }
    }

    /// Whether a key with this recipient can come from `declared`.
    ///
    /// The prefix is the only evidence a store claim can be checked against:
    /// `age1se1…` is always the Secure Enclave and `age1yubikey1…` always a
    /// YubiKey. A [`tag`] recipient is one of the two, and a plain `age1…` key
    /// is software and cannot be hardware.
    pub fn admits(public_key: &str, declared: Store) -> bool {
        match Store::from_recipient(public_key) {
            Some(implied) => implied == declared,
            None => tag::is_recipient(public_key) == (declared.kind() == StoreKind::Hardware),
        }
    }

    /// Whether this machine can use the store right now.
    pub fn probe(self) -> Availability {
        match self {
            Store::Enclave => enclave::probe(),
            Store::YubiKey => yubikey::probe(),
            Store::Vault(vault) => vault.probe(),
        }
    }

    /// Whether `auto` may pick the store without the user naming it.
    pub fn picked_by_auto(self) -> bool {
        match self {
            Store::Enclave | Store::YubiKey => true,
            Store::Vault(vault) => vault.picked_by_auto(),
        }
    }

    /// What makes an unavailable store usable on this machine, if anything can.
    fn remedy(self) -> Option<&'static str> {
        match self {
            Store::Enclave => None,
            Store::YubiKey => Some("plug in a YubiKey"),
            Store::Vault(vault) => vault.remedy(),
        }
    }
}

impl fmt::Display for Store {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Store {
    type Err = Error;

    fn from_str(value: &str) -> Result<Self> {
        let value = value.trim().to_ascii_lowercase();
        if retired::is_file(&value) {
            return Err(Error::Validation(retired::removed_message()));
        }
        Store::ALL
            .into_iter()
            .find(|s| s.as_str() == value)
            .ok_or_else(|| {
                Error::Validation(format!(
                    "unknown key store `{value}` (valid: {})",
                    names(&Store::ALL)
                ))
            })
    }
}

/// Comma-separated store names, for messages.
pub fn names(stores: &[Store]) -> String {
    stores
        .iter()
        .map(|s| s.as_str())
        .collect::<Vec<_>>()
        .join(", ")
}

/// Split, trim and lowercase store and group names, which may also be
/// comma-separated, dropping blank ones.
pub fn normalize_selectors<S: AsRef<str>>(entries: &[S]) -> Vec<String> {
    entries
        .iter()
        .flat_map(|e| e.as_ref().split(','))
        .map(|e| e.trim().to_ascii_lowercase())
        .filter(|e| !e.is_empty())
        .collect()
}

/// Expand store and group names (`onchip`, `exthardware`, `software`) into
/// stores, in order, ignoring duplicates. Case-insensitive; entries may also be
/// comma-separated. Unknown names and an empty result are errors.
pub fn expand_selectors<S: AsRef<str>>(entries: &[S]) -> Result<Vec<Store>> {
    let mut stores = Vec::new();
    for entry in normalize_selectors(entries) {
        let expanded = match group(&entry) {
            Some(stores) => stores,
            None if retired::is_file(&entry) => return entry.parse().map(|store| vec![store]),
            None => vec![entry.parse::<Store>().map_err(|_| {
                Error::Validation(format!(
                    "unknown key store or group `{entry}` (valid: onchip, exthardware, software, {})",
                    names(&Store::ALL)
                ))
            })?],
        };
        for store in expanded {
            if !stores.contains(&store) {
                stores.push(store);
            }
        }
    }
    if stores.is_empty() {
        return Err(Error::Validation("no key stores listed".into()));
    }
    Ok(stores)
}

/// Where the `auto` order came from (see [`priority`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrioritySource {
    /// The member's [`PRIORITY_ENV`].
    Env,
    /// The repository's `key_policy.allowed`, in the order `init` was given.
    Repository,
    /// Every store `auto` picks: no env var and no repository restriction.
    Default,
}

impl PrioritySource {
    /// Short label for diagnostics.
    pub fn as_str(self) -> &'static str {
        match self {
            PrioritySource::Env => PRIORITY_ENV,
            PrioritySource::Repository => "repository allow list",
            PrioritySource::Default => "default",
        }
    }
}

/// The member's `auto` order, first match wins:
///
/// 1. [`PRIORITY_ENV`], a personal override;
/// 2. the repository's `allowed` stores, hardware before software, and in the
///    order they were listed within each tier;
/// 3. [`Store::ALL`].
///
/// Stores only the user picks ([`Store::picked_by_auto`]) are left out of all
/// three.
///
/// [`candidates`] still filters the result by `allowed`, so the env var can
/// reorder or narrow the repository's list but never widen it.
pub fn priority(allowed: Option<&[Store]>) -> Result<(Vec<Store>, PrioritySource)> {
    let (mut order, source) = priority_from(std::env::var(PRIORITY_ENV).ok(), allowed)?;
    order.retain(|store| store.picked_by_auto());
    Ok((order, source))
}

/// [`priority`] with the env var's value passed in, so tests need no env.
fn priority_from(
    env: Option<String>,
    allowed: Option<&[Store]>,
) -> Result<(Vec<Store>, PrioritySource)> {
    match env {
        Some(value) if !value.trim().is_empty() => expand_selectors(&[value])
            .map(|order| (order, PrioritySource::Env))
            .map_err(|err| Error::Validation(format!("{PRIORITY_ENV}: {err}"))),
        _ => Ok(match allowed {
            Some(stores) if !stores.is_empty() => {
                // The repository orders stores within a tier, never across
                // them: a committed list must not steer members onto a weaker
                // store while a stronger one is allowed. Stable, so the
                // admin's order survives inside each tier.
                let mut order = stores.to_vec();
                order.sort_by_key(|s| s.kind());
                (order, PrioritySource::Repository)
            }
            _ => (Store::ALL.to_vec(), PrioritySource::Default),
        }),
    }
}

/// Result of probing a store on this machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Availability {
    /// Hardware and tooling are both present.
    Ready,
    /// The hardware is present but its tool is not installed.
    MissingTool {
        /// Command that installs the missing tool.
        install: String,
    },
    /// The hardware is present but its tool is not installed, and Homebrew
    /// cannot install it on this machine.
    NeedsManualInstall {
        /// How to install it, for the user.
        how: String,
    },
    /// The store cannot work on this machine.
    Unavailable {
        /// Why, for the user.
        reason: String,
    },
}

/// Pick the stores `sopsy` may generate a key in, best first.
///
/// - `requested` is an explicit `--store` (`None` = `auto`).
/// - `allowed` is the repository's allowed set (`None` = no restriction). It
///   filters everything, `--store` included.
/// - `priority` is the member's `auto` order (see [`priority`]).
///
/// An explicit store must be allowed and ready. `auto` returns every ready
/// allowed store in priority order, but never skips past a store whose hardware
/// is present and only its tool is missing: that is an install-or-fail, not a
/// silent downgrade. When the tool can only be installed by hand, a ready
/// hardware store further down the order will do instead; a software one will
/// not.
pub fn candidates(
    requested: Option<Store>,
    allowed: Option<&[Store]>,
    priority: &[Store],
    probe: impl Fn(Store) -> Availability,
) -> Result<Vec<Store>> {
    let permitted = |s: Store| allowed.is_none_or(|a| a.contains(&s));
    let policy_note = || {
        allowed
            .map(|a| format!("this repository allows only: {}", names(a)))
            .unwrap_or_default()
    };

    if let Some(store) = requested {
        if !permitted(store) {
            return Err(Error::Validation(format!(
                "key store `{store}` is not allowed; {}",
                policy_note()
            )));
        }
        return match probe(store) {
            Availability::Ready => Ok(vec![store]),
            Availability::MissingTool { install } => Err(Error::ToolNotFound(format!(
                "the {} store needs a tool that is not installed (run `{install}`)",
                store.display_name()
            ))),
            Availability::NeedsManualInstall { how } => Err(Error::Validation(format!(
                "key store `{store}` needs a tool that is not installed: {how}"
            ))),
            Availability::Unavailable { reason } => Err(Error::Validation(format!(
                "key store `{store}` is unavailable: {reason}"
            ))),
        };
    }

    // Stores `auto` passes over although they are allowed, as the user would
    // name them.
    let passed_over: Vec<Store> = Store::ALL
        .into_iter()
        .filter(|s| permitted(*s) && !s.picked_by_auto())
        .collect();
    let by_name: Vec<String> = passed_over
        .iter()
        .map(|s| format!("pass --store {s}"))
        .collect();
    let order: Vec<Store> = priority
        .iter()
        .copied()
        .filter(|s| permitted(*s) && s.picked_by_auto())
        .collect();
    if order.is_empty() {
        return Err(Error::Validation(format!(
            "`auto` has no allowed key store to pick from (see {PRIORITY_ENV}); {}{}",
            policy_note(),
            if by_name.is_empty() {
                String::new()
            } else {
                format!("; {}", by_name.join(", or "))
            }
        )));
    }

    let mut ready = Vec::new();
    let mut skipped = Vec::new();
    let mut remedies = Vec::new();
    let mut by_hand = None;
    for store in order {
        match probe(store) {
            Availability::Ready => ready.push(store),
            Availability::MissingTool { install } if ready.is_empty() => {
                return Err(Error::ToolNotFound(format!(
                    "the {} is preferred here, but its tool is not installed; \
                     run `{install}` (or pick another store with --store){}",
                    store.display_name(),
                    if skipped.is_empty() {
                        String::new()
                    } else {
                        format!("; not usable here: {}", skipped.join("; "))
                    }
                )));
            }
            Availability::MissingTool { .. } => {}
            Availability::NeedsManualInstall { how } => {
                if ready.is_empty() {
                    skipped.push(format!("{store}: {how}"));
                    by_hand.get_or_insert((store, how));
                }
            }
            Availability::Unavailable { reason } => {
                skipped.push(format!("{store}: {reason}"));
                remedies.extend(store.remedy().map(String::from));
            }
        }
    }
    if let Some((store, how)) = by_hand
        && ready
            .first()
            .is_none_or(|s| s.kind() == StoreKind::Software)
    {
        let instead = if ready.is_empty() {
            &passed_over
        } else {
            &ready
        };
        return Err(manual_install_needed(store, &how, &remedies, instead));
    }
    if ready.is_empty() {
        remedies.extend(by_name);
        let note = policy_note();
        return Err(Error::Validation(format!(
            "no usable key store on this machine ({}){}{note}. No key was made{}",
            skipped.join("; "),
            if note.is_empty() { "" } else { "; " },
            if remedies.is_empty() {
                String::new()
            } else {
                format!(": {}, then run this again", remedies.join(", or "))
            }
        )));
    }
    Ok(ready)
}

/// The error when `auto` would pass over `store`, whose tool must be installed
/// by hand (`how`), for a software store or for nothing. `remedies` would make
/// other stores work, and the software stores among `instead` can be asked for by
/// name.
fn manual_install_needed(store: Store, how: &str, remedies: &[String], instead: &[Store]) -> Error {
    let mut message = format!(
        "the {} is preferred here, but its tool is not installed: {how}. No key was made",
        store.display_name()
    );
    for remedy in remedies {
        message.push_str(&format!(". Or {remedy}"));
    }
    let software: Vec<String> = instead
        .iter()
        .filter(|s| s.kind() == StoreKind::Software)
        .map(|s| format!("`--store {s}`"))
        .collect();
    if !software.is_empty() {
        message.push_str(&format!(
            ". To use a software key on purpose, which is weaker, pass {}",
            software.join(" or ")
        ));
    }
    Error::Validation(message)
}

/// A freshly generated (or re-derived) identity.
#[derive(Clone, PartialEq, Eq)]
pub struct GeneratedIdentity {
    /// Which store produced it.
    pub store: Store,
    /// The age recipient (public key) to commit, e.g. `age1se1…`.
    pub public_key: String,
    /// What `sops` reads locally: a plugin handle (`AGE-PLUGIN-SE-1…`) for
    /// hardware stores, the `AGE-SECRET-KEY-…` for a vault.
    pub identity: String,
    /// When a YubiKey key asks for the PIN and a touch; empty for another store.
    pub policies: yubikey_touch::Policies,
}

impl fmt::Debug for GeneratedIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let identity = match self.store.kind() {
            StoreKind::Hardware => self.identity.as_str(),
            _ => "<redacted>",
        };
        f.debug_struct("GeneratedIdentity")
            .field("store", &self.store)
            .field("public_key", &self.public_key)
            .field("identity", &identity)
            .finish()
    }
}

/// Generation options shared by every store; each uses what applies to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyOptions {
    /// Label for the key (recipient name), used in comments and slot names.
    pub label: String,
    /// Drop the presence gate: enclave `--access-control=none`, YubiKey touch `never`.
    pub without_touch: bool,
    /// YubiKey generation and reuse settings.
    pub yubikey: yubikey::GenerateOptions,
    /// Always generate a new YubiKey key rather than reuse a matching one.
    pub new_slot: bool,
    /// Post-quantum or classic, for the software vaults and the Enclave. An
    /// Enclave key is post-quantum only for [`age::KeyType::PostQuantum`]: the
    /// caller settles [`age::KeyType::PreferPostQuantum`] first.
    pub key_type: age::KeyType,
}

/// Generate an identity in `store`. `extra_args` are forwarded to the
/// hardware store's plugin.
///
/// YubiKey: an existing sopsy-usable key with matching policies and key type
/// (or in the requested slot) is reused unless [`KeyOptions::new_slot`] is set.
/// The second value is `true` when an existing key was reused. A requested slot
/// holding a key of another type than `--pq` or `--no-pq` asks for is an error.
///
/// Before a plugin makes a key, [`keystore::ensure_can_store`] checks that its
/// handle can be saved. A reused key needs no check: it costs nothing, and it may
/// be in a read-only keys file already.
pub fn generate(
    store: Store,
    options: &KeyOptions,
    extra_args: &[String],
) -> Result<(GeneratedIdentity, bool)> {
    match store {
        Store::Enclave => {
            let mut args = Vec::new();
            if options.without_touch {
                args.push("--access-control=none".to_string());
            }
            let post_quantum = options.key_type == age::KeyType::PostQuantum;
            if post_quantum && !extra_args.iter().any(|arg| arg == enclave_pq::PLUGIN_FLAG) {
                args.push(enclave_pq::PLUGIN_FLAG.to_string());
            }
            args.extend(extra_args.iter().cloned());
            keystore::ensure_can_store()?;
            let identity =
                enclave::generate_identity_with_args(&args).map_err(|err| match err {
                    Error::ProcessFailed {
                        tool,
                        code,
                        message,
                    } if post_quantum => Error::ProcessFailed {
                        tool,
                        code,
                        message: format!("{message} (pass --no-pq for a classic key)"),
                    },
                    other => other,
                })?;
            Ok((identity, false))
        }
        Store::YubiKey => {
            let mut opts = options.yubikey.clone();
            if options.without_touch {
                opts.touch_policy = yubikey::TouchPolicy::Never;
            }
            if !options.new_slot
                && let Some(existing) = yubikey::find_reusable(&yubikey::list(false)?, &opts)
            {
                existing.require_key_type(opts.key_type)?;
                return Ok((yubikey::identity_for(existing.serial, existing.slot)?, true));
            }
            keystore::ensure_can_store()?;
            Ok((yubikey::generate(&opts, extra_args)?, false))
        }
        Store::Vault(_) => {
            age::ensure_available()?;
            let pair = age::generate_keypair_for(
                options.key_type,
                crate::sops::reads_new_key(options.key_type)?,
            )?;
            let secret = pair
                .identity
                .lines()
                .map(str::trim)
                .find(|l| l.starts_with("AGE-SECRET-KEY-"))
                .ok_or_else(|| Error::Validation("age-keygen printed no secret key".into()))?
                .to_string();
            Ok((
                GeneratedIdentity {
                    store,
                    public_key: pair.public_key.clone(),
                    identity: secret,
                    policies: Default::default(),
                },
                false,
            ))
        }
    }
}

/// Persist `identity` where `sops` (via sopsy) will find it, returning a
/// human description of where it went. `placement` and `repository` are for a
/// vault (see [`VaultKind::save`]).
pub fn persist(
    label: &str,
    identity: &GeneratedIdentity,
    placement: &Placement,
    repository: Option<&str>,
) -> Result<String> {
    match identity.store {
        Store::Vault(vault) => vault.save(
            &NewKey {
                label,
                repository,
                public_key: &identity.public_key,
                secret: &identity.identity,
            },
            placement,
        ),
        Store::Enclave | Store::YubiKey => {
            let path = keystore::store_identity(
                label,
                &identity.public_key,
                &identity.identity,
                &identity.policies.to_comments(),
            )?;
            Ok(path.display().to_string())
        }
    }
}

/// Run a store's plugin with `args` verbatim, inheriting the terminal, for
/// `sopsy yubikey` / `sopsy enclave`. `tool` names it in the error.
pub(crate) fn passthrough(tool: &str, bin: std::ffi::OsString, args: &[String]) -> Result<()> {
    let status = std::process::Command::new(bin).args(args).status()?;
    if status.success() {
        return Ok(());
    }
    Err(Error::ProcessFailed {
        tool: tool.to_string(),
        code: status.code().unwrap_or(-1),
        message: "see the plugin's output above".to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::Platform;

    #[test]
    fn priority_follows_the_repository_allow_list_order() {
        let allowed = [Store::YubiKey, Store::Enclave];
        let (order, source) = priority_from(None, Some(&allowed)).unwrap();
        assert_eq!(order, allowed);
        assert_eq!(source, PrioritySource::Repository);
    }

    #[test]
    fn repository_order_never_ranks_a_weaker_store_first() {
        let allowed = [Store::KEYCHAIN, Store::YubiKey, Store::Enclave];
        let (order, _) = priority_from(None, Some(&allowed)).unwrap();
        assert_eq!(order, [Store::YubiKey, Store::Enclave, Store::KEYCHAIN]);
    }

    #[test]
    fn priority_env_overrides_the_repository_order() {
        let allowed = [Store::YubiKey, Store::Enclave];
        let (order, source) =
            priority_from(Some("enclave,yubikey".into()), Some(&allowed)).unwrap();
        assert_eq!(order, [Store::Enclave, Store::YubiKey]);
        assert_eq!(source, PrioritySource::Env);
    }

    #[test]
    fn priority_defaults_without_env_or_restriction() {
        for env in [None, Some("  ".to_string())] {
            let (order, source) = priority_from(env, None).unwrap();
            assert_eq!(order, Store::ALL);
            assert_eq!(source, PrioritySource::Default);
        }
    }

    #[test]
    fn env_can_narrow_but_never_widen_the_allow_list() {
        let allowed = [Store::YubiKey];
        let (order, _) = priority_from(Some("enclave,yubikey".into()), Some(&allowed)).unwrap();
        let got = candidates(None, Some(&allowed), &order, |_| Availability::Ready).unwrap();
        assert_eq!(got, [Store::YubiKey]);
    }

    #[test]
    fn auto_never_picks_1password_however_it_is_listed() {
        let all_ready = |_| Availability::Ready;
        let got = candidates(None, None, &Store::ALL, all_ready).unwrap();
        assert_eq!(got, [Store::Enclave, Store::YubiKey, Store::KEYCHAIN]);
        let only = [Store::ONE_PASSWORD];
        let err = candidates(None, Some(&only), &only, all_ready).unwrap_err();
        assert!(err.to_string().contains("pass --store 1password"), "{err}");
        assert_eq!(
            candidates(only.first().copied(), Some(&only), &[], all_ready).unwrap(),
            only
        );
        let (order, _) = priority(Some(&only)).unwrap();
        assert!(order.is_empty(), "{order:?}");
    }

    #[test]
    fn stores_rank_by_kind() {
        assert_eq!(Store::Enclave.kind(), StoreKind::Hardware);
        assert_eq!(Store::YubiKey.kind(), StoreKind::Hardware);
        assert_eq!(Store::KEYCHAIN.kind(), StoreKind::Software);
        assert!(StoreKind::Hardware < StoreKind::Software);
        assert_eq!(StoreKind::Software.as_str(), "software");
    }

    #[test]
    fn store_names_round_trip() {
        for store in Store::ALL {
            assert_eq!(store.to_string().parse::<Store>().unwrap(), store);
            assert!(!store.display_name().is_empty());
        }
        assert_eq!(" YubiKey ".parse::<Store>().unwrap(), Store::YubiKey);
        assert!("tpm".parse::<Store>().is_err());
    }

    #[test]
    fn infers_store_from_recipient_prefix() {
        assert_eq!(Store::from_recipient("age1se1qabc"), Some(Store::Enclave));
        assert_eq!(
            Store::from_recipient("age1yubikey1qabc"),
            Some(Store::YubiKey)
        );
        for ambiguous in ["age1tag1qabc", "age1tagpq1qabc", "age1qportable"] {
            assert_eq!(Store::from_recipient(ambiguous), None, "{ambiguous}");
        }
    }

    #[test]
    fn a_store_admits_only_keys_it_can_make() {
        let admitted = |key: &str| Store::ALL.map(|store| Store::admits(key, store));
        // Order: enclave, yubikey, keychain, 1password.
        assert_eq!(admitted("age1se1qabc"), [true, false, false, false]);
        assert_eq!(admitted("age1yubikey1qabc"), [false, true, false, false]);
        assert_eq!(admitted("age1tag1qabc"), [true, true, false, false]);
        assert_eq!(admitted("age1tagpq1qabc"), [true, true, false, false]);
        assert_eq!(admitted("age1qportable"), [false, false, true, true]);
        assert_eq!(admitted("age1pq1portable"), [false, false, true, true]);
    }

    #[test]
    fn groups_expand_in_order_without_duplicates() {
        assert_eq!(
            expand_selectors(&["software", "exthardware,keychain", "ONCHIP"]).unwrap(),
            [
                Store::KEYCHAIN,
                Store::ONE_PASSWORD,
                Store::YubiKey,
                Store::Enclave
            ]
        );
        assert!(expand_selectors(&["bogus"]).is_err());
        assert!(expand_selectors(&[",,"]).is_err());
        let err = expand_selectors(&["keychain,File"]).unwrap_err();
        assert!(err.to_string().contains(&retired::removed_message()));
    }

    #[test]
    fn generated_identity_debug_redacts_secrets() {
        let secret = GeneratedIdentity {
            store: Store::KEYCHAIN,
            public_key: "age1x".into(),
            identity: "AGE-SECRET-KEY-1SHH".into(),
            policies: Default::default(),
        };
        assert!(!format!("{secret:?}").contains("SHH"));
        let stub = GeneratedIdentity {
            store: Store::YubiKey,
            ..secret
        };
        assert!(format!("{stub:?}").contains("AGE-SECRET-KEY-1SHH"));
    }

    fn ready_except(
        missing: &'static [Store],
        absent: &'static [Store],
    ) -> impl Fn(Store) -> Availability {
        move |s| {
            if missing.contains(&s) {
                Availability::MissingTool {
                    install: format!("brew install {s}"),
                }
            } else if absent.contains(&s) {
                Availability::Unavailable {
                    reason: "absent".into(),
                }
            } else {
                Availability::Ready
            }
        }
    }

    #[test]
    fn auto_skips_absent_hardware() {
        let got = candidates(
            None,
            None,
            &Store::ALL,
            ready_except(&[], &[Store::Enclave]),
        );
        assert_eq!(got.unwrap(), [Store::YubiKey, Store::KEYCHAIN]);
    }

    /// `auto` with no YubiKey, a software store ready, and the Enclave probed on
    /// `platform`.
    fn auto_on(platform: Platform, has_plugin: bool) -> Result<Vec<Store>> {
        candidates(None, None, &Store::ALL, |store| match store {
            Store::Enclave => enclave::probe_on(&platform, has_plugin, false),
            Store::YubiKey => Availability::Unavailable {
                reason: "absent".into(),
            },
            _ => Availability::Ready,
        })
    }

    #[test]
    fn auto_passes_over_the_enclave_plugin_on_linux() {
        let linux = Platform {
            os: "linux",
            arch: "x86_64",
            macos_major: None,
        };
        assert_eq!(auto_on(linux, true).unwrap(), [Store::KEYCHAIN]);
    }

    #[test]
    fn auto_stops_where_the_enclave_plugin_must_be_installed_by_hand() {
        let mac = |major| Platform {
            os: "macos",
            arch: "aarch64",
            macos_major: Some(major),
        };
        let err = auto_on(mac(15), false).unwrap_err().to_string();
        for part in [
            "Secure Enclave",
            "v0.1.4",
            "--store keychain",
            "No key was made",
        ] {
            assert!(err.contains(part), "{part}: {err}");
        }
        assert_eq!(auto_on(mac(15), true).unwrap()[0], Store::Enclave);
        assert!(auto_on(mac(26), false).is_err());
    }

    /// The Enclave works once its plugin is installed by hand; `ready` stores
    /// work now, and the others never do.
    fn by_hand(ready: &'static [Store]) -> impl Fn(Store) -> Availability {
        move |store| match store {
            Store::Enclave => Availability::NeedsManualInstall {
                how: "fetch it".into(),
            },
            store if ready.contains(&store) => Availability::Ready,
            _ => Availability::Unavailable {
                reason: "absent".into(),
            },
        }
    }

    #[test]
    fn a_manual_install_stops_only_a_move_to_a_software_store() {
        let auto = |allowed: Option<&[Store]>, order: &[Store], ready| {
            candidates(None, allowed, order, by_hand(ready))
        };
        // Another hardware store is no downgrade.
        let ready = &[Store::YubiKey, Store::KEYCHAIN][..];
        assert_eq!(auto(None, &Store::ALL, ready).unwrap(), ready);
        // The member ranked the keychain first, or left the Enclave out.
        let keychain = &[Store::KEYCHAIN][..];
        for order in [
            &[Store::KEYCHAIN, Store::Enclave][..],
            &[Store::YubiKey, Store::KEYCHAIN],
        ] {
            assert_eq!(auto(None, order, keychain).unwrap(), keychain);
        }
        // The policy leaves the Enclave out.
        assert_eq!(
            auto(Some(keychain), &Store::ALL, keychain).unwrap(),
            keychain
        );
        // Asked for by name.
        let named = candidates(Some(Store::KEYCHAIN), None, &[], by_hand(keychain));
        assert_eq!(named.unwrap(), keychain);
        let err = candidates(Some(Store::Enclave), None, &[], by_hand(keychain)).unwrap_err();
        assert!(err.to_string().contains("fetch it"), "{err}");
    }

    #[test]
    fn a_stop_for_a_manual_install_suggests_only_what_would_work() {
        let stop = |allowed: Option<&[Store]>, ready| {
            candidates(None, allowed, &Store::ALL, by_hand(ready))
                .unwrap_err()
                .to_string()
        };
        let any = stop(None, &[Store::KEYCHAIN]);
        assert!(any.contains("plug in a YubiKey"), "{any}");
        assert!(any.contains("--store keychain"), "{any}");
        assert!(!any.contains("1password"), "{any}");
        // Nothing else works: `auto` does not try 1Password, so it is named.
        let none = stop(None, &[]);
        assert!(none.contains("fetch it"), "{none}");
        assert!(
            none.contains("a software key on purpose, which is weaker, pass `--store 1password`"),
            "{none}"
        );
        assert!(!none.contains("--store keychain"), "{none}");
        // No software store is allowed.
        let hardware = stop(Some(&[Store::Enclave, Store::YubiKey]), &[Store::KEYCHAIN]);
        assert!(hardware.contains("fetch it"), "{hardware}");
        assert!(!hardware.contains("--store"), "{hardware}");
        let only_enclave = stop(Some(&[Store::Enclave]), &[]);
        assert!(!only_enclave.contains("YubiKey"), "{only_enclave}");
    }

    #[test]
    fn auto_never_downgrades_past_a_missing_tool() {
        let err = candidates(
            None,
            None,
            &Store::ALL,
            ready_except(&[Store::YubiKey], &[Store::Enclave]),
        )
        .unwrap_err();
        assert!(matches!(err, Error::ToolNotFound(m)
            if m.contains("brew install yubikey") && m.contains("enclave: absent")));
    }

    #[test]
    fn auto_ignores_missing_tools_below_a_ready_store() {
        let got = candidates(
            None,
            None,
            &Store::ALL,
            ready_except(&[Store::KEYCHAIN], &[]),
        );
        assert_eq!(got.unwrap(), [Store::Enclave, Store::YubiKey]);
    }

    #[test]
    fn allowed_set_filters_auto_and_explicit() {
        let allowed = [Store::YubiKey, Store::KEYCHAIN];
        let got = candidates(None, Some(&allowed), &Store::ALL, ready_except(&[], &[]));
        assert_eq!(got.unwrap(), [Store::YubiKey, Store::KEYCHAIN]);

        let err = candidates(
            Some(Store::Enclave),
            Some(&allowed),
            &Store::ALL,
            ready_except(&[], &[]),
        )
        .unwrap_err();
        assert!(
            matches!(err, Error::Validation(m) if m.contains("allows only: yubikey, keychain"))
        );
    }

    #[test]
    fn explicit_store_must_be_ready() {
        assert_eq!(
            candidates(Some(Store::KEYCHAIN), None, &[], ready_except(&[], &[])).unwrap(),
            [Store::KEYCHAIN]
        );
        assert!(matches!(
            candidates(
                Some(Store::Enclave),
                None,
                &[],
                ready_except(&[], &[Store::Enclave])
            ),
            Err(Error::Validation(_))
        ));
        assert!(matches!(
            candidates(
                Some(Store::YubiKey),
                None,
                &[],
                ready_except(&[Store::YubiKey], &[])
            ),
            Err(Error::ToolNotFound(_))
        ));
    }

    #[test]
    fn nothing_usable_is_an_error_with_reasons() {
        let err = candidates(
            None,
            Some(&[Store::Enclave]),
            &Store::ALL,
            ready_except(&[], &[Store::Enclave]),
        )
        .unwrap_err();
        assert!(matches!(err, Error::Validation(m) if m.contains("enclave: absent")));

        // Each reason, then what to do about the stores that can be fixed.
        let err = candidates(None, None, &Store::ALL, |_| Availability::Unavailable {
            reason: "absent".into(),
        })
        .unwrap_err()
        .to_string();
        for store in Store::ALL {
            // `auto` does not try 1Password, and says how to ask for it.
            assert_eq!(
                err.contains(&format!("{store}: absent")),
                store != Store::ONE_PASSWORD,
                "{err}"
            );
        }
        assert!(err.contains("or pass --store 1password, then"), "{err}");
        assert!(
            err.contains("No key was made: plug in a YubiKey, or "),
            "{err}"
        );

        let err = candidates(
            None,
            Some(&[Store::Enclave]),
            &[Store::KEYCHAIN],
            ready_except(&[], &[]),
        )
        .unwrap_err();
        assert!(matches!(err, Error::Validation(m) if m.contains(PRIORITY_ENV)));
    }
}
