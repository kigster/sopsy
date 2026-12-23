//! Software vaults: programs that keep a member's age secret key encrypted at
//! rest and hand it out when the user has unlocked them.
//!
//! Each vault is one module here that implements [`SecretVault`], plus one
//! [`VaultKind`] variant. The rest of sopsy talks to vaults only through this
//! module: [`VaultKind`] to choose, describe and fill one, and
//! [`identities_for_sops`] and [`print_secret_for`] to decrypt.
//!
//! The [`index`] records which vault holds which key.

mod index;
pub mod keychain;
pub mod one_password;
mod patience;

pub(crate) use self::patience::check_time_limit;

use std::process::Command;

use self::index::IndexEntry;
use super::Availability;
use crate::error::{Error, Result};

/// A software vault sopsy can keep a key in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VaultKind {
    /// OS keyring: macOS Keychain or Linux Secret Service.
    Keychain,
    /// 1Password, through its `op` command-line tool.
    OnePassword,
}

impl VaultKind {
    /// Every vault, in the order they are listed to the user.
    pub const ALL: [VaultKind; 2] = [VaultKind::Keychain, VaultKind::OnePassword];

    /// The name used on the command line, in `.sopsy.yml` and in the index.
    pub const fn id(self) -> &'static str {
        match self {
            VaultKind::Keychain => "keychain",
            VaultKind::OnePassword => "1password",
        }
    }

    /// What it is, in the help for `--store`.
    pub const fn summary(self) -> &'static str {
        match self {
            VaultKind::Keychain => {
                "macOS Keychain / Linux Secret Service (software, encrypted at rest)"
            }
            VaultKind::OnePassword => {
                "1Password, through its `op` tool (software; `auto` never picks it)"
            }
        }
    }

    /// The adapter behind this vault.
    fn adapter(self) -> &'static dyn SecretVault {
        match self {
            VaultKind::Keychain => &keychain::Keychain,
            VaultKind::OnePassword => &one_password::OnePassword,
        }
    }

    /// Human-readable name for messages.
    pub fn display_name(self) -> &'static str {
        self.adapter().display_name()
    }

    /// Whether this machine can use the vault. Never prompts.
    pub fn probe(self) -> Availability {
        self.adapter().probe()
    }

    /// What makes the vault usable here when it is not, if anything can.
    pub fn remedy(self) -> Option<&'static str> {
        self.adapter().remedy()
    }

    /// Who can read a key kept in it, to end the sentence "The private key is
    /// encrypted in …".
    pub fn exposure(self) -> &'static str {
        self.adapter().exposure()
    }

    /// Whether its keys are gone when this machine is.
    pub(crate) const fn is_lost_with_this_machine(self) -> bool {
        match self {
            VaultKind::Keychain => true,
            // The user's account has them, on every device.
            VaultKind::OnePassword => false,
        }
    }

    /// Whether only a command can print its keys, so that it works with a `sops`
    /// from [`crate::key_command::KEY_COMMAND_SINCE`] on alone.
    pub fn needs_a_key_command(self) -> bool {
        !self.adapter().can_be_read_by_sopsy()
    }

    /// Whether `--store auto` may pick this vault by itself.
    pub fn picked_by_auto(self) -> bool {
        self.adapter().picked_by_auto()
    }

    /// What `sopsy doctor` prints about the vault beyond [`Self::probe`].
    /// Never prompts.
    pub fn diagnose(self) -> Vec<Finding> {
        self.adapter().diagnose()
    }

    /// Whether the index lists a key of the user's in this vault.
    pub fn holds_a_key(self) -> bool {
        index::entries().is_ok_and(|entries| entries.iter().any(|entry| entry.vault == self))
    }

    /// Choose and check where a new key goes, before the key exists.
    pub fn prepare(self, request: &PlacementRequest) -> Result<Placement> {
        self.adapter().prepare(request)
    }

    /// Fail when [`Self::save`] could not record a key. For use before the key
    /// is made, which would otherwise be left in the vault for nothing.
    pub fn ensure_can_record(self) -> Result<()> {
        index::ensure_can_register(self)
    }

    /// Save `key` at `placement` and record it in the index. Returns a
    /// description of where it went.
    pub fn save(self, key: &NewKey<'_>, placement: &Placement) -> Result<String> {
        let locator = self.adapter().store(key, placement)?;
        let entry = IndexEntry {
            vault: self,
            public_key: key.public_key.to_string(),
            locator,
        };
        match index::register(key.label, &entry) {
            Ok(path) => Ok(format!(
                "{} (indexed in {})",
                self.display_name(),
                path.display()
            )),
            Err(err) => Err(Error::Validation(format!(
                "the key is saved in {}{}, but sopsy could not record that, so it is not used; \
                 delete it there and try again: {err}",
                self.display_name(),
                entry
                    .locator
                    .map(|locator| format!(" ({locator})"))
                    .unwrap_or_default()
            ))),
        }
    }
}

/// The names of the lists of which vault holds which key. See [`index`].
pub(crate) const LISTS: [&str; 2] = [index::KEYCHAIN_LIST, index::VAULTS_LIST];

/// The vault and the public key of each key in the list at `path`, one of
/// [`LISTS`]. Empty when there is no such file.
pub(crate) fn keys_listed_in(path: &std::path::Path) -> Result<Vec<(VaultKind, String)>> {
    let listed = index::entries_at(path)?.into_iter();
    Ok(listed
        .map(|entry| (entry.vault, entry.public_key))
        .collect())
}

/// What the user asked for about where a new key goes. A vault ignores what
/// does not apply to it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PlacementRequest {
    /// The vault inside the password manager, by name or ID.
    pub vault: Option<String>,
    /// Accept a vault other people can open.
    pub allow_shared_vault: bool,
}

/// Where a new key goes, checked by [`VaultKind::prepare`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Placement {
    /// The vault inside the password manager, by ID.
    pub vault: Option<String>,
    /// The password manager account, when the user has named one.
    pub account: Option<String>,
    /// What the user must know before the key is saved there.
    pub warning: Option<String>,
}

/// A freshly generated key to save.
#[derive(Clone, Copy)]
pub struct NewKey<'a> {
    /// The member's name, so a human can tell the key from others.
    pub label: &'a str,
    /// The repository the key was made in, for the same reason.
    pub repository: Option<&'a str>,
    /// The age recipient.
    pub public_key: &'a str,
    /// The age secret key. It reaches the vault through stdin only.
    pub secret: &'a str,
}

/// One line of a vault's diagnosis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Finding {
    /// A requirement that is met.
    Met(String),
    /// A requirement that is not.
    Unmet(String),
    /// Something to know, neither good nor bad.
    Note(String),
}

/// A vault adapter.
trait SecretVault: Sync {
    /// See [`VaultKind::display_name`].
    fn display_name(&self) -> &'static str;

    /// See [`VaultKind::probe`].
    fn probe(&self) -> Availability;

    /// See [`VaultKind::remedy`].
    fn remedy(&self) -> Option<&'static str> {
        None
    }

    /// See [`VaultKind::exposure`].
    fn exposure(&self) -> &'static str {
        "any program running as you can read it"
    }

    /// See [`VaultKind::picked_by_auto`].
    fn picked_by_auto(&self) -> bool {
        true
    }

    /// See [`VaultKind::diagnose`].
    fn diagnose(&self) -> Vec<Finding> {
        Vec::new()
    }

    /// See [`VaultKind::prepare`].
    fn prepare(&self, _request: &PlacementRequest) -> Result<Placement> {
        Ok(Placement::default())
    }

    /// Save the key and read it back to prove it is there. Returns what
    /// [`SecretVault::print_command`] needs to find it, beside the public key.
    fn store(&self, key: &NewKey<'_>, placement: &Placement) -> Result<Option<String>>;

    /// The command that prints the secret to its stdout. `sops` gets it that
    /// way, without sopsy seeing it.
    fn print_command(&self, entry: &IndexEntry) -> Result<Command>;

    /// Whether sopsy may also read the secret itself, for a `sops` that cannot
    /// run a command (see [`crate::key_command`]).
    fn can_be_read_by_sopsy(&self) -> bool {
        false
    }

    /// The secret; `None` when the vault does not hold it, or does not let
    /// sopsy read it.
    fn read(&self, _entry: &IndexEntry) -> Result<Option<String>> {
        Ok(None)
    }

    /// Why `sops` may have got no key from this vault, for the user.
    fn explain_failure(&self) -> Option<String> {
        None
    }
}

/// Whether a vault holds any key of the user's.
pub(crate) fn hold_a_key() -> Result<bool> {
    Ok(!index::entries()?.is_empty())
}

/// The public keys of the user's keys in a vault. Asks no vault.
pub(crate) fn public_keys() -> Result<Vec<String>> {
    let entries = index::entries()?.into_iter();
    Ok(entries.map(|entry| entry.public_key).collect())
}

/// The user's vault keys, for a `sops` that cannot run a command.
#[derive(Default)]
pub(crate) struct ReadKeys {
    /// The secrets sopsy may read, to pass on in `SOPS_AGE_KEY`.
    pub secrets: Vec<String>,
    /// The names of the vaults whose keys only a command can print.
    pub unread: Vec<&'static str>,
}

/// Read the user's keys. One its vault cannot supply is left out: another
/// identity may still decrypt.
pub(crate) fn read_keys() -> Result<ReadKeys> {
    let mut keys = ReadKeys::default();
    for entry in index::entries()? {
        let vault = entry.vault.adapter();
        if !vault.can_be_read_by_sopsy() {
            if !keys.unread.contains(&vault.display_name()) {
                keys.unread.push(vault.display_name());
            }
        } else if let Ok(Some(secret)) = vault.read(&entry) {
            keys.secrets.push(secret);
        }
    }
    Ok(keys)
}

/// Have the vault that holds the secret key for `recipient` print it to this
/// process's stdout. Prints nothing when none does.
pub(crate) fn print_secret_for(recipient: &str) -> Result<()> {
    let Some((vault, mut command)) = secret_command_for(recipient)? else {
        return Ok(());
    };
    let status = patience::print_secret(&mut command, vault.display_name())?;
    if status.success() {
        return Ok(());
    }
    Err(Error::ProcessFailed {
        tool: command.get_program().to_string_lossy().into_owned(),
        code: status.code().unwrap_or(-1),
        message: format!("{} gave no key", vault.display_name()),
    })
}

/// The command that prints the secret key for `recipient`, and its vault.
fn secret_command_for(recipient: &str) -> Result<Option<(VaultKind, Command)>> {
    index::entries()?
        .into_iter()
        .find(|entry| entry.public_key == recipient)
        .map(|entry| Ok((entry.vault, entry.vault.adapter().print_command(&entry)?)))
        .transpose()
}

/// Why the vaults that hold the user's keys may have given `sops` none.
/// `None` when there is nothing to add.
pub(crate) fn explain_failed_decryption() -> Option<String> {
    let reasons: Vec<String> = VaultKind::ALL
        .into_iter()
        .filter(|vault| vault.holds_a_key())
        .filter_map(|vault| vault.adapter().explain_failure())
        .collect();
    (!reasons.is_empty()).then(|| reasons.join("\n"))
}

#[cfg(test)]
mod tests;
