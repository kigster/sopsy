//! 1Password as a key store, through its command-line tool, `op`.
//!
//! - **Saving:** the item goes to `op item create -` as JSON on stdin, never in
//!   arguments. sopsy then reads it back before anything trusts the key.
//! - **Decrypting:** sopsy hands `sops` the command `op read op://…`, so the
//!   secret goes from 1Password to `sops` and never through sopsy.
//! - **Where:** the user's own built-in vault, unless they name another. A
//!   vault others can open is refused without `--allow-shared-vault`.
//!
//! Tests point `SOPSY_OP_BIN` and `SOPSY_PROCESS_LIST_BIN` at fakes.

mod checks;
mod desktop_app;
mod inner_vault;
mod item;
mod op;

use std::path::PathBuf;
use std::process::Command;

use self::inner_vault::InnerVault;
use self::item::ItemLocation;
use super::index::IndexEntry;
use super::patience;
use super::{Finding, NewKey, Placement, PlacementRequest, Retrieval, SecretVault};
use crate::error::{Error, Result};
use crate::hardware::Availability;
use crate::tool_version;
use crate::tools::Version;

pub use self::checks::{MINIMUM_VERSION, PACKAGE, SERVICE_ACCOUNT_ENV};
pub use self::desktop_app::PROCESS_LIST_BIN_ENV;
pub use self::op::{BIN_ENV, OP as EXECUTABLE};

/// The `op` sopsy runs, resolved on `PATH`; `None` when not installed.
pub fn resolved_path() -> Option<PathBuf> {
    op::resolved_path()
}

/// The version of [`resolved_path`].
pub fn version() -> Result<Version> {
    tool_version::version_of(op::OP, op::command(None).get_program())
}

/// Why the installed `op` is someone else's program; `None` when it is
/// 1Password's, or missing.
pub fn foreign_op() -> Option<String> {
    checks::identity_problem(&resolved_path()?)
}

/// Whether the desktop app is running. A listing that fails counts as no.
pub fn is_app_running() -> bool {
    desktop_app::is_running().unwrap_or(false)
}

/// `op` reads the account to use from here.
const ACCOUNT_ENV: &str = "OP_ACCOUNT";

/// What sopsy calls it.
const NAME: &str = "1Password";

/// The 1Password adapter.
pub(super) struct OnePassword;

impl SecretVault for OnePassword {
    fn display_name(&self) -> &'static str {
        NAME
    }

    /// See [`checks`].
    fn probe(&self) -> Availability {
        checks::run().1
    }

    fn exposure(&self) -> &'static str {
        "once you approve a terminal, any program in it can read the key"
    }

    /// Only `--store 1password` picks it: it may ask for Touch ID, and which
    /// vault to trust is the user's decision.
    fn picked_by_auto(&self) -> bool {
        false
    }

    fn diagnose(&self) -> Vec<Finding> {
        let (mut findings, availability) = checks::run();
        findings.push(match availability {
            Availability::Ready => authorization(),
            Availability::MissingTool { install } => {
                Finding::Unmet(format!("`op` is not installed (`{install}`)"))
            }
            Availability::Unavailable { reason }
            | Availability::NeedsManualInstall { how: reason } => Finding::Unmet(reason),
        });
        findings
    }

    fn prepare(&self, request: &PlacementRequest) -> Result<Placement> {
        let account = named_account()?;
        let vault = match &request.vault {
            Some(name) => inner_vault::named(name, account.as_deref()),
            None => inner_vault::built_in(account.as_deref()),
        }
        .map_err(explain_authorization)?;
        Ok(Placement {
            warning: check_sharing(&vault, request.allow_shared_vault)?,
            vault: Some(vault.id),
            account,
        })
    }

    fn store(&self, key: &NewKey<'_>, placement: &Placement) -> Result<Option<String>> {
        let vault_id = placement
            .vault
            .as_deref()
            .ok_or_else(|| Error::Validation("no 1Password vault was chosen".into()))?;
        let account = placement.account.as_deref();
        let created = op::run(
            op::command(account).args([
                "item", "create", "-", "--vault", vault_id, "--format", "json",
            ]),
            Some(&item::template(key)),
            Some(key.secret),
            op::MAY_ASK,
        )
        .map_err(|err| item_may_exist(err, key, vault_id))?;
        let location = ItemLocation::of_created_item(&created, vault_id, account)?;
        let stored = op::run(
            &mut read_command(&location),
            None,
            Some(key.secret),
            op::MAY_ASK,
        );
        if stored.is_ok_and(|stored| stored.trim() == key.secret) {
            return Ok(Some(location.to_locator()));
        }
        Err(Error::Validation(format!(
            "1Password did not give the new key back, so it was not registered; delete the \
             item {} and try again",
            location.reference
        )))
    }

    fn hands_sops_a_command(&self) -> bool {
        true
    }

    fn retrieve(&self, entry: &IndexEntry) -> Result<Retrieval> {
        let location = ItemLocation::parse(entry.locator.as_deref().unwrap_or_default())?;
        Ok(Retrieval::Command(read_command(&location)))
    }

    fn explain_failure(&self) -> Option<String> {
        Some(match checks::run().1 {
            Availability::Ready => "If your key here is in 1Password: unlock the app, run \
                                    `op signin`, approve its prompt, and try again."
                .to_string(),
            Availability::MissingTool { install } => {
                format!("You keep a key in 1Password, but `op` is not installed (`{install}`).")
            }
            Availability::Unavailable { reason }
            | Availability::NeedsManualInstall { how: reason } => {
                format!("You keep a key in 1Password, but {reason}.")
            }
        })
    }
}

/// Print the secret at `location`.
fn read_command(location: &ItemLocation) -> Command {
    let mut command = op::command(location.account.as_deref());
    command.args(["read", &location.reference]);
    command
}

/// Whether `op` would answer now without asking.
fn authorization() -> Finding {
    match op::run(op::command(None).arg("whoami"), None, None, op::ASKS_NOBODY) {
        Ok(_) => Finding::Met("authorized in this terminal".into()),
        Err(err) if patience::is_timeout(&err) => {
            Finding::Unmet(format!("{err}; is the 1Password app waiting for you?"))
        }
        // `op whoami` says the same for locked and signed out.
        Err(_) => Finding::Note(
            "not authorized in this terminal; 1Password asks when the key is needed".into(),
        ),
    }
}

/// The account the user's shell names, recorded with the key so that it is
/// found from a shell that names another, or none. A service account has one
/// account only.
fn named_account() -> Result<Option<String>> {
    if checks::uses_service_account() {
        return Ok(None);
    }
    match std::env::var(ACCOUNT_ENV) {
        Ok(account) if item::is_account(&account) => Ok(Some(account)),
        Ok(account) if !account.is_empty() => Err(Error::Validation(format!(
            "{ACCOUNT_ENV} is `{account}`, which is not a 1Password account"
        ))),
        _ => Ok(None),
    }
}

/// Refuse a vault others may open, or return the warning to print when the
/// user accepts it.
fn check_sharing(vault: &InnerVault, allow_shared_vault: bool) -> Result<Option<String>> {
    if !vault.is_shared() {
        return Ok(None);
    }
    if allow_shared_vault {
        return Ok(Some(format!(
            "The 1Password vault `{}` may be shared: everyone in that vault can decrypt as you.",
            vault.name
        )));
    }
    Err(Error::Validation(format!(
        "the 1Password vault `{}` may be shared, and everyone in it could decrypt as you; leave \
         out --op-vault to use your personal vault, or accept that with --allow-shared-vault",
        vault.name
    )))
}

/// Explain a failed `op item create`. One that did not answer may have saved
/// the item all the same, before or after sopsy gave up.
fn item_may_exist(err: Error, key: &NewKey<'_>, vault_id: &str) -> Error {
    if !patience::is_timeout(&err) {
        return explain_authorization(err);
    }
    // Enough to tell it from the member's other keys.
    let public_key: String = key.public_key.chars().take(24).collect();
    Error::Validation(format!(
        "{err}. The key was not registered, and nothing in the repository changed, but the item \
         may exist: look in 1Password, in vault {vault_id}, for the newest `{}` whose public key \
         starts with {public_key}. If it is there, delete it before you try again, so that no \
         unused key is left",
        item::title(key)
    ))
}

/// Add what to do to a failure of `op` itself, which may be locked, signed out
/// or refused.
fn explain_authorization(err: Error) -> Error {
    match err {
        Error::ProcessFailed {
            tool,
            code,
            message,
        } => Error::ProcessFailed {
            tool,
            code,
            message: format!(
                "{message}\nIf 1Password is locked or did not ask you: unlock the app, turn on \
                 \"Integrate with 1Password CLI\" in its Developer settings, run `op signin`, \
                 and try again"
            ),
        },
        err if patience::is_timeout(&err) => Error::Validation(format!(
            "{err}: unlock 1Password, approve its prompt, and try again. {} sets how many \
             seconds sopsy waits",
            patience::TIMEOUT_ENV
        )),
        other => other,
    }
}

#[cfg(test)]
mod tests;
