//! `SOPS_AGE_KEY_CMD`: how `sops` gets a key from a vault without sopsy ever
//! holding it.
//!
//! `sops` runs that command once for each age recipient of a file, until one
//! decrypts, with the recipient in `SOPS_AGE_RECIPIENT` (since
//! [`KEY_COMMAND_SINCE`]). It takes identities from the command's stdout, goes
//! on to its other identities when the command fails or prints nothing, and
//! drops the command's stderr:
//! <https://github.com/getsops/sops/blob/v3.13.3/age/keysource.go>.
//!
//! sopsy names itself there, as the hidden `sopsy vault-key`. For a recipient
//! that is not the user's it prints nothing, so the vault is not asked. For the
//! user's own it *becomes* the vault's command (`exec`), so the secret goes
//! from the vault to `sops` and never enters sopsy's memory.
//!
//! An older `sops` does not say which recipient it wants, and one before 3.11
//! gives up on every identity when the command fails, so it gets no command.

use std::process::Command;
use std::sync::Once;

use crate::error::{Error, Result};
use crate::hardware::vaults::{self, VaultKind};
use crate::sops::{self, display_version};
use crate::ui::stderr;

/// Environment variable `sops` reads for a command that prints an identity.
pub const KEY_COMMAND_ENV: &str = "SOPS_AGE_KEY_CMD";

/// Environment variable in which `sops` tells that command what it needs.
const RECIPIENT_ENV: &str = "SOPS_AGE_RECIPIENT";

/// The first `sops` that sets [`RECIPIENT_ENV`].
pub const KEY_COMMAND_SINCE: (u32, u32, u32) = (3, 12, 0);

/// The hidden subcommand, as `cli::Command::VaultKey` spells it.
const SUBCOMMAND: &str = "vault-key";

/// Whether the user has set a key command of their own.
pub(crate) fn is_users_own() -> bool {
    std::env::var_os(KEY_COMMAND_ENV).is_some()
}

/// The command to give `sops` for the keys in `vaults`, or `None` when it
/// cannot use one. Says why on stderr, once.
pub(crate) fn for_sops(vaults: &[VaultKind]) -> Option<String> {
    static EXPLAINED: Once = Once::new();
    if vaults.is_empty() {
        return None;
    }
    let names: Vec<&str> = vaults.iter().map(|vault| vault.display_name()).collect();
    let names = names.join(", ");
    if is_users_own() {
        EXPLAINED.call_once(|| {
            stderr::warn(format!(
                "{KEY_COMMAND_ENV} is set, so sops gets its key from that command and not from \
                 {names}; unset it to use your key in {names}"
            ));
        });
        return None;
    }
    if let Ok(found) = sops::version()
        && found < KEY_COMMAND_SINCE
    {
        EXPLAINED.call_once(|| {
            stderr::warn(format!(
                "your key in {names} is not used: it needs sops {} or newer, and sops {} is \
                 installed ({})",
                display_version(KEY_COMMAND_SINCE),
                display_version(found),
                sops::UPGRADE_HINT
            ));
        });
        return None;
    }
    match std::env::current_exe() {
        Ok(sopsy) => Some(format!("{} {SUBCOMMAND}", quote(&sopsy.to_string_lossy()))),
        Err(err) => {
            EXPLAINED.call_once(|| {
                stderr::warn(format!(
                    "your key in {names} is not used: sopsy cannot tell where it is installed \
                     ({err})"
                ));
            });
            None
        }
    }
}

/// `word` as one word of a command line that `sops` splits as a shell would.
fn quote(word: &str) -> String {
    format!("'{}'", word.replace('\'', r"'\''"))
}

/// `sopsy vault-key`: print the user's key for the recipient `sops` asks about,
/// or nothing when it is someone else's.
pub(crate) fn run() -> Result<()> {
    let recipient = std::env::var(RECIPIENT_ENV).map_err(|_| {
        Error::Validation(format!(
            "`sopsy {SUBCOMMAND}` is for sops {} or newer to run, which sets {RECIPIENT_ENV}",
            display_version(KEY_COMMAND_SINCE)
        ))
    })?;
    match vaults::secret_command_for(&recipient)? {
        Some(command) => hand_over(command),
        None => Ok(()),
    }
}

/// Become `command`. Returns only when it cannot start.
#[cfg(unix)]
fn hand_over(mut command: Command) -> Result<()> {
    use std::os::unix::process::CommandExt;
    Err(command.exec().into())
}

/// Run `command` with this process's stdout, where there is no `exec`.
#[cfg(not(unix))]
fn hand_over(mut command: Command) -> Result<()> {
    let status = command.status()?;
    if status.success() {
        return Ok(());
    }
    Err(Error::ProcessFailed {
        tool: command.get_program().to_string_lossy().into_owned(),
        code: status.code().unwrap_or(-1),
        message: "the vault gave no key".to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_path_with_spaces_and_quotes_stays_one_word() {
        assert_eq!(quote("/opt/my bin/sopsy"), "'/opt/my bin/sopsy'");
        assert_eq!(quote("/o'brien/sopsy"), r"'/o'\''brien/sopsy'");
    }

    #[test]
    fn no_vault_needs_no_command() {
        assert_eq!(for_sops(&[]), None);
    }

    #[test]
    fn the_subcommand_exists_and_is_hidden() {
        use clap::CommandFactory;
        let cli = crate::cli::Cli::command();
        let command = cli.find_subcommand(SUBCOMMAND).unwrap();
        assert!(command.is_hide_set());
    }
}
