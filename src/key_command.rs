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
//! user's own it starts the vault's command with its own stdout, so the secret
//! goes from the vault to `sops` and never enters sopsy's memory. sopsy stays
//! only to stop a vault that never answers.
//!
//! An older `sops` does not say which recipient it wants, and one before 3.11
//! gives up on every identity when the command fails, so it gets no command. Nor
//! does it when the user has set one of their own.

use crate::error::{Error, Result};
use crate::hardware::vaults;
use crate::sops::{self, display_version};

/// Environment variable `sops` reads for a command that prints an identity.
pub const KEY_COMMAND_ENV: &str = "SOPS_AGE_KEY_CMD";

/// Environment variable in which `sops` tells that command what it needs.
const RECIPIENT_ENV: &str = "SOPS_AGE_RECIPIENT";

/// The first `sops` that sets [`RECIPIENT_ENV`].
pub const KEY_COMMAND_SINCE: (u32, u32, u32) = (3, 12, 0);

/// The hidden subcommand, as `cli::Command::VaultKey` spells it.
const SUBCOMMAND: &str = "vault-key";

/// Whether the user has set a key command of their own. The editor of `sopsy
/// edit` inherits sopsy's, and so does a sopsy started from there.
pub(crate) fn is_users_own() -> bool {
    std::env::var_os(KEY_COMMAND_ENV)
        .is_some_and(|command| !command.to_str().is_some_and(is_sopsys))
}

/// Whether `command` is one [`for_sops`] made, in this sopsy or another copy.
fn is_sopsys(command: &str) -> bool {
    command
        .strip_suffix(SUBCOMMAND)
        .and_then(|rest| rest.strip_suffix("' "))
        .and_then(|rest| rest.strip_prefix('\''))
        .and_then(|path| path.rsplit('/').next())
        .is_some_and(|program| program == "sopsy")
}

/// The command to give `sops` for the user's vault keys, or why it cannot use
/// one.
pub(crate) fn for_sops() -> std::result::Result<String, String> {
    if is_users_own() {
        return Err(format!(
            "{KEY_COMMAND_ENV} is set, so sops gets its key from that command; unset it"
        ));
    }
    if let Ok(found) = sops::version()
        && found < KEY_COMMAND_SINCE
    {
        return Err(format!(
            "it needs sops {} or newer, and sops {} is installed ({})",
            display_version(KEY_COMMAND_SINCE),
            display_version(found),
            sops::UPGRADE_HINT
        ));
    }
    let sopsy = std::env::current_exe()
        .map_err(|err| format!("sopsy cannot tell where it is installed ({err})"))?;
    Ok(format!("{} {SUBCOMMAND}", quote(&sopsy.to_string_lossy())))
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
    vaults::print_secret_for(&recipient)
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
    fn only_sopsys_own_command_is_told_apart() {
        for path in ["/opt/homebrew/bin/sopsy", "/my bin/o'brien/sopsy", "sopsy"] {
            assert!(
                is_sopsys(&format!("{} {SUBCOMMAND}", quote(path))),
                "{path}"
            );
        }
        for users in [
            "",
            "vault-key",
            "op read op://v/i/f",
            "/opt/bin/sopsy vault-key",
            "'/opt/bin/my-sopsy' vault-key",
            "'/opt/bin/sopsy' decrypt key",
        ] {
            assert!(!is_sopsys(users), "{users}");
        }
    }

    #[test]
    fn the_subcommand_exists_and_is_hidden() {
        use clap::CommandFactory;
        let cli = crate::cli::Cli::command();
        let command = cli.find_subcommand(SUBCOMMAND).unwrap();
        assert!(command.is_hide_set());
    }
}
