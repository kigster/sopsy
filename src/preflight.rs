//! The startup dependency check, run before every command.
//!
//! **sops, every time.** Since age 1.4.0, `age-keygen` makes post-quantum keys
//! by default, and only sops 3.12.0 and newer read them. When the installed
//! sops is older, sopsy offers to upgrade it the way it was installed (see
//! [`crate::tools`]): it asks at a terminal, and upgrades unasked only under
//! `-y/--yes` (or `SOPSY_ASSUME_YES`). A run with no terminal and no `--yes` (a
//! pipe, direnv, a git hook) never upgrades anything. Otherwise it warns and
//! carries on: new keys fall back to classic X25519, and a repository that
//! already lists a post-quantum recipient is told what will fail.
//!
//! **age and `age-plugin-yubikey`, when the repository needs them.** A command
//! that encrypts to a tag recipient (`age1tag1…`, `age1tagpq1…`) needs age's
//! helper plugins, and one that decrypts with the user's own YubiKey tag key
//! needs a plugin that knows it. Files answer both questions first, so a
//! repository without such keys costs no process.
//!
//! A tool whose version cannot be read gets a warning. Everything goes to
//! stderr, so a command whose stdout is data stays clean. A missing sops is not
//! reported here: the command that needs it does. The check costs one `sops
//! --version` (about 10 ms, no network) when sops is current.

use std::path::Path;

use crate::cli::{Command, RecipientCommand, SecretsCommand};
use crate::commands::recipient::current_repo_root;
use crate::error::Result;
use crate::sops;
use crate::tools::{self, AGE_TAG_HELPERS, Outcome, Requirement, SOPS_POST_QUANTUM};
use crate::ui::{Ui, stderr};

/// Check the tools `command` depends on, upgrading one that is too old when
/// the user consents.
pub fn run(ui: &Ui, command: &Command) -> Result<()> {
    if !checks_before(command) {
        return Ok(());
    }
    if sops::resolved_path().is_some() {
        check_sops(ui);
    }
    if encrypts_to_recipients(command) && !AGE_TAG_HELPERS.helpers_on_path() {
        check_encrypting(ui, command);
    }
    if uses_private_key(command) && !tools::own_yubikey_tag_keys().is_empty() {
        check_own_yubikey(ui);
    }
    Ok(())
}

/// Whether the check runs before `command`. `doctor` and `deps` report an
/// outdated sops themselves, and `completion` prints a script to be sourced.
fn checks_before(command: &Command) -> bool {
    !matches!(
        command,
        Command::Completion(_) | Command::Deps(_) | Command::Doctor
    )
}

/// Whether `command` wraps a data key for the repository's recipients.
/// `edit`, `set` and `unset` keep the data key and its wrapped copies, so they
/// work without the tools encrypting needs.
fn encrypts_to_recipients(command: &Command) -> bool {
    match command {
        Command::Encrypt(_)
        | Command::Secrets(SecretsCommand::Encrypt(_))
        | Command::Approve(_)
        | Command::RotateDataKey(_) => true,
        Command::Recipient(recipient) => rekeys(recipient),
        _ => false,
    }
}

/// Whether `command` decrypts with the user's own key.
fn uses_private_key(command: &Command) -> bool {
    match command {
        Command::Decrypt(_)
        | Command::Secrets(SecretsCommand::Decrypt(_))
        | Command::Edit(_)
        | Command::Run(_)
        | Command::Dotenv(_)
        | Command::Set(_)
        | Command::Unset(_)
        | Command::Approve(_)
        | Command::RotateDataKey(_) => {
            std::env::var_os(crate::keystore::SOPS_AGE_KEY_ENV).is_none()
        }
        Command::Recipient(recipient) => {
            rekeys(recipient) && std::env::var_os(crate::keystore::SOPS_AGE_KEY_ENV).is_none()
        }
        _ => false,
    }
}

/// Whether a `recipient` subcommand re-keys the repository's files.
fn rekeys(command: &RecipientCommand) -> bool {
    match command {
        RecipientCommand::Add(_)
        | RecipientCommand::Remove(_)
        | RecipientCommand::Rotate(_)
        | RecipientCommand::BreakGlass(_)
        | RecipientCommand::Ci(_) => true,
        RecipientCommand::List | RecipientCommand::Keygen(_) => false,
    }
}

/// Upgrade an outdated sops, or explain what still works.
fn check_sops(ui: &Ui) {
    match tools::ensure(ui, &SOPS_POST_QUANTUM) {
        Outcome::Met => {}
        Outcome::Unmet(problem) => warn_about_fallback(&problem),
        Outcome::Unknown(problem) => stderr::warn(format!(
            "{problem}; new keys are classic X25519, not post-quantum, until it reports one"
        )),
    }
}

/// Explain what an outdated sops means for this run.
fn warn_about_fallback(problem: &str) {
    stderr::warn(format!(
        "{problem}; until then, new keys are classic X25519, not post-quantum"
    ));
    let Ok(root) = current_repo_root() else {
        return;
    };
    match sops::lists_post_quantum_recipient(&root) {
        Ok(true) => stderr::warn(format!(
            "this repository's {} lists post-quantum recipients, so encrypting, editing \
             and re-keying fail until sops is upgraded",
            sops::SOPS_CONFIG_FILE
        )),
        Ok(false) => {}
        Err(err) => stderr::warn(format!(
            "could not check {} for post-quantum recipients: {err}",
            sops::SOPS_CONFIG_FILE
        )),
    }
}

/// Check the helpers for the tag recipients `command` encrypts to: those in
/// `.sops.yaml`, a pending member being approved, and a key being added.
fn check_encrypting(ui: &Ui, command: &Command) {
    let added = match command {
        Command::Recipient(RecipientCommand::Add(args)) => args.public_key.as_deref(),
        _ => None,
    }
    .unwrap_or_default();
    let approving = matches!(command, Command::Approve(_));
    warn_unless_met(
        ui,
        |repo| tools::encrypting_needs(repo, approving, added),
        "until then, encrypting and re-keying fail for the `age1tag1…` and `age1tagpq1…` \
         recipients",
    );
}

/// Check the plugin when the user's own key here is a YubiKey tag key.
fn check_own_yubikey(ui: &Ui) {
    warn_unless_met(
        ui,
        tools::own_yubikey_needs,
        "until then, decrypting with your YubiKey may fail",
    );
}

/// Find what the current repository needs, try to meet it, and warn with the
/// `consequence` when that fails. The command still runs.
fn warn_unless_met(
    ui: &Ui,
    needs: impl FnOnce(&Path) -> Result<Option<Requirement>>,
    consequence: &str,
) {
    let Ok(root) = current_repo_root() else {
        return;
    };
    let requirement = match needs(&root) {
        Ok(Some(requirement)) => requirement,
        Ok(None) => return,
        Err(err) => {
            stderr::warn(format!(
                "could not check which tools the recipients need: {err}"
            ));
            return;
        }
    };
    if let Outcome::Unmet(problem) | Outcome::Unknown(problem) = tools::ensure(ui, &requirement) {
        stderr::warn(format!("{problem}; {consequence}"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::{CompletionArgs, DepsArgs};

    #[test]
    fn doctor_deps_and_completion_skip_the_check() {
        assert!(!checks_before(&Command::Doctor));
        assert!(!checks_before(&Command::Deps(DepsArgs {
            check: false,
            dry_run: true,
        })));
        assert!(!checks_before(&Command::Completion(CompletionArgs {
            shell: clap_complete::Shell::Bash,
        })));
        assert!(checks_before(&Command::Check));
        assert!(checks_before(&Command::ListSupportedTypes));
    }

    /// At a terminal, the startup check asks; `no` leaves sops alone and
    /// `yes` upgrades it.
    #[cfg(unix)]
    #[test]
    #[serial_test::serial]
    fn the_startup_check_upgrades_only_on_yes() {
        use crate::test_support::write_sh_script;
        use crate::ui::Answer;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("homebrew/bin")).unwrap();
        let version = root.join("sops.version");
        std::fs::write(&version, "3.11.0").unwrap();
        let sops_bin = write_sh_script(
            &root.join("homebrew/bin"),
            "sops",
            &format!("echo \"sops $(cat '{}')\"\n", version.display()),
        );
        let log = root.join("brew.log");
        let brew = write_sh_script(
            root,
            "brew",
            &format!(
                "echo \"$*\" >> '{log}'\ncase \"$1\" in\n--prefix) echo '{prefix}';;\n\
                 list) echo 'sops 3.11.0';;\nupgrade) echo 3.13.3 > '{version}';;\nesac\n",
                log = log.display(),
                prefix = root.join("homebrew").display(),
                version = version.display(),
            ),
        );
        // SAFETY: serialized via `#[serial]`.
        unsafe {
            std::env::set_var(sops::SOPS_BIN_ENV, &sops_bin);
            std::env::set_var(crate::brew::BREW_BIN_ENV, &brew);
        }

        check_sops(&Ui::scripted(vec![Answer::Yes(false)]));
        let calls_after_no = std::fs::read_to_string(&log).unwrap_or_default();
        check_sops(&Ui::scripted(vec![Answer::Yes(true)]));

        // SAFETY: serialized via `#[serial]`.
        unsafe {
            std::env::remove_var(sops::SOPS_BIN_ENV);
            std::env::remove_var(crate::brew::BREW_BIN_ENV);
        }
        assert!(!calls_after_no.contains("upgrade"), "{calls_after_no}");
        assert!(
            std::fs::read_to_string(&log)
                .unwrap()
                .contains("upgrade sops")
        );
        assert_eq!(std::fs::read_to_string(&version).unwrap().trim(), "3.13.3");
    }
}
