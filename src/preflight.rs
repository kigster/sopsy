//! The startup dependency check, run before every command.
//!
//! **sops, every time.** Since age 1.4.0, `age-keygen` makes post-quantum keys
//! by default, and only sops 3.12.0 and newer read them. When the installed
//! sops is older, sopsy offers to upgrade it the way it was installed (see
//! [`crate::tools`]): it asks at a terminal, and upgrades unasked only under
//! `-y/--yes` (or `SOPSY_ASSUME_YES`). A run with no terminal and no `--yes` (a
//! pipe, direnv, a git hook) never upgrades anything. Otherwise it warns and
//! carries on: new keys fall back to classic X25519, and a repository that
//! already lists a post-quantum recipient is told what will fail. Only Ctrl-C
//! or Esc at the prompt ends the command.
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
/// the user consents. Fails only when the user cancels an upgrade prompt; every
/// problem with a tool is a warning, and the command runs.
pub fn run(ui: &Ui, command: &Command) -> Result<()> {
    if !checks_before(command) {
        return Ok(());
    }
    if sops::resolved_path().is_some() {
        check_sops(ui)?;
    }
    if encrypts_to_recipients(command) && !AGE_TAG_HELPERS.helpers_on_path() {
        check_encrypting(ui)?;
    }
    if uses_private_key(command) && !tools::own_yubikey_tag_keys().is_empty() {
        check_own_yubikey(ui)?;
    }
    Ok(())
}

/// Whether the check runs before `command`. `doctor` and `deps` report an
/// outdated sops themselves, `completion` prints a script to be sourced, and
/// `keys` runs no sops.
fn checks_before(command: &Command) -> bool {
    !matches!(
        command,
        Command::Completion(_) | Command::Deps(_) | Command::Doctor | Command::Keys(_)
    )
}

/// Whether `command` wraps a data key for the repository's recipients and
/// leaves the check to this module. A command that changes the recipients
/// refuses by itself, before it changes a file (see
/// [`crate::commands::key_tools::require_rekeying_tools`]). `edit`, `set` and
/// `unset` keep the data key and its wrapped copies, so they need no helper.
fn encrypts_to_recipients(command: &Command) -> bool {
    matches!(
        command,
        Command::Encrypt(_)
            | Command::Secrets(SecretsCommand::Encrypt(_))
            | Command::RotateDataKey(_)
    )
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
fn check_sops(ui: &Ui) -> Result<()> {
    match tools::ensure(ui, &SOPS_POST_QUANTUM)? {
        Outcome::Met => {}
        Outcome::Unmet(problem) => warn_about_fallback(&problem),
        Outcome::Unknown(problem) => stderr::warn(format!(
            "{problem}; new keys are classic X25519, not post-quantum, until it reports one"
        )),
    }
    Ok(())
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

/// Check the helpers for the tag recipients in `.sops.yaml`.
fn check_encrypting(ui: &Ui) -> Result<()> {
    warn_unless_met(
        ui,
        tools::encrypting_needs,
        "until then, encrypting and re-keying fail for the `age1tag1…` and `age1tagpq1…` \
         recipients",
    )
}

/// Check the plugin when the user's own key here is a YubiKey tag key.
fn check_own_yubikey(ui: &Ui) -> Result<()> {
    warn_unless_met(
        ui,
        tools::own_yubikey_needs,
        "until then, decrypting with your YubiKey may fail",
    )
}

/// Find what the current repository needs, try to meet it, and warn with the
/// `consequence` when that fails. The command still runs.
fn warn_unless_met(
    ui: &Ui,
    needs: impl FnOnce(&Path) -> Result<Option<Requirement>>,
    consequence: &str,
) -> Result<()> {
    let Ok(root) = current_repo_root() else {
        return Ok(());
    };
    let requirement = match needs(&root) {
        Ok(Some(requirement)) => requirement,
        Ok(None) => return Ok(()),
        Err(err) => {
            stderr::warn(format!(
                "could not check which tools the recipients need: {err}"
            ));
            return Ok(());
        }
    };
    if let Outcome::Unmet(problem) | Outcome::Unknown(problem) = tools::ensure(ui, &requirement)? {
        stderr::warn(format!("{problem}; {consequence}"));
    }
    Ok(())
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
            upgrade: false,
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

        check_sops(&Ui::scripted(vec![Answer::Yes(false)])).unwrap();
        let calls_after_no = std::fs::read_to_string(&log).unwrap_or_default();
        check_sops(&Ui::scripted(vec![Answer::Yes(true)])).unwrap();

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

    /// Ctrl-C at any of the startup prompts ends the command, whatever tool it
    /// asks about; a no lets the command run.
    #[cfg(unix)]
    #[test]
    #[serial_test::serial]
    fn canceling_a_startup_prompt_ends_the_command() {
        use crate::cli::Cli;
        use crate::test_support::FakeTools;
        use crate::ui::Answer;
        use clap::Parser;
        let check = |arguments: &[&str], answer: Answer| {
            let cli = Cli::try_parse_from([&["sopsy"], arguments].concat()).unwrap();
            run(&Ui::scripted(vec![answer]), &cli.command)
        };
        let decrypt = ["decrypt", ".env.encrypted"];
        let cases: [(&str, &str, &[&str]); 3] = [
            ("sops", "3.11.0", &decrypt),
            ("age", "1.3.1", &["encrypt", ".env"]),
            ("age-plugin-yubikey", "0.5.1", &decrypt),
        ];
        for (formula, version, command) in cases {
            let tools = FakeTools::new();
            tools.version(formula, version);
            tools.repository_of("age1tag1qmine");
            tools.owns("age1tag1qmine");
            if formula == "age" {
                tools.without_helpers();
            }
            let before = tools.state();
            let err = check(command, Answer::Cancel).unwrap_err();
            assert!(matches!(err, crate::error::Error::Canceled), "{err}");
            check(command, Answer::Yes(false)).unwrap();
            assert_eq!(tools.state(), before, "{formula}");
        }
    }
}
