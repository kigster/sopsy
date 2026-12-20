//! The startup dependency check, run before every command.
//!
//! Since age 1.4.0, `age-keygen` makes post-quantum keys by default, and only
//! sops 3.12.0 and newer read them. When the installed sops is older:
//!
//! 1. If Homebrew installed it, sopsy offers `brew upgrade sops`: it asks at
//!    a terminal, and upgrades unasked only under `-y/--yes` (or
//!    `SOPSY_ASSUME_YES`). A run with no terminal and no `--yes` (a pipe,
//!    direnv, a git hook) never upgrades anything.
//! 2. Otherwise, or when the upgrade is declined or fails, it warns and carries
//!    on: new keys fall back to classic X25519 (see
//!    [`crate::age::generate_keypair_for`]), and a repository that already
//!    lists a post-quantum recipient is told what will fail.
//!
//! A sops whose version cannot be read gets a warning and classic keys too.
//! Everything goes to stderr, so a command whose stdout is data stays clean.
//! A missing sops is not reported here: the command that needs it does.
//! The check costs one `sops --version` (about 10 ms, no network) when sops is
//! current.

use crate::cli::Command;
use crate::error::Result;
use crate::sops::{self, Support, upgrade};
use crate::ui::{Ui, stderr};

/// Check sops before `command` runs, upgrading it when it is too old and the
/// user consents.
pub fn run(ui: &Ui, command: &Command) -> Result<()> {
    if !checks_before(command) {
        return Ok(());
    }
    match sops::post_quantum_support() {
        Support::Outdated(found) => ensure_post_quantum_sops(ui, found),
        Support::Unreadable(reason) => {
            stderr::warn(format!(
                "could not read the sops version ({reason}); new keys are classic X25519, \
                 not post-quantum, until it reports {} or newer",
                sops::display_version(sops::POST_QUANTUM_SINCE)
            ));
            Ok(())
        }
        Support::PostQuantum(_) | Support::Missing => Ok(()),
    }
}

/// Whether the check runs before `command`. `doctor` and `deps` report an
/// outdated sops themselves, and `completion` prints a script to be sourced.
fn checks_before(command: &Command) -> bool {
    !matches!(
        command,
        Command::Completion(_) | Command::Deps(_) | Command::Doctor
    )
}

/// Upgrade an outdated sops when Homebrew manages it and the user consents;
/// otherwise explain what still works.
fn ensure_post_quantum_sops(ui: &Ui, found: (u32, u32, u32)) -> Result<()> {
    match upgrade::upgrade_outdated(ui, found)? {
        upgrade::Upgrade::Upgraded(now) => {
            stderr::success(format!("upgraded sops to {}", sops::display_version(now)));
            return Ok(());
        }
        upgrade::Upgrade::StillOutdated(now) => stderr::warn(format!(
            "`{}` ran, but sops is still {}",
            upgrade::UPGRADE_COMMAND,
            sops::display_version(now)
        )),
        upgrade::Upgrade::Failed(err) => stderr::warn(format!("could not upgrade sops: {err}")),
        upgrade::Upgrade::Declined | upgrade::Upgrade::NotManaged => {}
    }
    warn_about_fallback(&upgrade::outdated_message(found));
    Ok(())
}

/// Explain what an outdated sops means for this run.
fn warn_about_fallback(message: &str) {
    stderr::warn(format!(
        "{message}; until you upgrade it (`sopsy deps`, {}), new keys are classic X25519, \
         not post-quantum",
        sops::UPGRADE_HINT
    ));
    let Ok(root) = crate::commands::recipient::current_repo_root() else {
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

        let declined =
            ensure_post_quantum_sops(&Ui::scripted(vec![Answer::Yes(false)]), (3, 11, 0));
        let calls_after_no = std::fs::read_to_string(&log).unwrap_or_default();
        let accepted = ensure_post_quantum_sops(&Ui::scripted(vec![Answer::Yes(true)]), (3, 11, 0));

        // SAFETY: serialized via `#[serial]`.
        unsafe {
            std::env::remove_var(sops::SOPS_BIN_ENV);
            std::env::remove_var(crate::brew::BREW_BIN_ENV);
        }
        declined.unwrap();
        assert!(!calls_after_no.contains("upgrade"), "{calls_after_no}");
        accepted.unwrap();
        assert!(
            std::fs::read_to_string(&log)
                .unwrap()
                .contains("upgrade sops")
        );
        assert_eq!(std::fs::read_to_string(&version).unwrap().trim(), "3.13.3");
    }
}
