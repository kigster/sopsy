//! The startup dependency check, run before every command.
//!
//! Since age 1.4.0, `age-keygen` makes post-quantum keys by default, and only
//! sops 3.12.0 and newer read them. When the installed sops is older:
//!
//! 1. If Homebrew installed it, sopsy upgrades it with `brew upgrade sops`:
//!    after asking in an interactive run, without asking in an unattended one
//!    (`-y`, or no terminal), as `init` installs missing tools.
//! 2. Otherwise, or when the upgrade is declined or fails, it warns and carries
//!    on: new keys fall back to classic X25519 (see
//!    [`crate::age::generate_keypair_for`]), and a repository that already
//!    lists a post-quantum recipient is told what will fail.
//!
//! Everything goes to stderr, so a command whose stdout is data stays clean.
//! A missing sops is not reported here: the command that needs it does.
//! The check costs one `sops --version` (about 10 ms, no network) when sops is
//! current.

use crate::brew;
use crate::cli::Command;
use crate::commands::deps::outdated_sops_message;
use crate::error::Result;
use crate::sops;
use crate::ui::{Ui, stderr};

/// Check sops before `command` runs, upgrading it when it is too old.
pub fn run(ui: &Ui, command: &Command) -> Result<()> {
    if !checks_before(command) {
        return Ok(());
    }
    match sops::outdated_for_post_quantum() {
        Some(found) => ensure_post_quantum_sops(ui, found),
        None => Ok(()),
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

/// Upgrade an outdated sops when Homebrew manages it and the user agrees;
/// otherwise explain what still works.
fn ensure_post_quantum_sops(ui: &Ui, found: (u32, u32, u32)) -> Result<()> {
    let message = outdated_sops_message(found);
    let managed = sops::resolved_path().is_some_and(|path| brew::manages("sops", &path));
    if managed && wants_upgrade(ui, &message)? {
        stderr::info(format!("{message}; running `brew upgrade sops`"));
        match brew::upgrade("sops").and_then(|()| sops::version()) {
            Ok(now) if sops::version_supports_post_quantum(now) => {
                stderr::success(format!("upgraded sops to {}", sops::display_version(now)));
                return Ok(());
            }
            Ok(now) => stderr::warn(format!(
                "`brew upgrade sops` ran, but sops is still {}",
                sops::display_version(now)
            )),
            Err(err) => stderr::warn(format!("could not upgrade sops: {err}")),
        }
    }
    warn_about_fallback(&message);
    Ok(())
}

/// Whether to upgrade: always in an unattended run, else the user's answer.
fn wants_upgrade(ui: &Ui, message: &str) -> Result<bool> {
    if !ui.is_interactive() {
        return Ok(true);
    }
    ui.confirm(
        &format!("{message}. Upgrade it now with `brew upgrade sops`?"),
        "--non-interactive",
        true,
    )
}

/// Explain what an outdated sops means for this run.
fn warn_about_fallback(message: &str) {
    stderr::warn(format!(
        "{message}; until you upgrade it ({}), new keys are classic X25519, not post-quantum",
        sops::UPGRADE_HINT
    ));
    let repo_lists_post_quantum = crate::commands::recipient::current_repo_root()
        .is_ok_and(|root| sops::lists_post_quantum_recipient(&root));
    if repo_lists_post_quantum {
        stderr::warn(format!(
            "this repository's {} lists post-quantum recipients, so encrypting, editing \
             and re-keying fail until sops is upgraded",
            sops::SOPS_CONFIG_FILE
        ));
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

    #[test]
    fn an_unattended_run_upgrades_without_asking() {
        let ui = Ui::new(false, false, false);
        assert!(wants_upgrade(&ui, "sops 3.11.0 is older").unwrap());
    }

    #[test]
    fn an_interactive_run_asks_first() {
        use crate::ui::Answer;
        let ui = Ui::scripted(vec![Answer::Yes(false)]);
        assert!(!wants_upgrade(&ui, "sops 3.11.0 is older").unwrap());
        let ui = Ui::scripted(vec![Answer::Yes(true)]);
        assert!(wants_upgrade(&ui, "sops 3.11.0 is older").unwrap());
    }
}
