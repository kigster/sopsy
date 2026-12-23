//! Upgrading an outdated tool the way it was installed.
//!
//! Shared by `sopsy deps`, the startup check ([`crate::preflight`]) and key
//! generation, so all ask alike and report the same outcomes. A tool is
//! upgraded only with consent: `-y/--yes` or `SOPSY_ASSUME_YES`, or a yes at a
//! terminal. Without a terminal or `--yes` it is left alone.

use super::installer::Installer;
use super::manifest::record_upgrade;
use super::requirement::{Requirement, Status};
use super::tool::Version;
use crate::error::{Error, Result};
use crate::sops::display_version;
use crate::ui::{Ui, stderr};

/// How an attempt to upgrade an outdated tool ended.
#[derive(Debug)]
pub enum Upgrade {
    /// The requirement is now met, by this version.
    Upgraded(Version),
    /// The command ran, but the requirement is still not met, for this reason.
    StillUnmet {
        /// The command that ran.
        command: String,
        /// The status after it.
        status: Status,
    },
    /// The user said no, or gave no consent without a terminal, to this command.
    Declined(String),
    /// sopsy cannot tell how the copy on `PATH` was installed, so it cannot
    /// upgrade it.
    NotManaged,
    /// The upgrade, or the search for how to do it, failed.
    Failed(Error),
}

/// Whether to run `installer`'s upgrade: yes with `--yes`/`SOPSY_ASSUME_YES`,
/// the user's answer at a terminal (default yes), and no otherwise. A no holds
/// for the rest of the run: `init` checks age for two keys.
pub fn confirm(
    ui: &Ui,
    requirement: &Requirement,
    found: Version,
    installer: &Installer,
) -> Result<bool> {
    if ui.consents_to_tool_upgrade() {
        return Ok(true);
    }
    if !ui.is_interactive() {
        return Ok(false);
    }
    ui.confirm_unless_declined(&prompt(requirement, found, installer), "--yes", true)
}

/// The question [`confirm`] asks: the tool, its version, the version needed and
/// why, and the exact command.
fn prompt(requirement: &Requirement, found: Version, installer: &Installer) -> String {
    let caveat = installer
        .caveat()
        .map(|caveat| format!(" {caveat}"))
        .unwrap_or_default();
    format!(
        "{}.{caveat} Upgrade it now with `{}`?",
        requirement.outdated_message(found),
        installer.upgrade_command()
    )
}

/// Upgrade the tool `requirement` names, now at `found`, when sopsy knows how
/// it was installed and the user consents (see [`confirm`]). Notices go to
/// stderr. A failure is an [`Upgrade::Failed`] outcome for the caller to
/// report. The only error is [`Error::Canceled`]: Ctrl-C or Esc at the prompt
/// ends the command, where a no lets it carry on without the upgrade.
pub fn upgrade_outdated(ui: &Ui, requirement: &Requirement, found: Version) -> Result<Upgrade> {
    let tool = requirement.tool;
    let installer = match tool.path().map(|path| Installer::of(tool.package(), &path)) {
        Some(Ok(Some(installer))) => installer,
        Some(Ok(None)) | None => return Ok(Upgrade::NotManaged),
        Some(Err(err)) => return Ok(Upgrade::Failed(err)),
    };
    // A prompt that cannot be shown (no controlling terminal) is a failed
    // upgrade, not a failed command: `sopsy decrypt` must still run.
    match confirm(ui, requirement, found, &installer) {
        Ok(true) => Ok(run_upgrade(requirement, found, &installer)),
        Ok(false) => Ok(Upgrade::Declined(installer.upgrade_command())),
        Err(Error::Canceled) => Err(Error::Canceled),
        Err(err) => Ok(Upgrade::Failed(err)),
    }
}

/// Run `installer`'s upgrade and check `requirement` again.
fn run_upgrade(requirement: &Requirement, found: Version, installer: &Installer) -> Upgrade {
    let tool = requirement.tool;
    let command = installer.upgrade_command();
    stderr::info(format!(
        "{}; running `{command}`",
        requirement.outdated_message(found)
    ));
    if let Some(caveat) = installer.caveat() {
        stderr::info(caveat);
    }
    if let Err(err) = record_upgrade(installer, tool.package(), || installer.upgrade()) {
        return Upgrade::Failed(err);
    }
    match requirement.status() {
        Status::Met => match tool.version() {
            Ok(now) => Upgrade::Upgraded(now),
            Err(err) => Upgrade::Failed(Error::Validation(format!(
                "`{command}` ran, but the {} version could not be read: {err}",
                tool.name()
            ))),
        },
        status => Upgrade::StillUnmet { command, status },
    }
}

impl Upgrade {
    /// Why `requirement` is still not met and what the user can do about it;
    /// `None` when it is met. `found` is the version before the attempt.
    pub fn problem(&self, requirement: &Requirement, found: Version) -> Option<String> {
        let tool = requirement.tool.name();
        let by_hand = format!(
            "upgrade {} yourself to {} or newer ({})",
            requirement.location(),
            display_version(requirement.minimum),
            requirement.tool.package().releases
        );
        let outdated = requirement.outdated_message(found);
        match self {
            Self::Upgraded(_) => None,
            Self::StillUnmet {
                command,
                status: Status::Outdated(now),
            } => Some(format!(
                "`{command}` ran, but {tool} is still {}; {by_hand}",
                display_version(*now)
            )),
            Self::StillUnmet { command, status } => Some(format!(
                "`{command}` ran, but {}",
                requirement.problem(status).unwrap_or(by_hand)
            )),
            Self::Declined(command) => Some(format!(
                "{outdated}; upgrade {} with `sopsy deps` or `{command}`",
                requirement.location()
            )),
            Self::NotManaged => Some(format!(
                "{outdated}; sopsy cannot tell how it was installed, so {by_hand}"
            )),
            Self::Failed(err) => Some(format!(
                "{outdated}; could not upgrade {tool} ({err}), so {by_hand}"
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cargo::Crate;
    use crate::tools::{SOPS_POST_QUANTUM, YUBIKEY_TAG};
    use crate::ui::Answer;

    fn homebrew(formula: &str) -> Installer {
        Installer::Homebrew(formula.into())
    }

    fn agrees(ui: &Ui) -> bool {
        confirm(ui, &SOPS_POST_QUANTUM, (3, 11, 0), &homebrew("sops")).unwrap()
    }

    #[test]
    #[serial_test::serial]
    fn no_terminal_and_no_yes_never_upgrades() {
        let _env = crate::test_support::EnvGuard::new().remove(crate::ui::ASSUME_YES_ENV);
        assert!(!agrees(&Ui::new(false, false, false)));
        assert!(agrees(&Ui::new(false, false, false).with_yes_flag(true)));
    }

    #[test]
    #[serial_test::serial]
    fn an_interactive_run_asks_first() {
        let _env = crate::test_support::EnvGuard::new().remove(crate::ui::ASSUME_YES_ENV);
        assert!(!agrees(&Ui::scripted(vec![Answer::Yes(false)])));
        assert!(agrees(&Ui::scripted(vec![Answer::Yes(true)])));
    }

    #[test]
    fn the_prompt_shows_the_command_and_cargos_caveat() {
        let found = (0, 5, 1);
        let homebrew = prompt(&YUBIKEY_TAG, found, &homebrew("age-plugin-yubikey"));
        assert!(
            homebrew.starts_with("age-plugin-yubikey 0.5.1 is older than 0.6.0, which"),
            "{homebrew}"
        );
        assert!(
            homebrew.ends_with("Upgrade it now with `brew upgrade age-plugin-yubikey`?"),
            "{homebrew}"
        );
        assert!(!homebrew.contains("minutes"), "{homebrew}");
        let cargo = prompt(
            &YUBIKEY_TAG,
            found,
            &Installer::Cargo(Crate::named("some-crate")),
        );
        assert!(
            cargo.contains("Cargo compiles it from source, which can take minutes."),
            "{cargo}"
        );
        assert!(
            cargo.ends_with("`cargo install --locked some-crate`?"),
            "{cargo}"
        );
    }

    #[test]
    #[serial_test::serial]
    fn every_outcome_but_success_says_what_to_do() {
        let explain = |outcome: Upgrade| outcome.problem(&YUBIKEY_TAG, (0, 5, 1));
        assert_eq!(explain(Upgrade::Upgraded((0, 6, 0))), None);
        let still = |status| {
            explain(Upgrade::StillUnmet {
                command: "brew upgrade x".into(),
                status,
            })
            .unwrap()
        };
        assert!(
            still(Status::Outdated((0, 5, 2))).starts_with(
                "`brew upgrade x` ran, but age-plugin-yubikey is still 0.5.2; upgrade"
            )
        );
        assert!(
            still(Status::Unreadable("garbled".into()))
                .starts_with("`brew upgrade x` ran, but could not read the age-plugin-yubikey")
        );
        for (outcome, expected) in [
            (Upgrade::Declined("cmd".into()), "or `cmd`"),
            (Upgrade::NotManaged, "cannot tell how it was installed"),
            (
                Upgrade::Failed(Error::Validation("boom".into())),
                "boom), so upgrade",
            ),
        ] {
            let problem = explain(outcome).unwrap();
            assert!(problem.contains(expected), "{problem}");
            assert!(problem.contains("0.5.1 is older than 0.6.0"), "{problem}");
        }
    }

    /// Without a terminal to ask on, `sopsy decrypt` must still run.
    #[cfg(unix)]
    #[test]
    #[serial_test::serial]
    fn only_a_canceled_prompt_is_an_error() {
        let tools = crate::test_support::FakeTools::new();
        tools.version("sops", "3.11.0");
        let attempt =
            |answer| upgrade_outdated(&Ui::scripted(vec![answer]), &SOPS_POST_QUANTUM, (3, 11, 0));
        assert!(matches!(attempt(Answer::Cancel), Err(Error::Canceled)));
        assert!(matches!(
            attempt(Answer::NotShown),
            Ok(Upgrade::Failed(Error::Other(_)))
        ));
        assert!(matches!(
            attempt(Answer::Yes(false)),
            Ok(Upgrade::Declined(_))
        ));
        assert!(matches!(
            attempt(Answer::Yes(true)),
            Ok(Upgrade::Upgraded((9, 0, 0)))
        ));
    }

    /// The user upgraded sops in another terminal while the prompt was open.
    #[cfg(unix)]
    #[test]
    #[serial_test::serial]
    fn someone_elses_upgrade_is_not_recorded() {
        let tools = crate::test_support::FakeTools::new();
        tools.version("sops", "9.0.0");
        let ui = Ui::scripted(vec![Answer::Yes(true)]);
        let outcome = upgrade_outdated(&ui, &SOPS_POST_QUANTUM, (3, 11, 0)).unwrap();
        assert!(matches!(outcome, Upgrade::Upgraded((9, 0, 0))));
        let manifest = tools.repo().join("../config/deps-manifest.csv");
        assert!(!manifest.exists());
    }
}
