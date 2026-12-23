//! sopsy remembers the projects it is used in, so a later release can rotate a
//! member's key in all of them.
//!
//! After a command succeeds in a project, [`remember_current`] looks the
//! project up in `projects.csv` ([`crate::user_files`]), adds it when it is new
//! and drops the projects that are gone. A project is a git repository with a
//! `.sopsy.yml`, listed by the root of its main checkout.
//!
//! It is silent, starts no process and can never fail the command.
//! `SOPSY_REMEMBER_PROJECTS=0` turns it off, and so does `CI`.

use std::ffi::OsStr;
use std::path::Path;

use crate::cli::Command;
use crate::config::CONFIG_FILE_NAME;

mod checkout;
mod list;
mod mounts;

/// Environment variable that turns the list off when it is `0`.
const REMEMBER_PROJECTS_ENV: &str = "SOPSY_REMEMBER_PROJECTS";

/// The list's name in sopsy's config directory.
const LIST_FILE_NAME: &str = "projects.csv";

/// Whether `command` works on a repository, so running it means the current
/// one uses sopsy.
pub(crate) fn used_by(command: &Command) -> bool {
    !matches!(
        command,
        Command::Completion(_)
            | Command::Deps(_)
            | Command::Enclave(_)
            | Command::Keys(_)
            | Command::ListSupportedTypes
            | Command::Yubikey(_)
    )
}

/// Add the project in the current directory to the list, unless it is there,
/// and drop the ones that are gone. Outside a project it does nothing. Any
/// failure is ignored: the command has done its work, and the next one tries
/// again.
pub(crate) fn remember_current() {
    if !enabled(
        std::env::var_os("CI").as_deref(),
        std::env::var_os(REMEMBER_PROJECTS_ENV).as_deref(),
    ) {
        return;
    }
    let Ok(directory) = std::env::current_dir() else {
        return;
    };
    let Some(project) = checkout::main_checkout(&directory).filter(|root| is_project(root)) else {
        return;
    };
    if let Some(file) = crate::user_files::path(LIST_FILE_NAME) {
        let _ = list::update(&file, &project, &mounts::MountTable::read);
    }
}

fn enabled(ci: Option<&OsStr>, remember_projects: Option<&OsStr>) -> bool {
    ci.is_none_or(OsStr::is_empty) && remember_projects.is_none_or(|value| value != "0")
}

fn is_project(root: &Path) -> bool {
    root.join(CONFIG_FILE_NAME).symlink_metadata().is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[test]
    fn ci_and_the_off_switch_disable_the_list() {
        let enabled = |ci: Option<&str>, remember: Option<&str>| {
            enabled(ci.map(OsStr::new), remember.map(OsStr::new))
        };
        assert!(enabled(None, None));
        assert!(enabled(Some(""), Some("1")));
        assert!(!enabled(Some("true"), None));
        assert!(!enabled(None, Some("0")));
    }

    #[test]
    fn only_commands_that_work_on_a_repository_count() {
        let used = |line: &[&str]| {
            let words = std::iter::once("sopsy").chain(line.iter().copied());
            used_by(&crate::cli::Cli::try_parse_from(words).unwrap().command)
        };
        for line in [
            &["decrypt", ".env.encrypted"][..],
            &["run", "true"],
            &["doctor"],
            &["init"],
            &["recipient", "list"],
        ] {
            assert!(used(line), "{line:?}");
        }
        for line in [
            &["completion", "zsh"][..],
            &["types"],
            &["deps"],
            &["yubikey", "--list"],
            &["enclave", "--help"],
        ] {
            assert!(!used(line), "{line:?}");
        }
    }
}
