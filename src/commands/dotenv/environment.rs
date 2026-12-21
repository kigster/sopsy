//! Which inherited environment variables `sopsy dotenv` passes on, decided by
//! `.sopsy.yml`'s `dotenv.environment` lists ([`crate::env_policy`]).

use std::ffi::OsString;

use crate::config::{CONFIG_FILE_NAME, Config};
use crate::env_policy::EnvironmentLists;
use crate::error::{Error, Result};

/// Which inherited variables `sopsy dotenv run` hands to `/bin/sh`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Inheritance {
    /// The default: only the allowlisted ones.
    Allowlisted,
    /// `--with-current-env`: all of them except the disallowlisted ones.
    AllButDisallowed,
    /// `--with-current-env --ignore-disallow-list`: all of them.
    Everything,
}

impl Inheritance {
    /// The mode the `dotenv run` flags select.
    pub fn from_flags(with_current_env: bool, ignore_disallow_list: bool) -> Self {
        match (with_current_env, ignore_disallow_list) {
            (false, _) => Self::Allowlisted,
            (true, false) => Self::AllButDisallowed,
            (true, true) => Self::Everything,
        }
    }
}

/// The lists that apply to `mode`. A `.sopsy.yml` that cannot be read (a
/// failed integrity check, overlapping lists, a symlink) gets a warning and
/// the default lists, except under [`Inheritance::AllButDisallowed`]:
/// there the defaults would drop the repository's disallowlist and pass the
/// very variables it holds back, so the command is refused.
pub fn lists_for(mode: Inheritance) -> Result<EnvironmentLists> {
    match configured_lists() {
        Ok(lists) => Ok(lists),
        Err(err) if mode == Inheritance::AllButDisallowed => Err(Error::Validation(format!(
            "{err}\n--with-current-env passes your environment minus the disallowlist in \
             {CONFIG_FILE_NAME}, which could not be read; fix {CONFIG_FILE_NAME} \
             (`sopsy doctor` reports it), or add --ignore-disallow-list to pass everything"
        ))),
        Err(err) => {
            crate::ui::stderr::warn(format!(
                "{err}; using the default dotenv.environment allowlist"
            ));
            Ok(EnvironmentLists::default())
        }
    }
}

/// The repository's `dotenv.environment` lists; the defaults outside a
/// repository, without a `.sopsy.yml`, or when it sets none.
fn configured_lists() -> Result<EnvironmentLists> {
    let Ok(repo) = crate::commands::recipient::current_repo_root() else {
        return Ok(EnvironmentLists::default());
    };
    // `symlink_metadata`, not `exists`: a dangling link must reach
    // `Config::load_from_dir`, which refuses it, rather than read as no config.
    if repo.join(CONFIG_FILE_NAME).symlink_metadata().is_err() {
        return Ok(EnvironmentLists::default());
    }
    let config = Config::load_from_dir(&repo)?;
    Ok(config.dotenv.map(|p| p.environment).unwrap_or_default())
}

/// The inherited `vars` that `mode` passes on, or `None` for all of them
/// unchanged. A name that is not UTF-8 matches no entry: it is dropped by the
/// allowlist and kept by the disallowlist.
pub fn inherited(
    mode: Inheritance,
    lists: &EnvironmentLists,
    vars: impl Iterator<Item = (OsString, OsString)>,
) -> Option<Vec<(OsString, OsString)>> {
    let name_of = |key: &OsString| key.to_str().map(str::to_owned);
    match mode {
        Inheritance::Everything => None,
        Inheritance::Allowlisted => Some(
            vars.filter(|(key, _)| name_of(key).is_some_and(|name| lists.allows(&name)))
                .collect(),
        ),
        Inheritance::AllButDisallowed => Some(
            vars.filter(|(key, _)| !name_of(key).is_some_and(|name| lists.disallows(&name)))
                .collect(),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(pairs: &[&str]) -> Vec<(OsString, OsString)> {
        pairs
            .iter()
            .map(|name| (OsString::from(name), OsString::from("v")))
            .collect()
    }

    fn names(vars: Option<Vec<(OsString, OsString)>>) -> Vec<String> {
        vars.unwrap()
            .into_iter()
            .map(|(k, _)| k.into_string().unwrap())
            .collect()
    }

    fn lists() -> EnvironmentLists {
        EnvironmentLists {
            allowlist: vec!["PATH".into(), "LC_*".into()],
            disallowlist: vec!["AWS_*".into()],
        }
    }

    #[test]
    fn the_flags_select_the_mode() {
        assert_eq!(
            Inheritance::from_flags(false, false),
            Inheritance::Allowlisted
        );
        assert_eq!(
            Inheritance::from_flags(true, false),
            Inheritance::AllButDisallowed
        );
        assert_eq!(Inheritance::from_flags(true, true), Inheritance::Everything);
    }

    #[test]
    fn by_default_only_allowlisted_variables_pass() {
        let vars = env(&["PATH", "LC_ALL", "EDITOR", "AWS_SECRET_ACCESS_KEY"]);
        let passed = inherited(Inheritance::Allowlisted, &lists(), vars.into_iter());
        assert_eq!(names(passed), ["PATH", "LC_ALL"]);
    }

    #[test]
    fn with_current_env_everything_but_the_disallowlist_passes() {
        let vars = env(&["PATH", "EDITOR", "AWS_SECRET_ACCESS_KEY"]);
        let passed = inherited(Inheritance::AllButDisallowed, &lists(), vars.into_iter());
        assert_eq!(names(passed), ["PATH", "EDITOR"]);
    }

    #[test]
    fn ignoring_the_disallowlist_passes_the_environment_unchanged() {
        let vars = env(&["AWS_SECRET_ACCESS_KEY"]);
        assert_eq!(
            inherited(Inheritance::Everything, &lists(), vars.into_iter()),
            None
        );
    }
}
