//! Every place where `sops` or sopsy may find an age key of this machine.
//!
//! From `loadIdentities` and `loadAgeSSHIdentities` of `sops` 3.13:
//! <https://github.com/getsops/sops/blob/v3.13.3/age/keysource.go>.
//!
//! | Place | What sopsy does |
//! | --- | --- |
//! | `SOPS_AGE_KEY` | a doubt: sopsy does not look at it |
//! | `SOPS_AGE_KEY_CMD` | a doubt: sopsy never runs it to find out |
//! | `SOPS_AGE_KEY_FILE` | read |
//! | `sops/age/keys.txt` in `$XDG_CONFIG_HOME` (macOS too), `~/.config` or `~/Library/Application Support` | read |
//! | `SOPS_AGE_SSH_PRIVATE_KEY_FILE`, `SOPS_AGE_SSH_PRIVATE_KEY_CMD`, `~/.ssh/id_ed25519`, `~/.ssh/id_rsa` | not read |
//!
//! sopsy also keeps keys in vaults, such as the keychain and 1Password. Its lists
//! say which: see [`crate::hardware::vaults`].
//!
//! An SSH key opens only files for an `ssh-…` recipient, and sopsy never says
//! that such a recipient is elsewhere, so it does not have to look at them.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use super::{KEYS_FILE_ENV, SOPS_AGE_KEY_ENV, SOPS_AGE_KEY_FILE_ENV};
use crate::hardware::vaults::LISTS;
use crate::key_command::KEY_COMMAND_ENV;
use crate::user_files;

const KEYS_FILE_IN_CONFIG: &str = "sops/age/keys.txt";

/// Where the keys of this machine may be.
#[derive(Debug, Default)]
pub(crate) struct Sources {
    /// Every keys file, whether it exists or not.
    pub(crate) keys_files: Vec<PathBuf>,
    /// Every list of the keys in a vault, whether it exists or not.
    pub(crate) vault_lists: Vec<PathBuf>,
    /// Places sopsy does not look into, as a sentence for each.
    pub(crate) doubts: Vec<String>,
}

impl Sources {
    pub(super) fn of_user() -> Self {
        let sources = Self::in_environment(&|name| std::env::var_os(name));
        for path in sources.keys_files.iter().chain(&sources.vault_lists) {
            crate::real_home_guard::assert_test_path(path);
        }
        sources
    }

    /// Those that `variable` leads to, which returns an environment variable.
    pub(crate) fn in_environment(variable: &dyn Fn(&str) -> Option<OsString>) -> Self {
        let set = |name: &str| variable(name).filter(|value| !value.is_empty());
        let home = set("HOME").map(PathBuf::from).unwrap_or_else(|| ".".into());
        let in_config = |directory: &Path| directory.join(KEYS_FILE_IN_CONFIG);
        let mut sources = Self::default();
        for path in [
            set(KEYS_FILE_ENV).map(PathBuf::from),
            set(SOPS_AGE_KEY_FILE_ENV).map(PathBuf::from),
            set("XDG_CONFIG_HOME").map(|directory| in_config(Path::new(&directory))),
            Some(in_config(&home.join(".config"))),
            Some(in_config(&home.join("Library/Application Support"))),
        ]
        .into_iter()
        .flatten()
        {
            if !sources.keys_files.contains(&path) {
                sources.keys_files.push(path);
            }
        }
        // Each list may be beside a keys file or in sopsy's own directory.
        for name in LISTS {
            let beside = sources
                .keys_files
                .iter()
                .map(|file| file.with_file_name(name));
            let own = user_files::path_in(variable, name);
            sources.vault_lists.extend(beside.chain(own));
        }
        for (name, reason) in [
            (SOPS_AGE_KEY_ENV, "and sopsy does not look at it"),
            (KEY_COMMAND_ENV, "and sopsy does not run it"),
        ] {
            if set(name).is_some() {
                sources.doubts.push(format!(
                    "{name} is set, {reason}, so sopsy cannot tell which key it gives"
                ));
            }
        }
        sources
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_place_of_sops_is_covered() {
        let sources = Sources::in_environment(&|name| {
            Some(match name {
                "HOME" => "/home/ada".into(),
                "XDG_CONFIG_HOME" => "/xdg".into(),
                "SOPSY_KEYS_FILE" | "SOPS_AGE_KEY_FILE" => format!("/{name}").into(),
                _ => "/set".into(),
            })
        });
        assert_eq!(
            sources.keys_files,
            [
                "/SOPSY_KEYS_FILE",
                "/SOPS_AGE_KEY_FILE",
                "/xdg/sops/age/keys.txt",
                "/home/ada/.config/sops/age/keys.txt",
                "/home/ada/Library/Application Support/sops/age/keys.txt",
            ]
            .map(PathBuf::from)
        );
        for list in [
            "/sopsy-keychain.txt",
            "/vaults.txt",
            "/xdg/sops/age/sopsy-keychain.txt",
            "/set/vaults.txt",
        ] {
            assert!(sources.vault_lists.contains(&list.into()), "{list}");
        }
        assert_eq!(sources.doubts.len(), 2, "{sources:?}");
        assert!(!format!("{sources:?}").contains("KEY="), "a value is shown");
    }

    #[test]
    fn a_variable_that_is_empty_or_repeats_a_place_adds_nothing() {
        let sources = Sources::in_environment(&|name| match name {
            "HOME" => Some("/home/ada".into()),
            "XDG_CONFIG_HOME" => Some("/home/ada/.config".into()),
            _ => Some(OsString::new()),
        });
        assert_eq!(sources.keys_files.len(), 2);
        assert!(sources.doubts.is_empty());
    }
}
