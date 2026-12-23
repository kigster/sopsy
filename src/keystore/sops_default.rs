//! The keys file `sops` reads without being told to. It always reads it,
//! whatever else it is given: `loadIdentities` in
//! <https://github.com/getsops/sops/blob/v3.13.3/age/keysource.go>.

use std::path::{Path, PathBuf};

/// The default keys files of `sops`: below `XDG_CONFIG_HOME` when that is set,
/// on macOS too since 3.9, and else the one [`super::default_keys_file`] names.
fn defaults_of_sops() -> (PathBuf, Option<PathBuf>) {
    let below_xdg = std::env::var_os("XDG_CONFIG_HOME")
        .filter(|directory| !directory.is_empty())
        .map(|directory| PathBuf::from(directory).join("sops/age/keys.txt"));
    (super::default_keys_file(), below_xdg)
}

/// Whether `sops` reads `path` without being told to, whatever its version.
pub(super) fn is_surely_read_by_sops(path: &Path) -> bool {
    let (platform, below_xdg) = defaults_of_sops();
    let is_certain = match &below_xdg {
        None => true,
        // An older `sops` on macOS does not look at the variable.
        Some(below_xdg) => !cfg!(target_os = "macos") || *below_xdg == platform,
    };
    super::home_dir().is_some() && is_certain && path == platform
}

/// Whether `sops` may read `path` without being told to.
pub(super) fn may_be_read_by_sops(path: &Path) -> bool {
    let (platform, below_xdg) = defaults_of_sops();
    path == platform || below_xdg.is_some_and(|below_xdg| path == below_xdg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::EnvGuard;

    #[test]
    #[serial_test::serial]
    fn a_variable_can_move_the_default() {
        let dir = tempfile::tempdir().unwrap();
        let env = EnvGuard::with_user_files_in(dir.path())
            .set("HOME", dir.path())
            .remove("XDG_CONFIG_HOME");
        let platform = super::super::default_keys_file();
        assert!(is_surely_read_by_sops(&platform) && may_be_read_by_sops(&platform));
        assert!(!may_be_read_by_sops(&dir.path().join("own.txt")));

        let elsewhere = dir.path().join("elsewhere");
        let _env = env.set("XDG_CONFIG_HOME", &elsewhere);
        let moved = elsewhere.join("sops/age/keys.txt");
        assert!(may_be_read_by_sops(&moved));
        // Only an older `sops` on macOS still reads the other one.
        assert_eq!(is_surely_read_by_sops(&moved), !cfg!(target_os = "macos"));
        assert!(!is_surely_read_by_sops(&platform));
    }
}
