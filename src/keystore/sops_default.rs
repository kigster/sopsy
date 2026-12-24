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

/// The default keys file of the installed `sops`, if it is 3.8.1 or newer.
pub(super) fn path_read_by_sops() -> PathBuf {
    let (platform, below_xdg) = defaults_of_sops();
    let path = below_xdg.unwrap_or(platform);
    crate::real_home_guard::assert_test_path(&path);
    path
}

/// Whether `sops` 3.8.1 or newer reads `path` without being told to.
pub(super) fn is_read_by_sops(path: &Path) -> bool {
    let (platform, below_xdg) = defaults_of_sops();
    is_same_file(path, &below_xdg.unwrap_or(platform))
}

/// Whether `sops` reads `path` without being told to, whatever its version.
pub(super) fn is_surely_read_by_sops(path: &Path) -> bool {
    let (platform, below_xdg) = defaults_of_sops();
    let is_certain = match &below_xdg {
        None => true,
        // An older `sops` on macOS does not look at the variable.
        Some(below_xdg) => !cfg!(target_os = "macos") || *below_xdg == platform,
    };
    // Go refuses a relative `XDG_CONFIG_HOME`, and `sops` then reads no default.
    super::home_dir().is_some()
        && platform.is_absolute()
        && is_certain
        && is_same_file(path, &platform)
}

/// Whether the two are one file, under one name or through a link.
fn is_same_file(one: &Path, other: &Path) -> bool {
    one == other
        || matches!(
            (std::fs::canonicalize(one), std::fs::canonicalize(other)),
            (Ok(one), Ok(other)) if one == other
        )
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
        assert!(is_surely_read_by_sops(&platform) && is_read_by_sops(&platform));
        assert_eq!(path_read_by_sops(), platform);
        let own = dir.path().join("own.txt");
        assert!(!is_surely_read_by_sops(&own) && !is_read_by_sops(&own));

        let elsewhere = dir.path().join("elsewhere");
        let _env = env.set("XDG_CONFIG_HOME", &elsewhere);
        let moved = elsewhere.join("sops/age/keys.txt");
        assert!(is_read_by_sops(&moved) && !is_read_by_sops(&platform));
        assert_eq!(path_read_by_sops(), moved);
        // Only an older `sops` on macOS still reads the other one.
        assert_eq!(is_surely_read_by_sops(&moved), !cfg!(target_os = "macos"));
        assert!(!is_surely_read_by_sops(&platform));
    }

    #[cfg(unix)]
    #[test]
    #[serial_test::serial]
    fn another_name_of_the_default_is_the_default() {
        let dir = tempfile::tempdir().unwrap();
        let _env = EnvGuard::with_user_files_in(dir.path())
            .set("HOME", dir.path())
            .remove("XDG_CONFIG_HOME");
        let platform = super::super::default_keys_file();
        let parent = platform.parent().unwrap();
        std::fs::create_dir_all(parent).unwrap();
        std::fs::write(&platform, "").unwrap();
        let link = dir.path().join("link.txt");
        std::os::unix::fs::symlink(&platform, &link).unwrap();
        for other_name in [link, parent.join("../age/keys.txt")] {
            assert!(is_surely_read_by_sops(&other_name), "{other_name:?}");
            assert!(is_read_by_sops(&other_name), "{other_name:?}");
        }
    }

    /// Go refuses such a path, so `sops` reads no default keys file then.
    #[cfg(not(target_os = "macos"))]
    #[test]
    #[serial_test::serial]
    fn a_relative_config_home_leaves_nothing_sure() {
        let dir = tempfile::tempdir().unwrap();
        let _env = EnvGuard::with_user_files_in(dir.path())
            .set("HOME", dir.path())
            .set("XDG_CONFIG_HOME", "relative");
        assert!(!is_surely_read_by_sops(&super::super::default_keys_file()));
    }
}
