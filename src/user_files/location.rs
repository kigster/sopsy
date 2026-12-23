//! Where sopsy's per-user files live.

use std::ffi::OsString;
use std::path::PathBuf;

/// Environment variable that names the directory of sopsy's per-user files.
/// Only [`path`] reads it, so unlike `XDG_CONFIG_HOME` it moves neither the
/// `sops` keys file nor another program's settings.
pub(crate) const CONFIG_DIR_ENV: &str = "SOPSY_CONFIG_DIR";

/// The path of sopsy's per-user file `name`, whether or not it exists. `None`
/// when no absolute directory is known. A unit test must first point it into
/// the temp directory, and panics otherwise.
pub(crate) fn path(name: &str) -> Option<PathBuf> {
    let variable = |name: &str| std::env::var_os(name).filter(|value| !value.is_empty());
    let directory = directory(
        variable(CONFIG_DIR_ENV),
        variable("XDG_CONFIG_HOME"),
        crate::keystore::home_dir(),
    )?;
    let path = directory.join(name);
    crate::real_home_guard::assert_test_path(&path);
    Some(path)
}

/// `own`, else `sopsy` in `xdg_config_home` or in `home`'s `.config`.
///
/// A relative path would put the file inside whatever repository sopsy runs
/// in. A relative `own` therefore names no directory at all, and a relative
/// `xdg_config_home` is ignored, as the XDG Base Directory Specification asks
/// (<https://specifications.freedesktop.org/basedir-spec/latest/>).
fn directory(
    own: Option<OsString>,
    xdg_config_home: Option<OsString>,
    home: Option<PathBuf>,
) -> Option<PathBuf> {
    if let Some(own) = own {
        return Some(PathBuf::from(own)).filter(|own| own.is_absolute());
    }
    xdg_config_home
        .map(PathBuf::from)
        .filter(|config| config.is_absolute())
        .or_else(|| Some(home.filter(|home| home.is_absolute())?.join(".config")))
        .map(|config| config.join("sopsy"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resolve(own: Option<&str>, xdg: Option<&str>, home: Option<&str>) -> Option<PathBuf> {
        directory(
            own.map(OsString::from),
            xdg.map(OsString::from),
            home.map(PathBuf::from),
        )
    }

    #[test]
    fn sopsys_own_variable_wins_and_names_the_directory_itself() {
        assert_eq!(
            resolve(Some("/own"), Some("/xdg"), Some("/home/ada")),
            Some("/own".into())
        );
        assert_eq!(resolve(Some("own"), Some("/xdg"), Some("/home/ada")), None);
    }

    #[test]
    fn xdg_config_home_wins_over_home() {
        assert_eq!(
            resolve(None, Some("/xdg"), Some("/home/ada")),
            Some("/xdg/sopsy".into())
        );
    }

    #[test]
    fn an_unset_or_relative_xdg_config_home_means_dot_config() {
        for xdg in [None, Some("config")] {
            assert_eq!(
                resolve(None, xdg, Some("/home/ada")),
                Some("/home/ada/.config/sopsy".into())
            );
        }
    }

    #[test]
    fn without_an_absolute_directory_there_is_no_path() {
        assert_eq!(resolve(None, None, None), None);
        assert_eq!(resolve(None, Some("config"), Some("home")), None);
    }

    /// The environment is the developer's own here.
    #[test]
    #[serial_test::serial]
    fn a_unit_test_gets_a_path_in_the_temp_directory_or_none() {
        let resolve_with = |config_dir: &std::path::Path| {
            let original = std::env::var_os(CONFIG_DIR_ENV);
            // SAFETY: serialized via `#[serial]`; restored below.
            unsafe { std::env::set_var(CONFIG_DIR_ENV, config_dir) };
            let resolved = std::panic::catch_unwind(|| path("x.csv"));
            match original {
                Some(value) => unsafe { std::env::set_var(CONFIG_DIR_ENV, value) },
                None => unsafe { std::env::remove_var(CONFIG_DIR_ENV) },
            }
            resolved
        };
        let dir = assert_fs::TempDir::new().unwrap();
        assert_eq!(
            resolve_with(dir.path()).unwrap(),
            Some(dir.path().join("x.csv"))
        );
        assert!(resolve_with("/custom/config".as_ref()).is_err());
    }
}
