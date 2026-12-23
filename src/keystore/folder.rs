//! The folder of the keys file, and of a list kept beside it.
//!
//! sopsy closes to others only the folder `sops` reads its keys from by
//! default, and a folder it creates. One that `SOPSY_KEYS_FILE` or
//! `SOPS_AGE_KEY_FILE` names may be shared, so its mode stays.

use std::path::{Path, PathBuf};

use crate::error::{Error, Result};

/// The mode that lets only the owner in.
const PRIVATE: u32 = 0o700;

/// Make the directory of the keys file, or of a file beside it, ready to write.
pub(crate) fn prepare_directory_of(path: &Path) -> Result<()> {
    make_directory_usable(path)?;
    if let Some(directory) = path.parent().filter(|directory| is_own(directory)) {
        restrict(directory, PRIVATE);
    }
    Ok(())
}

/// Create the directory of `path` if it is missing, private, and give its owner
/// access if they have none. Others keep the access they have: they may share
/// it. For a check before a key is made; saving one uses
/// [`prepare_directory_of`].
pub(crate) fn make_directory_usable(path: &Path) -> Result<()> {
    let is_new = path.parent().is_some_and(|parent| !parent.exists());
    let Some(directory) = create_directory_of(path)? else {
        return Ok(());
    };
    if is_new {
        restrict(directory, PRIVATE);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(metadata) = std::fs::metadata(directory) {
            let mode = metadata.permissions().mode();
            if mode & PRIVATE != PRIVATE {
                restrict(directory, mode | PRIVATE);
            }
        }
    }
    Ok(())
}

/// Whether `directory` is the one of the default keys file, however it is
/// spelled.
pub(super) fn is_own(directory: &Path) -> bool {
    let real =
        |path: &Path| -> PathBuf { path.canonicalize().unwrap_or_else(|_| path.to_path_buf()) };
    super::default_keys_file()
        .parent()
        .is_some_and(|own| real(own) == real(directory))
}

/// The directory of `path`, created with its parents if needed.
fn create_directory_of(path: &Path) -> Result<Option<&Path>> {
    crate::real_home_guard::refuse_write(path)?;
    let Some(directory) = path.parent() else {
        return Ok(None);
    };
    std::fs::create_dir_all(directory).map_err(|err| {
        Error::Validation(format!(
            "cannot create the folder {}: {err}",
            directory.display()
        ))
    })?;
    Ok(Some(directory))
}

/// Restrict `path` to `mode` on Unix; a no-op elsewhere.
pub(super) fn restrict(path: &Path, mode: u32) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(metadata) = std::fs::metadata(path) {
            let mut perms = metadata.permissions();
            perms.set_mode(mode);
            let _ = std::fs::set_permissions(path, perms);
        }
    }
    #[cfg(not(unix))]
    let _ = (path, mode);
}
