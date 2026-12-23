//! What an earlier `sopsy init` left in `.sopsy.yml`, read before anything
//! changes.

use std::path::Path;

use crate::config::{CONFIG_FILE_NAME, Config};
use crate::error::{Error, Result};

/// The `.sopsy.yml` found in the repository.
pub(super) enum Existing {
    /// There is none.
    Nothing,
    /// It can be read.
    Config(Box<Config>),
    /// It cannot, and `--overwrite` was given.
    Unreadable(Error),
}

/// Look at the `.sopsy.yml` in `root`.
///
/// Without `overwrite`, a file that cannot be read in full is an error, so
/// `init` never replaces what it did not understand. So is one that fails its
/// checksum: like every other command, `init` leaves accepting an edit made
/// outside sopsy to `sopsy doctor`.
pub(super) fn find(root: &Path, overwrite: bool) -> Result<Existing> {
    let path = root.join(CONFIG_FILE_NAME);
    match Config::load_unverified(&path) {
        Ok((config, _)) if overwrite => Ok(Existing::Config(Box::new(config))),
        Ok(_) => Ok(Existing::Config(Box::new(Config::load(&path)?))),
        Err(Error::FileNotFound(_)) => Ok(Existing::Nothing),
        Err(error) if overwrite => match std::fs::read(&path) {
            Ok(_) => Ok(Existing::Unreadable(error)),
            // Missing permissions: there would be no copy, and no way to write.
            Err(_) => Err(error),
        },
        Err(error) => Err(Error::Validation(format!(
            "{error}\nNothing was changed. Correct the file, or upgrade sopsy if a newer version \
             wrote it. `sopsy init --overwrite` replaces it, and everything in it is lost"
        ))),
    }
}
