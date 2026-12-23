//! sopsy's own files in the user's config directory: `$XDG_CONFIG_HOME/sopsy/`,
//! or `~/.config/sopsy/`, on macOS too. `SOPSY_CONFIG_DIR` names another.
//!
//! - [`path`] names a file there.
//! - [`append_row`] adds one row to a CSV file, creating it privately.
//! - [`create_private_directory`] makes a directory there.
//! - [`prepare_directory_of`] comes before any other kind of write.
//! - [`records`] reads a CSV file back, keeping what it cannot parse.
//!
//! These files are outside every repository and only the user controls them, so
//! they may be symlinks, like the per-user keys file.

mod csv;
mod location;

pub(crate) use csv::{Record, append_row, create_private_directory, prepare_directory_of, records};
#[cfg(test)]
pub(crate) use location::CONFIG_DIR_ENV;
pub(crate) use location::{path, path_in};
