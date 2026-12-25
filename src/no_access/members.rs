//! The members of the project a file is in.

use std::path::Path;

use crate::config::{CONFIG_FILE_NAME, Config, Recipient};
use crate::keystore::canonical_public_key;

/// Those in the `.sopsy.yml` above `path`, up to the root of its repository.
/// `None` without one that can be read. They are only used to name keys, so the
/// checksum is not checked.
pub(super) fn of_project(path: &Path) -> Option<Vec<Recipient>> {
    let absolute = std::path::absolute(path).ok()?;
    for directory in absolute.ancestors() {
        let config = directory.join(CONFIG_FILE_NAME);
        if config.symlink_metadata().is_ok() {
            return Some(Config::load_unverified(config).ok()?.0.recipients);
        }
        if directory.join(".git").exists() {
            break;
        }
    }
    None
}

/// The member whose key `public_key` is, an active one before a pending one.
pub(super) fn owner_of<'a>(members: &'a [Recipient], public_key: &str) -> Option<&'a Recipient> {
    let wanted = canonical_public_key(public_key);
    let has_it = |member: &&Recipient| canonical_public_key(&member.public_key) == wanted;
    members
        .iter()
        .filter(has_it)
        .min_by_key(|member| member.is_pending())
}
