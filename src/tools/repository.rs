//! What the recipients of a repository need from the installed tools.

use std::path::Path;

use super::requirement::{
    ENCLAVE_TAG, Requirement, SOPS_POST_QUANTUM, YUBIKEY_TAG, tag_helpers_for,
};
use crate::error::Result;
use crate::hardware::{enclave, yubikey};
use crate::keystore;
use crate::sops::{SOPS_CONFIG_FILE, lists_post_quantum_recipient, read_repo_file};

/// Everything `<repo>/.sops.yaml` needs from this machine:
///
/// - sops, for a post-quantum recipient;
/// - age's helper plugins, for a tag recipient;
/// - `age-plugin-yubikey` or `age-plugin-se`, for a tag recipient whose key is
///   the user's own. Encrypting to a teammate's does not use it.
pub fn requirements(repo: &Path) -> Result<Vec<Requirement>> {
    let mut needed = Vec::new();
    if lists_post_quantum_recipient(repo)? {
        needed.push(SOPS_POST_QUANTUM);
    }
    needed.extend(encrypting_needs(repo)?);
    needed.extend(own_key_needs(repo)?);
    Ok(needed)
}

/// What encrypting to the tag recipients of `<repo>/.sops.yaml` needs.
pub fn encrypting_needs(repo: &Path) -> Result<Option<Requirement>> {
    Ok(tag_helpers_for(
        &read_repo_file(repo, SOPS_CONFIG_FILE)?.unwrap_or_default(),
    ))
}

/// What re-keying `<repo>` needs once the public keys `added` are in its
/// `.sops.yaml` and `removed` is not.
pub fn rekeying_needs(
    repo: &Path,
    added: &[&str],
    removed: Option<&str>,
) -> Result<Option<Requirement>> {
    let mut listed = read_repo_file(repo, SOPS_CONFIG_FILE)?.unwrap_or_default();
    if let Some(removed) = removed {
        listed = listed.replace(removed, "");
    }
    Ok(tag_helpers_for(&format!("{listed} {}", added.join(" "))))
}

/// The plugins that decrypt with a tag key, and how their identities start.
const PLUGINS: [(&str, Requirement); 2] = [
    (yubikey::IDENTITY_PREFIX, YUBIKEY_TAG),
    (enclave::IDENTITY_PREFIX, ENCLAVE_TAG),
];

/// What decrypting `<repo>`'s files with the user's own hardware keys needs:
/// the plugin of each tag recipient in `.sops.yaml` whose identity is in the
/// user's keys file. Only this machine can tell, since a recipient does not
/// say which plugin version its owner has. Reads files only.
pub fn own_key_needs(repo: &Path) -> Result<Vec<Requirement>> {
    let own = PLUGINS.map(|(prefix, needed)| (own_tag_keys(prefix), needed));
    if own.iter().all(|(keys, _)| keys.is_empty()) {
        return Ok(Vec::new());
    }
    let listed = read_repo_file(repo, SOPS_CONFIG_FILE)?.unwrap_or_default();
    Ok(own
        .into_iter()
        .filter(|(keys, _)| keys.iter().any(|key| listed.contains(key)))
        .map(|(_, needed)| needed)
        .collect())
}

/// Whether the user's keys file holds a tag key of either plugin.
pub fn owns_tag_key() -> bool {
    PLUGINS
        .iter()
        .any(|(prefix, _)| !own_tag_keys(prefix).is_empty())
}

/// The user's own tag recipients whose identities start with `identity_prefix`.
fn own_tag_keys(identity_prefix: &str) -> Vec<String> {
    keystore::recipients_of(identity_prefix)
        .into_iter()
        .filter(|key| tag_helpers_for(key).is_some())
        .collect()
}
