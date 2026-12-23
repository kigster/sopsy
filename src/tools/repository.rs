//! What the recipients of a repository need from the installed tools.

use std::path::Path;

use super::requirement::{Requirement, SOPS_POST_QUANTUM, YUBIKEY_TAG, tag_helpers_for};
use crate::error::Result;
use crate::sops::{SOPS_CONFIG_FILE, lists_post_quantum_recipient, read_repo_file};
use crate::{hardware::yubikey, keystore};

/// Everything `<repo>/.sops.yaml` needs from this machine:
///
/// - sops, for a post-quantum recipient;
/// - age's helper plugins, for a tag recipient;
/// - `age-plugin-yubikey`, for a tag recipient whose key is on the user's own
///   YubiKey. Encrypting to a teammate's does not use it.
pub fn requirements(repo: &Path) -> Result<Vec<Requirement>> {
    let mut needed = Vec::new();
    if lists_post_quantum_recipient(repo)? {
        needed.push(SOPS_POST_QUANTUM);
    }
    needed.extend(encrypting_needs(repo)?);
    needed.extend(own_yubikey_needs(repo)?);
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

/// What decrypting `<repo>`'s files with the user's own YubiKey needs: nothing
/// unless `.sops.yaml` lists a tag recipient whose identity is in the user's
/// keys file. Reads files only.
pub fn own_yubikey_needs(repo: &Path) -> Result<Option<Requirement>> {
    let own = own_yubikey_tag_keys();
    if own.is_empty() {
        return Ok(None);
    }
    let listed = read_repo_file(repo, SOPS_CONFIG_FILE)?.unwrap_or_default();
    Ok(own
        .iter()
        .any(|key| listed.contains(key))
        .then_some(YUBIKEY_TAG))
}

/// The user's own tag recipients that live on a YubiKey.
pub fn own_yubikey_tag_keys() -> Vec<String> {
    keystore::recipients_of(yubikey::IDENTITY_PREFIX)
        .into_iter()
        .filter(|key| tag_helpers_for(key).is_some())
        .collect()
}
