//! What to say when a file cannot be opened.
//!
//! `sops` answers with the whole public key of every recipient, and a
//! post-quantum one is about 2,000 characters.
//!
//! - [`refusal`] is sopsy's own message, for when none of the keys of this
//!   machine is on the list of the file, after `sops` failed to open it. It
//!   reads files only, and says nothing when sopsy cannot tell, or when a
//!   plugin gave a reason of its own.
//! - [`refusal_before_editing`] is the same before `sops edit`, whose words go
//!   straight to the terminal.
//! - [`with_short_keys`] keeps what `sops` said, with each long key shortened.
//!
//! `--verbose` turns both off.

use std::path::Path;

use crate::access::EncryptedFile;
use crate::commands::recipient::system_username;
use crate::error::Error;
use crate::keystore::KeysHere;
use crate::ui::is_verbose;

mod members;
mod message;
mod shorten;
mod situation;

/// The error to give in place of `said` by `sops`, which could not open
/// `file`, when it is surely not encrypted for any key here.
pub(crate) fn refusal(file: &Path, said: &str) -> Option<Error> {
    // A plugin that failed has its own reason, such as a missing Enclave key.
    if said.contains("plugin") {
        return None;
    }
    diagnose(file).map(|(error, _)| error)
}

/// [`refusal`] before `sops` starts, only when no key rests on a comment that
/// may be stale: sopsy must not refuse a file that `sops` could open.
pub(crate) fn refusal_before_editing(file: &Path) -> Option<Error> {
    diagnose(file)
        .filter(|(_, keys)| !keys.relies_on_a_comment())
        .map(|(error, _)| error)
}

fn diagnose(file: &Path) -> Option<(Error, KeysHere)> {
    if is_verbose() {
        return None;
    }
    let encrypted = EncryptedFile::read(file)?;
    // Another kind of key, or a group of them, may be the user's way in.
    if encrypted.has_key_groups || !encrypted.other_keys.is_empty() {
        return None;
    }
    let members = members::of_project(file);
    let keys = KeysHere::current();
    let situation = situation::of(
        &encrypted.recipients,
        members.as_deref().unwrap_or_default(),
        system_username().as_deref(),
        &|key| keys.holds(key),
    )?;
    let text = message::render(
        file,
        &situation,
        &encrypted.age_groups.concat(),
        members.as_deref(),
    );
    Some((Error::Other(anyhow::anyhow!(text)), keys))
}

/// `message` of `sops` with each long public key replaced by its start, and the
/// name of the member it belongs to in the project of `path`.
pub(crate) fn with_short_keys(message: &str, path: &Path) -> String {
    if is_verbose() {
        return message.to_string();
    }
    shorten::keys_in(message, || members::of_project(path).unwrap_or_default())
}
