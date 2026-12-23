//! The keys that exist on this machine only.

use std::path::Path;

use super::identity::Flaw;
use super::{contents, files};
use crate::error::{Error, Result};

/// How the handle of a YubiKey starts. The key moves with the YubiKey.
const YUBIKEY_HANDLE: &str = "AGE-PLUGIN-YUBIKEY-";

/// Keys that would be lost with this machine.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct BoundKeys {
    /// Their public keys. One key may have more than one.
    pub public_keys: Vec<String>,
    /// Lines of the keys file with such a key and no public key noted above.
    pub unnamed_lines: Vec<usize>,
}

/// The Secure Enclave, keychain and plaintext keys of this machine. A YubiKey's
/// is not among them. A key sopsy does not know the kind of is.
pub fn keys_bound_to_this_machine() -> Result<BoundKeys> {
    let mut bound = bound_keys_in(&super::keys_file())?;
    let index = files::read(&super::keychain_index())?.unwrap_or_default();
    bound
        .public_keys
        .extend(super::keychain_keys_in(&String::from_utf8_lossy(&index)));
    Ok(bound)
}

fn bound_keys_in(keys_file: &Path) -> Result<BoundKeys> {
    let shown = keys_file.display();
    let contents = files::read(keys_file)
        .map_err(|err| Error::Validation(format!("cannot read {shown}: {err}")))?
        .unwrap_or_default();
    if contents::is_encrypted(&contents) {
        return Err(Error::Validation(format!(
            "{shown} is encrypted with a passphrase"
        )));
    }
    let mut bound = BoundKeys::default();
    for identity in contents::identities(&contents) {
        if identity.text().starts_with(YUBIKEY_HANDLE) {
            continue;
        }
        if identity.public_keys.is_empty() && identity.entry.flaw != Some(Flaw::NotAnIdentity) {
            bound.unnamed_lines.push(identity.entry.line);
        }
        bound.public_keys.extend(identity.public_keys);
    }
    Ok(bound)
}

#[cfg(test)]
mod tests {
    use super::super::identity::{sample_handle, sample_secret_key};
    use super::*;

    #[test]
    fn a_yubikey_is_not_bound_to_this_machine() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keys.txt");
        assert_eq!(bound_keys_in(&path).unwrap(), BoundKeys::default());
        std::fs::write(
            &path,
            format!(
                "# public key: age1se1mac\n# as a tag: age1tag1mac\n{}\n\
                 # public key: age1yubikey1mine\n{}\n# public key: age1plain\n{}\n{}\n",
                sample_handle("SE", 1),
                sample_handle("YUBIKEY", 2),
                sample_secret_key(3),
                sample_handle("SE", 4),
            ),
        )
        .unwrap();
        assert_eq!(
            bound_keys_in(&path).unwrap(),
            BoundKeys {
                public_keys: ["age1se1mac", "age1tag1mac", "age1plain"]
                    .map(String::from)
                    .to_vec(),
                unnamed_lines: vec![8],
            }
        );
        std::fs::write(&path, "age-encryption.org/v1\n").unwrap();
        let err = bound_keys_in(&path).unwrap_err();
        assert!(err.to_string().contains("passphrase"), "{err}");
    }
}
