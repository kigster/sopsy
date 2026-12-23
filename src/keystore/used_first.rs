//! Which of the user's keys `sops` uses for a file, when it is on a YubiKey.
//!
//! A file holds its data key once for each recipient, and `sops` tries them in
//! the order of the file, age keys before the other kinds, until one opens
//! (`decryptKeyGroup` in <https://github.com/getsops/sops/blob/v3.13.3/sops.go>).
//! For each it offers all of the user's identities, and one for another recipient
//! does nothing: the YubiKey plugin does not even connect. So the first recipient
//! that is a key of the user's decides, and not the order of the keys file.
//!
//! With several key groups `sops` opens every one of them.

use std::path::{Path, PathBuf};

use super::{
    SOPS_AGE_KEY_ENV, SOPS_AGE_KEY_FILE_ENV, canonical_public_key, contents, default_keys_file,
    files, keys_file, public_key,
};
use crate::access::EncryptedFile;
use crate::hardware::yubikey::IDENTITY_PREFIX as YUBIKEY_HANDLE;
use crate::hardware::yubikey_touch::Policies;
use crate::hardware::{vaults, yubikey};
use crate::key_command;

/// Changes the order in which `sops` tries the kinds of keys.
const DECRYPTION_ORDER_ENV: &str = "SOPS_DECRYPTION_ORDER";

/// A YubiKey key that `sops` uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct YubikeyUse {
    pub(crate) policies: Policies,
    /// False when another key may open the file first.
    pub(crate) is_certain: bool,
}

/// The YubiKey key that `sops` uses to open `file`. `None` when it uses another
/// of the user's keys, or sopsy cannot read the file. Starts no process.
pub(crate) fn yubikey_used_for(file: &Path) -> Option<YubikeyUse> {
    let keys = Offered::to_sops();
    if keys.on_yubikey.is_empty() {
        return None;
    }
    keys.yubikey_for(&EncryptedFile::read(file)?)
}

struct OnYubikey {
    handle: String,
    /// Public keys the comments give it, canonical.
    noted: Vec<String>,
    policies: Policies,
}

/// The user's keys that `sops` gets.
#[derive(Default)]
struct Offered {
    on_yubikey: Vec<OnYubikey>,
    /// Public keys of the others, canonical.
    elsewhere: Vec<String>,
    /// Whether there may be more, of which sopsy does not know the public key.
    may_be_more: bool,
    /// Whether `sops` may try another kind of key before age.
    is_order_changed: bool,
}

impl Offered {
    fn to_sops() -> Self {
        let is_set = |name| std::env::var_os(name).is_some_and(|value| !value.is_empty());
        let mut offered = Self {
            may_be_more: is_set(SOPS_AGE_KEY_ENV) || key_command::is_users_own(),
            is_order_changed: is_set(DECRYPTION_ORDER_ENV),
            ..Self::default()
        };
        if let Some(keys) = std::env::var_os(SOPS_AGE_KEY_ENV) {
            offered.add_file(one_key_per_line(&keys.to_string_lossy()).as_bytes());
        }
        for path in keys_files_of_sops() {
            match files::read(&path) {
                Ok(contents) => offered.add_file(&contents.unwrap_or_default()),
                Err(_) => offered.may_be_more = true,
            }
        }
        // With a key in the variable, sopsy offers none from a vault.
        if std::env::var_os(SOPS_AGE_KEY_ENV).is_none() {
            match vaults::public_keys() {
                Ok(keys) => offered
                    .elsewhere
                    .extend(keys.iter().map(|key| canonical_public_key(key))),
                Err(_) => offered.may_be_more = true,
            }
        }
        offered
    }

    fn add_file(&mut self, contents: &[u8]) {
        self.may_be_more |= contents::is_encrypted(contents);
        for one in contents::identities(contents) {
            if !one.is_usable() {
                continue;
            }
            let noted = one.public_keys.iter().map(|key| canonical_public_key(key));
            if one.text().starts_with(YUBIKEY_HANDLE) {
                self.on_yubikey.push(OnYubikey {
                    handle: one.text().to_string(),
                    noted: noted.collect(),
                    policies: Policies::from_comments(one.own_comments()),
                });
            } else {
                self.may_be_more |= one.public_keys.is_empty();
                self.elsewhere.extend(noted);
            }
        }
    }

    fn yubikey_for(&self, file: &EncryptedFile) -> Option<YubikeyUse> {
        let mut used = file
            .age_groups
            .iter()
            .filter_map(|group| self.first_in(group, file));
        let first = used.next()?;
        // With several groups, the one that asks for a touch matters.
        let asks = |one: &YubikeyUse| one.policies.touch != Some(yubikey::TouchPolicy::Never);
        if asks(&first) {
            return Some(first);
        }
        Some(used.find(asks).unwrap_or(first))
    }

    fn first_in(&self, group: &[String], file: &EncryptedFile) -> Option<YubikeyUse> {
        let mut is_certain = !(self.is_order_changed && !file.other_keys.is_empty());
        for recipient in group {
            let proven =
                |key: &&OnYubikey| public_key::yubikey_handle_is_for(&key.handle, recipient);
            // One key may be listed twice, and only one of them with policies.
            let mut listed = self.on_yubikey.iter().filter(proven);
            let has_policies = |key: &&OnYubikey| key.policies.touch.is_some();
            if let Some(key) = listed.clone().find(has_policies).or_else(|| listed.next()) {
                return Some(YubikeyUse {
                    policies: key.policies,
                    is_certain,
                });
            }
            let canonical = canonical_public_key(recipient);
            if self.elsewhere.contains(&canonical) {
                return None;
            }
            // A handle in a form sopsy cannot check: only its comment says so.
            if let Some(key) = self
                .on_yubikey
                .iter()
                .find(|key| key.noted.contains(&canonical))
            {
                return Some(YubikeyUse {
                    policies: key.policies,
                    is_certain: false,
                });
            }
            // sopsy does not look at SSH keys.
            is_certain &= !(self.may_be_more || recipient.starts_with("ssh-"));
        }
        None
    }
}

/// The value of `SOPS_AGE_KEY`, where a line may hold several keys, as a keys file.
fn one_key_per_line(keys: &str) -> String {
    let split = |line: &str| {
        if line.starts_with('#') {
            line.to_string()
        } else {
            line.split_whitespace().collect::<Vec<_>>().join("\n")
        }
    };
    keys.lines().map(split).collect::<Vec<_>>().join("\n")
}

/// The keys files `sops` reads when sopsy starts it: the one it is pointed at,
/// and its own default, which it always reads too.
fn keys_files_of_sops() -> Vec<PathBuf> {
    let pointed_at = if std::env::var_os(SOPS_AGE_KEY_ENV).is_some() {
        std::env::var_os(SOPS_AGE_KEY_FILE_ENV).map(PathBuf::from)
    } else {
        Some(keys_file())
    };
    let default = std::env::var_os("XDG_CONFIG_HOME")
        .filter(|directory| !directory.is_empty())
        .map_or_else(default_keys_file, |directory| {
            PathBuf::from(directory).join("sops/age/keys.txt")
        });
    let mut paths: Vec<PathBuf> = pointed_at.into_iter().collect();
    if !paths.contains(&default) {
        paths.push(default);
    }
    for path in &paths {
        crate::real_home_guard::assert_test_path(path);
    }
    paths
}

#[cfg(test)]
mod tests {
    use super::super::samples::{hybrid_key, named, point, sample_handle, yubikey_handles};
    use super::*;
    use crate::hardware::yubikey::{PinPolicy, TouchPolicy};
    use crate::test_support::EnvGuard;

    fn offered(contents: &str) -> Offered {
        let mut offered = Offered::default();
        offered.add_file(contents.as_bytes());
        offered
    }

    fn encrypted_for(recipients: &[&str]) -> EncryptedFile {
        EncryptedFile {
            age_groups: vec![recipients.iter().map(|key| key.to_string()).collect()],
            ..EncryptedFile::default()
        }
    }

    fn is_certain(offered: &Offered, recipients: &[&str]) -> Option<bool> {
        offered
            .yubikey_for(&encrypted_for(recipients))
            .map(|used| used.is_certain)
    }

    #[test]
    fn the_first_recipient_that_is_the_users_decides() {
        let [handle, hybrid_handle, ..] = yubikey_handles(7);
        let (mine, hybrid) = (
            named("age1tag", &point(7)),
            named("age1tagpq", &hybrid_key(7)),
        );
        let mac = named("age1se", &point(9));
        // The order in the keys file does not count.
        let keys = offered(&format!(
            "# public key: {mac}\n{}\n{handle}\n",
            sample_handle("SE", 1)
        ));
        let mac_as_tag = named("age1tag", &point(9));
        for (recipients, expected) in [
            (vec!["age1other", &mine, &mac], Some(true)),
            (vec!["age1other", &mac, &mine], None),
            (vec![&mac_as_tag, &mine], None),
            (vec!["ssh-ed25519 AAAA", &mine], Some(false)),
            (vec!["age1other"], None),
            (vec![], None),
        ] {
            assert_eq!(is_certain(&keys, &recipients), expected, "{recipients:?}");
        }
        assert_eq!(is_certain(&offered(&hybrid_handle), &[&hybrid]), Some(true));
    }

    #[test]
    fn a_key_sopsy_cannot_place_leaves_a_doubt() {
        let [handle, ..] = yubikey_handles(7);
        let mine = named("age1tag", &point(7));
        let keys = offered(&format!("{}\n{handle}\n", sample_handle("SE", 1)));
        assert_eq!(is_certain(&keys, &["age1other", &mine]), Some(false));
        assert_eq!(is_certain(&keys, &[&mine]), Some(true));
        // A handle without a digest: only the comment names its key.
        let keys = offered("# public key: age1tag1qada\nAGE-PLUGIN-YUBIKEY-1VESKKEGQRTNPX\n");
        assert_eq!(is_certain(&keys, &["age1tag1qada"]), Some(false));
        assert_eq!(is_certain(&keys, &["age1tag1qeve"]), None);
    }

    #[test]
    fn a_note_left_by_a_deleted_key_is_not_about_the_next() {
        let [handle, ..] = yubikey_handles(7);
        let mine = named("age1tag", &point(7));
        let left = "# sopsy: old\n# PIN policy: once\n# Touch policy: never\n";
        let own = "# PIN policy: once\n# Touch policy: cached\n";
        for (notes, touch) in [("", None), (own, Some(TouchPolicy::Cached))] {
            let keys = offered(&format!("{left}# sopsy: me\n{notes}{handle}\n"));
            let used = keys.yubikey_for(&encrypted_for(&[&mine])).unwrap();
            assert_eq!(used.policies.touch, touch, "{notes:?}");
        }
    }

    #[test]
    fn a_key_listed_twice_has_the_policies_of_either() {
        let [short, _, full, _] = yubikey_handles(7);
        let mine = named("age1tag", &point(7));
        let noted = format!("# Touch policy: cached\n{full}\n");
        for contents in [format!("{short}\n{noted}"), format!("{noted}{short}\n")] {
            let used = offered(&contents).yubikey_for(&encrypted_for(&[&mine]));
            assert_eq!(
                used.unwrap().policies.touch,
                Some(TouchPolicy::Cached),
                "{contents}"
            );
        }
    }

    #[test]
    fn every_key_group_is_opened() {
        let [first, _, _, _] = yubikey_handles(7);
        let [second, _, _, _] = yubikey_handles(8);
        let keys = offered(&format!(
            "# Touch policy: never\n{first}\n# Touch policy: always\n{second}\n"
        ));
        let group = |seed| vec![named("age1tag", &point(seed))];
        let mut file = EncryptedFile {
            age_groups: vec![group(7)],
            ..EncryptedFile::default()
        };
        let touch = |file: &EncryptedFile| keys.yubikey_for(file).unwrap().policies.touch;
        assert_eq!(touch(&file), Some(TouchPolicy::Never));
        file.age_groups.push(group(8));
        assert_eq!(touch(&file), Some(TouchPolicy::Always));
    }

    #[test]
    #[serial_test::serial]
    fn the_environment_decides_which_keys_sops_gets() {
        let dir = tempfile::tempdir().unwrap();
        let [handle, ..] = yubikey_handles(7);
        let mine = named("age1tag", &point(7));
        let file = dir.path().join("a.encrypted");
        let encrypt_for = |recipients: &[&str]| {
            let lines: String = recipients
                .iter()
                .enumerate()
                .map(|(at, key)| format!("sops_age__list_{at}__map_recipient={key}\n"))
                .collect();
            std::fs::write(&file, format!("A=ENC[x]\n{lines}sops_mac=x\n")).unwrap();
        };
        encrypt_for(&["age1other", &mine]);
        let keys = dir.path().join("keys.txt");
        let policies = Policies {
            pin: Some(PinPolicy::Once),
            touch: Some(TouchPolicy::Cached),
        };
        let comments = policies.to_comments().join("\n");
        std::fs::write(&keys, format!("{comments}\n{handle}\n")).unwrap();
        let env = EnvGuard::with_user_files_in(dir.path())
            .remove(SOPS_AGE_KEY_ENV)
            .remove(SOPS_AGE_KEY_FILE_ENV)
            .remove(DECRYPTION_ORDER_ENV)
            .set("HOME", dir.path())
            .set("XDG_CONFIG_HOME", dir.path())
            .set(super::super::KEYS_FILE_ENV, &keys);
        let certain = |is_certain| {
            Some(YubikeyUse {
                policies,
                is_certain,
            })
        };
        assert_eq!(yubikey_used_for(&file), certain(true));
        assert_eq!(yubikey_used_for(&dir.path().join("missing")), None);

        // One in a vault that comes first is used instead.
        std::fs::write(dir.path().join("sopsy-keychain.txt"), "age1other\n").unwrap();
        assert_eq!(yubikey_used_for(&file), None);

        // sopsy then hands over neither its keys file nor its vaults.
        let env = env.set(SOPS_AGE_KEY_ENV, "a key of the user's");
        assert_eq!(yubikey_used_for(&file), None);
        // A handle in the variable is used, also beside another on its line.
        let other = sample_handle("SE", 1);
        let env = env.set(SOPS_AGE_KEY_ENV, format!("# mine\n{other} {handle}"));
        let used = yubikey_used_for(&file).unwrap();
        assert_eq!((used.policies, used.is_certain), Default::default());

        let _env = env
            .set(SOPS_AGE_KEY_ENV, "a key of the user's")
            .set(SOPS_AGE_KEY_FILE_ENV, &keys);
        assert_eq!(yubikey_used_for(&file), certain(false));
    }
}
