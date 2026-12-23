use super::*;

#[test]
fn every_vault_has_its_own_name() {
    for vault in VaultKind::ALL {
        assert!(!vault.display_name().is_empty());
        assert_eq!(
            VaultKind::ALL
                .iter()
                .filter(|v| v.id() == vault.id())
                .count(),
            1
        );
    }
}

#[test]
fn auto_leaves_1password_to_the_user() {
    assert!(VaultKind::Keychain.picked_by_auto());
    assert!(!VaultKind::OnePassword.picked_by_auto());
}

#[test]
fn every_vault_says_what_it_is_and_who_can_read_a_key() {
    for vault in VaultKind::ALL {
        assert!(vault.summary().contains("software"), "{vault:?}");
        assert!(!vault.exposure().is_empty(), "{vault:?}");
    }
    assert!(VaultKind::Keychain.exposure().contains("any program"));
    assert!(VaultKind::Keychain.remedy().is_some());
    // 1Password's own checks say what to do.
    assert_eq!(VaultKind::OnePassword.remedy(), None);
}

/// Only a vault that sopsy cannot read itself needs a recent `sops`, or has
/// anything to explain when `sops` finds no key.
#[test]
fn the_keyring_also_works_without_a_command() {
    let keychain = VaultKind::Keychain.adapter();
    assert!(!VaultKind::Keychain.needs_a_key_command());
    assert!(VaultKind::OnePassword.needs_a_key_command());
    assert_eq!(keychain.explain_failure(), None);
    assert!(keychain.diagnose().is_empty());
    let anywhere = VaultKind::Keychain
        .prepare(&PlacementRequest::default())
        .unwrap();
    assert_eq!(anywhere, Placement::default());
}

/// The developer may have exported the place of either file.
#[test]
#[serial_test::serial]
fn a_unit_test_never_reads_an_exported_index() {
    let dir = tempfile::tempdir().unwrap();
    let home = || crate::test_support::EnvGuard::with_user_files_in(dir.path());
    {
        let _env = home().set(crate::keystore::KEYS_FILE_ENV, "/custom/exported/keys.txt");
        assert!(std::panic::catch_unwind(index::entries).is_err());
    }
    // This one counts only while no keys file is named.
    let _env = home()
        .set(crate::user_files::CONFIG_DIR_ENV, "/custom/exported")
        .set(
            crate::keystore::SOPS_AGE_KEY_FILE_ENV,
            dir.path().join("keys.txt"),
        )
        .remove(crate::keystore::KEYS_FILE_ENV);
    assert!(std::panic::catch_unwind(index::entries).is_err());
}
