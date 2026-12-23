//! The `file` key store is gone (issue #109): nothing makes a plaintext member
//! key any more, and a member who has one keeps access and can move off it.
//!
//! Runs the real `sops` and `age` wherever a secret is decrypted.

#![cfg(unix)]

mod support;

use predicates::prelude::*;
use sopsy::age::{AgeKeypair, KeyType, generate_keypair_for};
use support::sandbox::{Sandbox, write_script};

/// The start of every age secret key, classic and post-quantum.
const SECRET: &str = "AGE-SECRET-KEY-";

/// `ada`'s repository as sopsy 2.3.0 left it after `init --store file`: her
/// secret in the keys file, `store: file` on her entry, and `policy` as
/// `key_policy.allowed` (none when empty).
fn repository_with_a_file_key(key_type: KeyType, policy: &[&str]) -> (Sandbox, AgeKeypair) {
    let sandbox = Sandbox::new();
    let pair = generate_keypair_for(key_type, true).unwrap();
    sandbox
        .sopsy()
        .args(["init", "--allow-stores", "any", "--no-emergency-keys"])
        .args(["--recipient-name", "ada", "--username", "ada"])
        .args(["--age-public-key", &pair.public_key])
        .assert()
        .success();
    let secret = pair.identity.lines().find(|l| l.starts_with(SECRET));
    std::fs::write(
        sandbox.keys_file(),
        format!(
            "# sopsy: ada\n# public key: {}\n{}\n",
            pair.public_key,
            secret.unwrap()
        ),
    )
    .unwrap();
    edit_config(&sandbox, |config| {
        let mut config = config.replace("  username: ada\n", "  username: ada\n  store: file\n");
        assert!(config.contains("store: file"), "{config}");
        if !policy.is_empty() {
            config.push_str("key_policy:\n  allowed:\n");
            for store in policy {
                config.push_str(&format!("  - {store}\n"));
            }
        }
        config
    });
    (sandbox, pair)
}

/// Edit `.sopsy.yml` by hand; without the sidecar the edit needs no `doctor`.
fn edit_config(sandbox: &Sandbox, edit: impl FnOnce(String) -> String) {
    let edited = edit(sandbox.read(".sopsy.yml"));
    std::fs::write(sandbox.path().join(".sopsy.yml"), edited).unwrap();
    let _ = std::fs::remove_file(sandbox.path().join(".sopsy.sha"));
}

#[test]
fn asking_for_the_file_store_names_the_alternatives() {
    let (sandbox, _) = repository_with_a_file_key(KeyType::Classic, &[]);
    let keys = sandbox.read("age-keys.txt");
    for args in [
        &["init", "--store", "file"][..],
        &["init", "-A", "keychain,file"],
        &["join", "grace", "-s", "file"],
        &["recipient", "keygen", "--store=file"],
        &["recipient", "rotate", "ada", "-s", "FILE"],
        &[
            "recipient",
            "add",
            "grace",
            "-p",
            "age1qg",
            "--store",
            "file",
        ],
    ] {
        sandbox
            .sopsy()
            .args(args)
            .assert()
            .failure()
            .stderr(predicate::str::contains("the `file` key store was removed"))
            .stderr(predicate::str::contains("enclave, yubikey, keychain"));
    }
    sandbox
        .sopsy()
        .env("SOPSY_PRIVATE_KEY_STORE_PRIORITY", "keychain,file")
        .args(["recipient", "keygen"])
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "SOPSY_PRIVATE_KEY_STORE_PRIORITY: ",
        ))
        .stderr(predicate::str::contains("the `file` key store was removed"));
    assert_eq!(sandbox.read("keyring.log"), "", "no key was made");
    assert_eq!(sandbox.read("age-keys.txt"), keys);
}

#[test]
fn an_unknown_store_still_lists_the_possible_values() {
    Sandbox::new()
        .sopsy()
        .args(["join", "grace", "-s", "tpm"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("invalid value 'tpm'"))
        .stderr(predicate::str::contains(
            "possible values: auto, enclave, yubikey, keychain",
        ));
}

#[test]
fn a_key_already_in_the_keys_file_still_decrypts() {
    for key_type in [KeyType::Classic, KeyType::PostQuantum] {
        for policy in [&[][..], &["file"], &["file", "keychain"]] {
            let (sandbox, _) = repository_with_a_file_key(key_type, policy);
            sandbox.assert_decrypts();
        }
    }
}

#[test]
fn a_recorded_file_key_is_listed_with_a_warning_and_survives_a_save() {
    let (sandbox, _) = repository_with_a_file_key(KeyType::Classic, &[]);
    sandbox
        .sopsy()
        .args(["recipient", "list"])
        .assert()
        .success()
        .stdout(predicate::str::contains("file (plaintext)"))
        .stdout(predicate::str::contains(
            "`ada` has a key in the removed `file` store",
        ))
        .stdout(predicate::str::contains("sopsy recipient rotate"));
    sandbox
        .sopsy()
        .args(["join", "grace", "-s", "keychain"])
        .assert()
        .success();
    assert!(sandbox.read(".sopsy.yml").contains("store: file"));
}

/// Dropping `file` from a list must not open or close the other stores.
#[test]
fn a_policy_that_lists_file_keeps_exactly_its_other_stores() {
    let (sandbox, _) = repository_with_a_file_key(KeyType::Classic, &["File", "keychain"]);
    sandbox
        .sopsy()
        .args(["join", "grace", "-p", "age1se1qgrace"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("allows only: keychain"));
    sandbox
        .sopsy()
        .args(["join", "grace", "-s", "keychain"])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "key_policy.allowed in .sopsy.yml lists `file`",
        ));
}

/// Taking `file` out of a list of only `file` leaves an empty list, which means
/// no restriction: that advice must never appear, and the right one only once.
#[test]
fn a_policy_of_only_file_is_never_told_to_empty_the_list() {
    let advice = |args: &[&str], checksum: Option<&str>| {
        let (sandbox, _) = repository_with_a_file_key(KeyType::Classic, &["file"]);
        if let Some(checksum) = checksum {
            std::fs::write(sandbox.path().join(".sopsy.sha"), checksum).unwrap();
        }
        let output = sandbox.sopsy().args(args).output().unwrap();
        String::from_utf8_lossy(&[output.stdout, output.stderr].concat()).into_owned()
    };
    for (args, checksum) in [
        (&["recipient", "list"][..], None),
        (&["recipient", "remove", "ada"], None),
        (&["recipient", "add", "grace", "-p", "age1se1qg"], None),
        (
            &["recipient", "add", "v", "-p", "age1qv", "--break-glass"],
            None,
        ),
        (&["recipient", "keygen"], None),
        (&["recipient", "rotate", "ada", "--skip-owner-check"], None),
        (&["join", "grace", "-s", "keychain"], None),
        (&["doctor"], None),
        // `doctor` right after a hand edit, before it accepts the edit.
        (&["doctor"], Some("stale\n")),
    ] {
        let printed = advice(args, checksum);
        assert!(
            !printed.contains("Take it out of the list"),
            "{args:?}: {printed}"
        );
        for once in ["allows only `file`", "Do not leave the list empty"] {
            assert_eq!(printed.matches(once).count(), 1, "{args:?}: {printed}");
        }
    }
}

/// Someone may already have emptied the list, which lifts the restriction.
#[test]
fn doctor_warns_about_an_empty_policy_list() {
    for (policy, warned) in [
        ("key_policy:\n  allowed: []\n", true),
        ("key_policy:\n  allowed:\n", true),
        ("key_policy:\n  allowed: [keychain]\n", false),
        ("", false),
    ] {
        let (sandbox, _) = repository_with_a_file_key(KeyType::Classic, &[]);
        edit_config(&sandbox, |config| config + policy);
        let warning = predicate::str::contains("is empty, which allows every key store");
        sandbox
            .sopsy()
            .arg("doctor")
            .assert()
            .success()
            .stdout(predicate::function(|out: &str| warning.eval(out) == warned));
    }
}

/// Nothing is left of a list of only `file`: that must not read as an empty
/// list, which means no restriction.
#[test]
fn a_policy_of_only_file_allows_no_new_member_key() {
    let (sandbox, _) = repository_with_a_file_key(KeyType::Classic, &["file"]);
    for args in [
        &["join", "grace", "-s", "keychain"][..],
        &["join", "grace", "-p", "age1se1qgrace"],
        &["recipient", "add", "grace", "-p", "age1se1qgrace"],
        &["recipient", "keygen"],
        &["recipient", "rotate", "ada", "--skip-owner-check"],
    ] {
        sandbox
            .sopsy()
            .args(args)
            .assert()
            .failure()
            .stderr(predicate::str::contains("allows only `file`"))
            .stderr(predicate::str::contains("sopsy doctor"));
    }
    assert_eq!(sandbox.read("keyring.log"), "", "no key was made");
    sandbox
        .sopsy()
        .arg("doctor")
        .assert()
        .success()
        .stdout(predicate::str::contains("allows only `file`"));

    // Break-glass keys are exempt from the policy, as before.
    let vault = generate_keypair_for(KeyType::Classic, true).unwrap();
    sandbox
        .sopsy()
        .args(["recipient", "add", "vault", "--break-glass"])
        .args(["-p", &vault.public_key])
        .assert()
        .success();
    sandbox.assert_decrypts();
}

#[test]
fn a_pending_request_with_a_file_key_is_not_approved() {
    let (sandbox, _) = repository_with_a_file_key(KeyType::Classic, &[]);
    sandbox
        .sopsy()
        .args(["join", "grace", "-s", "keychain"])
        .assert()
        .success();
    edit_config(&sandbox, |config| {
        config.replace("store: keychain", "store: file")
    });
    sandbox
        .sopsy()
        .env("SOPSY_ASSUME_YES", "1")
        .args(["approve", "grace"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("`grace`"))
        .stderr(predicate::str::contains("the `file` key store was removed"))
        .stderr(predicate::str::contains("sopsy recipient remove"));
}

/// The migration: `rotate` moves a member off the keys file, and leaves the old
/// secret for them to remove.
#[test]
fn rotate_moves_a_file_key_to_the_keychain() {
    for key_type in [KeyType::Classic, KeyType::PostQuantum] {
        let (sandbox, old) = repository_with_a_file_key(key_type, &["file", "keychain"]);
        let keys = sandbox.read("age-keys.txt");
        sandbox
            .sopsy()
            .env("USER", "ada")
            .args(["recipient", "rotate", "-s", "keychain"])
            .assert()
            .success()
            .stdout(predicate::str::contains(
                sandbox.keys_file().display().to_string(),
            ))
            .stdout(predicate::str::contains("line 3"))
            .stdout(predicate::str::contains("sopsy did not delete it"))
            .stdout(predicate::str::contains(SECRET).not());

        let config = sandbox.read(".sopsy.yml");
        assert!(config.contains("store: keychain"), "{config}");
        assert!(!config.contains(&old.public_key), "{config}");
        assert_eq!(
            sandbox.read("age-keys.txt"),
            keys,
            "the old key is untouched"
        );
        sandbox.assert_decrypts();

        // What the user is told to do last: the new key alone is enough.
        std::fs::remove_file(sandbox.keys_file()).unwrap();
        sandbox.assert_decrypts();
    }
}

/// The hardware tools are faked, so `sops` is as well.
#[test]
fn rotate_moves_a_file_key_to_a_hardware_store() {
    for (store, handle) in [
        ("yubikey", "AGE-PLUGIN-YUBIKEY-1VESKKEGQRTNPX"),
        ("enclave", "AGE-PLUGIN-SE-1VESKKEGWFK8LM"),
    ] {
        let (sandbox, old) = repository_with_a_file_key(KeyType::Classic, &["file", store]);
        let keys = sandbox.read("age-keys.txt");
        let dir = sandbox.path();
        write_script(&dir.join("usb"), "echo '+-o YubiKey OTP+FIDO+CCID@1'\n");
        write_script(
            &dir.join("yubikey-plugin"),
            "case \"$*\" in --version) echo 'age-plugin-yubikey 0.5.1'; exit 0;; *--list*) exit 0;; esac\n\
             printf '%s\\n' '#       Serial: 12345678, Slot: 1' '#    Recipient: age1tag1qfake' \
             '# Legacy recipient: age1yubikey1qfake' 'AGE-PLUGIN-YUBIKEY-1VESKKEGQRTNPX'\n",
        );
        write_script(
            &dir.join("enclave-plugin"),
            "printf '%s\\n' '# public key: age1se1qfake' 'AGE-PLUGIN-SE-1VESKKEGWFK8LM'\n",
        );
        write_script(
            &dir.join("sops"),
            "[ \"$1\" = --version ] && echo 'sops 9.9.9'; exit 0\n",
        );
        sandbox
            .sopsy()
            .env("USER", "ada")
            .env("SOPSY_USB_LIST_BIN", dir.join("usb"))
            .env("SOPSY_AGE_PLUGIN_YUBIKEY_BIN", dir.join("yubikey-plugin"))
            .env("SOPSY_AGE_PLUGIN_SE_BIN", dir.join("enclave-plugin"))
            .env("SOPSY_SOPS_BIN", dir.join("sops"))
            .args(["recipient", "rotate", "-s", store])
            .assert()
            .success()
            .stdout(predicate::str::contains("sopsy did not delete it"))
            .stdout(predicate::str::contains(SECRET).not());
        let config = sandbox.read(".sopsy.yml");
        assert!(config.contains(&format!("store: {store}")), "{config}");
        assert!(!config.contains(&old.public_key), "{config}");
        let after = sandbox.read("age-keys.txt");
        assert!(after.starts_with(&keys), "the old key is untouched");
        assert!(after.contains(handle), "{store} handle is saved");
    }
}

#[test]
fn rotate_says_nothing_about_a_keys_file_without_secrets() {
    let sandbox = Sandbox::new();
    sandbox
        .sopsy()
        .args(["init", "-A", "keychain", "--no-emergency-keys"])
        .assert()
        .success();
    sandbox
        .sopsy()
        .args(["recipient", "rotate", "admin", "--skip-owner-check"])
        .assert()
        .success()
        .stdout(predicate::str::contains("did not delete").not());
}

#[test]
fn doctor_warns_about_a_plaintext_key_without_printing_it() {
    for key_type in [KeyType::Classic, KeyType::PostQuantum] {
        let (sandbox, _) = repository_with_a_file_key(key_type, &["file", "keychain"]);
        sandbox
            .sopsy()
            .arg("doctor")
            .assert()
            .success()
            .stdout(predicate::str::contains(format!(
                "plaintext private key in {} (line 3)",
                sandbox.keys_file().display()
            )))
            .stdout(predicate::str::contains(
                "key_policy.allowed in .sopsy.yml lists `file`",
            ))
            .stdout(predicate::str::contains(
                "`ada` has a key in the removed `file` store",
            ))
            .stdout(predicate::str::contains(SECRET).not());
    }
}

#[test]
fn doctor_says_when_it_cannot_read_the_keys_file() {
    let sandbox = Sandbox::new();
    std::fs::create_dir(sandbox.keys_file()).unwrap();
    sandbox
        .sopsy()
        .arg("doctor")
        .assert()
        .success()
        .stdout(predicate::str::contains(format!(
            "could not read {}",
            sandbox.keys_file().display()
        )));
}

#[test]
fn doctor_is_quiet_about_hardware_handles() {
    let sandbox = Sandbox::new();
    std::fs::write(
        sandbox.keys_file(),
        "# public key: age1se1qfake\nAGE-PLUGIN-SE-1VESKKEGWFK8LM\n",
    )
    .unwrap();
    sandbox
        .sopsy()
        .arg("doctor")
        .assert()
        .success()
        .stdout(predicate::str::contains("plaintext").not());
}

/// A Mac with no YubiKey and no `security` tool. The list leaves out the
/// Enclave, which every Apple Silicon Mac has. Linux has its own tests below.
#[cfg(target_os = "macos")]
#[test]
fn a_machine_with_no_store_is_told_why_before_a_key_is_made() {
    let sandbox = Sandbox::new();
    sandbox
        .sopsy()
        .env("SOPSY_KEYCHAIN_BIN", "/nonexistent/keyring")
        .args(["init", "-A", "yubikey,keychain", "--no-emergency-keys"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("no usable key store"))
        .stderr(predicate::str::contains("yubikey: no YubiKey"))
        .stderr(predicate::str::contains("keychain: "))
        .stderr(predicate::str::contains("No key was made"))
        .stderr(predicate::str::contains("plug in a YubiKey"));
    assert!(!sandbox.keys_file().exists());
    assert!(!sandbox.path().join(".sopsy.yml").exists());
}

/// Headless Linux as it is: no Enclave, no YubiKey, no D-Bus session.
#[cfg(target_os = "linux")]
#[test]
fn headless_linux_gets_every_stores_reason() {
    let sandbox = Sandbox::new();
    sandbox
        .sopsy()
        .env_remove("SOPSY_KEYCHAIN_BIN")
        .env_remove("DBUS_SESSION_BUS_ADDRESS")
        .args(["init", "-A", "any", "--no-emergency-keys", "--skip-deps"])
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "enclave: no Secure Enclave on this platform",
        ))
        .stderr(predicate::str::contains("yubikey: no YubiKey"))
        .stderr(predicate::str::contains("keychain: no D-Bus session"))
        .stderr(predicate::str::contains("No key was made"));
}

/// A login over SSH has a D-Bus session, but no keyring that answers on it.
#[cfg(target_os = "linux")]
#[test]
fn a_session_without_a_keyring_is_told_why_before_a_key_is_made() {
    let sandbox = Sandbox::new();
    let bin = sandbox.path().join("bin");
    std::fs::create_dir(&bin).unwrap();
    let path = format!("{}:{}", bin.display(), support::private_home::search_path());
    write_script(
        &bin.join("secret-tool"),
        &format!(
            "echo call >> '{}'\n\
             echo 'secret-tool: The name org.freedesktop.secrets was not provided' >&2; exit 1\n",
            sandbox.path().join("probes.log").display()
        ),
    );
    sandbox
        .sopsy()
        .env_remove("SOPSY_KEYCHAIN_BIN")
        .env("DBUS_SESSION_BUS_ADDRESS", "unix:path=/nonexistent")
        .env("PATH", &path)
        .args(["init", "-A", "any", "--no-emergency-keys", "--skip-deps"])
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "keychain: the Secret Service does not answer",
        ))
        .stderr(predicate::str::contains("No key was made"));

    // `doctor` asks about the keychain twice and probes it once.
    std::fs::remove_file(sandbox.path().join("probes.log")).unwrap();
    sandbox
        .sopsy()
        .env_remove("SOPSY_KEYCHAIN_BIN")
        .env("DBUS_SESSION_BUS_ADDRESS", "unix:path=/nonexistent")
        .env("PATH", &path)
        .arg("doctor")
        .assert()
        .success();
    assert_eq!(sandbox.read("probes.log"), "call\n");
}
