//! Integration tests for private-key stores (`--store`, `auto`, and the
//! repository's `key_policy.allowed` allowed set), through the real binary.
//!
//! `keychain` runs against the real `sops` + `age` so a decrypt round-trip
//! proves `sops` finds the key. The keychain itself and the YubiKey are faked
//! (`SOPSY_KEYCHAIN_BIN`, `SOPSY_AGE_PLUGIN_YUBIKEY_BIN`, `SOPSY_USB_LIST_BIN`),
//! so nothing here touches real hardware or keyrings.

#![cfg(unix)]

mod support;

use predicates::prelude::*;
use support::sandbox::{Sandbox, write_script};

/// Whether `text` starts with an age secret key: classic X25519
/// (`AGE-SECRET-KEY-1…`) or, the `age-keygen` default since age 1.4.0,
/// post-quantum hybrid (`AGE-SECRET-KEY-PQ-1…`).
fn starts_with_age_secret(text: &str) -> bool {
    text.starts_with("AGE-SECRET-KEY-1") || text.starts_with("AGE-SECRET-KEY-PQ-1")
}

/// Whether some line of `text` is an age secret key (either kind).
fn holds_age_secret(text: &str) -> bool {
    text.lines().any(starts_with_age_secret)
}

/// Sandbox machines have no Enclave plugin and no YubiKey. On Linux that makes
/// both hardware stores Unavailable, so the implicit default must refuse to
/// weaken the policy. Apple Silicon reports the Enclave as MissingTool instead.
#[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
#[test]
fn init_without_allow_stores_fails_when_no_hardware_store_is_available() {
    let sb = Sandbox::new();
    sb.sopsy()
        .args(["init", "--no-emergency-keys"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("--allow-stores any"))
        .stderr(predicate::str::contains("--allow-stores software"));
    assert!(
        !sb.path().join(".sopsy.yml").exists(),
        "must not write an unrestricted policy just because hardware is missing"
    );
}

#[test]
fn a_software_store_round_trips_and_warns() {
    let sb = Sandbox::new();
    sb.sopsy()
        .args([
            "init",
            "--allow-stores",
            "any",
            "--store",
            "keychain",
            "--no-emergency-keys",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("a software key, weaker than"));

    assert!(holds_age_secret(&sb.read("keyring.secret")));
    assert!(sb.read(".sopsy.yml").contains("store: keychain"));
    assert!(!sb.read(".sopsy.yml").contains("key_policy"));
    sb.assert_decrypts();
}

#[test]
fn keychain_store_keeps_the_secret_off_disk_and_out_of_argv() {
    let sb = Sandbox::new();
    sb.sopsy()
        .args([
            "init",
            "--allow-stores",
            "software",
            "--store",
            "keychain",
            "--no-emergency-keys",
        ])
        .assert()
        .success();

    // sops < 3.11 rejects a key file with no identity, so the keychain index
    // is a sidecar and no keys file is written at all.
    assert!(!sb.keys_file().exists(), "keychain store wrote a keys file");
    let index = sb.read("sopsy-keychain.txt");
    assert!(index.contains("\nage1"), "{index}");
    assert!(!index.contains("AGE-SECRET-KEY"), "secret leaked to disk");
    assert!(starts_with_age_secret(&sb.read("keyring.secret")));
    assert!(!sb.read("keyring.log").contains("AGE-SECRET-KEY"));
    assert!(sb.read(".sopsy.yml").contains("store: keychain"));
    sb.assert_decrypts();
}

/// A sandbox with a key in the keyring, and a script that saves its own
/// environment as `environment`.
fn keychain_sandbox_with_a_spy() -> Sandbox {
    let sb = Sandbox::new();
    sb.sopsy()
        .args(["init", "--allow-stores", "software", "--store", "keychain"])
        .arg("--no-emergency-keys")
        .assert()
        .success();
    let dir = sb.path().display();
    write_script(
        &sb.path().join("spy"),
        &format!("printenv > '{dir}/environment'\n[ -z \"$1\" ] || echo ADDED=yes >> \"$1\"\n"),
    );
    sb
}

/// The programs `sops` and sopsy start inherit an environment. The key must not
/// be in it.
#[test]
fn neither_the_editor_nor_a_command_gets_the_keychain_key() {
    let sb = keychain_sandbox_with_a_spy();
    let spy = sb.path().join("spy");
    let edit = ["edit", ".env.encrypted"].map(String::from).to_vec();
    let run = ["run", "--", &spy.to_string_lossy()]
        .map(String::from)
        .to_vec();
    for arguments in [edit, run] {
        sb.sopsy()
            .env("EDITOR", &spy)
            .args(&arguments)
            .assert()
            .success();
        let environment = sb.read("environment");
        assert!(environment.contains("PATH="), "{arguments:?}");
        assert!(!environment.contains("AGE-SECRET-KEY"), "{arguments:?}");
        std::fs::remove_file(sb.path().join("environment")).unwrap();
    }
    sb.sopsy()
        .args(["decrypt", ".env.encrypted"])
        .assert()
        .success()
        .stdout(predicate::str::contains("ADDED=yes"));
}

/// An editor inherits sopsy's own key command. A sopsy started from there must
/// not take it for the user's, and hand its editor the key instead.
#[test]
fn an_edit_inside_an_edit_does_not_get_the_keychain_key_either() {
    let sb = keychain_sandbox_with_a_spy();
    std::fs::copy(
        sb.path().join(".env.encrypted"),
        sb.path().join("inner.env.encrypted"),
    )
    .unwrap();
    let outer_editor = sb.path().join("outer-editor");
    write_script(
        &outer_editor,
        &format!(
            "echo OUTER=yes >> \"$1\"\nEDITOR='{}' exec '{}' edit inner.env.encrypted\n",
            sb.path().join("spy").display(),
            support::private_home::binary().display()
        ),
    );
    sb.sopsy()
        .env("EDITOR", &outer_editor)
        .args(["edit", ".env.encrypted"])
        .assert()
        .success();
    let environment = sb.read("environment");
    assert!(environment.contains("SOPS_AGE_KEY_CMD="), "no key command");
    assert!(!environment.contains("AGE-SECRET-KEY"), "the key leaked");
}

/// An older `sops` cannot run a key command, and one the user has set is theirs.
/// Keychain keys work all the same.
#[test]
fn a_keychain_key_works_without_a_key_command() {
    let sb = keychain_sandbox_with_a_spy();
    let old_sops = sb.path().join("old-sops");
    write_script(
        &old_sops,
        "[ \"$1\" = --version ] && { echo 'sops 3.11.0'; exit; }\nunset SOPS_AGE_KEY_CMD\nexec sops \"$@\"\n",
    );
    for (name, value) in [
        ("SOPSY_SOPS_BIN", old_sops.to_string_lossy().into_owned()),
        ("SOPS_AGE_KEY_CMD", "true".to_string()),
    ] {
        sb.sopsy()
            .env(name, value)
            .args(["decrypt", ".env.encrypted"])
            .assert()
            .success()
            .stdout(predicate::str::contains("PASSWORD="))
            .stderr(predicate::str::contains("is not used").not());
    }
}

#[test]
fn auto_falls_back_through_the_priority_list() {
    let sb = Sandbox::new();
    // No enclave and no YubiKey here; keychain is next.
    sb.sopsy()
        .env("SOPSY_PRIVATE_KEY_STORE_PRIORITY", "exthardware,software")
        .args(["init", "--allow-stores", "any", "--no-emergency-keys"])
        .assert()
        .success();
    assert!(sb.read(".sopsy.yml").contains("store: keychain"));

    let sb = Sandbox::new();
    sb.sopsy()
        .env("SOPSY_PRIVATE_KEY_STORE_PRIORITY", "exthardware")
        .args(["init", "--allow-stores", "any", "--no-emergency-keys"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("no usable key store"));
}

#[test]
fn yubikey_store_records_stub_and_recipient() {
    let sb = Sandbox::new();
    let p = sb.path();
    write_script(&p.join("usb"), "echo '+-o YubiKey OTP+FIDO+CCID@1'\n");
    write_script(
        &p.join("age-plugin-yubikey"),
        &format!(
            "echo \"$@\" >> '{log}'\n\
             case \"$*\" in --version) echo 'age-plugin-yubikey 0.5.1'; exit 0;; *--list*) exit 0;; esac\n\
             cat <<'EOF'\n\
             #       Serial: 12345678, Slot: 1\n\
             #   PIN policy: Once   (x)\n\
             # Touch policy: Cached (x)\n\
             #    Recipient: age1tag1qfake\n\
             # Legacy recipient: age1yubikey1qfakelegacy\n\
             AGE-PLUGIN-YUBIKEY-1VESKKEGQRTNPX\n\
             EOF\n",
            log = p.join("yk.log").display()
        ),
    );
    write_script(
        &p.join("sops"),
        "case \"$1\" in --version) echo 'sops 9.9.9';; *) echo 'ENC[fake]';; esac\n",
    );

    sb.sopsy()
        .env("SOPSY_USB_LIST_BIN", p.join("usb"))
        .env("SOPSY_AGE_PLUGIN_YUBIKEY_BIN", p.join("age-plugin-yubikey"))
        .env("SOPSY_SOPS_BIN", p.join("sops"))
        .args([
            "init",
            "--allow-stores",
            "exthardware",
            "--yubikey-pin-policy",
            "always",
            "--no-emergency-keys",
        ])
        .assert()
        .success();

    let config = sb.read(".sopsy.yml");
    assert!(config.contains("age1yubikey1qfakelegacy"), "{config}");
    assert!(config.contains("store: yubikey"));
    assert!(config.contains("key_policy:") && config.contains("- exthardware"));
    assert!(
        sb.read("age-keys.txt")
            .contains("AGE-PLUGIN-YUBIKEY-1VESKKEGQRTNPX")
    );
    let calls = sb.read("yk.log");
    assert!(
        calls.contains("--list"),
        "checks for a reusable key: {calls}"
    );
    assert!(calls.contains("--generate") && calls.contains("--pin-policy=always"));
}

#[test]
fn init_without_allow_stores_defaults_to_hardware_only() {
    let sb = Sandbox::new();
    let p = sb.path();
    write_script(&p.join("usb"), "echo '+-o YubiKey OTP+FIDO+CCID@1'\n");
    write_script(
        &p.join("age-plugin-yubikey"),
        "case \"$*\" in --version) echo 'age-plugin-yubikey 0.5.1'; exit 0;; *--list*) exit 0;; esac\n\
         printf '%s\\n' '#       Serial: 12345678, Slot: 1' \
         '#   PIN policy: Once   (A PIN is required once per session, if set)' \
         '# Touch policy: Cached (A physical touch is required for decryption)' \
         '#    Recipient: age1tag1qfake' \
         '# Legacy recipient: age1yubikey1qfakelegacy' \
         'AGE-PLUGIN-YUBIKEY-1VESKKEGQRTNPX'\n",
    );
    write_script(
        &p.join("sops"),
        "case \"$1\" in --version) echo 'sops 9.9.9';; *) echo 'ENC[fake]';; esac\n",
    );

    sb.sopsy()
        .env("SOPSY_USB_LIST_BIN", p.join("usb"))
        .env("SOPSY_AGE_PLUGIN_YUBIKEY_BIN", p.join("age-plugin-yubikey"))
        .env("SOPSY_SOPS_BIN", p.join("sops"))
        // Pin the order: on Apple Silicon `enclave` would come first, and its
        // plugin is deliberately missing in the sandbox.
        .env("SOPSY_PRIVATE_KEY_STORE_PRIORITY", "yubikey")
        .args(["init", "--no-emergency-keys"])
        .assert()
        .success()
        .stdout(predicate::str::contains("hardware-only"))
        .stdout(predicate::str::contains("--allow-stores any"))
        .stdout(predicate::str::contains("you must touch the YubiKey"))
        .stdout(predicate::str::contains(
            "[!NOTE] To be asked for the PIN only once per session",
        ));

    let config = sb.read(".sopsy.yml");
    assert!(
        config.contains("key_policy:")
            && config.contains("- onchip")
            && config.contains("- exthardware"),
        "non-interactive default must record hardware only:\n{config}"
    );
    assert!(config.contains("store: yubikey"), "{config}");
    // What the key asks for is noted for later: the handle does not hold it.
    let keys = sb.read("age-keys.txt");
    assert!(
        keys.contains("# PIN policy: once\n# Touch policy: cached\nAGE-PLUGIN-YUBIKEY-1"),
        "{keys}"
    );
}

#[test]
fn several_yubikeys_need_a_serial_when_not_interactive() {
    let sb = Sandbox::new();
    let p = sb.path();
    write_script(
        &p.join("usb"),
        "echo 'YubiKey OTP+FIDO+CCID@1'\necho 'YubiKey OTP+FIDO+CCID@2'\n",
    );
    write_script(&p.join("age-plugin-yubikey"), "exit 0\n");
    sb.sopsy()
        .env("SOPSY_USB_LIST_BIN", p.join("usb"))
        .env("SOPSY_AGE_PLUGIN_YUBIKEY_BIN", p.join("age-plugin-yubikey"))
        .args(["init", "-s", "yubikey", "--no-emergency-keys"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("2 YubiKeys are plugged in"));
}

#[test]
fn init_allow_stores_any_cannot_mix_with_stores() {
    let sb = Sandbox::new();
    sb.sopsy()
        .args([
            "init",
            "--allow-stores",
            "any,keychain",
            "--no-emergency-keys",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains("cannot be combined"));
}

#[test]
fn init_rejects_stores_outside_the_allowed_set() {
    let sb = Sandbox::new();
    sb.sopsy()
        .args([
            "init",
            "--allow-stores",
            "yubikey,keychain",
            "--store",
            "enclave",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains("allows only: yubikey, keychain"));
    assert!(!sb.path().join(".sopsy.yml").exists());

    sb.sopsy()
        .args(["init", "--allow-stores", "tpm"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("unknown key store or group `tpm`"));
}

#[test]
fn init_refuses_a_broken_sops_yaml_before_generating_a_key() {
    let sb = Sandbox::new();
    std::fs::write(
        sb.path().join(".sops.yaml"),
        "creation_rules:\n  - path_regex: '\\.encrypted$'\n    age: 'n'\n",
    )
    .unwrap();
    sb.sopsy()
        .args([
            "init",
            "--allow-stores",
            "any",
            "-s",
            "keychain",
            "--no-emergency-keys",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "lists `n`, which is not an age public key",
        ));
    assert_eq!(sb.read("keyring.log"), "", "no key may be generated");
}

#[test]
fn init_adds_its_key_to_an_existing_sops_yaml() {
    let sb = Sandbox::new();
    let other = "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p";
    std::fs::write(
        sb.path().join(".sops.yaml"),
        format!("creation_rules:\n  - path_regex: '\\.encrypted$'\n    age: '{other}'\n"),
    )
    .unwrap();
    sb.sopsy()
        .args([
            "init",
            "--allow-stores",
            "any",
            "-s",
            "keychain",
            "--no-emergency-keys",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "Added your key to the existing .sops.yaml",
        ));
    let rules = sb.read(".sops.yaml");
    let config = sb.read(".sopsy.yml");
    let mine = config
        .split_whitespace()
        .find(|w| w.starts_with("age1") && *w != other)
        .unwrap();
    assert!(rules.contains(other) && rules.contains(mine), "{rules}");
    sb.assert_decrypts();
}

#[test]
fn init_rejects_a_pasted_non_key() {
    let sb = Sandbox::new();
    sb.sopsy()
        .args(["init", "--allow-stores", "any", "--age-public-key", "n"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("not an age public key"));
}

#[test]
fn join_and_approve_honor_the_allowed_set() {
    let sb = Sandbox::new();
    sb.sopsy()
        .args([
            "init",
            "--allow-stores",
            "software",
            "--store",
            "keychain",
            "--no-emergency-keys",
        ])
        .assert()
        .success();

    // A Secure Enclave key is outside `software`.
    sb.sopsy()
        .args(["join", "annie", "--age-public-key", "age1se1qannie"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("allows only: keychain"));

    // A plain key must declare its store.
    sb.sopsy()
        .args(["join", "annie", "--age-public-key", "age1qannie"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("pass --store"));

    // Generated in the keychain: allowed, and recorded.
    sb.sopsy()
        .args(["join", "colin", "--store", "keychain"])
        .assert()
        .success();
    assert!(sb.read(".sopsy.yml").contains("store: keychain"));

    // A hand-edited pending entry outside the set is refused at approval.
    let edited = sb
        .read(".sopsy.yml")
        .replace("store: keychain", "store: enclave");
    std::fs::write(sb.path().join(".sopsy.yml"), edited).unwrap();
    std::fs::remove_file(sb.path().join(".sopsy.sha")).unwrap();
    sb.sopsy()
        .env("SOPSY_ASSUME_YES", "1")
        .args(["approve", "colin"])
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "a plain age1… key cannot come from the enclave store",
        ));
}

#[test]
fn a_declared_hardware_store_cannot_launder_a_plain_key() {
    let sb = Sandbox::new();
    sb.sopsy()
        .args([
            "init",
            "--allow-stores",
            "exthardware,keychain",
            "--store",
            "keychain",
            "--no-emergency-keys",
        ])
        .assert()
        .success();
    // Narrow the policy to hardware only, as an owner might later.
    let narrowed = sb.read(".sopsy.yml").replace("  - keychain\n", "");
    assert!(
        narrowed.contains("- exthardware") && !narrowed.contains("- keychain"),
        "policy edit applied:\n{narrowed}"
    );
    std::fs::write(sb.path().join(".sopsy.yml"), narrowed).unwrap();
    std::fs::remove_file(sb.path().join(".sopsy.sha")).unwrap();

    // A plain X25519 key declared as a YubiKey is refused.
    sb.sopsy()
        .args([
            "join",
            "annie",
            "--age-public-key",
            "age1qannie",
            "--store",
            "yubikey",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "plain age1… key cannot come from the yubikey store",
        ));
    assert!(!sb.read(".sopsy.yml").contains("annie"));
}

#[test]
fn without_touch_id_is_rejected_for_software_stores() {
    let sb = Sandbox::new();
    sb.sopsy()
        .args([
            "init",
            "--allow-stores",
            "any",
            "--store",
            "keychain",
            "--no-emergency-keys",
        ])
        .assert()
        .success();
    sb.sopsy()
        .args(["join", "annie", "--store", "keychain", "--without-touch-id"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("hardware stores only"));
}

#[test]
fn keygen_saves_software_keys_instead_of_printing_them() {
    let sb = Sandbox::new();
    sb.sopsy()
        .args(["recipient", "keygen", "--store", "keychain"])
        .assert()
        .success()
        .stdout(predicate::str::contains("AGE-SECRET-KEY").not());
    assert!(holds_age_secret(&sb.read("keyring.secret")));
    assert!(!sb.keys_file().exists(), "no key on disk");
}

#[test]
fn doctor_lists_key_stores() {
    let sb = Sandbox::new();
    sb.sopsy()
        .env("SOPSY_PRIVATE_KEY_STORE_PRIORITY", "keychain")
        .arg("doctor")
        .assert()
        .success()
        .stdout(
            predicate::str::contains("Key stores")
                .and(predicate::str::contains("yubikey (YubiKey, hardware)"))
                .and(predicate::str::contains("auto would use: keychain")),
        );
}

#[test]
fn recipient_add_honors_the_allowed_set() {
    let sb = Sandbox::new();
    sb.sopsy()
        .args([
            "init",
            "--allow-stores",
            "software",
            "--store",
            "keychain",
            "--no-emergency-keys",
        ])
        .assert()
        .success();
    sb.sopsy()
        .args([
            "recipient",
            "add",
            "annie",
            "--age-public-key",
            "age1se1qannie",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains("allows only: keychain"));
    // Break-glass keys are portable by design and exempt from the policy.
    sb.sopsy()
        .args([
            "recipient",
            "add",
            "vault",
            "--age-public-key",
            "age1qvault",
            "--break-glass",
        ])
        .env("SOPSY_ASSUME_YES", "1")
        .assert()
        .stderr(predicate::str::contains("allows only").not());
}

/// `age-plugin-se` on a Linux `PATH` only encrypts to other people's Enclave
/// keys: an unattended `init` must pick a store that works, not the Enclave.
#[cfg(target_os = "linux")]
#[test]
fn the_enclave_plugin_on_a_linux_path_is_not_an_enclave() {
    let sb = Sandbox::new();
    let bin = sb.path().join("plugin-bin");
    std::fs::create_dir(&bin).unwrap();
    write_script(&bin.join("age-plugin-se"), "exit 1\n");
    let path = format!("{}:{}", bin.display(), support::private_home::search_path());

    sb.sopsy()
        .env_remove("SOPSY_AGE_PLUGIN_SE_BIN")
        .env("PATH", &path)
        .arg("doctor")
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "no Secure Enclave on this platform",
        ))
        .stdout(predicate::str::contains("auto would use: keychain"));
    sb.sopsy()
        .env_remove("SOPSY_AGE_PLUGIN_SE_BIN")
        .env("PATH", &path)
        .args(["init", "--allow-stores", "any", "--no-emergency-keys"])
        .arg("--skip-deps")
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "enclave not used: no Secure Enclave on this platform",
        ));
    assert!(sb.read(".sopsy.yml").contains("store: keychain"));
    sb.assert_decrypts();
}

/// The repository's allow list is also the default `auto` order: with both a
/// YubiKey and the Secure Enclave ready, `yubikey,enclave` picks the YubiKey.
#[test]
fn allow_stores_order_is_the_default_auto_order() {
    let sb = Sandbox::new();
    let p = sb.path();
    write_script(&p.join("usb"), "echo '+-o YubiKey OTP+FIDO+CCID@1'\n");
    // Present on PATH-equivalent, so the Enclave probes as ready.
    write_script(&p.join("age-plugin-se"), "exit 0\n");
    write_script(
        &p.join("age-plugin-yubikey"),
        "case \"$*\" in --version) echo 'age-plugin-yubikey 0.5.1'; exit 0;; *--list*) exit 0;; esac\n\
         cat <<'EOF'\n\
         #       Serial: 12345678, Slot: 1\n\
         #    Recipient: age1tag1qfake\n\
         # Legacy recipient: age1yubikey1qfakelegacy\n\
         AGE-PLUGIN-YUBIKEY-1VESKKEGQRTNPX\n\
         EOF\n",
    );
    write_script(
        &p.join("sops"),
        "case \"$1\" in --version) echo 'sops 9.9.9';; *) echo 'ENC[fake]';; esac\n",
    );

    sb.sopsy()
        .env("SOPSY_USB_LIST_BIN", p.join("usb"))
        .env("SOPSY_AGE_PLUGIN_SE_BIN", p.join("age-plugin-se"))
        .env("SOPSY_AGE_PLUGIN_YUBIKEY_BIN", p.join("age-plugin-yubikey"))
        .env("SOPSY_SOPS_BIN", p.join("sops"))
        .args([
            "init",
            "--allow-stores",
            "yubikey,enclave",
            "--no-emergency-keys",
        ])
        .assert()
        .success();

    let config = sb.read(".sopsy.yml");
    assert!(config.contains("store: yubikey"), "{config}");
    assert!(config.contains("allowed:") && config.contains("- yubikey"));
}

/// A repository made before post-quantum keys keeps working: its classic
/// admin key still decrypts after a newcomer joins with a post-quantum key,
/// and both members read every secret. Runs the real `sops` and `age`.
#[test]
fn a_classic_repository_accepts_a_post_quantum_member() {
    let sb = Sandbox::new();
    sb.sopsy()
        .args([
            "init",
            "--allow-stores",
            "any",
            "--store",
            "keychain",
            "--no-pq",
            "--no-emergency-keys",
        ])
        .assert()
        .success();
    let admin_keys = sb.read("keyring.secret");
    assert!(admin_keys.contains("AGE-SECRET-KEY-1"), "classic admin");
    assert!(!admin_keys.contains("AGE-SECRET-KEY-PQ"), "classic admin");
    assert!(!sb.read(".sops.yaml").contains("age1pq1"));
    sb.assert_decrypts();

    // The newcomer generates a post-quantum key (the default) with
    // their own list of vault keys.
    let grace_keys = sb.path().join("grace/keys.txt");
    sb.sopsy()
        .env("SOPSY_KEYS_FILE", &grace_keys)
        .env("SOPSY_CONFIG_DIR", sb.path().join("grace"))
        .args(["join", "grace", "--store", "keychain"])
        .assert()
        .success();
    let grace = sb.read("keyring.secret");
    assert!(grace.contains("AGE-SECRET-KEY-PQ-1"), "post-quantum member");

    // The classic admin approves: sops re-wraps the data key for both types.
    sb.sopsy()
        .env("SOPSY_ASSUME_YES", "1")
        .args(["approve", "grace"])
        .assert()
        .success();
    let sops_yaml = sb.read(".sops.yaml");
    assert!(sops_yaml.contains("age1pq1"), "{sops_yaml}");

    // Both keys decrypt.
    sb.assert_decrypts();
    sb.sopsy()
        .env("SOPSY_KEYS_FILE", &grace_keys)
        .env("SOPSY_CONFIG_DIR", sb.path().join("grace"))
        .args(["secrets", "decrypt", ".env.encrypted"])
        .assert()
        .success()
        .stdout(predicate::str::contains("PASSWORD=hunter2"));
}
