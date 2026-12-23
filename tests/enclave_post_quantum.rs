//! Post-quantum Secure Enclave keys, through the real binary: which key type
//! `age-plugin-se` is asked for, what the user is told, and which tools a
//! machine needs. Every tool is a fake, so no Enclave is touched.

#![cfg(unix)]

mod support;

use predicates::prelude::*;
use predicates::str::contains;
use support::machine::Machine;

const NEW_ENCLAVE_KEY: [&str; 4] = ["recipient", "keygen", "-s", "enclave"];
const POST_QUANTUM: &str = "age1tagpq1qnew";
const CLASSIC: &str = "age1se1qnew";

fn with(more: &[&'static str]) -> Vec<&'static str> {
    [&NEW_ENCLAVE_KEY[..], more].concat()
}

/// The arguments of the plugin's `keygen` runs.
fn keygen_calls(machine: &Machine) -> Vec<String> {
    machine
        .log("age-plugin-se")
        .lines()
        .filter(|call| call.starts_with("keygen"))
        .map(str::to_string)
        .collect()
}

/// A machine whose age has no tag helpers and is nobody's to upgrade.
fn without_helpers() -> Machine {
    let machine = Machine::new();
    machine.enclave("0.3.0");
    machine.by_hand("age-keygen", "1.3.1");
    machine.without_helpers();
    machine
}

// ----- Which key is made ----------------------------------------------------

#[test]
fn a_new_enclave_key_is_post_quantum() {
    let machine = Machine::new();
    machine.enclave("0.3.0");
    for arguments in [
        with(&[]),
        with(&["--pq"]),
        with(&["--", "--pq"]),
        with(&["--pq", "--", "--recipient-type=tag"]),
    ] {
        machine
            .piped(&arguments)
            .success()
            .stdout(contains(POST_QUANTUM))
            // The plugin prints the key's classic name first.
            .stdout(contains(CLASSIC).not());
    }
    let calls = keygen_calls(&machine);
    assert_eq!(calls.len(), 4);
    for call in calls {
        assert_eq!(call.matches("--pq").count(), 1, "{call}");
    }
    let keys = std::fs::read_to_string(machine.path("keys.txt")).unwrap();
    assert!(keys.contains(&format!("# public key: {POST_QUANTUM}")));
}

#[test]
fn no_pq_and_a_forwarded_type_make_classic_keys() {
    let machine = Machine::new();
    machine.enclave("0.3.0");
    machine
        .piped(&with(&["--no-pq"]))
        .success()
        .stdout(contains(CLASSIC));
    machine
        .piped(&with(&["--", "--recipient-type=tag"]))
        .success()
        .stdout(contains("age1tag1qnew"));
    machine.without_helpers();
    machine.by_hand("age-keygen", "1.3.1");
    machine
        .piped(&with(&["--", "--recipient-type", "tag"]))
        .success()
        .stderr(contains("`age-plugin-tag` is not on PATH"));
    machine
        .piped(&with(&["--no-pq", "--", "--pq"]))
        .failure()
        .stderr(contains("--no-pq contradicts"));
    let calls = keygen_calls(&machine);
    assert_eq!(
        calls,
        [
            "keygen",
            "keygen --recipient-type=tag",
            "keygen --recipient-type tag"
        ]
    );
}

#[test]
fn an_old_plugin_makes_a_classic_key_unless_upgraded() {
    let machine = Machine::new();
    machine.enclave("0.1.4");
    machine
        .piped(&NEW_ENCLAVE_KEY)
        .success()
        .stdout(contains(CLASSIC))
        .stderr(contains("age-plugin-se 0.1.4 is older than 0.3.0"))
        .stderr(contains("this Secure Enclave key is classic"));
    assert!(machine.upgrades().is_empty());

    machine
        .with_yes(&NEW_ENCLAVE_KEY)
        .success()
        .stdout(contains(POST_QUANTUM));
    assert_eq!(machine.upgrades(), ["brew upgrade age-plugin-se"]);
}

#[test]
fn an_unreadable_plugin_version_makes_a_classic_key() {
    let machine = Machine::new();
    machine.enclave("nightly");
    machine
        .piped(&NEW_ENCLAVE_KEY)
        .success()
        .stdout(contains(CLASSIC))
        .stderr(contains("could not read the age-plugin-se version"));
    machine.piped(&with(&["--pq"])).failure();
    assert_eq!(keygen_calls(&machine), ["keygen"]);
}

#[test]
fn without_the_helper_a_key_is_classic_and_pq_insists() {
    let machine = without_helpers();
    machine
        .piped(&NEW_ENCLAVE_KEY)
        .success()
        .stdout(contains(CLASSIC))
        .stderr(contains("`age-plugin-tagpq` is not on PATH"));

    // Another member encrypts to a requested key, so `--pq` only warns.
    machine
        .piped(&with(&["--pq"]))
        .success()
        .stdout(contains(POST_QUANTUM))
        .stderr(contains("the member who approves it needs"));
    // `init` encrypts to it here.
    machine
        .piped(&["init", "-s", "enclave", "--pq", "--no-emergency-keys"])
        .failure()
        .stderr(contains("No key was made"));
    assert_eq!(keygen_calls(&machine), ["keygen", "keygen --pq"]);
}

#[test]
fn pq_fails_with_a_plugin_too_old_for_it() {
    let machine = Machine::new();
    machine.enclave("0.1.4");
    machine
        .piped(&with(&["--pq"]))
        .failure()
        .stderr(contains("age-plugin-se 0.1.4 is older than 0.3.0"))
        .stderr(contains("--no-pq"));
    assert!(keygen_calls(&machine).is_empty());
}

/// Without `--store`, `--pq` is only a note for the store sopsy picked: in
/// `init` the flag still governs the break-glass key.
#[test]
fn pq_is_a_note_when_sopsy_picked_the_enclave() {
    let machine = Machine::new();
    machine.enclave("0.1.4");
    machine
        .command(&["recipient", "keygen", "--pq"])
        .env("SOPSY_PRIVATE_KEY_STORE_PRIORITY", "enclave")
        .assert()
        .success()
        .stdout(contains(CLASSIC))
        .stderr(contains("this Secure Enclave key is classic"));
}

/// The plugin prints its errors on stdout.
#[test]
fn a_plugin_error_reaches_the_user() {
    let machine = Machine::new();
    machine.enclave("0.3.0");
    let link = machine.path("homebrew/bin/age-plugin-se");
    std::fs::remove_file(&link).unwrap();
    support::write_executable(
        link,
        "#!/bin/sh\n[ \"$1\" = --version ] && echo v0.3.0 && exit 0\n\
         echo 'age-plugin-se: error: Post-quantum not supported in this build'; exit 255\n",
    );
    machine
        .piped(&NEW_ENCLAVE_KEY)
        .failure()
        .stderr(contains("Post-quantum not supported in this build"))
        .stderr(contains("--no-pq"));
}

// ----- Repositories ---------------------------------------------------------

#[test]
fn the_first_post_quantum_enclave_key_says_what_the_team_needs() {
    let machine = Machine::new();
    machine.enclave("0.3.0");
    let told = contains("everyone who encrypts or re-keys here needs `age-plugin-tagpq`");
    machine.repository_lists("age1se1qadmin");
    machine
        .piped(&NEW_ENCLAVE_KEY)
        .success()
        .stdout(told.clone());
    machine.repository_lists("age1se1qadmin,age1tagpq1qother");
    machine.piped(&NEW_ENCLAVE_KEY).success().stdout(told.not());
}

/// Join and approve on a Mac; a classic key is replaced on request only.
#[test]
fn an_enclave_member_joins_and_moves_to_post_quantum_on_request() {
    let machine = Machine::new();
    machine.enclave("0.3.0");
    machine.repository_lists("age1se1qmine");
    machine.owns_enclave_key("age1se1qmine");
    std::fs::write(
        machine.path("repo/.sopsy.yml"),
        "recipients:\n  - name: me\n    public_key: age1se1qmine\n    username: ada\n    \
         store: enclave\nkey_policy:\n  allowed: [enclave]\n",
    )
    .unwrap();
    let config = || std::fs::read_to_string(machine.path("repo/.sopsy.yml")).unwrap();
    let rules = || std::fs::read_to_string(machine.path("repo/.sops.yaml")).unwrap();

    machine
        .with_consent(&["join", "grace", "-s", "enclave"])
        .success();
    assert!(config().contains(POST_QUANTUM) && config().contains("age1se1qmine"));
    machine.with_consent(&["approve", "grace"]).success();
    assert!(rules().contains(POST_QUANTUM));
    machine
        .with_consent(&["recipient", "remove", "grace"])
        .success();
    assert!(rules().contains("age1se1qmine"), "{}", rules());

    machine
        .command(&["recipient", "rotate", "-s", "enclave"])
        .env("SOPSY_ASSUME_YES", "1")
        .env("USER", "ada")
        .assert()
        .success();
    assert!(rules().contains(POST_QUANTUM) && !rules().contains("age1se1qmine"));
}

/// 0.2.x makes a key it cannot decrypt with once age 1.4.0 has encrypted to it,
/// so the old key must not go.
#[test]
fn a_classic_tag_key_is_refused_when_the_plugin_may_not_decrypt_with_it() {
    for (version, problem) in [
        ("0.2.1", "age-plugin-se 0.2.1 is older than 0.3.0"),
        ("nightly", "could not read the age-plugin-se version"),
    ] {
        let machine = Machine::new();
        machine.enclave(version);
        machine.repository_lists("age1se1qmine");
        std::fs::write(
            machine.path("repo/.sopsy.yml"),
            "recipients:\n  - name: me\n    public_key: age1se1qmine\n    username: ada\n",
        )
        .unwrap();
        let before = machine.repository_files();
        machine
            .command(&["recipient", "rotate", "me", "-s", "enclave"])
            .args(["--", "--recipient-type=tag"])
            .env("USER", "ada")
            .assert()
            .failure()
            .stderr(contains(problem))
            .stderr(contains("drop `--recipient-type=tag`"));
        assert_eq!(machine.repository_files(), before);
        assert!(keygen_calls(&machine).is_empty());
    }
}

// ----- deps, doctor and decrypting ------------------------------------------

#[test]
fn deps_and_doctor_check_the_enclave_plugin() {
    let machine = Machine::new();
    machine.enclave("0.2.1");
    machine.repository_lists("age1se1qmine");
    let outdated = contains("age-plugin-se 0.2.1 is older than 0.3.0");
    machine
        .piped(&["deps", "--check"])
        .success()
        .stdout(outdated.clone());
    machine
        .piped(&["doctor"])
        .success()
        .stdout(outdated.clone());

    // An own key 0.2.1 may not decrypt with fails the check.
    machine.repository_lists("age1tagpq1qmine");
    machine.owns_enclave_key("age1tagpq1qmine");
    machine
        .piped(&["deps", "--check"])
        .failure()
        .stderr(outdated.clone());
    machine
        .piped(&["decrypt", ".env.encrypted"])
        .success()
        .stderr(outdated)
        .stderr(contains("decrypting with your Secure Enclave key may fail"));

    machine.with_yes(&["deps"]).success();
    assert_eq!(machine.upgrades(), ["brew upgrade age-plugin-se"]);
    machine.piped(&["deps", "--check"]).success();
}

#[test]
fn a_machine_without_the_helper_is_told_what_a_teammates_key_needs() {
    let machine = without_helpers();
    machine.repository_lists("age1tagpq1qteammate");
    machine
        .piped(&["deps", "--check"])
        .failure()
        .stderr(contains("`age-plugin-tagpq`"));
    machine
        .piped(&["doctor"])
        .success()
        .stdout(contains("`age-plugin-tagpq`"));
    // Decrypting with an own classic key needs neither.
    machine.owns_enclave_key("age1se1qmine");
    machine
        .piped(&["decrypt", ".env.encrypted"])
        .success()
        .stderr(contains("age-plugin").not());
}
