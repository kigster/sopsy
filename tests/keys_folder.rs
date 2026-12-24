//! What `sopsy doctor` says about the folder of a keys file that others can
//! write to. sopsy leaves the mode of a folder it did not make alone.

#![cfg(unix)]

mod support;

use std::os::unix::fs::PermissionsExt;

use predicates::prelude::*;
use predicates::str::contains;

#[test]
fn doctor_warns_about_a_shared_folder_others_can_write_to() {
    let dir = tempfile::tempdir().unwrap();
    let shared = dir.path().join("shared");
    std::fs::create_dir(&shared).unwrap();
    std::fs::set_permissions(&shared, PermissionsExt::from_mode(0o775)).unwrap();
    let keys = shared.join("keys.txt");
    std::fs::write(&keys, "AGE-PLUGIN-SE-1VESKKEGWFK8LM\n").unwrap();
    std::fs::set_permissions(&keys, PermissionsExt::from_mode(0o600)).unwrap();

    support::sopsy()
        .current_dir(dir.path())
        .env("SOPSY_KEYS_FILE", &keys)
        .arg("doctor")
        .assert()
        .stdout(
            contains("other users can write in")
                .and(contains("(mode 775)"))
                .and(contains("sopsy leaves its mode alone"))
                .and(contains("chmod go-w"))
                .and(contains("chmod 700").not()),
        );
    let mode = std::fs::metadata(&shared).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o775);
}

/// A folder with `mode`, holding the file `name`, and what `doctor` says when
/// the keys file is to be in it.
fn doctor_report(mode: u32, name: &str) -> String {
    let dir = tempfile::tempdir().unwrap();
    let shared = dir.path().join("shared");
    std::fs::create_dir(&shared).unwrap();
    std::fs::write(shared.join(name), "age1qada\n").unwrap();
    std::fs::set_permissions(&shared, PermissionsExt::from_mode(mode)).unwrap();
    let output = support::sopsy()
        .current_dir(dir.path())
        .env("SOPSY_KEYS_FILE", shared.join("keys.txt"))
        .arg("doctor")
        .output()
        .unwrap();
    String::from_utf8(output.stdout).unwrap()
}

/// Someone whose keys are all in a vault has only a list of them there.
#[test]
fn doctor_warns_when_only_a_list_of_vault_keys_is_in_the_folder() {
    for list in ["sopsy-keychain.txt", "vaults.txt"] {
        let report = doctor_report(0o777, list);
        assert!(
            report.contains("other users can write in"),
            "{list}: {report}"
        );
    }
    // Nothing of the user's is there to replace.
    assert!(!doctor_report(0o777, "other.txt").contains("other users can write in"));
}

/// As `/tmp`: others add files there, and cannot replace yours.
#[test]
fn doctor_does_not_advise_changing_a_sticky_folder() {
    let report = doctor_report(0o1777, "keys.txt");
    assert!(report.contains("(mode 1777)"), "{report}");
    assert!(report.contains("cannot replace yours"), "{report}");
    assert!(!report.contains("chmod go-w"), "{report}");
}

#[test]
fn doctor_checks_the_folder_a_linked_keys_file_is_in() {
    let dir = tempfile::tempdir().unwrap();
    let shared = dir.path().join("shared");
    std::fs::create_dir(&shared).unwrap();
    std::fs::write(shared.join("real.txt"), "AGE-PLUGIN-SE-1VESKKEGWFK8LM\n").unwrap();
    std::fs::set_permissions(&shared, PermissionsExt::from_mode(0o775)).unwrap();
    let link = dir.path().join("keys.txt");
    std::os::unix::fs::symlink(shared.join("real.txt"), &link).unwrap();
    support::sopsy()
        .current_dir(dir.path())
        .env("SOPSY_KEYS_FILE", &link)
        .arg("doctor")
        .assert()
        .stdout(contains("other users can write in").and(contains("shared (mode 775)")));
}
