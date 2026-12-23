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
                .and(contains("sopsy did not make that folder"))
                .and(contains("chmod go-w"))
                .and(contains("chmod 700").not()),
        );
    let mode = std::fs::metadata(&shared).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o775);
}
