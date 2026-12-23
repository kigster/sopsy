//! `init` in a repository with encrypted files but no `.sopsy.yml`: name the
//! files the new admin will not be able to read.

use std::path::{Path, PathBuf};

use crate::config::CONFIG_FILE_NAME;
use crate::error::Result;
use crate::git;
use crate::ui::Ui;

/// How many files are named; the rest are counted.
const MOST_NAMED: usize = 20;

/// Warn about the encrypted files in `root` that `public_key` is no recipient
/// of. Without a key, that is all of them: `init` is about to make a new one.
pub(super) fn report(ui: &Ui, root: &Path, public_key: Option<&str>) -> Result<()> {
    let files = encrypted_for_others(root, public_key.map(str::trim))?;
    if files.is_empty() {
        return Ok(());
    }
    let consequence = if public_key.is_some() {
        "These are not encrypted for the key you passed, and `init` does not re-key them"
    } else {
        "`init` does not re-key them, so a new key cannot read them"
    };
    ui.warn(format!(
        "This repository already has encrypted files, but no {CONFIG_FILE_NAME}. {consequence}:"
    ));
    for file in files.iter().take(MOST_NAMED) {
        // Escaped, since anyone can have named the file.
        ui.warn(format!("  - {}", file.to_string_lossy().escape_debug()));
    }
    if files.len() > MOST_NAMED {
        ui.warn(format!("  … and {} more", files.len() - MOST_NAMED));
    }
    ui.warn(format!(
        "If sopsy was set up here before, stop, restore {CONFIG_FILE_NAME}, .sopsy.sha and \
         .sops.yaml from git, and run `sopsy join` to ask for access."
    ));
    Ok(())
}

/// The files git lists, named `*.encrypted*` and holding sops ciphertext, that
/// do not name `public_key`. There may be no `.sops.yaml` to follow, so the
/// name decides, at any depth.
fn encrypted_for_others(root: &Path, public_key: Option<&str>) -> Result<Vec<PathBuf>> {
    let mut files = git::candidate_files(root)?;
    files.retain(|file| {
        let is_named_encrypted = file
            .file_name()
            .is_some_and(|name| name.to_string_lossy().contains(".encrypted"));
        is_named_encrypted && is_encrypted_for_others(&root.join(file), public_key)
    });
    Ok(files)
}

/// sops writes each recipient's public key into the file in plain text.
fn is_encrypted_for_others(path: &Path, public_key: Option<&str>) -> bool {
    // A link is never followed; a deleted file is still listed by git.
    if !std::fs::symlink_metadata(path).is_ok_and(|metadata| metadata.is_file()) {
        return false;
    }
    let Ok(contents) = std::fs::read(path) else {
        return false;
    };
    let contents = String::from_utf8_lossy(&contents);
    contents.contains("ENC[") && !public_key.is_some_and(|key| contents.contains(key))
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use super::*;

    #[cfg(unix)]
    #[test]
    fn a_long_list_is_cut_and_every_file_counts() {
        let directory = assert_fs::TempDir::new().unwrap();
        let root = directory.path();
        let made = std::process::Command::new("git")
            .args(["init", "-q"])
            .arg(root)
            .status();
        assert!(made.unwrap().success());
        for number in 0..=MOST_NAMED {
            let contents = format!("A=ENC[x]\nage1key{number}\n");
            std::fs::write(root.join(format!("{number}.encrypted")), contents).unwrap();
        }
        std::os::unix::fs::symlink("0.encrypted", root.join("link.encrypted")).unwrap();
        let count = |key| encrypted_for_others(root, key).unwrap().len();
        assert_eq!(count(None), MOST_NAMED + 1);
        assert_eq!(count(Some("age1key7")), MOST_NAMED);
        report(&Ui::scripted(vec![]), root, None).unwrap();
    }
}
