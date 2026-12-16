//! Asking whether an existing file is already SOPS ciphertext, so `encrypt`
//! knows whether the file it is about to replace might be plaintext.
//!
//! Unlike [`super::ensure_encrypted`], this never fails: it reports what it
//! could not find out, and the caller decides what "unknown" means.

use std::path::Path;

use super::FileType;
use super::status::{filestatus, filestatus_supported, parse_status, sops_message};

/// What `sops filestatus` says about a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ciphertext {
    /// sops reads it as a SOPS-encrypted file of some type.
    Confirmed,
    /// sops reads it and finds no SOPS metadata under any type.
    Absent,
    /// sops could not answer; the reason, for the user.
    Unknown(String),
}

/// Ask `sops filestatus` whether `file` is SOPS ciphertext, trying `likely`
/// first and then every other type: the file's name need not say which type
/// it was encrypted as (`secrets.encrypted`, or `--type`). A plaintext file
/// is never reported as ciphertext, since that needs SOPS metadata.
pub fn probe_ciphertext(file: &Path, likely: FileType) -> Ciphertext {
    if !std::fs::metadata(file).is_ok_and(|m| m.is_file()) {
        return Ciphertext::Unknown("not a regular file".into());
    }
    if super::ensure_available().is_err() {
        return Ciphertext::Unknown("sops is not installed".into());
    }
    if !filestatus_supported() {
        return Ciphertext::Unknown("sops older than 3.10 has no `filestatus`".into());
    }
    let mut answered = false;
    let mut last_error = String::new();
    for file_type in
        std::iter::once(likely).chain(FileType::all().into_iter().filter(|t| *t != likely))
    {
        let output = match filestatus(file, file_type) {
            Ok(output) => output,
            Err(err) => return Ciphertext::Unknown(format!("could not run sops: {err}")),
        };
        match (output.status.success(), parse_status(&output.stdout)) {
            (true, Some(true)) => return Ciphertext::Confirmed,
            (true, Some(false)) => answered = true,
            _ => last_error = sops_message(&output.stderr),
        }
    }
    if answered {
        Ciphertext::Absent
    } else {
        Ciphertext::Unknown(format!("`sops filestatus` failed: {last_error}"))
    }
}
