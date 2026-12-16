//! Checking that a file is SOPS-encrypted before decrypting it.
//!
//! `sops filestatus` answers `{"encrypted":true|false}` without any key, so a
//! plaintext file, a raw `age` file or a file of the wrong type gets a clear
//! message instead of sops's low-level decrypt error.

use std::io::Read;
use std::path::Path;
use std::process::Command;

use super::{FileType, sops_bin};
use crate::error::{Error, Result};

/// The first line of a binary age file, and of an ASCII-armored one.
const AGE_HEADERS: [&[u8]; 2] = [
    b"age-encryption.org/v1",
    b"-----BEGIN AGE ENCRYPTED FILE-----",
];

/// Fail unless `file` is a SOPS-encrypted file of `file_type`.
pub fn ensure_encrypted(file: &Path, file_type: FileType) -> Result<()> {
    if is_age_file(file) {
        return Err(Error::Validation(format!(
            "{} is an age file, not a SOPS file; sopsy only decrypts SOPS files",
            file.display()
        )));
    }
    let ty = file_type.as_sops_type();
    let output = Command::new(sops_bin())
        .args(["filestatus", "--input-type", ty])
        .arg(file)
        .output()?;
    if !output.status.success() {
        return Err(Error::Validation(format!(
            "could not check whether {} is SOPS-encrypted as `{ty}`: {}; \
             if it is another type, pass `--type`",
            file.display(),
            sops_message(&output.stderr)
        )));
    }
    match parse_status(&output.stdout) {
        Some(true) => Ok(()),
        Some(false) => Err(Error::Validation(format!(
            "{} is not a SOPS-encrypted file; encrypt it with `sopsy encrypt`",
            file.display()
        ))),
        None => Err(Error::Validation(format!(
            "unexpected `sops filestatus` output for {}: {}",
            file.display(),
            String::from_utf8_lossy(&output.stdout).trim()
        ))),
    }
}

/// Whether `file` starts with an age header.
fn is_age_file(file: &Path) -> bool {
    let mut head = [0u8; 64];
    let Ok(read) = std::fs::File::open(file).and_then(|mut f| f.read(&mut head)) else {
        return false;
    };
    AGE_HEADERS.iter().any(|h| head[..read].starts_with(h))
}

/// `{"encrypted":true}` → `Some(true)`; anything else that is not exactly the
/// two documented answers → `None`.
fn parse_status(stdout: &[u8]) -> Option<bool> {
    let compact: String = String::from_utf8_lossy(stdout)
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    match compact.as_str() {
        r#"{"encrypted":true}"# => Some(true),
        r#"{"encrypted":false}"# => Some(false),
        _ => None,
    }
}

/// The `msg="…"` part of a sops log line, or the trimmed stderr.
fn sops_message(stderr: &[u8]) -> String {
    let text = String::from_utf8_lossy(stderr);
    let text = text.trim();
    text.split_once("msg=\"")
        .and_then(|(_, rest)| rest.rsplit_once('"'))
        .map(|(msg, _)| msg.replace("\\\"", "\""))
        .unwrap_or_else(|| text.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_answers_are_parsed_strictly() {
        assert_eq!(parse_status(b"{\"encrypted\":true}\n"), Some(true));
        assert_eq!(parse_status(b"{ \"encrypted\": false }"), Some(false));
        assert_eq!(parse_status(b"KEYFILE=x"), None);
    }

    #[test]
    fn the_sops_log_message_is_extracted() {
        let line = br#"[CMD]	 time="t" level=fatal msg="cannot check file status: bad \"x\"""#;
        assert_eq!(sops_message(line), r#"cannot check file status: bad "x""#);
        assert_eq!(sops_message(b"  plain error \n"), "plain error");
    }

    #[test]
    fn age_headers_are_recognized() {
        let dir = tempfile::tempdir().unwrap();
        let age = dir.path().join("a");
        std::fs::write(&age, "age-encryption.org/v1\n-> X25519 x\n").unwrap();
        let plain = dir.path().join("b");
        std::fs::write(&plain, "A=1\n").unwrap();
        assert!(is_age_file(&age));
        assert!(!is_age_file(&plain));
        assert!(!is_age_file(&dir.path().join("missing")));
    }
}
