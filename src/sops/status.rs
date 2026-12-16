//! Checking that a file is SOPS-encrypted before decrypting it.
//!
//! `sops filestatus` answers `{"encrypted":true|false}` without any key, so a
//! plaintext file, a raw `age` file or a file of the wrong type gets a clear
//! message instead of sops's low-level decrypt error.
//!
//! The check is skipped, leaving the file to `sops --decrypt` as before, when
//! it cannot be done safely: for anything but a regular file (a pipe such as
//! `/dev/stdin` can be read only once), and on sops before 3.10, which has no
//! `filestatus --input-type` and would run its default (edit) action instead.

use std::io::Read;
use std::path::Path;
use std::process::Command;
use std::sync::OnceLock;

use super::{FileType, sops_bin};
use crate::error::{Error, Result};

/// The first sops release with `sops filestatus --input-type`.
pub const FILESTATUS_SINCE: (u32, u32, u32) = (3, 10, 0);

/// The first line of a binary age file, and of an ASCII-armored one.
const AGE_HEADERS: [&[u8]; 2] = [
    b"age-encryption.org/v1",
    b"-----BEGIN AGE ENCRYPTED FILE-----",
];

/// Fail unless `file` is a SOPS-encrypted file of `file_type`. A no-op for
/// anything but a regular file, and on a sops too old to ask (see the module
/// docs).
pub fn ensure_encrypted(file: &Path, file_type: FileType) -> Result<()> {
    if !std::fs::metadata(file).is_ok_and(|m| m.is_file()) {
        return Ok(());
    }
    if is_age_file(file) {
        return Err(Error::Validation(format!(
            "{} is an age file, not a SOPS file; sopsy only decrypts SOPS files",
            file.display()
        )));
    }
    super::ensure_available()?;
    if !filestatus_supported() {
        return Ok(());
    }
    let output = filestatus(file, file_type)?;
    if !output.status.success() {
        return Err(filestatus_error(
            file,
            file_type,
            &sops_message(&output.stderr),
        ));
    }
    match parse_status(&output.stdout) {
        Some(true) => Ok(()),
        Some(false) => Err(Error::Validation(format!(
            "{} is not a SOPS-encrypted file; encrypt it with `sopsy encrypt`",
            file.display()
        ))),
        None => Err(Error::Validation(format!(
            "unexpected `sops filestatus` output for {}: stdout {:?}, stderr {:?}",
            file.display(),
            String::from_utf8_lossy(&output.stdout).trim(),
            sops_message(&output.stderr)
        ))),
    }
}

/// Whether `sops filestatus` confirms `file` is SOPS ciphertext of
/// `file_type`. Anything it cannot confirm (not a regular file, a missing or
/// old sops, a file sops cannot parse) counts as no, so a caller deciding
/// whether to keep a backup errs toward keeping one.
pub fn is_known_ciphertext(file: &Path, file_type: FileType) -> bool {
    std::fs::metadata(file).is_ok_and(|m| m.is_file())
        && super::ensure_available().is_ok()
        && filestatus_supported()
        && filestatus(file, file_type)
            .is_ok_and(|o| o.status.success() && parse_status(&o.stdout) == Some(true))
}

/// Run `sops filestatus --input-type T <file>`; it needs no key.
fn filestatus(file: &Path, file_type: FileType) -> std::io::Result<std::process::Output> {
    Command::new(sops_bin())
        .args(["filestatus", "--input-type", file_type.as_sops_type()])
        .arg(file)
        .output()
}

/// Whether the installed sops has `filestatus --input-type`; asked once per
/// process. An unreadable version counts as too old, so the check is skipped.
///
/// The cache ignores later changes to `SOPSY_SOPS_BIN`: in one test binary,
/// the first fake asked decides for every later test. Integration tests run a
/// fresh `sopsy` process per command, so only in-process library tests that
/// swap fakes would see it.
fn filestatus_supported() -> bool {
    static SUPPORTED: OnceLock<bool> = OnceLock::new();
    *SUPPORTED.get_or_init(|| super::version().is_ok_and(|v| v >= FILESTATUS_SINCE))
}

/// The error for a failed `sops filestatus`. A file sops cannot parse as
/// `file_type` hints at `--type`; as `binary` (always JSON once encrypted) it
/// is plaintext, unless it is a SOPS file of another type.
fn filestatus_error(file: &Path, file_type: FileType, message: &str) -> Error {
    let ty = file_type.as_sops_type();
    // Wording taken from sops 3.13 ("Could not unmarshal input data", "Error
    // parsing …"). If a later sops rewords it, this falls back to the neutral
    // "could not check" message rather than a wrong one.
    let unparsable = message.contains("unmarshal") || message.contains("parse");
    Error::Validation(match (unparsable, file_type) {
        (true, FileType::Binary) => format!(
            "{} is not a SOPS-encrypted file; encrypt it with `sopsy encrypt` \
             (if it is a SOPS file of another type, pass `--type`)",
            file.display()
        ),
        (true, _) => format!(
            "could not read {} as `{ty}`: {message}; if it is another type, pass `--type`",
            file.display()
        ),
        (false, _) => format!(
            "could not check whether {} is SOPS-encrypted: {message}",
            file.display()
        ),
    })
}

/// Whether the first line of `file` is exactly an age header (so a YAML file
/// whose first key is `age-encryption.org/v1:` is not one). A file that cannot
/// be read is left to `sops filestatus`, which reports why.
fn is_age_file(file: &Path) -> bool {
    let mut head = [0u8; 64];
    let Ok(read) = std::fs::File::open(file).and_then(|mut f| f.read(&mut head)) else {
        return false;
    };
    let head = &head[..read];
    AGE_HEADERS.iter().any(|h| {
        head.strip_prefix(*h)
            .is_some_and(|rest| matches!(rest.first(), None | Some(b'\n' | b'\r')))
    })
}

/// What `sops filestatus` prints; other fields a later sops adds are ignored.
#[derive(serde::Deserialize)]
struct Status {
    encrypted: bool,
}

/// `{"encrypted":true}` → `Some(true)`, `{"encrypted":false}` → `Some(false)`;
/// whitespace and extra fields are ignored; anything else → `None`.
fn parse_status(stdout: &[u8]) -> Option<bool> {
    // JSON is YAML, so the YAML parser already in the tree reads it.
    serde_yaml_ng::from_slice::<Status>(stdout)
        .ok()
        .map(|s| s.encrypted)
}

/// The `msg="…"` of sops's last `fatal`/`error` log line (else its last
/// `msg=` line), unescaped; or the trimmed stderr when it has none.
fn sops_message(stderr: &[u8]) -> String {
    let text = String::from_utf8_lossy(stderr);
    let text = text.trim();
    let lines: Vec<&str> = text.lines().filter(|l| l.contains("msg=\"")).collect();
    let line = lines
        .iter()
        .rev()
        .find(|l| l.contains("level=fatal") || l.contains("level=error"))
        .or(lines.last());
    line.and_then(|l| l.split_once("msg=\""))
        .and_then(|(_, rest)| rest.rsplit_once('"'))
        .map(|(msg, _)| unescape(msg))
        .unwrap_or_else(|| text.to_string())
}

/// Undo logfmt's quoting of a `msg` value: `\\`, `\"`, `\n` and `\t`.
fn unescape(msg: &str) -> String {
    let mut out = String::with_capacity(msg.len());
    let mut chars = msg.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('n') => out.push('\n'),
            Some('t') => out.push('\t'),
            Some(other) => out.push(other),
            None => out.push('\\'),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_answers_are_parsed_strictly() {
        assert_eq!(parse_status(b"{\"encrypted\":true}\n"), Some(true));
        assert_eq!(parse_status(b"{ \"encrypted\": false }"), Some(false));
        assert_eq!(parse_status(b"KEYFILE=x"), None);
        assert_eq!(parse_status(b""), None);
        assert_eq!(
            parse_status(b"{\"encrypted\":true,\"version\":\"9\"}"),
            Some(true),
            "a field added by a later sops is ignored"
        );
    }

    #[test]
    fn the_fatal_line_wins_and_is_unescaped() {
        let stderr = b"[CMD] time=\"t\" level=warning msg=\"careful\"\n\
            [CMD] time=\"t\" level=fatal msg=\"bad '\\\\x00'\\nnext\"\n";
        assert_eq!(sops_message(stderr), "bad '\\x00'\nnext");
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
        let yaml = dir.path().join("c");
        std::fs::write(&yaml, "age-encryption.org/v1: value\n").unwrap();
        assert!(is_age_file(&age));
        assert!(!is_age_file(&plain));
        assert!(!is_age_file(&yaml), "a YAML key is not an age header");
        assert!(!is_age_file(&dir.path().join("missing")));
    }
}
