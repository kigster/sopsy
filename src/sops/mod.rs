//! Helpers for invoking the external `sops` binary.
//!
//! sopsy never reimplements encryption; it orchestrates `sops`. This module
//! owns all process invocation so command code stays declarative.
//!
//! ```text
//! edit  -> EDITOR=<editor> sops <extra args> <file>
//! encrypt -> sops --encrypt --input-type T --output-type T --in-place <file>
//! encrypt -> sops --encrypt --input-type T --output-type T --filename-override O <file>
//! decrypt -> sops --decrypt --input-type T --output-type T <file>
//! ```
//!
//! Both stdout forms return sops's output as bytes, untouched: a `binary`
//! payload need not be UTF-8. Only the text helpers convert, strictly.
//!
//! Re-keying after a `.sops.yaml` change (`sops updatekeys`) lives with the
//! recipient commands in [`crate::commands::recipient`], which scans the repo
//! for managed files and runs `sops updatekeys` per file.
//!
//! The `sops` binary can be overridden via the `SOPSY_SOPS_BIN` environment
//! variable (defaulting to `sops`), which is primarily useful for injecting a
//! fake binary in tests.

use std::ffi::OsString;
use std::path::Path;
use std::process::Command;

use crate::error::{Error, Result};
use crate::hardware::yubikey_touch;

mod linked_config;
mod pq;
mod probe;
mod rules;
mod status;
pub(crate) mod suffix;

pub(crate) use self::rules::{CreationRules, SOPS_CONFIG_FILE, parse_age_keys};
pub use pq::{
    POST_QUANTUM_SINCE, Support, UPGRADE_HINT, display_version, installed_supports_post_quantum,
    lists_post_quantum_recipient, outdated_for_post_quantum, post_quantum_support, read_repo_file,
    version_supports_post_quantum,
};
pub(crate) use pq::{ask_again_for_key, reads_new_key};
pub use probe::{Ciphertext, probe_ciphertext};
pub use status::ensure_encrypted;

/// The default name of the external binary this module drives.
pub const SOPS_BIN: &str = "sops";

/// Environment variable that overrides the `sops` binary path (for testing).
pub const SOPS_BIN_ENV: &str = "SOPSY_SOPS_BIN";

/// Resolve the `sops` binary to invoke, honoring [`SOPS_BIN_ENV`].
fn sops_bin() -> OsString {
    std::env::var_os(SOPS_BIN_ENV).unwrap_or_else(|| OsString::from(SOPS_BIN))
}

/// Refuse to run sops when the `.sops.yaml` it would read is a symlink in a
/// repository. sops reads that file on every run, decrypting included (its
/// `stores:` settings), looking in the working directory and then each one
/// above it; sopsy checks that same file (#95). A link outside any
/// repository, such as a dotfile manager's `~/.sops.yaml`, is the user's own
/// and allowed (#99). Commands call this before they prompt for a key or
/// write anything, and [`command`] calls it again before every sops run that
/// reads the config.
pub(crate) fn refuse_linked_config() -> Result<()> {
    linked_config::refuse_linked_config(&std::env::current_dir()?)
}

/// A `sops` command (honoring [`SOPS_BIN_ENV`]) pointed at the sopsy key
/// file, after [`refuse_linked_config`] passed. Every sops run that reads
/// `.sops.yaml` is built here.
pub(crate) fn command() -> Result<Command> {
    command_opening(None)
}

fn command_opening(file: Option<&Path>) -> Result<Command> {
    command_with_keys(|command| {
        crate::keystore::configure_sops_env_opening(command, file);
        Ok(())
    })
}

/// A `sops` command to which `add_keys` gives the user's keys.
fn command_with_keys(add_keys: impl FnOnce(&mut Command) -> Result<()>) -> Result<Command> {
    refuse_linked_config()?;
    let mut command = Command::new(sops_bin());
    add_keys(&mut command)?;
    crate::hardware_guard::protect(&mut command);
    Ok(command)
}

/// [`command`] for a run that opens `file` with the user's private key. It fails
/// when they name a keys file that supplies none, as `sops` would then use
/// another. Says so when the user has to touch their YubiKey, so start it at
/// once.
pub(crate) fn decrypting_command(file: &Path) -> Result<Command> {
    crate::keystore::ensure_named_keys_open([file])?;
    let command = command_opening(Some(file))?;
    yubikey_touch::announce(file);
    Ok(command)
}

/// [`decrypting_command`] for the run that starts the user's editor, which
/// inherits what `sops` gets.
fn editing_command(file: &Path) -> Result<Command> {
    crate::keystore::ensure_named_keys_open([file])?;
    let command =
        command_with_keys(|command| crate::keystore::configure_sops_env_for_editor(command, file))?;
    yubikey_touch::announce(file);
    Ok(command)
}

/// Supported sops input/output formats. `dotenv` is the primary use case for
/// sopsy (`.env` files), alongside YAML, JSON and INI. Anything else is treated
/// as opaque `binary` (the whole file is encrypted, not value-by-value).
///
/// Derives [`clap::ValueEnum`] so it can back the `--type` flag directly; the
/// generated value names (`dotenv`/`yaml`/`json`/`ini`/`binary`) match
/// [`FileType::as_sops_type`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum FileType {
    /// `.env`-style `KEY=value` files.
    Dotenv,
    /// YAML documents.
    Yaml,
    /// JSON documents.
    Json,
    /// INI files.
    Ini,
    /// Opaque binary blobs (whole-file encryption).
    Binary,
}

impl FileType {
    /// The string sops expects for `--input-type` / `--output-type`.
    pub fn as_sops_type(self) -> &'static str {
        match self {
            FileType::Dotenv => "dotenv",
            FileType::Yaml => "yaml",
            FileType::Json => "json",
            FileType::Ini => "ini",
            FileType::Binary => "binary",
        }
    }

    /// A human hint of which file names auto-detect to this type, for
    /// `sopsy list-supported-types`.
    pub fn extension_hint(self) -> &'static str {
        match self {
            FileType::Dotenv => ".env, .env.*, *.env",
            FileType::Yaml => ".yaml, .yml",
            FileType::Json => ".json",
            FileType::Ini => ".ini",
            FileType::Binary => "anything else (whole-file)",
        }
    }

    /// All supported types, in display order.
    pub fn all() -> [FileType; 5] {
        [
            FileType::Dotenv,
            FileType::Yaml,
            FileType::Json,
            FileType::Ini,
            FileType::Binary,
        ]
    }

    /// Infer a [`FileType`] from a file name / extension.
    ///
    /// A trailing `.encrypted` is stripped first, so encrypted artifacts are
    /// detected by their *inner* type (e.g. `config.json.encrypted` → JSON,
    /// `.env.encrypted` → dotenv). Detection rules on the remaining name:
    /// - `.env`, `.env.*` (e.g. `.env.production`), or `*.env` → [`FileType::Dotenv`]
    /// - `.yaml` / `.yml` → [`FileType::Yaml`]
    /// - `.json` → [`FileType::Json`]
    /// - `.ini` → [`FileType::Ini`]
    /// - anything else → [`FileType::Binary`]
    pub fn from_path(path: &Path) -> Self {
        let original = path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();

        // Strip a trailing `.encrypted` (case-insensitive) so the encrypted
        // artifact detects by its inner format.
        let name = suffix::without_encrypted_suffix(Path::new(&original))
            .map(|stem| stem.to_string_lossy().into_owned())
            .unwrap_or(original);
        let lower = name.to_ascii_lowercase();

        // dotenv: the file is exactly `.env`, begins with `.env.`, or ends in `.env`.
        if lower == ".env" || lower.starts_with(".env.") || lower.ends_with(".env") {
            return FileType::Dotenv;
        }

        // Any `*.env` file was already classified as dotenv above, so only the
        // structured extensions remain to distinguish here.
        match Path::new(&name)
            .extension()
            .map(|e| e.to_string_lossy().to_ascii_lowercase())
            .as_deref()
        {
            Some("yaml") | Some("yml") => FileType::Yaml,
            Some("json") => FileType::Json,
            Some("ini") => FileType::Ini,
            _ => FileType::Binary,
        }
    }
}

/// Convert a finished [`std::process::Output`] into a [`Result`], mapping a
/// non-zero exit status to [`Error::ProcessFailed`] with sops's stderr.
fn check_status(output: &std::process::Output) -> Result<()> {
    if output.status.success() {
        return Ok(());
    }
    Err(failure(
        output.status.code(),
        String::from_utf8_lossy(&output.stderr).trim(),
    ))
}

/// The exit code of a `sops` that could not get the data key: none of the
/// identities it was given decrypts the file.
/// <https://github.com/getsops/sops/blob/v3.13.3/cmd/sops/codes/codes.go>
const COULD_NOT_RETRIEVE_KEY: i32 = 128;

/// The error for a `sops` that exited with `code`, saying what to do when the
/// reason may be a locked vault. `sops` hides what the vault itself said.
pub(crate) fn failure(code: Option<i32>, message: &str) -> Error {
    let explanation = (code == Some(COULD_NOT_RETRIEVE_KEY))
        .then(crate::keystore::explain_failed_decryption)
        .flatten();
    let message = crate::no_access::with_short_keys(message, Path::new("."));
    Error::ProcessFailed {
        tool: SOPS_BIN.to_string(),
        code: code.unwrap_or(-1),
        message: match explanation {
            Some(explanation) => format!("{message}\n\n{explanation}"),
            None => message,
        },
    }
}

/// [`failure`] of a run that was to decrypt `file`, which also says when the
/// order of the keys file may be why.
pub(crate) fn failure_opening(file: &Path, code: Option<i32>, message: &str) -> Error {
    let could_not_open = code == Some(COULD_NOT_RETRIEVE_KEY);
    let order = could_not_open
        .then(|| crate::keystore::explain_identity_order(file))
        .flatten();
    // A known reason, such as the order of the keys, says more than sopsy would.
    if could_not_open
        && order.is_none()
        && let Some(refusal) = crate::no_access::refusal(file, message)
    {
        return refusal;
    }
    // The names are those of the project the file is in.
    let message = &crate::no_access::with_short_keys(message, file);
    match order {
        Some(order) => failure(code, &format!("{message}\n\n{order}")),
        None => failure(code, message),
    }
}

/// [`check_status`] for a run that was to decrypt `file`.
fn check_opened(file: &Path, output: &std::process::Output) -> Result<()> {
    if output.status.success() {
        return Ok(());
    }
    Err(failure_opening(
        file,
        output.status.code(),
        String::from_utf8_lossy(&output.stderr).trim(),
    ))
}

/// The `sops` binary sopsy runs (honoring [`SOPS_BIN_ENV`]), resolved on
/// `PATH`; `None` when it is not installed.
pub fn resolved_path() -> Option<std::path::PathBuf> {
    which::which(sops_bin()).ok()
}

/// Verify that the `sops` binary is available on `PATH` (or via
/// [`SOPS_BIN_ENV`]), returning a friendly error otherwise.
pub fn ensure_available() -> Result<()> {
    let bin = sops_bin();
    if which::which(&bin).is_ok() {
        return Ok(());
    }
    Err(Error::ToolNotFound(format!(
        "{} (install it with `brew install sops`)",
        bin.to_string_lossy()
    )))
}

/// Launch `sops` to interactively edit `file` using `editor`, forwarding
/// `sops_args` verbatim before the file path.
///
/// stdio is inherited so the editor takes over the terminal. When `editor` is
/// `Some`, the `EDITOR` environment variable is set for the child process.
pub fn edit(file: &Path, editor: Option<&str>, sops_args: &[String]) -> Result<()> {
    let mut command = editing_command(file)?;
    if let Some(editor) = editor {
        command.env("EDITOR", editor);
    }
    command.args(sops_args);
    command.arg(file);

    let status = command.status()?;
    if status.success() {
        return Ok(());
    }
    // What sops said went straight to the terminal, so only its exit code is known.
    let could_not_open = status.code() == Some(COULD_NOT_RETRIEVE_KEY);
    let advice = if could_not_open && yubikey_touch::was_announced() {
        "\n\nPerhaps a touch of your YubiKey was missed. If so, run the command again, and touch \
         the YubiKey when it blinks."
    } else {
        ""
    };
    let said = format!(
        "sops exited unsuccessfully while editing {}{advice}",
        file.display()
    );
    Err(if crate::no_access::names_a_key_service(sops_args) {
        failure(status.code(), &said)
    } else {
        failure_opening(file, status.code(), &said)
    })
}

/// Encrypt `file` in place with the given `file_type`.
///
/// Runs `sops --encrypt --input-type T --output-type T --in-place <file>`,
/// relying on `.sops.yaml` creation rules to supply the recipients.
pub fn encrypt_in_place(file: &Path, file_type: FileType) -> Result<()> {
    let ty = file_type.as_sops_type();
    let mut command = command()?;
    let output = command
        .args(["--encrypt", "--input-type", ty, "--output-type", ty])
        .arg("--in-place")
        .arg(file)
        .output()?;
    check_status(&output)
}

/// Encrypt `file` and return the ciphertext bytes, leaving `file` untouched.
///
/// `filename_override` is the name sops uses to match `.sops.yaml`
/// `creation_rules` (i.e. the intended `.encrypted` artifact name) — the
/// plaintext file's own name usually does not match a rule, so without this sops
/// would not know which recipients to use. The explicit `--input-type` /
/// `--output-type` still force the format regardless of that override.
pub fn encrypt_to_bytes(
    file: &Path,
    file_type: FileType,
    filename_override: &Path,
) -> Result<Vec<u8>> {
    let ty = file_type.as_sops_type();
    let mut command = command()?;
    let output = command
        .args(["--encrypt", "--input-type", ty, "--output-type", ty])
        .arg("--filename-override")
        .arg(filename_override)
        .arg(file)
        .output()?;
    check_status(&output)?;
    Ok(output.stdout)
}

/// Decrypt `file` and return its plaintext bytes.
///
/// First checks the file is SOPS-encrypted ([`ensure_encrypted`]), then runs
/// `sops --decrypt --input-type T --output-type T <file>` and returns stdout
/// untouched: a `binary` payload need not be UTF-8.
pub fn decrypt_bytes(file: &Path, file_type: FileType) -> Result<Vec<u8>> {
    ensure_encrypted(file, file_type)?;
    decrypt_checked_bytes(file, file_type)
}

/// [`decrypt_bytes`] for a caller that has already run [`ensure_encrypted`]
/// itself (before a prompt, say), so `sops filestatus` runs only once.
pub(crate) fn decrypt_checked_bytes(file: &Path, file_type: FileType) -> Result<Vec<u8>> {
    let ty = file_type.as_sops_type();
    let mut command = decrypting_command(file)?;
    let output = command
        .args(["--decrypt", "--input-type", ty, "--output-type", ty])
        .arg(file)
        .output()?;
    check_opened(file, &output)?;
    Ok(output.stdout)
}

/// Decrypt `file` and return its plaintext as text.
///
/// Fails, rather than replacing bytes, when the plaintext is not UTF-8; use
/// [`decrypt_bytes`] for payloads that may be binary.
pub fn decrypt(file: &Path, file_type: FileType) -> Result<String> {
    utf8(decrypt_bytes(file, file_type)?, file, "plaintext")
}

/// `bytes` as a `String`, or a clear error naming `file` and `what` it is.
fn utf8(bytes: Vec<u8>, file: &Path, what: &str) -> Result<String> {
    String::from_utf8(bytes).map_err(|_| {
        Error::Validation(format!(
            "the decrypted {what} of {} is not valid UTF-8 text",
            file.display()
        ))
    })
}

/// The first sops release with `sops set --value-stdin`.
pub const SET_VALUE_STDIN_SINCE: (u32, u32, u32) = (3, 11, 0);

/// The installed sops version, from `sops --version`.
pub fn version() -> Result<(u32, u32, u32)> {
    crate::tool_version::version_of(SOPS_BIN, &sops_bin())
}

/// The installed sops version as sops writes it (`3.13.1`, `3.14.0-rc1`);
/// `None` when it cannot be read.
pub(crate) fn version_text() -> Option<String> {
    // e.g. "sops 3.13.1 (latest)" -> "3.13.1"
    crate::tool_version::printed(SOPS_BIN, &sops_bin())
        .ok()?
        .split_whitespace()
        .nth(1)
        .map(str::to_string)
}

/// Fail with an upgrade hint unless sops is at least `min`.
pub fn require_version(min: (u32, u32, u32), feature: &str) -> Result<()> {
    let found = version()?;
    if found >= min {
        return Ok(());
    }
    Err(Error::Validation(format!(
        "{feature} needs sops {} or newer, and sops {} is installed; upgrade it ({UPGRADE_HINT})",
        display_version(min),
        display_version(found)
    )))
}

/// Decrypt `file` and return it as JSON, whatever its own format: what
/// `sopsy run` reads its variables from. (sops's dotenv output writes a newline
/// and a literal backslash-n the same way, so it cannot be decoded losslessly.)
///
/// Checks the file is SOPS-encrypted first ([`ensure_encrypted`]), and fails,
/// rather than replacing bytes, if sops's output is not UTF-8.
pub fn decrypt_as_json(file: &Path, file_type: FileType) -> Result<String> {
    ensure_encrypted(file, file_type)?;
    decrypt_checked_as_json(file, file_type)
}

/// [`decrypt_as_json`] for a caller that has already run [`ensure_encrypted`]
/// itself (before a prompt, say), so `sops filestatus` runs only once.
pub(crate) fn decrypt_checked_as_json(file: &Path, file_type: FileType) -> Result<String> {
    let mut command = decrypting_command(file)?;
    let output = command
        .args(["--decrypt", "--input-type", file_type.as_sops_type()])
        .args(["--output-type", "json"])
        .arg(file)
        .output()?;
    check_opened(file, &output)?;
    utf8(output.stdout, file, "JSON")
}

/// Set `path` (a sops tree path such as `["API_KEY"]`) to `json_value` in
/// `file`, in place. The value goes through stdin (`--value-stdin`), so it
/// never appears in a process listing.
pub fn set_value(file: &Path, file_type: FileType, path: &str, json_value: &str) -> Result<()> {
    use std::io::Write;
    use std::process::Stdio;
    // An older sops would need the value on the command line, visible to
    // every process on the machine; refuse instead.
    require_version(
        SET_VALUE_STDIN_SINCE,
        "`sopsy set` (it passes the value on stdin)",
    )?;
    let ty = file_type.as_sops_type();
    let mut command = decrypting_command(file)?;
    let mut child = command
        .args([
            "set",
            "--input-type",
            ty,
            "--output-type",
            ty,
            "--value-stdin",
        ])
        .arg(file)
        .arg(path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        // A sops that fails before reading stdin closes the pipe; its exit
        // status and stderr say why, so report those, not the broken pipe.
        match stdin.write_all(json_value.as_bytes()) {
            Err(e) if e.kind() != std::io::ErrorKind::BrokenPipe => return Err(e.into()),
            _ => {}
        }
    }
    check_opened(file, &child.wait_with_output()?)
}

/// Remove `path` from `file`, in place.
pub fn unset_value(file: &Path, file_type: FileType, path: &str) -> Result<()> {
    let ty = file_type.as_sops_type();
    let mut command = decrypting_command(file)?;
    let output = command
        .args(["unset", "--input-type", ty, "--output-type", ty])
        .arg(file)
        .arg(path)
        .output()?;
    check_opened(file, &output)
}

/// Re-encrypt `file` in place under a brand-new data key, for the same
/// recipients (`sops rotate -i`).
pub fn rotate_in_place(file: &Path, file_type: FileType) -> Result<()> {
    let ty = file_type.as_sops_type();
    let mut command = decrypting_command(file)?;
    let output = command
        .args([
            "rotate",
            "--in-place",
            "--input-type",
            ty,
            "--output-type",
            ty,
        ])
        .arg(file)
        .output()?;
    check_opened(file, &output)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn setting_a_value_on_stdin_needs_sops_3_11() {
        assert!((3, 9, 4) < SET_VALUE_STDIN_SINCE && (3, 11, 0) >= SET_VALUE_STDIN_SINCE);
    }
    use std::path::PathBuf;

    #[test]
    fn text_conversion_refuses_bytes_that_are_not_utf8() {
        let file = Path::new("blob.encrypted");
        assert_eq!(utf8(b"A=1\n".to_vec(), file, "plaintext").unwrap(), "A=1\n");
        let err = utf8(vec![0x41, 0xff], file, "plaintext").unwrap_err();
        assert!(
            err.to_string()
                .contains("blob.encrypted is not valid UTF-8")
        );
    }

    #[test]
    fn from_path_detects_dotenv() {
        for name in [".env", ".env.production", ".env.local", "service.env"] {
            assert_eq!(
                FileType::from_path(&PathBuf::from(name)),
                FileType::Dotenv,
                "{name} should be dotenv"
            );
        }
    }

    #[test]
    fn from_path_detects_structured_formats() {
        assert_eq!(
            FileType::from_path(&PathBuf::from("config.yaml")),
            FileType::Yaml
        );
        assert_eq!(
            FileType::from_path(&PathBuf::from("config.yml")),
            FileType::Yaml
        );
        assert_eq!(
            FileType::from_path(&PathBuf::from("config.json")),
            FileType::Json
        );
        assert_eq!(
            FileType::from_path(&PathBuf::from("app.ini")),
            FileType::Ini
        );
    }

    #[test]
    fn from_path_strips_encrypted_suffix_for_inner_type() {
        // Encrypted artifacts detect by their inner format.
        assert_eq!(
            FileType::from_path(&PathBuf::from(".env.encrypted")),
            FileType::Dotenv
        );
        assert_eq!(
            FileType::from_path(&PathBuf::from("config.json.encrypted")),
            FileType::Json
        );
        assert_eq!(
            FileType::from_path(&PathBuf::from("helm.yml.ENCRYPTED")),
            FileType::Yaml
        );
        assert_eq!(
            FileType::from_path(&PathBuf::from("app.ini.encrypted")),
            FileType::Ini
        );
        // No inner extension → binary (caller can pass --type).
        assert_eq!(
            FileType::from_path(&PathBuf::from("secret.encrypted")),
            FileType::Binary
        );
    }

    #[test]
    fn sops_type_includes_ini() {
        assert_eq!(FileType::Ini.as_sops_type(), "ini");
        assert_eq!(FileType::all().len(), 5);
    }

    #[test]
    fn from_path_falls_back_to_binary() {
        assert_eq!(
            FileType::from_path(&PathBuf::from("secret.pem")),
            FileType::Binary
        );
        assert_eq!(
            FileType::from_path(&PathBuf::from("README")),
            FileType::Binary
        );
    }

    #[test]
    fn sops_type_strings_are_stable() {
        assert_eq!(FileType::Dotenv.as_sops_type(), "dotenv");
        assert_eq!(FileType::Yaml.as_sops_type(), "yaml");
        assert_eq!(FileType::Json.as_sops_type(), "json");
        assert_eq!(FileType::Binary.as_sops_type(), "binary");
    }

    #[test]
    fn from_path_is_case_insensitive() {
        for (name, expected) in [
            (".ENV", FileType::Dotenv),
            (".Env.Production", FileType::Dotenv),
            ("Service.ENV", FileType::Dotenv),
            ("CONFIG.YAML", FileType::Yaml),
            ("Config.YML", FileType::Yaml),
            ("Data.JSON", FileType::Json),
        ] {
            assert_eq!(
                FileType::from_path(&PathBuf::from(name)),
                expected,
                "{name} misclassified"
            );
        }
    }

    #[test]
    fn from_path_handles_pathless_names() {
        // An empty path has no file name; it must fall back to binary.
        assert_eq!(FileType::from_path(&PathBuf::from("")), FileType::Binary);
    }
}
