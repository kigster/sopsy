//! `sopsy secrets` — encrypt/decrypt a file to stdout, `-o <file>` or `-w`.
//!
//! These are thin, scriptable wrappers over `sops` for one-shot use:
//!
//! - `secrets encrypt <file>` turns a plaintext `.env`/YAML/JSON/INI file into
//!   ciphertext. The intended encrypted artifact always ends in `.encrypted`, so
//!   it is covered by the default `.sops.yaml` rule; sops is told that name via
//!   `--filename-override` to resolve the recipients.
//! - `secrets decrypt <file>` prints the plaintext, for piping. To load a
//!   dotenv file into a shell, `sopsy dotenv decrypt` prints quoted `export`
//!   lines instead (see `commands::dotenv`).
//!
//! `-w` writes by naming convention (`FILE` ↔ `FILE.encrypted`). Whenever a
//! file target already exists, [`existing`] decides whether to replace it, back
//! it up first, or ask.
//!
//! sopsy works on real files only: a symlinked input or destination is
//! refused before anything is decrypted or written.
//!
//! The secret payload goes to **stdout** so it stays pipe-clean; status messages
//! are only printed when writing to a file (`-o`/`-w`), where they cannot corrupt the
//! output.

mod existing;
mod managed;
mod plaintext;
mod sink;
mod target;

pub(crate) use self::existing::{BACKUP_GITIGNORE_PATTERN, back_up_ignored, is_backup_name};

use self::sink::Sink;
use self::target::Direction;
use crate::cli::{SecretsCommand, SecretsDecryptArgs, SecretsEncryptArgs};
use crate::error::{Error, Result};
use crate::fs_guard::require_real_file;
use crate::sops::{self, FileType, suffix};
use crate::ui::Ui;

/// Dispatch a `secrets` subcommand.
pub fn run(ui: &Ui, command: &SecretsCommand) -> Result<()> {
    match command {
        SecretsCommand::Encrypt(args) => encrypt(ui, args),
        SecretsCommand::Decrypt(args) => decrypt(ui, args),
    }
}

/// Encrypt a plaintext file to stdout, `-o <file>` or `FILE.encrypted` (`-w`).
fn encrypt(ui: &Ui, args: &SecretsEncryptArgs) -> Result<()> {
    require_real_file(&args.file)?;
    sops::refuse_linked_config()?;
    if !args.file.exists() {
        return Err(Error::FileNotFound(args.file.clone()));
    }
    let file_type = args
        .file_type
        .unwrap_or_else(|| FileType::from_path(&args.file));
    let destination = target::destination(
        Direction::Encrypt,
        &args.file,
        args.output.as_deref(),
        args.write.write,
    )?;

    // The name sops matches against `.sops.yaml` to pick recipients: for a
    // destination, the name re-keying it will use (see `managed`), or
    // `<file>.encrypted` for stdout.
    let override_name = match &destination {
        Some(path) => managed::recipient_name(path)?,
        None => suffix::with_encrypted_suffix(&args.file),
    };

    let ciphertext = sops::encrypt_to_bytes(&args.file, file_type, &override_name)?;
    // Warn before writing, so a declined overwrite is not followed by advice
    // about a file sopsy never wrote.
    if let Some(path) = &destination {
        managed::warn_if_unmanaged(ui, path, file_type, &override_name)?;
    }
    let sink = Sink {
        direction: Direction::Encrypt,
        write: args.write,
        label: "ciphertext",
    };
    sink.deliver(ui, destination.as_deref(), &ciphertext)
}

/// Deliver decrypted `data` to stdout, or to `destination` with the rules
/// `sopsy decrypt -o` follows: a private (0600) real file, never written
/// through a link, and an existing one replaced only with consent, after a
/// backup. `label` names the payload in the status line.
pub(crate) fn deliver_plaintext(
    ui: &Ui,
    destination: Option<&std::path::Path>,
    data: &[u8],
    label: &'static str,
) -> Result<()> {
    let sink = Sink {
        direction: Direction::Decrypt,
        write: crate::cli::WriteArgs {
            write: false,
            overwrite: false,
        },
        label,
    };
    sink.deliver(ui, destination, data)
}

/// Decrypt an encrypted file to stdout, `-o <file>` or `FILE` (`-w`).
///
/// The whole plaintext is decrypted into memory before the target is touched,
/// so a failed decrypt never truncates an existing file.
fn decrypt(ui: &Ui, args: &SecretsDecryptArgs) -> Result<()> {
    require_real_file(&args.file)?;
    // sops reads `.sops.yaml` on decrypt too (its `stores:` settings).
    sops::refuse_linked_config()?;
    if !args.file.exists() {
        return Err(Error::FileNotFound(args.file.clone()));
    }
    let file_type = args
        .file_type
        .unwrap_or_else(|| FileType::from_path(&args.file));
    let destination = target::destination(
        Direction::Decrypt,
        &args.file,
        args.output.as_deref(),
        args.write.write,
    )?;
    if let Some(path) = &destination {
        existing::refuse_without_consent(ui, path, args.write.overwrite)?;
        // Replacing a file backs it up first, which may edit `.gitignore`:
        // refuse a linked one before a YubiKey prompt or any write.
        if path.exists() {
            existing::refuse_linked_gitignore(path)?;
        }
    }
    // Before a YubiKey prompt can make the user wait for nothing.
    sops::ensure_encrypted(&args.file, file_type)?;
    crate::commands::keys::prompt_for_yubikey_if_needed(ui)?;
    let plaintext = sops::decrypt_checked_bytes(&args.file, file_type)?;
    let sink = Sink {
        direction: Direction::Decrypt,
        write: args.write,
        label: "plaintext",
    };
    sink.deliver(ui, destination.as_deref(), &plaintext)
}

/// Print the supported file types (for `sopsy list-supported-types`).
pub fn list_supported_types(ui: &Ui) {
    ui.header("Supported file types");
    ui.info("Structured formats encrypt values only (keys/structure stay diffable);");
    ui.info("`binary` encrypts the whole file. Pass --type to override detection.");
    for file_type in FileType::all() {
        ui.info(format!(
            "  {:<8} {}",
            file_type.as_sops_type(),
            file_type.extension_hint()
        ));
    }
}
