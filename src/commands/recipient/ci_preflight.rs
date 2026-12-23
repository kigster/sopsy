//! What `recipient ci` checks before it makes a key. The new key may replace a
//! CI secret that works, so whatever can be known to fail must fail first.

use super::portable_key::Registration;
use super::*;

/// Check that `.sops.yaml` can take the key, that every file to change can be
/// written, and that this member can decrypt, which re-keying needs.
pub(super) fn check(ui: &Ui, registration: &Registration) -> Result<()> {
    if sops_yaml_age_keys(&registration.sops_config)?.is_empty() {
        return Err(Error::Validation(format!(
            "no creation rule in {SOPS_CONFIG_FILE_NAME} lists age keys, so a CI key would \
             decrypt nothing. No key was made"
        )));
    }
    for path in [
        &registration.repo.join(CONFIG_FILE_NAME),
        &registration.sops_config,
    ] {
        require_writable(path)?;
    }
    if registration.no_updatekeys {
        return Ok(());
    }
    let files = collect_encrypted_files(&registration.repo, &registration.config.encrypted_globs)?;
    for file in &files {
        require_writable(file)?;
    }
    match files.first() {
        Some(file) => require_decryptable(ui, file),
        None => Ok(()),
    }
}

fn require_writable(path: &Path) -> Result<()> {
    std::fs::OpenOptions::new()
        .write(true)
        .open(path)
        .map(drop)
        .map_err(|err| {
            Error::Validation(format!(
                "cannot write {}: {err}. No key was made",
                path.display()
            ))
        })
}

/// One file only: each may cost a touch or a PIN.
fn require_decryptable(ui: &Ui, file: &Path) -> Result<()> {
    crate::commands::keys::prompt_for_yubikey_if_needed(ui)?;
    ui.info("checking that you can decrypt the secrets (your key may ask for a touch or PIN)…");
    let mut plaintext =
        sops::decrypt_bytes(file, sops::FileType::from_path(file)).map_err(|err| {
            Error::Validation(format!(
                "you cannot decrypt {}, so the secrets could not be re-keyed for CI. No key was \
                 made. Make your age key available, or pass --no-updatekeys to update \
                 configuration only. Underlying error: {err}",
                file.display()
            ))
        })?;
    crate::secret_memory::wipe(&mut plaintext);
    Ok(())
}
