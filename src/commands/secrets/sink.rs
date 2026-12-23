//! Delivering a finished `encrypt`/`decrypt` payload to stdout or a file.

use std::io::Write;
use std::path::Path;
use std::time::SystemTime;

use super::existing::{self, Disposition};
use super::plaintext;
use super::target::Direction;
use crate::cli::WriteArgs;
use crate::error::Result;
use crate::ui::Ui;

/// Writes a finished payload to stdout or a file, honoring the
/// existing-target rules for files.
pub(super) struct Sink {
    pub(super) direction: Direction,
    pub(super) write: WriteArgs,
    pub(super) label: &'static str,
}

impl Sink {
    /// Write `data` to `destination` (`None` is stdout). The payload goes to
    /// stdout untouched; status, printed only for file output, cannot then
    /// corrupt a pipe.
    pub(super) fn deliver(&self, ui: &Ui, destination: Option<&Path>, data: &[u8]) -> Result<()> {
        let Some(path) = destination else {
            // Flush here: a payload with no trailing newline would otherwise
            // wait in the line buffer for exit, which drops write errors.
            let mut out = std::io::stdout().lock();
            out.write_all(data)?;
            out.flush()?;
            return Ok(());
        };
        match existing::decide(ui, self.direction, path, self.write.overwrite)? {
            Disposition::Skip => {
                ui.warn(format!(
                    "left {} unchanged; nothing written",
                    path.display()
                ));
                return Ok(());
            }
            Disposition::BackupThenWrite => {
                existing::refuse_linked_gitignore(path)?;
                let backup = existing::back_up(path, SystemTime::now())?;
                ui.info(format!(
                    "backed up {} to {}",
                    path.display(),
                    backup.display()
                ));
                existing::ignore_backup(ui, &backup)?;
            }
            Disposition::Write => {}
        }
        match self.direction {
            Direction::Decrypt => plaintext::write(path, data)?,
            // Ciphertext needs no narrowing, but never goes through a link.
            Direction::Encrypt => {
                crate::fs_guard::create_real_file(path, false)?.write_all(data)?
            }
        }
        ui.success(format!("wrote {} to {}", self.label, path.display()));
        Ok(())
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    /// Review of #98: ciphertext is never written through a link swapped in
    /// after the destination was vetted.
    #[test]
    #[serial_test::serial]
    fn encrypt_output_never_follows_a_link_swapped_in_late() {
        let dir = tempfile::tempdir().unwrap();
        let victim = dir.path().join("victim");
        std::fs::write(&victim, "KEEP\n").unwrap();
        let link = dir.path().join("out.encrypted");
        std::os::unix::fs::symlink(&victim, &link).unwrap();
        let sink = Sink {
            direction: Direction::Encrypt,
            write: WriteArgs {
                write: false,
                overwrite: true,
            },
            label: "ciphertext",
        };
        let ui = Ui::new(false, false, false);
        assert!(sink.deliver(&ui, Some(&link), b"CIPHER\n").is_err());
        assert_eq!(std::fs::read(&victim).unwrap(), b"KEEP\n");
    }
}
