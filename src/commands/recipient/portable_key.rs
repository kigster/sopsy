//! What `recipient break-glass` and `recipient ci` share: making an exportable
//! age key, and registering its public half once the private half is stored.
//! They differ in how the private half reaches the operator.

use super::*;
use crate::age::AgeKeypair;
use crate::commands::key_tools::portable_key_type;

/// The two kinds of portable key. Both are *exportable* age keys, not Secure
/// Enclave identities.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PortableKeyKind {
    /// Offline emergency key (e.g. in 1Password); marked `break_glass`.
    BreakGlass,
    /// CI decryption key, stored in the CI provider's secret store and read by
    /// `sops` via the `SOPS_AGE_KEY` environment variable.
    Ci,
}

impl PortableKeyKind {
    /// The recipient name used when `--name` is not given.
    fn default_name(self) -> &'static str {
        match self {
            PortableKeyKind::BreakGlass => "break-glass",
            PortableKeyKind::Ci => "ci",
        }
    }

    /// Short human label used in progress and success messages.
    pub(super) fn label(self) -> &'static str {
        match self {
            PortableKeyKind::BreakGlass => "break-glass",
            PortableKeyKind::Ci => "CI",
        }
    }
}

/// The type of key to make.
#[derive(Debug, Clone, Copy)]
pub(super) enum PortableKeyType {
    /// What the user asked for; the installed tools are still to be checked.
    Wanted(age::KeyType),
    /// Checked already: `init` asks about an old age before it writes a file.
    Settled(age::KeyType),
}

/// Make a portable key pair, in memory only.
pub(super) fn generate(
    ui: &Ui,
    kind: PortableKeyKind,
    key_type: PortableKeyType,
) -> Result<AgeKeypair> {
    age::ensure_available()?;
    let key_type = match key_type {
        PortableKeyType::Wanted(wanted) => portable_key_type(ui, wanted)?,
        PortableKeyType::Settled(settled) => settled,
    };
    let sops_reads_post_quantum = crate::sops::reads_new_key(key_type)?;
    let spinner = ui.spinner(format!(
        "Generating a portable age key pair for {}…",
        kind.label()
    ));
    let keypair = age::generate_keypair_for(key_type, sops_reads_post_quantum);
    spinner.finish_and_clear();
    keypair
}

/// A recipient that can be added, checked before its key is made.
pub(super) struct Registration {
    kind: PortableKeyKind,
    pub(super) repo: PathBuf,
    pub(super) config: Config,
    pub(super) sops_config: PathBuf,
    name: String,
    pub(super) no_updatekeys: bool,
}

/// Why a recipient was not added, and what that left behind.
#[derive(Debug)]
pub(super) struct NotRegistered {
    pub(super) error: Error,
    /// Whether every file is as it was before.
    pub(super) unchanged: bool,
}

impl Registration {
    /// Check that a recipient called `name` can be added to this repository.
    pub(super) fn prepare(
        ui: &Ui,
        kind: PortableKeyKind,
        name: Option<&str>,
        no_updatekeys: bool,
    ) -> Result<Self> {
        let repo = current_repo_root()?;
        let config = load_config(&repo)?;
        let sops_config = sops_config_path(&repo)?;

        let name = name.unwrap_or(kind.default_name()).trim().to_string();
        if name.is_empty() {
            return Err(Error::Validation("recipient name must not be empty".into()));
        }
        if config.recipient(&name).is_some() {
            return Err(Error::Validation(format!(
                "a recipient named `{name}` already exists"
            )));
        }

        // Refuse a re-key through a symlink before any key is generated.
        if !no_updatekeys {
            preflight_rekey(ui, &repo, &config.encrypted_globs, Fallback::Warn)?;
            require_rekeying_tools(ui, &repo, &[], None)?;
        }
        Ok(Self {
            kind,
            repo,
            config,
            sops_config,
            name,
            no_updatekeys,
        })
    }

    /// Record `public_key` in both configuration files and re-key every secret.
    /// Any failure puts back what was changed, and so does Ctrl-C.
    pub(super) fn complete(
        mut self,
        ui: &Ui,
        public_key: &str,
    ) -> std::result::Result<(), NotRegistered> {
        let _held = Interrupts::hold();
        let label = self.kind.label();
        let snapshot = ConfigSnapshot::capture(&self.repo, &self.sops_config).map_err(|error| {
            NotRegistered {
                error,
                unchanged: true,
            }
        })?;
        let rekeyed = self.record(ui, public_key).and_then(|()| {
            run_updatekeys(ui, &self.repo, self.no_updatekeys, Fallback::Warn).map_err(|err| {
                if Interrupts::seen() {
                    Error::Validation(
                        "interrupted while re-keying, so the change was rolled back".into(),
                    )
                } else {
                    rewrap_error(err)
                }
            })
        });
        if let Err(cause) = rekeyed {
            let undone = snapshot.undo(ui, cause, &format!("the {label} recipient was not added"));
            return Err(NotRegistered {
                error: undone.error,
                unchanged: undone.restored,
            });
        }
        ui.success(format!("{label} recipient `{}` added", self.name));
        Ok(())
    }

    /// The repository it is for.
    pub(super) fn repo(&self) -> &Path {
        &self.repo
    }

    fn record(&mut self, ui: &Ui, public_key: &str) -> Result<()> {
        self.config.recipients.push(Recipient {
            break_glass: self.kind == PortableKeyKind::BreakGlass,
            ..Recipient::new(&self.name, public_key)
        });
        self.config.save_to_dir(&self.repo)?;
        ui.success(format!(
            "recorded `{}` ({}) in {CONFIG_FILE_NAME}",
            self.name,
            self.kind.label()
        ));

        let modified = add_key_to_sops_yaml(&self.sops_config, public_key)?;
        if modified == 0 {
            ui.warn(format!(
                "no `age:` creation_rules matched in {SOPS_CONFIG_FILE_NAME}; left unchanged"
            ));
        } else {
            ui.success(format!(
                "added the key to {modified} creation rule(s) in {SOPS_CONFIG_FILE_NAME}"
            ));
        }
        Ok(())
    }
}
