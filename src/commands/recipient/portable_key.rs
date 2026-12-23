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

impl NotRegistered {
    /// The error to report, now that the new private key is already stored: what
    /// that key is worth, and what to do about it.
    pub(super) fn explain(self, kind: PortableKeyKind, public_key: &str) -> Error {
        let Self { error, unchanged } = self;
        // A post-quantum key is about 2,000 characters long.
        let public_key = truncate(public_key, KEY_COL_MAX);
        let (store, worth, command) = match kind {
            PortableKeyKind::BreakGlass => (
                "in the store you put it in",
                "Do not keep it: it would not help in an emergency.",
                "sopsy recipient break-glass",
            ),
            PortableKeyKind::Ci => (
                "in your CI secret store",
                "If it replaced a key that worked, CI cannot decrypt until this is done.",
                "sopsy recipient ci",
            ),
        };
        let state = if unchanged {
            format!(
                "Every file in the repository is as it was, and the key is not a recipient, so it \
                 decrypts nothing. {worth}"
            )
        } else {
            "First restore the files as described above; the key may be listed in some of them."
                .into()
        };
        Error::Validation(format!(
            "{error}\n\nThe new private key is already {store} (its public key is {public_key}). \
             {state} Then fix the cause and run `{command}` again: it makes a new key, which must \
             replace the stored one."
        ))
    }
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
        refuse_taken(&config, &name)?;

        // Refuse a re-key through a symlink before any key is generated.
        if !no_updatekeys {
            preflight_rekey_with_own_key(ui, &repo, &config.encrypted_globs, Fallback::Warn)?;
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
        // The operator took their time: a `git pull` may have brought a member.
        self.config = self.reload().map_err(|error| NotRegistered {
            error,
            unchanged: true,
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
        ui.success(format!(
            "{label} recipient `{}` added",
            printable(&self.name)
        ));
        Ok(())
    }

    /// The members as they are now, with the name still free.
    fn reload(&self) -> Result<Config> {
        let config = load_config(&self.repo)?;
        refuse_taken(&config, &self.name)?;
        Ok(config)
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
            printable(&self.name),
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

fn refuse_taken(config: &Config, name: &str) -> Result<()> {
    if config.recipient(name).is_some() {
        return Err(Error::Validation(format!(
            "a recipient named `{}` already exists",
            printable(name)
        )));
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::test_support::FakeTools;

    #[test]
    fn a_stored_key_that_was_not_registered_is_explained() {
        for (kind, store, command) in [
            (PortableKeyKind::Ci, "your CI secret store", "recipient ci`"),
            (
                PortableKeyKind::BreakGlass,
                "the store you put it in",
                "recipient break-glass`",
            ),
        ] {
            let told = |unchanged| {
                let error = Error::Validation("no space left".into());
                let failure = NotRegistered { error, unchanged };
                failure.explain(kind, "age1qnew").to_string()
            };
            for told in [told(true), told(false)] {
                for part in ["no space left", store, command, "age1qnew"] {
                    assert!(told.contains(part), "{part}: {told}");
                }
            }
            assert!(told(true).contains("it decrypts nothing"));
            assert!(told(false).contains("First restore the files"));
            assert!(!told(false).contains("as it was"));
        }
    }

    /// A `.sops.yaml` that cannot be edited fails after `.sopsy.yml` is saved.
    #[test]
    #[serial_test::serial]
    fn a_failure_between_the_two_files_puts_both_back() {
        let tools = FakeTools::new();
        tools.repository_of("age1qmine");
        let ui = Ui::new(false, false, false);
        let kind = PortableKeyKind::Ci;
        let registration = Registration::prepare(&ui, kind, None, true).unwrap();
        std::fs::write(tools.repo().join(".sops.yaml"), "creation_rules: [").unwrap();
        let members = std::fs::read(tools.repo().join(".sopsy.yml")).unwrap();

        let failure = registration.complete(&ui, "age1qnew").unwrap_err();

        assert!(failure.unchanged, "{}", failure.error);
        assert_eq!(
            std::fs::read(tools.repo().join(".sopsy.yml")).unwrap(),
            members
        );
    }
}
