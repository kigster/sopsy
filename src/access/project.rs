//! The encrypted files of one project, and who can open them.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use super::{EncryptedFile, ThisMachine, Usage, usage_of};
use crate::commands::recipient::discover_encrypted_files;
use crate::config::{CONFIG_FILE_NAME, Config};
use crate::error::Result;
use crate::sops::CreationRules;

/// A project as far as it can be known without decrypting anything.
#[derive(Debug)]
pub(crate) struct Project {
    /// Its encrypted files, by path in the project.
    pub(crate) files: Vec<(PathBuf, EncryptedFile)>,
    /// Encrypted files without readable metadata.
    pub(crate) unreadable: Vec<PathBuf>,
    /// Files whose recipients are not those `.sops.yaml` lists for them.
    pub(crate) mismatched: Vec<PathBuf>,
    /// Public keys of its break-glass recipients, which are stored offline.
    break_glass: BTreeSet<String>,
}

impl Project {
    /// Look at the project at `root`, a git repository with a `.sopsy.yml`.
    pub(crate) fn inspect(root: &Path) -> Result<Self> {
        let (config, _) = Config::load_unverified(root.join(CONFIG_FILE_NAME))?;
        let rules = CreationRules::load(root)?.unwrap_or_default();
        let mut project = Self {
            files: Vec::new(),
            unreadable: Vec::new(),
            mismatched: Vec::new(),
            break_glass: config
                .recipients
                .iter()
                .filter(|recipient| recipient.break_glass)
                .map(|recipient| recipient.public_key.clone())
                .collect(),
        };
        for path in discover_encrypted_files(root, &config.encrypted_globs).files {
            let name = path.strip_prefix(root).unwrap_or(&path).to_path_buf();
            let Some(file) = EncryptedFile::read(&path) else {
                project.unreadable.push(name);
                continue;
            };
            if rules
                .age_recipients_for(&name.to_string_lossy())
                .is_some_and(|expected| expected != file.recipients)
            {
                project.mismatched.push(name.clone());
            }
            project.files.push((name, file));
        }
        Ok(project)
    }

    /// Whether it looks like more than a trial.
    pub(crate) fn usage(&self) -> Usage {
        usage_of(self.files.iter().map(|(_, file)| file))
    }

    /// The files nobody could open without `machine`.
    pub(crate) fn lost_with(&self, machine: &ThisMachine) -> Vec<&Path> {
        self.files
            .iter()
            .filter(|(_, file)| machine.is_only_way_into(file, &self.break_glass))
            .map(|(name, _)| name.as_path())
            .collect()
    }

    /// The files with several key groups, which sopsy cannot judge.
    pub(crate) fn with_key_groups(&self) -> Vec<&Path> {
        self.files
            .iter()
            .filter(|(_, file)| file.has_key_groups)
            .map(|(name, _)| name.as_path())
            .collect()
    }

    /// The names of the variables in its dotenv files.
    pub(crate) fn variables(&self) -> Vec<&str> {
        self.files
            .iter()
            .filter_map(|(_, file)| file.variables.as_deref())
            .flatten()
            .map(String::as_str)
            .collect()
    }
}
