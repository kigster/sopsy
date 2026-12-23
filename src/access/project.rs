//! The encrypted files of one project, and who can open them.

use std::path::{Path, PathBuf};
use std::time::Duration;

use super::encrypted_file::SIZE_LIMIT;
use super::{EncryptedFile, ThisMachine, Usage, WaysIn, usage_of};
use crate::commands::recipient::{Limits, survey_encrypted_files};
use crate::config::{CONFIG_FILE_NAME, Config, Recipient};
use crate::error::Result;
use crate::sops::CreationRules;
use crate::time_limit::unless_a_test_shortens;

/// git lists the files of a large repository in far less.
const GIT_TIME: Duration = Duration::from_secs(10);

/// A project as far as it can be known without decrypting anything.
#[derive(Debug)]
pub(crate) struct Project {
    /// Its encrypted files, by path in the project.
    pub(crate) files: Vec<(PathBuf, EncryptedFile)>,
    /// Encrypted files without readable metadata.
    pub(crate) unreadable: Vec<PathBuf>,
    /// What else sopsy did not look at, and why: one sentence for each.
    pub(crate) unseen: Vec<String>,
    /// Files whose recipients are not those `.sops.yaml` lists for them.
    pub(crate) mismatched: Vec<PathBuf>,
    /// The recipients `.sopsy.yml` declares.
    members: Vec<Recipient>,
}

impl Project {
    /// Look at the project at `root`, a git repository with a `.sopsy.yml`.
    /// However broken it is, this takes a bounded time.
    pub(crate) fn inspect(root: &Path) -> Result<Self> {
        let (config, _) = Config::load_unverified(root.join(CONFIG_FILE_NAME))?;
        let rules = CreationRules::load(root)?.unwrap_or_default();
        let mut project = Self {
            files: Vec::new(),
            unreadable: Vec::new(),
            unseen: Vec::new(),
            mismatched: Vec::new(),
            members: Vec::new(),
        };
        if let Err(problem) = config.validate_encrypted_globs() {
            project.unseen.push(problem.to_string());
        }
        let limits = Limits {
            file_size: SIZE_LIMIT,
            git_time: unless_a_test_shortens(GIT_TIME),
        };
        let found = survey_encrypted_files(root, &config.encrypted_globs, limits);
        let links = found.links.iter().map(|link| {
            let name = link.strip_prefix(root).unwrap_or(link);
            format!("skipping `{}`: it is a symlink", name.display())
        });
        let skipped = found.skipped.iter().map(|skipped| skipped.describe(root));
        project.unseen.extend(links.chain(skipped));
        project.unseen.extend(found.warnings);
        for path in found.files {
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
        project.members = config.recipients;
        Ok(project)
    }

    /// Whether it looks like more than a trial.
    pub(crate) fn usage(&self) -> Usage {
        usage_of(self.files.iter().map(|(_, file)| file))
    }

    /// Whether every encrypted file could be opened without `machine`, or
    /// `None` when there are none.
    pub(crate) fn ways_in(&self, machine: &ThisMachine) -> Option<WaysIn> {
        let saw_everything = self.unreadable.is_empty() && self.unseen.is_empty();
        self.files
            .iter()
            .map(|(_, file)| machine.ways_into(file, &self.members))
            .chain((!saw_everything).then_some(WaysIn::CannotTell))
            .max()
    }

    /// Whether a file relies on an item in a password manager: see
    /// [`ThisMachine::relies_on_an_account`].
    pub(crate) fn relies_on_an_account(&self, machine: &ThisMachine) -> bool {
        self.files
            .iter()
            .any(|(_, file)| machine.relies_on_an_account(file, &self.members))
    }

    /// The files whose answer is `ways_in`.
    pub(crate) fn files_with(
        &self,
        ways_in: WaysIn,
        machine: &ThisMachine,
    ) -> Vec<&(PathBuf, EncryptedFile)> {
        self.files
            .iter()
            .filter(|(_, file)| machine.ways_into(file, &self.members) == ways_in)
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
