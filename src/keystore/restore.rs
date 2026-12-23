//! Working out what the keys file becomes when a backup is restored.

use super::contents::{self, Entry, Identity};
use super::identity;
use crate::error::{Error, Result};

/// What happens to the entries of the keys file that the backup lacks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// They stay: the two are merged.
    Merge,
    /// They go: the file becomes the backup.
    Replace,
}

/// A restore that has not happened yet.
#[derive(Debug, Clone)]
pub struct Plan {
    /// The contents the keys file had when the plan was made.
    pub(super) before: Vec<u8>,
    /// The contents it gets.
    pub(super) after: Vec<u8>,
    /// Entries of the backup that the file lacks.
    pub added: Vec<Entry>,
    /// Entries of the file that the backup lacks and that go.
    pub removed: Vec<Entry>,
    /// Entries of the file that the backup lacks and that stay.
    pub kept: Vec<Entry>,
    /// Lines of the file that `sops` rejects, and that go or are repaired.
    pub mended: Vec<Entry>,
    /// Lines of the backup that `sops` would reject, which are not restored.
    pub skipped: Vec<Entry>,
}

impl Plan {
    /// Whether the file would stay as it is.
    pub fn changes_nothing(&self) -> bool {
        self.before == self.after
    }
}

/// Plan to restore `backup` over `current`.
pub(super) fn plan(current: &[u8], backup: &[u8], mode: Mode) -> Result<Plan> {
    for (contents, name) in [(current, "the keys file"), (backup, "the backup")] {
        if contents::is_encrypted(contents) {
            return Err(Error::Validation(format!(
                "{name} is encrypted with a passphrase, so sopsy cannot see its entries: copy the \
                 backup into place yourself"
            )));
        }
    }
    let in_file = contents::identities(current);
    let (in_backup, skipped): (Vec<_>, Vec<_>) = contents::identities(backup)
        .into_iter()
        .partition(Identity::is_usable);
    let lacking = |all: &[Identity], others: &[Identity]| -> Vec<Identity> {
        all.iter()
            .filter(|one| one.is_usable() && !others.iter().any(|other| other.text() == one.text()))
            .cloned()
            .collect()
    };
    let to_add = lacking(&in_backup, &in_file);
    let only_in_file = entries(&lacking(&in_file, &in_backup));
    let mended = in_file
        .iter()
        .map(|identity| identity.entry.clone())
        .filter(|entry| entry.flaw.is_some())
        .collect();
    let (after, removed, kept) = match mode {
        Mode::Merge => {
            let after = to_add.iter().fold(mend(current), |contents, added| {
                contents::append(&contents, &with_comments(added))
            });
            (after, Vec::new(), only_in_file)
        }
        Mode::Replace => {
            refuse_to_lose_secret_keys(current)?;
            (mend(backup), only_in_file, Vec::new())
        }
    };
    Ok(Plan {
        before: current.to_vec(),
        after,
        added: entries(&to_add),
        removed,
        kept,
        mended,
        skipped: entries(&skipped),
    })
}

fn entries(identities: &[Identity]) -> Vec<Entry> {
    identities.iter().map(|one| one.entry.clone()).collect()
}

fn with_comments(identity: &Identity) -> String {
    let mut text = identity.comments.join("\n");
    if !text.is_empty() {
        text.push('\n');
    }
    text + identity.text() + "\n"
}

/// `contents` with only lines `sops` accepts. A bad line goes together with the
/// comments directly above it, which would otherwise describe the next entry.
/// One that holds a private key becomes a comment, since no backup has it.
fn mend(contents: &[u8]) -> Vec<u8> {
    let is_good = contents::identities(contents)
        .iter()
        .all(|identity| identity.entry.flaw.is_none());
    let left_out = super::backups::LEFT_OUT.as_bytes();
    if is_good
        && !contents
            .windows(left_out.len())
            .any(|part| part == left_out)
    {
        return contents.to_vec();
    }
    let text = String::from_utf8_lossy(contents);
    let mut mended: Vec<String> = Vec::new();
    // Where the comments directly above the current line start.
    let mut comments_start = 0;
    for line in contents::lines(&text) {
        if line == super::backups::LEFT_OUT {
            continue;
        }
        if contents::is_skipped(line) {
            mended.push(line.to_string());
            if line.is_empty() {
                comments_start = mended.len();
            }
            continue;
        }
        if identity::check(line.trim()).is_ok() {
            mended.push(line.trim().to_string());
        } else if identity::holds_secret_key(line) {
            mended.push(format!("# {line}"));
        } else {
            mended.truncate(comments_start);
        }
        comments_start = mended.len();
    }
    mended
        .iter()
        .flat_map(|line| [line.as_str(), "\n"])
        .collect::<String>()
        .into_bytes()
}

/// A backup never holds a private key, so replacing the file would destroy it.
fn refuse_to_lose_secret_keys(current: &[u8]) -> Result<()> {
    let text = String::from_utf8_lossy(current);
    let numbers: Vec<String> = contents::lines(&text)
        .enumerate()
        .filter(|(_, line)| identity::holds_secret_key(line))
        .map(|(index, _)| (index + 1).to_string())
        .collect();
    if numbers.is_empty() {
        return Ok(());
    }
    Err(Error::Validation(format!(
        "the keys file holds a plaintext private key (line {}), and backups never hold one, so \
         replacing the file would destroy it: restore without --replace-existing, or move the key \
         elsewhere first",
        numbers.join(", ")
    )))
}

#[cfg(test)]
mod tests {
    use super::super::backups::LEFT_OUT;
    use super::super::contents::entry_text;
    use super::super::identity::{Flaw, sample_handle, sample_secret_key};
    use super::*;

    fn entry(name: &str, seed: u8) -> String {
        entry_text(name, &format!("age1se1q{name}"), &sample_handle("SE", seed))
    }

    fn labels(entries: &[Entry]) -> Vec<&str> {
        entries
            .iter()
            .map(|entry| entry.label.as_deref().unwrap_or("?"))
            .collect()
    }

    fn after(plan: &Plan) -> &str {
        std::str::from_utf8(&plan.after).unwrap()
    }

    #[test]
    fn merging_keeps_what_the_backup_lacks() {
        let current = format!("# mine\n\n{}{}", entry("ada", 1), entry("bob", 2));
        let backup = format!("{}{}", entry("ada", 1), entry("cyd", 3));
        let plan = plan(current.as_bytes(), backup.as_bytes(), Mode::Merge).unwrap();
        assert_eq!(after(&plan), format!("{current}{}", entry("cyd", 3)));
        assert_eq!(labels(&plan.added), ["cyd"]);
        assert_eq!(labels(&plan.kept), ["bob"]);
        assert!(plan.removed.is_empty() && plan.mended.is_empty() && !plan.changes_nothing());
    }

    #[test]
    fn replacing_says_what_goes() {
        let current = format!("{}{}", entry("ada", 1), entry("bob", 2));
        let backup = format!("{}{LEFT_OUT}\n{}", entry("ada", 1), entry("cyd", 3));
        let plan = plan(current.as_bytes(), backup.as_bytes(), Mode::Replace).unwrap();
        assert_eq!(
            after(&plan),
            format!("{}{}", entry("ada", 1), entry("cyd", 3))
        );
        assert_eq!(labels(&plan.added), ["cyd"]);
        assert_eq!(labels(&plan.removed), ["bob"]);
        assert!(plan.kept.is_empty());
    }

    #[test]
    fn bad_lines_go_with_their_comments_in_both_modes() {
        let broken = "# sopsy: eve\n# public key: age1se1qeve\nAGE-PLUGIN-SE-1QFAKE\n";
        let damaged = format!("{}{broken}{}", entry("ada", 1), entry("bob", 2));
        let good = format!("{}{}", entry("ada", 1), entry("bob", 2));
        for mode in [Mode::Merge, Mode::Replace] {
            let mended = plan(damaged.as_bytes(), good.as_bytes(), mode).unwrap();
            assert_eq!(after(&mended), good, "{mode:?}");
            assert_eq!(labels(&mended.mended), ["eve"]);
            let from_damaged = plan(good.as_bytes(), damaged.as_bytes(), mode).unwrap();
            assert!(from_damaged.changes_nothing(), "{mode:?}");
            assert_eq!(labels(&from_damaged.skipped), ["eve"]);
        }
    }

    #[test]
    fn spaces_around_an_identity_are_removed() {
        let handle = sample_handle("SE", 1);
        let current = format!("# sopsy: ada\n  {handle} \n");
        let plan = plan(current.as_bytes(), b"", Mode::Merge).unwrap();
        assert_eq!(after(&plan), format!("# sopsy: ada\n{handle}\n"));
        assert_eq!(plan.mended[0].flaw, Some(Flaw::SurroundedBySpaces));
        assert_eq!(labels(&plan.kept), ["ada"]);
    }

    #[test]
    fn a_private_key_is_never_lost() {
        let secret = sample_secret_key(1);
        let broken = "AGE-SECRET-KEY-1BROKEN";
        let current = format!("{secret}\n# {secret}\n{broken}\n");
        let backup = entry("ada", 1);
        let merged = plan(current.as_bytes(), backup.as_bytes(), Mode::Merge).unwrap();
        assert_eq!(
            after(&merged),
            format!("{secret}\n# {secret}\n# {broken}\n{backup}")
        );
        let err = plan(current.as_bytes(), backup.as_bytes(), Mode::Replace).unwrap_err();
        let message = err.to_string();
        assert!(message.contains("(line 1, 2, 3)"), "{message}");
        assert!(!message.contains("BROKEN"), "{message}");
    }

    #[test]
    fn an_encrypted_file_is_refused_on_either_side() {
        let encrypted = b"age-encryption.org/v1\n";
        for (current, backup) in [(&encrypted[..], &b""[..]), (b"", encrypted)] {
            let err = plan(current, backup, Mode::Merge).unwrap_err();
            assert!(err.to_string().contains("passphrase"), "{err}");
        }
    }
}
