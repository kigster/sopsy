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

/// A line `sops` rejects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Malformed {
    /// Where it is, and what is known about it.
    pub entry: Entry,
    /// Whether the restored file has a valid entry for the same public key.
    pub has_good_copy: bool,
}

/// A restore that has not happened yet. It accounts for every line of the file
/// that does not stay as it is.
#[derive(Debug, Clone)]
pub struct Plan {
    /// The contents the keys file had when the plan was made.
    pub(super) before: Vec<u8>,
    /// The contents it gets.
    pub(super) after: Vec<u8>,
    /// What happens to the lines that the backup lacks.
    pub mode: Mode,
    /// Entries of the backup that the file lacks.
    pub added: Vec<Entry>,
    /// Whether one of them is for a Secure Enclave, which only the Mac that
    /// made it can use.
    pub adds_enclave_key: bool,
    /// Valid entries of the file that the backup lacks: they stay in a merge,
    /// and go in a replacement.
    pub only_in_file: Vec<Entry>,
    /// Entries of the file that lose the spaces around them.
    pub trimmed: Vec<Entry>,
    /// Lines of the file that `sops` rejects: they become comments in a merge,
    /// and go in a replacement.
    pub malformed: Vec<Malformed>,
    /// Numbers of the comment lines that go. None in a merge.
    pub dropped_comments: Vec<usize>,
    /// Lines of the backup that `sops` would reject: a merge leaves them out,
    /// and a replacement makes them comments.
    pub malformed_in_backup: Vec<Entry>,
}

impl Plan {
    /// Whether the file would stay as it is.
    pub fn changes_nothing(&self) -> bool {
        self.before == self.after
    }
}

/// Plan to restore `backup` over `current`.
///
/// A merge loses nothing: every line of `current` is still in the result, in
/// its place, as it was or as a comment. A replacement names what it loses, and
/// is refused when that could be a private key.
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
    let in_backup = contents::identities(backup);
    let to_add = lacking(&in_backup, &in_file);
    let after = match mode {
        Mode::Merge => to_add
            .iter()
            .fold(disable_malformed(current), |contents, added| {
                contents::append(&contents, &with_comments(added))
            }),
        Mode::Replace => {
            refuse_to_lose_secret_keys(current)?;
            disable_malformed(&without_placeholders(backup))
        }
    };
    let restored = contents::identities(&after);
    Ok(Plan {
        before: current.to_vec(),
        mode,
        added: entries(&to_add),
        adds_enclave_key: to_add
            .iter()
            .any(|added| identity::is_enclave_handle(added.text())),
        only_in_file: entries(&lacking(&in_file, &in_backup)),
        trimmed: in_file
            .iter()
            .filter(|_| mode == Mode::Merge)
            .filter(|one| one.is_usable() && one.entry.flaw.is_some())
            .map(|one| one.entry.clone())
            .collect(),
        malformed: in_file
            .iter()
            .filter(|one| !one.is_usable())
            .map(|one| Malformed {
                entry: one.entry.clone(),
                has_good_copy: one.entry.public_key.is_some()
                    && restored
                        .iter()
                        .any(|good| good.entry.public_key == one.entry.public_key),
            })
            .collect(),
        dropped_comments: dropped_comments(current, &after),
        malformed_in_backup: in_backup
            .iter()
            .filter(|one| !one.is_usable())
            .map(|one| one.entry.clone())
            .collect(),
        after,
    })
}

/// The usable identities of `some` that `others` does not have.
fn lacking(some: &[Identity], others: &[Identity]) -> Vec<Identity> {
    some.iter()
        .filter(|one| one.is_usable() && !others.iter().any(|other| other.text() == one.text()))
        .cloned()
        .collect()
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

/// `contents` with only lines `sops` accepts, one for each line there was.
///
/// Spaces around an identity go, and any other malformed line becomes a
/// comment. No line is ever removed: it may be the last trace of a key, and so
/// may a comment above it. Good lines and comments keep every byte.
fn disable_malformed(contents: &[u8]) -> Vec<u8> {
    let mut result = Vec::with_capacity(contents.len());
    for raw in contents.split_inclusive(|&byte| byte == b'\n') {
        let (line, ending) = contents::split_ending(raw);
        let text = String::from_utf8_lossy(line);
        if contents::is_skipped(&text) || identity::check(&text).is_ok() {
            result.extend_from_slice(line);
        } else if identity::check(text.trim()).is_ok() {
            result.extend_from_slice(text.trim().as_bytes());
        } else {
            result.extend_from_slice(contents::MALFORMED_PREFIX.as_bytes());
            result.extend_from_slice(line);
        }
        result.extend_from_slice(ending);
    }
    result
}

/// `backup` without the lines that stand for a private key left out of it.
fn without_placeholders(backup: &[u8]) -> Vec<u8> {
    backup
        .split_inclusive(|&byte| byte == b'\n')
        .filter(|raw| contents::split_ending(raw).0 != super::backups::LEFT_OUT.as_bytes())
        .flatten()
        .copied()
        .collect()
}

/// The numbers of the comments in `before` that are not in `after`.
fn dropped_comments(before: &[u8], after: &[u8]) -> Vec<usize> {
    let kept: Vec<&[u8]> = contents::raw_lines(after).collect();
    contents::raw_lines(before)
        .enumerate()
        .filter(|(_, line)| line.starts_with(b"#") && !kept.contains(line))
        .map(|(index, _)| index + 1)
        .collect()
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
        assert!(plan.adds_enclave_key);
        assert_eq!(labels(&plan.only_in_file), ["bob"]);
        assert!(plan.malformed.is_empty() && !plan.changes_nothing());
    }

    #[test]
    fn replacing_says_what_goes() {
        let off = format!("# {}", sample_handle("SE", 9));
        let current = format!(
            "{}{off}\n{}AGE-PLUGIN-SE-1QBAD\n",
            entry("ada", 1),
            entry("bob", 2)
        );
        let backup = format!("{}{LEFT_OUT}\n{}", entry("ada", 1), entry("cyd", 3));
        let plan = plan(current.as_bytes(), backup.as_bytes(), Mode::Replace).unwrap();
        assert_eq!(
            after(&plan),
            format!("{}{}", entry("ada", 1), entry("cyd", 3))
        );
        assert_eq!(labels(&plan.added), ["cyd"]);
        assert_eq!(labels(&plan.only_in_file), ["bob"]);
        assert_eq!(plan.malformed[0].entry.line, 8);
        assert_eq!(plan.dropped_comments, [4, 5, 6]);
    }

    /// Each of these comments may be the last trace of a key.
    #[test]
    fn comments_above_a_malformed_line_stay() {
        for old in [sample_secret_key(1), sample_handle("SE", 1)] {
            let above = format!(
                "{}# sopsy: old\n# public key: age1qold\n# {old}\n",
                entry("ada", 2)
            );
            let bob = "# sopsy: bob\n# public key: age1se1qbob\n";
            let bad = "AGE-PLUGIN-SE-1QBAD";
            let current = format!("{above}{bob}{bad}\n{}", entry("cyd", 3));
            let plan = plan(current.as_bytes(), b"", Mode::Merge).unwrap();
            assert_eq!(
                after(&plan),
                format!("{above}{bob}# malformed: {bad}\n{}", entry("cyd", 3))
            );
            let [malformed] = plan.malformed.as_slice() else {
                panic!("{:?}", plan.malformed);
            };
            assert_eq!(malformed.entry.label.as_deref(), Some("bob"));
            assert!(!malformed.has_good_copy);
        }
    }

    #[test]
    fn a_good_copy_is_told_from_none() {
        let bad = |name: &str| {
            format!("# sopsy: {name}\n# public key: age1se1q{name}\nAGE-PLUGIN-SE-1QBAD\n")
        };
        let current = format!("{}{}nonsense\n", bad("ada"), bad("bob"));
        for mode in [Mode::Merge, Mode::Replace] {
            let plan = plan(current.as_bytes(), entry("ada", 1).as_bytes(), mode).unwrap();
            let copies: Vec<bool> = plan.malformed.iter().map(|one| one.has_good_copy).collect();
            assert_eq!(copies, [true, false, false], "{mode:?}");
        }
    }

    #[test]
    fn malformed_lines_of_a_backup_never_become_entries() {
        let good = entry("ada", 1);
        let backup = format!("{good}# sopsy: eve\nAGE-PLUGIN-SE-1QBAD\n");
        let merged = plan(good.as_bytes(), backup.as_bytes(), Mode::Merge).unwrap();
        assert!(merged.changes_nothing());
        assert_eq!(labels(&merged.malformed_in_backup), ["eve"]);
        let replaced = plan(good.as_bytes(), backup.as_bytes(), Mode::Replace).unwrap();
        assert_eq!(
            after(&replaced),
            format!("{good}# sopsy: eve\n# malformed: AGE-PLUGIN-SE-1QBAD\n")
        );
    }

    #[test]
    fn spaces_around_an_identity_are_removed() {
        let handle = sample_handle("SE", 1);
        let current = format!("# sopsy: ada\n  {handle} \r\n");
        let plan = plan(current.as_bytes(), b"", Mode::Merge).unwrap();
        assert_eq!(after(&plan), format!("# sopsy: ada\n{handle}\r\n"));
        assert_eq!(plan.trimmed[0].flaw, Some(Flaw::SurroundedBySpaces));
        assert_eq!(labels(&plan.only_in_file), ["ada"]);
        assert!(plan.malformed.is_empty());
    }

    #[test]
    fn a_private_key_is_never_replaced() {
        let secret = sample_secret_key(1);
        for line in [
            secret.clone(),
            format!("# {secret}"),
            "AGE-SECRET-KEY-1BROKEN".into(),
            format!("# malformed: {secret}x"),
        ] {
            let current = format!("# note\n{line}\n");
            let backup = entry("ada", 1);
            let err = plan(current.as_bytes(), backup.as_bytes(), Mode::Replace)
                .unwrap_err()
                .to_string();
            assert!(err.contains("(line 2)"), "{err}");
            assert!(!err.contains("BROKEN") && !err.contains(&secret), "{err}");
        }
    }

    /// Small, repeatable pseudo-random numbers (Knuth's MMIX constants).
    struct Numbers(u64);

    impl Numbers {
        fn below(&mut self, limit: usize) -> usize {
            self.0 = self
                .0
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (self.0 >> 33) as usize % limit
        }

        fn file(&mut self, lines: &[Vec<u8>]) -> Vec<u8> {
            let mut file = Vec::new();
            for _ in 0..self.below(12) {
                file.extend_from_slice(&lines[self.below(lines.len())]);
                file.extend_from_slice([&b"\n"[..], b"\n", b"\r\n"][self.below(3)]);
            }
            if self.below(4) == 0 {
                file.pop();
            }
            file
        }
    }

    /// The rule behind every restore, over many mixed files: a merge loses no
    /// line, and a replacement names each one it loses.
    #[test]
    fn no_line_is_ever_lost_in_silence() {
        let (ada, bob) = (sample_handle("SE", 1), sample_handle("YUBIKEY", 2));
        let secret = sample_secret_key(3);
        let mut lines: Vec<Vec<u8>> = [
            "",
            "# a note",
            "# sopsy: ada",
            "# public key: age1se1qada",
            "nonsense",
            "   ",
            "AGE-PLUGIN-SE-1QBAD",
            LEFT_OUT,
            &ada,
            &bob,
            &format!("  {ada}\t"),
            &format!("# {ada}"),
            &format!("# malformed: {bob}x"),
            &secret,
            &format!("# {secret}"),
            &format!("{secret}x"),
        ]
        .map(|line| line.as_bytes().to_vec())
        .to_vec();
        lines.push(b"# caf\xe9".to_vec());
        lines.push(b"caf\xe9".to_vec());
        let harmless: Vec<Vec<u8>> = lines
            .iter()
            .filter(|line| !identity::holds_secret_key(&String::from_utf8_lossy(line)))
            .cloned()
            .collect();
        let mut numbers = Numbers(1);
        let mut replaced = 0;
        for round in 0..4000 {
            let pool = if round % 2 == 0 { &lines } else { &harmless };
            let (current, backup) = (numbers.file(pool), numbers.file(pool));
            let shown = || {
                format!(
                    "{:?} from {:?}",
                    String::from_utf8_lossy(&current),
                    String::from_utf8_lossy(&backup)
                )
            };
            let old: Vec<&[u8]> = contents::raw_lines(&current).collect();

            let merged = plan(&current, &backup, Mode::Merge).unwrap();
            let new: Vec<&[u8]> = contents::raw_lines(&merged.after).collect();
            for (index, line) in old.iter().enumerate() {
                let disabled = [b"# malformed: ", *line].concat();
                assert!(
                    [*line, line.trim_ascii(), &disabled].contains(&new[index]),
                    "line {}: {}",
                    index + 1,
                    shown()
                );
            }
            assert!(merged.dropped_comments.is_empty(), "{}", shown());
            assert!(
                contents::identities(&merged.after)
                    .iter()
                    .all(|one| one.entry.flaw.is_none()),
                "{}",
                shown()
            );
            let again = plan(&merged.after, &backup, Mode::Merge).unwrap();
            assert!(again.changes_nothing(), "{}", shown());

            let holds_secret = identity::holds_secret_key(&String::from_utf8_lossy(&current));
            let replacement = plan(&current, &backup, Mode::Replace);
            assert_eq!(replacement.is_err(), holds_secret, "{}", shown());
            let Ok(replacement) = replacement else {
                continue;
            };
            replaced += 1;
            let new: Vec<&[u8]> = contents::raw_lines(&replacement.after).collect();
            let named: Vec<usize> = replacement
                .only_in_file
                .iter()
                .chain(replacement.malformed.iter().map(|one| &one.entry))
                .map(|entry| entry.line)
                .chain(replacement.dropped_comments.iter().copied())
                .collect();
            for (index, line) in old.iter().enumerate() {
                assert!(
                    line.is_empty()
                        || new.contains(line)
                        || new.contains(&line.trim_ascii())
                        || named.contains(&(index + 1)),
                    "line {} goes unnamed: {}",
                    index + 1,
                    shown()
                );
            }
        }
        assert!(replaced > 1000, "{replaced}");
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
