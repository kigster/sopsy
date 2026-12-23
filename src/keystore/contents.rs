//! The lines of a keys file: its identities, what is known about each, and the
//! lines `sops` rejects.

use super::identity::{self, Flaw};
use super::public_key;

/// How a comment that names an entry starts.
const LABEL_PREFIX: &str = "# sopsy: ";

/// What `sops` reads as a passphrase-encrypted file rather than a list.
const ENCRYPTED_STARTS: [&[u8]; 2] = [b"age-encryption", b"-----BEGIN AGE"];

/// A line of a keys file that is meant to be an identity. It says where the
/// identity is and whose, and never what it is, so it is safe to print.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Its line number, from 1.
    pub line: usize,
    /// The name sopsy noted above it, if any.
    pub label: Option<String>,
    /// The public key noted above it, if any.
    pub public_key: Option<String>,
    /// Why `sops` rejects it, or `None` when it is valid.
    pub flaw: Option<Flaw>,
}

/// An [`Entry`] with its text.
#[derive(Debug, Clone)]
pub(super) struct Identity {
    pub(super) entry: Entry,
    /// The line as it is in the file, without its line ending.
    text: String,
    /// The comment lines directly above it.
    pub(super) comments: Vec<String>,
    /// The public keys noted for it. A plugin may note one key in two forms.
    pub(super) public_keys: Vec<String>,
}

impl Identity {
    /// The identity without the spaces `sops` does not allow around it.
    pub(super) fn text(&self) -> &str {
        self.text.trim()
    }

    /// The comments since the last `# sopsy: name` line, which starts an entry:
    /// one above it may be left from an entry that was deleted.
    pub(super) fn own_comments(&self) -> &[String] {
        let start = self
            .comments
            .iter()
            .rposition(|comment| comment.starts_with(LABEL_PREFIX));
        &self.comments[start.unwrap_or(0)..]
    }

    /// Whether the identity itself is good, spaces around it or not.
    pub(super) fn is_usable(&self) -> bool {
        matches!(self.entry.flaw, None | Some(Flaw::SurroundedBySpaces))
    }
}

/// Whether `contents` is encrypted with a passphrase, so `sops` asks for it and
/// sopsy cannot see the entries.
pub(super) fn is_encrypted(contents: &[u8]) -> bool {
    ENCRYPTED_STARTS
        .iter()
        .any(|start| contents.starts_with(start))
}

/// How a line `sops` rejects starts once sopsy has turned it into a comment.
pub(super) const MALFORMED_PREFIX: &str = "# malformed: ";

/// A line with its ending, as those two parts. `sops` takes one `\r` before the
/// line feed for part of the ending, and one at the end of the file.
pub(super) fn split_ending(raw: &[u8]) -> (&[u8], &[u8]) {
    let line = raw.strip_suffix(b"\n").unwrap_or(raw);
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    raw.split_at(line.len())
}

/// The lines of `contents` as bytes, without their endings.
pub(super) fn raw_lines(contents: &[u8]) -> impl Iterator<Item = &[u8]> {
    contents
        .split_inclusive(|&byte| byte == b'\n')
        .map(|raw| split_ending(raw).0)
}

/// Whether the comment `line` is an entry that was put out of use, by sopsy or
/// by hand. What is noted above it is about that entry, not about the next.
pub(super) fn is_disabled_entry(line: &str) -> bool {
    line.starts_with(MALFORMED_PREFIX)
        || line.starts_with('#')
            && identity::starts_like_an_identity(line.trim_start_matches(['#', ' ', '\t']))
}

/// The lines of `contents`, split as `sops` splits them.
pub(super) fn lines(contents: &str) -> impl Iterator<Item = &str> {
    contents
        .split_terminator('\n')
        .map(|line| line.strip_suffix('\r').unwrap_or(line))
}

/// Whether `sops` skips `line`.
pub(super) fn is_skipped(line: &str) -> bool {
    line.is_empty() || line.starts_with('#')
}

/// A comment that is an identity put out of use, by sopsy or by hand.
#[derive(Debug, Clone)]
pub(super) struct Disabled {
    /// Its line number, from 1.
    pub(super) line: usize,
    /// The identity, without what makes it a comment.
    pub(super) text: String,
    /// The public keys noted for it.
    pub(super) public_keys: Vec<String>,
}

/// What is in a keys file, and which public key belongs to what.
///
/// This is the one place that decides it. A public key in a comment belongs to
/// the next identity, in use or not, unless
///
/// - a `# sopsy: name` line comes between them, which starts another entry; or
/// - the identity cannot have such a key ([`public_key::may_belong_to`]).
///
/// It is then a *stray*: the line it was about is gone. Nothing proves that a
/// comment is right, so a caller that relies on one has to check it.
#[derive(Debug, Default)]
pub(super) struct Listing {
    /// Every line `sops` takes for an identity, in order.
    pub(super) identities: Vec<Identity>,
    pub(super) disabled: Vec<Disabled>,
    /// Public keys noted for an identity that is not there.
    pub(super) strays: Vec<String>,
}

/// Read a keys file. Nothing is in one that [`is_encrypted`].
pub(super) fn listing(contents: &[u8]) -> Listing {
    let mut listing = Listing::default();
    if is_encrypted(contents) {
        return listing;
    }
    let contents = String::from_utf8_lossy(contents);
    // What was noted for the next identity, and the comments directly above.
    let (mut label, mut noted, mut comments) = (None, Vec::new(), Vec::new());
    for (index, line) in lines(&contents).enumerate() {
        if line.is_empty() {
            comments.clear();
        } else if line == super::backups::LEFT_OUT {
            (label, comments) = (None, Vec::new());
            noted.clear();
        } else if is_disabled_entry(line) {
            let text = line.strip_prefix(MALFORMED_PREFIX).unwrap_or(line);
            let text = text.trim_start_matches(['#', ' ', '\t']).to_string();
            let public_keys = listing.keep_strays(std::mem::take(&mut noted), &text);
            listing.disabled.push(Disabled {
                line: index + 1,
                text,
                public_keys,
            });
            (label, comments) = (None, Vec::new());
        } else if line.starts_with('#') {
            comments.push(line.to_string());
            if let Some(secret_key) = identity::secret_key_on(line) {
                // A private key written there by hand is not a name to print.
                listing.disabled.push(Disabled {
                    line: index + 1,
                    text: secret_key.to_string(),
                    public_keys: Vec::new(),
                });
                continue;
            }
            if let Some(name) = line.strip_prefix(LABEL_PREFIX) {
                label = Some(name.trim().to_string());
                listing.strays.append(&mut noted);
            }
            noted.extend(public_keys_on(line));
        } else {
            let public_keys = listing.keep_strays(std::mem::take(&mut noted), line.trim());
            listing.identities.push(Identity {
                entry: Entry {
                    line: index + 1,
                    label: label.take(),
                    public_key: public_keys.last().cloned(),
                    flaw: identity::check(line).err(),
                },
                text: line.to_string(),
                comments: std::mem::take(&mut comments),
                public_keys,
            });
        }
    }
    listing.strays.append(&mut noted);
    listing
}

impl Listing {
    /// Those of `noted` that may belong to `identity`. The others are strays.
    fn keep_strays(&mut self, noted: Vec<String>, identity: &str) -> Vec<String> {
        let (own, strays) = noted
            .into_iter()
            .partition(|key| public_key::may_belong_to(key, identity));
        self.strays.extend::<Vec<String>>(strays);
        own
    }
}

fn public_keys_on(comment: &str) -> impl Iterator<Item = String> {
    comment
        .split_whitespace()
        .filter(|word| word.starts_with("age1"))
        .map(String::from)
}

/// The [`Listing::identities`] of `contents`.
pub(super) fn identities(contents: &[u8]) -> Vec<Identity> {
    listing(contents).identities
}

/// The text sopsy adds to a keys file for one identity.
/// `notes` are comment lines.
pub(super) fn entry_text(
    label: &str,
    public_key: &str,
    identity: &str,
    notes: &[String],
) -> String {
    let notes: String = notes.iter().map(|note| format!("{note}\n")).collect();
    format!("{LABEL_PREFIX}{label}\n# public key: {public_key}\n{notes}{identity}\n")
}

/// `contents` with `addition` on lines of its own at the end.
pub(super) fn append(contents: &[u8], addition: &str) -> Vec<u8> {
    let mut contents = contents.to_vec();
    if !contents.is_empty() && !contents.ends_with(b"\n") {
        contents.push(b'\n');
    }
    contents.extend_from_slice(addition.as_bytes());
    contents
}

#[cfg(test)]
mod tests {
    use super::super::identity::sample_handle;
    use super::*;

    #[test]
    fn entries_carry_what_is_noted_above_them() {
        let (first, second) = (sample_handle("SE", 1), sample_handle("YUBIKEY", 2));
        let contents = format!(
            "# my keys\n\n# sopsy: ada\n# public key: age1se1qada\n{first}\r\n\
             #    Recipient: age1yubikey1qada\n\n# Slot 1\n{second}\nnonsense\n"
        );
        let found = identities(contents.as_bytes());
        let summary: Vec<_> = found
            .iter()
            .map(|identity| {
                let entry = &identity.entry;
                (
                    entry.line,
                    entry.label.as_deref(),
                    entry.public_key.as_deref(),
                    entry.flaw,
                    identity.comments.len(),
                )
            })
            .collect();
        assert_eq!(
            summary,
            [
                (5, Some("ada"), Some("age1se1qada"), None, 2),
                (9, None, Some("age1yubikey1qada"), None, 1),
                (10, None, None, Some(Flaw::NotAnIdentity), 0),
            ]
        );
        assert_eq!(found[0].text(), first);
    }

    /// `sops` asks for the passphrase of such a file, so no line is wrong.
    #[test]
    fn an_encrypted_file_has_no_entries() {
        for start in ["age-encryption.org/v1\n", "-----BEGIN AGE ENCRYPTED FILE"] {
            assert!(is_encrypted(start.as_bytes()));
            assert!(identities(start.as_bytes()).is_empty());
        }
    }

    #[test]
    fn append_starts_on_a_new_line() {
        assert_eq!(append(b"", "x\n"), b"x\n");
        assert_eq!(append(b"a", "x\n"), b"a\nx\n");
        assert_eq!(append(b"a\n", "x\n"), b"a\nx\n");
    }
}
