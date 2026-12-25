//! Long public keys in a text, cut to their start.

use crate::config::Recipient;
use crate::ui::printable;

use super::members::owner_of;

/// How much of a key is shown.
const START: usize = 16;

/// Every real age recipient is longer, and no start of one that is shown.
const LONG: usize = 40;

/// The start of `key`, followed by `…`.
pub(super) fn start_of(key: &str) -> String {
    let start: String = key.chars().take(START).collect();
    format!("{}…", printable(start))
}

/// `text` with each long `age1…` word replaced by the start of the key, after
/// the name of its member. `members` is only asked for when there is one.
pub(super) fn keys_in(text: &str, members: impl FnOnce() -> Vec<Recipient>) -> String {
    let is_key_character = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit();
    let mut members = Some(members);
    let mut known: Vec<Recipient> = Vec::new();
    let mut shortened = String::with_capacity(text.len());
    let mut rest = text;
    while !rest.is_empty() {
        let end = rest
            .find(|c: char| !is_key_character(c))
            .unwrap_or(rest.len());
        if end == 0 {
            let other = rest.find(is_key_character).unwrap_or(rest.len());
            shortened.push_str(&rest[..other]);
            rest = &rest[other..];
            continue;
        }
        let (word, after) = rest.split_at(end);
        rest = after;
        if !word.starts_with("age1") || word.len() < LONG {
            shortened.push_str(word);
            continue;
        }
        if let Some(read) = members.take() {
            known = read();
        }
        match owner_of(&known, word) {
            Some(member) => {
                let name = printable(&member.name);
                shortened.push_str(&format!("{name} ({})", start_of(word)));
            }
            None => shortened.push_str(&start_of(word)),
        }
    }
    shortened
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_long_keys_change() {
        let key = format!("age1tagpq15s7g9l{}", "q".repeat(60));
        let text = format!("no key for \"{key}\",\n  {key}: FAILED; see age1se and AGE-KEY é");
        let members = || vec![Recipient::new("Grace Hopper", key.clone())];
        assert_eq!(
            keys_in(&text, members),
            "no key for \"Grace Hopper (age1tagpq15s7g9l…)\",\n  \
             Grace Hopper (age1tagpq15s7g9l…): FAILED; see age1se and AGE-KEY é"
        );
        assert_eq!(keys_in(&key, Vec::new), "age1tagpq15s7g9l…");
        let unread = || unreachable!("no key, so no file is read");
        assert_eq!(keys_in("age1short stays", unread), "age1short stays");
    }
}
