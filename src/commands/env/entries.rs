//! The top-level entries of a decrypted file, in order and with repeats.
//!
//! A dotenv file may assign one name twice (`FOO=first`, later `FOO=second`).
//! `sops` keeps both in its JSON output, and `serde_yaml_ng::Value` refuses
//! the repeated key, so the map is read entry by entry instead.

use std::fmt;

use serde::Deserialize;
use serde::de::{Deserializer, MapAccess, Visitor};
use serde_yaml_ng::Value;

/// Every top-level `(key, value)` of `json`, repeats included, in file order.
/// Anything but a map is an error.
pub(super) fn top_level_entries(json: &str) -> Result<Vec<(Value, Value)>, serde_yaml_ng::Error> {
    serde_yaml_ng::from_str::<Entries>(json).map(|entries| entries.0)
}

struct Entries(Vec<(Value, Value)>);

impl<'de> Deserialize<'de> for Entries {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_map(EntriesVisitor)
    }
}

struct EntriesVisitor;

impl<'de> Visitor<'de> for EntriesVisitor {
    type Value = Entries;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a map of names to values")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Entries, A::Error> {
        let mut entries = Vec::new();
        while let Some(entry) = map.next_entry::<Value, Value>()? {
            entries.push(entry);
        }
        Ok(Entries(entries))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repeated_keys_are_kept_in_order() {
        let entries = top_level_entries(r#"{"FOO": "first", "BAR": 1, "FOO": "second"}"#).unwrap();
        let keys: Vec<_> = entries.iter().map(|(k, _)| k.as_str().unwrap()).collect();
        assert_eq!(keys, ["FOO", "BAR", "FOO"]);
        assert_eq!(entries[2].1, Value::String("second".into()));
    }

    #[test]
    fn anything_but_a_map_is_an_error() {
        let err = top_level_entries("[1, 2]").unwrap_err().to_string();
        assert!(err.contains("expected a map of names to values"), "{err}");
        assert!(top_level_entries("{").is_err());
        assert!(top_level_entries("\"text\"").is_err());
    }
}
