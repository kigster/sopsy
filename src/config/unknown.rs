//! Settings in `.sopsy.yml` that this version of sopsy does not know.
//!
//! A newer sopsy may have written them, so they are read beside the ones it
//! knows and put back when the file is saved. Otherwise a teammate with an
//! older sopsy would erase them for everyone.
//!
//! serde's `flatten` would do this in one line, but it refuses a file that has
//! a tagged value (`!name value`), and turns keys such as `1` into text.

use std::marker::PhantomData;

use serde::Deserialize;
use serde::de::{Deserializer, Error as _, Visitor, value::Error as FieldNamesError};
use serde_yaml_ng::{Mapping, Value};

use super::{Config, DotenvPolicy, KeyPolicy, Recipient};
use crate::env_policy::EnvironmentLists;

/// The unknown settings outside `recipients`, by section.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UnknownSettings(Vec<(&'static [&'static str], Mapping)>);

/// A section of the file: where it is, and the settings sopsy knows there.
type Section = (&'static [&'static str], fn() -> &'static [&'static str]);

/// The top level (an empty path) comes first, so that restoring a section
/// never adds it before a setting of the level above.
const SECTIONS: [Section; 4] = [
    (&[], known_settings::<Config>),
    (&["key_policy"], known_settings::<KeyPolicy>),
    (&["dotenv"], known_settings::<DotenvPolicy>),
    (
        &["dotenv", "environment"],
        known_settings::<EnvironmentLists>,
    ),
];

impl UnknownSettings {
    /// The unknown settings of `document`, the whole file.
    pub(super) fn of_document(document: &Value) -> Self {
        let found = SECTIONS.iter().filter_map(|(path, known)| {
            let section = path
                .iter()
                .try_fold(document, |section, name| section.get(name))?;
            Some((*path, unknown_in(section, known()))).filter(|(_, unknown)| !unknown.is_empty())
        });
        Self(found.collect())
    }

    /// Put the settings back into `document`, each at the end of its section.
    /// A section that is no longer there is added for them.
    pub(super) fn restore_to(&self, document: &mut Value) {
        for (path, unknown) in &self.0 {
            let section = path
                .iter()
                .fold(&mut *document, |section, name| &mut section[*name]);
            restore(unknown, section);
        }
    }

    /// The name of each setting with the section it is in, such as
    /// `key_policy.max_age`. Never a value.
    fn names(&self) -> impl Iterator<Item = String> {
        self.0
            .iter()
            .flat_map(|(path, unknown)| names_in(path, unknown))
    }
}

/// The unknown settings of one `member` of the file.
pub(super) fn of_member(member: &Value) -> Mapping {
    unknown_in(member, known_settings::<Recipient>())
}

/// Put `unknown` back at the end of `section`.
pub(super) fn restore(unknown: &Mapping, section: &mut Value) {
    if unknown.is_empty() {
        return;
    }
    if section.is_null() {
        *section = Value::Mapping(Mapping::new());
    }
    if let Value::Mapping(settings) = section {
        settings.extend(unknown.clone());
    }
}

/// The name of every unknown setting in `config`, those of its members too.
pub(super) fn names(config: &Config) -> Vec<String> {
    let of_members = config
        .recipients
        .iter()
        .flat_map(|member| names_in(&["recipients", &member.name], &member.unknown));
    config.unknown.names().chain(of_members).collect()
}

/// Names come from a file anyone may have written, so control characters,
/// which could change what a terminal shows, are escaped.
fn names_in(path: &[&str], unknown: &Mapping) -> Vec<String> {
    unknown
        .keys()
        .map(|key| {
            let key = match key {
                Value::String(name) => name.clone(),
                other => serde_yaml_ng::to_string(other).unwrap_or_default(),
            };
            let full: Vec<&str> = path.iter().copied().chain([key.trim_end()]).collect();
            full.join(".").escape_debug().to_string()
        })
        .collect()
}

fn unknown_in(section: &Value, known: &[&str]) -> Mapping {
    let settings = section.as_mapping().into_iter().flatten();
    settings
        .filter(|(key, _)| key.as_str().is_none_or(|name| !known.contains(&name)))
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect()
}

/// The settings `Section` reads, aliases included, as serde derived them. A
/// setting added to the struct is therefore known here at once.
fn known_settings<'de, Section: Deserialize<'de>>() -> &'static [&'static str] {
    let mut names: &'static [&'static str] = &[];
    // It fails by design, once it has the names.
    let _ = Section::deserialize(FieldNames {
        names: &mut names,
        lifetime: PhantomData,
    });
    names
}

/// A deserializer that holds no data and only notes which fields a struct asks
/// for.
struct FieldNames<'names, 'de> {
    names: &'names mut &'static [&'static str],
    lifetime: PhantomData<&'de ()>,
}

impl<'de> Deserializer<'de> for FieldNames<'_, 'de> {
    type Error = FieldNamesError;

    fn deserialize_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        *self.names = fields;
        self.deserialize_any(visitor)
    }

    fn deserialize_any<V: Visitor<'de>>(self, _visitor: V) -> Result<V::Value, Self::Error> {
        Err(FieldNamesError::custom("there is no data"))
    }

    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
        bytes byte_buf option unit unit_struct newtype_struct seq tuple
        tuple_struct map enum identifier ignored_any
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The names come from serde's generated code, so check they are all there.
    #[test]
    fn the_known_settings_are_those_of_each_struct() {
        assert_eq!(known_settings::<KeyPolicy>(), ["allowed", "required"]);
        assert_eq!(known_settings::<DotenvPolicy>(), ["environment"]);
        assert_eq!(
            known_settings::<EnvironmentLists>(),
            ["allowlist", "disallowlist"]
        );
        assert!(known_settings::<Config>().contains(&"join_request_ttl"));
        assert!(known_settings::<Recipient>().contains(&"break_glass"));
    }
}
