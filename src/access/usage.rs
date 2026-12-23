//! Whether a project keeps real secrets, or someone only tried sopsy in it.

use super::EncryptedFile;
use crate::commands::init::example_variables;

/// More variables than a trial has.
const TRIAL_VARIABLES: usize = 2;

/// Parts of a variable name that suggest a secret.
const SECRET_PARTS: [&str; 9] = [
    "SECRET",
    "TOKEN",
    "API_KEY",
    "APIKEY",
    "PASSW",
    "PRIVATE",
    "CREDENTIAL",
    "DATABASE_URL",
    "_KEY_",
];

/// Ends of a variable name that suggest a secret.
const SECRET_ENDS: [&str; 2] = ["_KEY", "_DSN"];

/// What a project uses sopsy for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Usage {
    /// Its secrets would be missed.
    Real,
    /// It has one or two variables, and none is named like a secret, or only
    /// those `sopsy init` writes as an example.
    Trial,
}

/// Judge by the names of the variables in `files`, which `sops` leaves readable.
/// A file that is not a dotenv file is taken for real use. One with no variable
/// but those of `init`'s example says nothing, whatever they are named.
pub(crate) fn usage_of<'a>(files: impl IntoIterator<Item = &'a EncryptedFile>) -> Usage {
    let mut count = 0;
    for file in files {
        let Some(variables) = &file.variables else {
            return Usage::Real;
        };
        if variables.iter().all(|name| is_example(name)) {
            continue;
        }
        count += variables.len();
        if count > TRIAL_VARIABLES || variables.iter().any(|name| looks_secret(name)) {
            return Usage::Real;
        }
    }
    Usage::Trial
}

fn is_example(name: &str) -> bool {
    example_variables().any(|example| example == name)
}

fn looks_secret(name: &str) -> bool {
    let name = name.to_ascii_uppercase();
    SECRET_PARTS.iter().any(|part| name.contains(part))
        || SECRET_ENDS.iter().any(|end| name.ends_with(end))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dotenv(names: &[&str]) -> EncryptedFile {
        EncryptedFile {
            variables: Some(names.iter().map(|name| name.to_string()).collect()),
            ..EncryptedFile::default()
        }
    }

    #[test]
    fn a_name_like_a_secret_is_real_use() {
        for name in [
            "GITHUB_TOKEN",
            "client_secret",
            "OPENAI_API_KEY",
            "PGPASSWORD",
            "SSH_PRIVATE_FILE",
            "REPLICA_DATABASE_URL",
            "SIGNING_KEY",
            "SENTRY_DSN",
        ] {
            assert_eq!(usage_of(&[dotenv(&[name])]), Usage::Real, "{name}");
        }
    }

    #[test]
    fn one_or_two_plain_names_are_a_trial() {
        for names in [&[][..], &["HELLO"], &["MONKEY", "KEYBOARD_LAYOUT"]] {
            assert_eq!(usage_of(&[dotenv(names)]), Usage::Trial, "{names:?}");
        }
        assert_eq!(usage_of(&[]), Usage::Trial);
    }

    #[test]
    fn the_example_of_init_is_a_trial_until_something_is_added() {
        let example: Vec<&str> = example_variables().collect();
        assert!(
            example.iter().any(|name| looks_secret(name)),
            "the rule would not be needed"
        );
        assert_eq!(usage_of(&[dotenv(&example)]), Usage::Trial);
        for name in &example {
            assert_eq!(usage_of(&[dotenv(&[name])]), Usage::Trial, "{name}");
        }
        let extended = [&example[..], &["HELLO"]].concat();
        assert_eq!(usage_of(&[dotenv(&extended)]), Usage::Real);
        for real in [dotenv(&["APP_TOKEN"]), EncryptedFile::default()] {
            assert_eq!(usage_of(&[dotenv(&example), real]), Usage::Real);
        }
        let with_trial = [dotenv(&example), dotenv(&["HELLO"])];
        assert_eq!(usage_of(&with_trial), Usage::Trial);
    }

    #[test]
    fn many_names_or_another_format_are_real_use() {
        let two_files = [dotenv(&["A", "B"]), dotenv(&["C"])];
        assert_eq!(usage_of(&two_files), Usage::Real);
        assert_eq!(usage_of(&[EncryptedFile::default()]), Usage::Real);
    }
}
