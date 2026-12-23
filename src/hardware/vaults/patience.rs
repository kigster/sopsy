//! How long sopsy waits for a vault's own program, and what it says meanwhile.

use std::io::{ErrorKind, Write};
use std::process::{Command, ExitStatus, Output};
use std::sync::Once;
use std::time::Duration;

use crate::error::Result;
use crate::time_limit::{self, Slow};
use crate::ui::stderr;

/// How many seconds a person gets to answer a vault's prompt.
pub const TIMEOUT_ENV: &str = "SOPSY_VAULT_TIMEOUT";

/// The default for [`TIMEOUT_ENV`].
const PERSON_LIMIT: Duration = Duration::from_secs(120);

/// For a call that asks nobody. It takes milliseconds, but macOS checks a new
/// executable the first time it runs.
const PROGRAM_LIMIT: Duration = Duration::from_secs(10);

/// A prompt answered sooner needs no explanation.
const EXPLAIN_AFTER: Duration = Duration::from_secs(2);

/// Whom a call waits for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Patience {
    /// The program alone.
    Program,
    /// Perhaps a person, who has to approve the call in the vault named here.
    Person(&'static str),
}

/// The time the user set, or the default. Warns once about a value that is not
/// a number of seconds.
fn persons_limit() -> Duration {
    static WARNING: Once = Once::new();
    let Some(value) = std::env::var_os(TIMEOUT_ENV) else {
        return PERSON_LIMIT;
    };
    if let Some(seconds) = value.to_str().and_then(|value| value.parse().ok())
        && seconds > 0
    {
        return Duration::from_secs(seconds);
    }
    WARNING.call_once(|| {
        stderr::warn(format!(
            "{TIMEOUT_ENV} is {value:?}, which is not a whole number of seconds above 0; sopsy \
             waits {} seconds",
            PERSON_LIMIT.as_secs()
        ));
    });
    PERSON_LIMIT
}

/// Warn about a [`TIMEOUT_ENV`] that is no use. For the sopsy that starts `sops`:
/// the one `sops` starts to get a key cannot, as `sops` drops its stderr.
pub(crate) fn check_time_limit() {
    persons_limit();
}

impl Patience {
    pub(super) fn limit(self) -> Duration {
        match self {
            Self::Program => PROGRAM_LIMIT,
            Self::Person(_) => persons_limit(),
        }
    }

    /// What `command` prints, given `input`. An error of the kind
    /// [`ErrorKind::TimedOut`] when it does not end in time.
    pub(super) fn output(self, command: &mut Command, input: Option<&str>) -> Result<Output> {
        let explain = || {
            if let Self::Person(vault) = self {
                stderr::info(waiting_for(vault));
            }
        };
        Ok(time_limit::answer(
            command,
            input,
            self.limit(),
            Some(Slow {
                after: EXPLAIN_AFTER,
                tell: &explain,
            }),
        )?)
    }
}

/// Let `command` print a secret from `vault` straight to whoever started sopsy.
/// Its output is this process's own, so sopsy never holds the secret.
pub(super) fn print_secret(command: &mut Command, vault: &'static str) -> Result<ExitStatus> {
    // `sops` drops what its key command writes to stderr.
    let explain = || {
        if let Ok(mut terminal) = std::fs::File::options().write(true).open("/dev/tty") {
            let _ = writeln!(terminal, "{}", waiting_for(vault));
        }
    };
    Ok(time_limit::status(
        command,
        Patience::Person(vault).limit(),
        Some(Slow {
            after: EXPLAIN_AFTER,
            tell: &explain,
        }),
    )?)
}

/// Whether `err` says that a call did not end in time.
pub(super) fn is_timeout(err: &crate::error::Error) -> bool {
    matches!(err, crate::error::Error::Io(err) if err.kind() == ErrorKind::TimedOut)
}

fn waiting_for(vault: &str) -> String {
    format!("sopsy is waiting for {vault}: unlock it, and approve its prompt if it shows one")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::EnvGuard;

    #[test]
    #[serial_test::serial]
    fn only_a_person_gets_the_time_the_user_sets() {
        let limits = |value: Option<&str>| {
            let _env = match value {
                Some(value) => EnvGuard::new().set(TIMEOUT_ENV, value),
                None => EnvGuard::new().remove(TIMEOUT_ENV),
            };
            (
                Patience::Program.limit(),
                Patience::Person("1Password").limit(),
            )
        };
        assert_eq!(limits(Some("7")), (PROGRAM_LIMIT, Duration::from_secs(7)));
        for unusable in [
            None,
            Some(""),
            Some("0"),
            Some("-1"),
            Some("1.5"),
            Some("7s"),
        ] {
            assert_eq!(limits(unusable), (PROGRAM_LIMIT, PERSON_LIMIT));
        }
    }
}
