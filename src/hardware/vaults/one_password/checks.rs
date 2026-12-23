//! What must hold before sopsy offers 1Password as a key store, checked in
//! this order, stopping at the first that fails:
//!
//! 1. `op` is 1Password's command-line tool, not another program of that name.
//! 2. It is [`MINIMUM_VERSION`] or newer.
//! 3. The 1Password desktop app is running, since `op` asks it for Touch ID. A
//!    service account needs no app, so with [`SERVICE_ACCOUNT_ENV`] set this
//!    check is skipped.
//!
//! None of them signs in, prompts or goes online.

use std::path::Path;

use super::{desktop_app, op};
use crate::hardware::Availability;
use crate::hardware::vaults::Finding;
use crate::sops::display_version;
use crate::tools::ONE_PASSWORD_STORE;

/// The oldest `op` sopsy works with.
pub const MINIMUM_VERSION: (u32, u32, u32) = (2, 44, 0);

/// `op` reads a service account's token from here. The token is a secret:
/// sopsy only asks whether it is set.
pub const SERVICE_ACCOUNT_ENV: &str = "OP_SERVICE_ACCOUNT_TOKEN";

/// What `op --help` calls itself.
const IDENTITY: &str = "1Password CLI";

/// The Homebrew package `op` comes in.
pub const PACKAGE: &str = "1password-cli";

/// Whether a service account is in use rather than the desktop app.
pub(super) fn uses_service_account() -> bool {
    std::env::var_os(SERVICE_ACCOUNT_ENV).is_some_and(|token| !token.is_empty())
}

/// Run the checks: the ones that passed, and the first failure if any.
pub(super) fn run() -> (Vec<Finding>, Availability) {
    let mut passed = Vec::new();
    for check in [check_identity, check_version, check_app] {
        match check() {
            Ok(finding) => passed.push(finding),
            Err(availability) => return (passed, availability),
        }
    }
    (passed, Availability::Ready)
}

type Check = std::result::Result<Finding, Availability>;

fn unavailable(reason: String) -> Availability {
    Availability::Unavailable { reason }
}

fn check_identity() -> Check {
    let Some(path) = op::resolved_path() else {
        return Err(Availability::MissingTool {
            install: format!("brew install {PACKAGE}"),
        });
    };
    match identity_problem(&path) {
        None => Ok(Finding::Met(format!(
            "`op` at {} is the {IDENTITY}",
            path.display()
        ))),
        Some(problem) => Err(unavailable(problem)),
    }
}

/// Why the `op` at `path` is not 1Password's; `None` when it is.
pub(super) fn identity_problem(path: &Path) -> Option<String> {
    let path = path.display();
    match op::run(op::command(None).arg("--help"), None, None, op::ASKS_NOBODY) {
        Ok(help) if help.contains(IDENTITY) => None,
        Ok(_) => Some(format!(
            "`{path}` is another program called `op`, not the {IDENTITY} (its --help does not \
             name it)"
        )),
        Err(err) => Some(format!(
            "`{path}` does not identify itself as the {IDENTITY}: {err}"
        )),
    }
}

fn check_version() -> Check {
    let status = ONE_PASSWORD_STORE.status();
    match ONE_PASSWORD_STORE.problem(&status) {
        None => Ok(Finding::Met(format!(
            "`op` is {} or newer",
            display_version(MINIMUM_VERSION)
        ))),
        Some(problem) => Err(unavailable(format!(
            "{problem}: upgrade it with `sopsy deps`"
        ))),
    }
}

fn check_app() -> Check {
    if uses_service_account() {
        return Ok(Finding::Met(format!(
            "using a service account ({SERVICE_ACCOUNT_ENV} is set), which needs no desktop app"
        )));
    }
    match desktop_app::is_running() {
        Ok(true) => Ok(Finding::Met("the 1Password app is running".to_string())),
        Ok(false) => Err(unavailable(
            "the 1Password app is not running: open and unlock it, then try again".to_string(),
        )),
        Err(err) => Err(unavailable(format!(
            "could not tell whether the 1Password app is running: {err}"
        ))),
    }
}
