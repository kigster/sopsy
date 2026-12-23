use std::path::Path;

use super::*;
use crate::hardware::vaults::{VaultKind, explain_failed_decryption, secret_command_for};
use crate::test_support::{EnvGuard, write_sh_script};

const PRIVATE: &str = r#"{"id":"myvault","name":"Employee","type":"PERSONAL"}"#;
const TEAM: &str = r#"{"id":"teamvault","name":"Team","type":"USER_CREATED"}"#;
const APP: &str = "/Applications/1Password.app/Contents/MacOS/1Password";
const SECRET: &str = "AGE-SECRET-KEY-1TESTONLY"; // pragma: allowlist secret

/// A ready 1Password: every check passes until a test breaks one.
struct Fake {
    dir: tempfile::TempDir,
    _env: EnvGuard,
}

impl Fake {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let op = write_sh_script(
            root,
            "op",
            include_str!("../../../../tests/support/fake-op.sh"),
        );
        let processes = write_sh_script(root, "processes", "cat \"$(dirname \"$0\")/running\"");
        let env = EnvGuard::with_user_files_in(root)
            .set(BIN_ENV, op)
            .set(PROCESS_LIST_BIN_ENV, processes)
            .remove(SERVICE_ACCOUNT_ENV)
            .remove(ACCOUNT_ENV);
        let fake = Self { dir, _env: env };
        fake.write("help", "1Password CLI brings 1Password to your terminal.\n");
        fake.write("version", "2.44.0\n");
        fake.write("running", &format!("/bin/zsh\n{APP}\n"));
        fake.write("vaults.json", &format!("{TEAM}\n{PRIVATE}\n"));
        fake
    }

    fn write(&self, name: &str, contents: &str) {
        std::fs::write(self.path().join(name), contents).unwrap();
    }

    fn path(&self) -> &Path {
        self.dir.path()
    }

    fn calls(&self) -> String {
        std::fs::read_to_string(self.path().join("op.log")).unwrap_or_default()
    }
}

fn unavailable_reason() -> String {
    match VaultKind::OnePassword.probe() {
        Availability::Unavailable { reason } => reason,
        other => panic!("{other:?}"),
    }
}

fn request(vault: Option<&str>, allow_shared_vault: bool) -> PlacementRequest {
    PlacementRequest {
        vault: vault.map(String::from),
        allow_shared_vault,
    }
}

const KEY: NewKey<'static> = NewKey {
    label: "ada",
    repository: Some("webapp"),
    public_key: "age1qada",
    secret: SECRET,
};

fn save_key() -> Result<String> {
    let placement = VaultKind::OnePassword.prepare(&PlacementRequest::default())?;
    VaultKind::OnePassword.save(&KEY, &placement)
}

/// The permanent guard: a test that forgets its fake never reaches the
/// developer's `op`, with or without Cargo's `[env]`.
#[test]
#[serial_test::serial]
fn a_test_build_never_finds_the_real_op() {
    let from_cargo = std::env::var_os(BIN_ENV);
    if let Some(stand_in) = from_cargo {
        assert!(
            Path::new(&stand_in).ends_with("tests/support/refuse-op.sh"),
            "{stand_in:?}"
        );
        assert!(unavailable_reason().contains("sopsy test guard"));
    }
    let _env = EnvGuard::new().remove(BIN_ENV);
    assert_eq!(op::resolved_path(), None);
    assert!(op::run(op::command(None).arg("whoami"), None, None, op::ASKS_NOBODY).is_err());
}

#[test]
#[serial_test::serial]
fn all_checks_passing_is_ready() {
    let fake = Fake::new();
    assert_eq!(VaultKind::OnePassword.probe(), Availability::Ready);
    assert_eq!(fake.calls(), "--help\n--version\n", "nothing that signs in");
}

#[test]
#[serial_test::serial]
fn another_program_called_op_is_refused_first() {
    let fake = Fake::new();
    fake.write("help", "op: an opcode browser\n");
    // The later checks would fail too; only the first is reported.
    fake.write("version", "0.1.0\n");
    fake.write("running", "");
    let reason = unavailable_reason();
    assert!(
        reason.contains("another program called `op`") && reason.contains("1Password CLI"),
        "{reason}"
    );
    assert_eq!(fake.calls(), "--help\n");
}

#[test]
#[serial_test::serial]
fn an_op_without_the_right_version_is_refused_second() {
    let fake = Fake::new();
    fake.write("running", "");
    fake.write("version", "2.43.9\n");
    let reason = unavailable_reason();
    for expected in ["2.43.9", "2.44.0", "sopsy deps"] {
        assert!(reason.contains(expected), "{reason}");
    }
    fake.write("version", "latest\n");
    let reason = unavailable_reason();
    assert!(
        reason.contains("could not read the 1password-cli version"),
        "{reason}"
    );
    std::fs::remove_file(fake.path().join("version")).unwrap();
    assert!(unavailable_reason().contains("could not read the 1password-cli version"));
}

#[test]
#[serial_test::serial]
fn a_stopped_app_is_reported_third_unless_a_service_account_is_used() {
    let fake = Fake::new();
    fake.write("running", &format!("{APP}-Crash-Handler\n"));
    assert!(unavailable_reason().contains("open and unlock it"));

    std::fs::remove_file(fake.path().join("running")).unwrap();
    assert!(unavailable_reason().contains("could not tell whether"));

    let _env = EnvGuard::new().set(SERVICE_ACCOUNT_ENV, "ops_testtoken");
    assert_eq!(VaultKind::OnePassword.probe(), Availability::Ready);
    let findings = format!("{:?}", VaultKind::OnePassword.diagnose());
    assert!(findings.contains("service account"), "{findings}");
    assert!(!findings.contains("ops_testtoken"), "{findings}");
}

#[test]
#[serial_test::serial]
fn a_missing_op_names_its_package() {
    let _fake = Fake::new();
    let _env = EnvGuard::new().set(BIN_ENV, "/nonexistent/op");
    assert_eq!(
        VaultKind::OnePassword.probe(),
        Availability::MissingTool {
            install: "brew install 1password-cli".into()
        }
    );
    let findings = VaultKind::OnePassword.diagnose();
    assert!(
        matches!(&findings[..], [Finding::Unmet(why)] if why.contains("not installed")),
        "{findings:?}"
    );
}

#[test]
#[serial_test::serial]
fn the_diagnosis_reports_each_check_and_the_authorization() {
    let fake = Fake::new();
    let findings = VaultKind::OnePassword.diagnose();
    assert_eq!(findings.len(), 4);
    assert!(findings.iter().all(|f| matches!(f, Finding::Met(_))));

    fake.write("locked", "");
    let findings = VaultKind::OnePassword.diagnose();
    assert!(
        matches!(&findings[3], Finding::Note(n) if n.contains("not authorized in this terminal")),
        "{findings:?}"
    );

    fake.write("running", "");
    let findings = VaultKind::OnePassword.diagnose();
    assert!(
        matches!(
            &findings[..],
            [Finding::Met(_), Finding::Met(_), Finding::Unmet(_)]
        ),
        "{findings:?}"
    );
}

#[test]
#[serial_test::serial]
fn the_built_in_vault_is_found_by_type() {
    let _fake = Fake::new();
    let placement = VaultKind::OnePassword
        .prepare(&PlacementRequest::default())
        .unwrap();
    assert_eq!(placement.vault.as_deref(), Some("myvault"));
    assert_eq!((placement.warning, placement.account), (None, None));
}

#[test]
#[serial_test::serial]
fn a_shared_vault_needs_the_flag_and_brings_a_warning() {
    let _fake = Fake::new();
    let vault = VaultKind::OnePassword;
    let err = vault.prepare(&request(Some("Team"), false)).unwrap_err();
    assert!(err.to_string().contains("--allow-shared-vault"), "{err}");

    let placement = vault.prepare(&request(Some("Team"), true)).unwrap();
    assert_eq!(placement.vault.as_deref(), Some("teamvault"));
    assert!(placement.warning.unwrap().contains("can decrypt as you"));

    let own = vault.prepare(&request(Some("Employee"), true)).unwrap();
    assert_eq!(own.warning, None);
}

#[test]
#[serial_test::serial]
fn no_single_personal_vault_asks_for_a_name() {
    let fake = Fake::new();
    let two = format!("{PRIVATE}\n{}\n", PRIVATE.replace("myvault", "second"));
    for vaults in [TEAM, "", &two] {
        fake.write("vaults.json", vaults);
        let err = VaultKind::OnePassword
            .prepare(&PlacementRequest::default())
            .unwrap_err();
        assert!(err.to_string().contains("--op-vault"), "{err}");
    }
    assert!(inner_vault::named("Team", None).is_err());
}

#[test]
#[serial_test::serial]
fn the_secret_travels_by_stdin_only_and_comes_back_by_command() {
    let fake = Fake::new();
    let location = save_key().unwrap();
    assert!(location.starts_with("1Password (indexed in"), "{location}");

    let calls = fake.calls();
    assert!(!calls.contains("SECRET-KEY"), "{calls}");
    assert!(
        calls.contains("item create - --vault myvault --format json"),
        "{calls}"
    );
    let sent = std::fs::read_to_string(fake.path().join("op.stdin")).unwrap();
    assert!(sent.contains(SECRET) && sent.contains("ada (webapp)"));

    let index = std::fs::read_to_string(fake.path().join("vaults.txt")).unwrap();
    assert_eq!(
        index,
        "# sopsy: ada\n1password age1qada op://myvault/item0/password\n"
    );

    let (_, mut command) = secret_command_for("age1qada").unwrap().unwrap();
    let printed = command.output().unwrap().stdout;
    assert_eq!(String::from_utf8(printed).unwrap().trim(), SECRET);
    assert!(secret_command_for("age1qother").unwrap().is_none());
}

#[test]
#[serial_test::serial]
fn the_named_account_is_kept_with_the_key() {
    let fake = Fake::new();
    let _env = EnvGuard::new().set(ACCOUNT_ENV, "ada.1password.com");
    save_key().unwrap();
    let _other = EnvGuard::new().remove(ACCOUNT_ENV);
    let (_, command) = secret_command_for("age1qada").unwrap().unwrap();
    let args: Vec<_> = command.get_args().collect();
    assert_eq!(
        args,
        [
            "--account",
            "ada.1password.com",
            "read",
            "op://myvault/item0/password"
        ]
    );
    assert!(
        fake.calls()
            .contains("--account ada.1password.com item create")
    );

    let _bad = EnvGuard::new().set(ACCOUNT_ENV, "--debug");
    assert!(save_key().is_err());
    // A service account has no other account to pick.
    let _token = EnvGuard::new().set(SERVICE_ACCOUNT_ENV, "ops_testtoken");
    assert_eq!(named_account().unwrap(), None);
}

#[test]
#[serial_test::serial]
fn a_key_that_does_not_read_back_is_not_indexed() {
    let fake = Fake::new();
    fake.write("forgetful", "");
    let err = save_key().unwrap_err().to_string();
    assert!(
        err.contains("op://myvault/item0/password") && err.contains("not registered"),
        "{err}"
    );
    assert!(!err.contains("SECRET-KEY"), "{err}");
    assert!(!fake.path().join("vaults.txt").exists());
}

#[test]
#[serial_test::serial]
fn a_locked_1password_says_how_to_unlock_it() {
    let fake = Fake::new();
    fake.write("locked", "");
    let err = save_key().unwrap_err().to_string();
    assert!(
        err.contains("not signed in") && err.contains("op signin"),
        "{err}"
    );
}

#[test]
#[serial_test::serial]
fn an_error_that_echoes_the_secret_is_redacted() {
    let fake = Fake::new();
    let echo = write_sh_script(fake.path(), "echoing-op", "cat >&2; exit 1");
    let _env = EnvGuard::new().set(BIN_ENV, echo);
    let placement = Placement {
        vault: Some("myvault".into()),
        ..Placement::default()
    };
    let err = VaultKind::OnePassword
        .save(&KEY, &placement)
        .unwrap_err()
        .to_string();
    assert!(err.contains("<redacted>") && !err.contains(SECRET), "{err}");
    let nowhere = VaultKind::OnePassword.save(&KEY, &Placement::default());
    assert!(nowhere.is_err());
}

/// The item may exist by then. The user must be able to find it, and must not
/// take the key for a registered one.
#[test]
#[serial_test::serial]
fn an_item_that_may_have_been_made_is_named() {
    let fake = Fake::new();
    fake.write("hangs", "item create");
    let _env = EnvGuard::new().set(patience::TIMEOUT_ENV, "1");
    let placement = Placement {
        vault: Some("myvault".into()),
        ..Placement::default()
    };
    let err = VaultKind::OnePassword
        .save(&KEY, &placement)
        .unwrap_err()
        .to_string();
    for expected in [
        "`op item create",
        "did not answer within 1 seconds",
        "not registered",
        "vault myvault",
        "`sopsy age key: ada (webapp)`",
        "age1qada",
        "delete it before you try again",
    ] {
        assert!(err.contains(expected), "{expected}: {err}");
    }
    assert!(!err.contains(SECRET), "{err}");
    assert!(!fake.path().join("vaults.txt").exists());

    fake.write("hangs", "vault list");
    let err = VaultKind::OnePassword
        .prepare(&PlacementRequest::default())
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("unlock 1Password") && err.contains(patience::TIMEOUT_ENV),
        "{err}"
    );
}

#[test]
#[serial_test::serial]
fn a_saved_key_that_cannot_be_indexed_says_where_it_is() {
    let fake = Fake::new();
    std::fs::create_dir(fake.path().join("vaults.txt")).unwrap();
    assert!(VaultKind::OnePassword.ensure_can_record().is_err());
    let err = save_key().unwrap_err().to_string();
    assert!(
        err.contains("saved in 1Password (op://myvault/item0/password)")
            && err.contains("delete it there"),
        "{err}"
    );
}

#[test]
#[serial_test::serial]
fn a_failed_decryption_is_explained_only_to_1password_users() {
    let fake = Fake::new();
    fake.write("running", "");
    assert_eq!(explain_failed_decryption(), None);

    fake.write("running", APP);
    save_key().unwrap();
    assert!(explain_failed_decryption().unwrap().contains("op signin"));

    fake.write("running", "");
    assert!(explain_failed_decryption().unwrap().contains("not running"));

    let _env = EnvGuard::new().set(BIN_ENV, "/nonexistent/op");
    assert!(
        explain_failed_decryption()
            .unwrap()
            .contains("not installed")
    );
}
