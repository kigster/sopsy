//! sopsy starts `sops` without standard input, so it must not send anyone to
//! another name of it.

#![cfg(unix)]

mod support;

use std::path::Path;
use std::process::{Command, Output};

/// `script` in bash, in `dir`, with `$SOPSY` as sopsy with the key of `dir`.
fn bash(dir: &Path, script: &str) -> Output {
    let sopsy = support::sopsy_in(dir);
    let mut command = Command::new("bash");
    command.args(["-c", script]).current_dir(dir);
    command.env("SOPSY", sopsy.get_program());
    for (name, value) in sopsy.get_envs() {
        match value {
            Some(value) => command.env(name, value),
            None => command.env_remove(name),
        };
    }
    command.output().unwrap()
}

#[test]
fn standard_input_is_refused_without_advice_that_cannot_work() {
    let dir = support::encrypted_dotenv("A=one\n");
    for script in [
        r#"cat .env.encrypted | "$SOPSY" decrypt --type dotenv /dev/stdin"#,
        r#"cat .env.encrypted | "$SOPSY" run --type dotenv -f /dev/stdin -- true"#,
    ] {
        let output = bash(dir.path(), script);
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{script}: {error}");
        assert!(error.contains("is a symlink to standard input"), "{error}");
        assert!(error.contains("name a file"), "{error}");
        assert!(!error.contains("/dev/fd/"), "{error}");
        assert!(!error.contains("pipe:"), "{error}");
        let offers = error.contains("sopsy decrypt --type dotenv <(command)");
        assert_eq!(offers, cfg!(target_os = "macos"), "{error}");
    }
}

/// What the error offers. Linux names such a pipe with a link, which sopsy
/// refuses, so it is offered on macOS only.
#[cfg(target_os = "macos")]
#[test]
fn a_process_substitution_is_decrypted() {
    let dir = support::encrypted_dotenv("A=one\n");
    let output = bash(
        dir.path(),
        r#""$SOPSY" decrypt --type dotenv <(cat .env.encrypted)"#,
    );
    assert!(output.status.success(), "{output:?}");
    assert_eq!(String::from_utf8_lossy(&output.stdout), "A=one\n");
}
