//! Tests of [`support::cwd_env::CwdEnvGuard`], which keeps a panicking test
//! from stranding the others in its working directory and environment (#110).

mod support;

use std::env;
use std::panic::{AssertUnwindSafe, catch_unwind};

use assert_fs::TempDir;
use serial_test::serial;
use support::cwd_env::CwdEnvGuard;

/// Set by the tests below; unset outside them.
const UNSET: &str = "SOPSY_TEST_GUARD_UNSET";
/// Given a value by an outer guard before the guard under test changes it.
const PRESET: &str = "SOPSY_TEST_GUARD_PRESET";

/// The panic message, so a test can tell the intended panic from another.
fn panic_message(f: impl FnOnce()) -> String {
    let payload = catch_unwind(AssertUnwindSafe(f)).expect_err("the closure should panic");
    payload
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| payload.downcast_ref::<&str>().map(|s| s.to_string()))
        .unwrap()
}

#[test]
#[serial]
fn a_panic_restores_the_cwd_and_the_variables() {
    let mut outer = CwdEnvGuard::new();
    outer.set_var(PRESET, "before");
    let cwd = env::current_dir().unwrap();

    let message = panic_message(|| {
        let dir = TempDir::new().unwrap();
        let mut guard = CwdEnvGuard::new();
        guard.set_current_dir(dir.path());
        guard.set_var(UNSET, "1");
        guard.set_var(UNSET, "2");
        guard.set_var(PRESET, "changed");
        guard.remove_var(PRESET);
        assert_ne!(env::current_dir().unwrap(), cwd);
        assert_eq!(env::var(UNSET).unwrap(), "2");
        assert!(env::var_os(PRESET).is_none());
        panic!("on purpose");
    });

    assert_eq!(message, "on purpose");
    assert_eq!(env::current_dir().unwrap(), cwd);
    assert!(
        env::var_os(UNSET).is_none(),
        "an unset variable stays unset"
    );
    assert_eq!(env::var(PRESET).unwrap(), "before");
}

#[test]
#[serial]
fn a_panic_halfway_through_setup_restores_what_had_changed() {
    let cwd = env::current_dir().unwrap();

    let message = panic_message(|| {
        let dir = TempDir::new().unwrap();
        let mut guard = CwdEnvGuard::new();
        guard.set_var(UNSET, "1");
        guard.set_current_dir(dir.path());
        guard.set_current_dir(dir.path().join("missing"));
    });

    assert!(message.contains("NotFound"), "{message}");
    assert!(
        message.contains("missing"),
        "names the directory: {message}"
    );
    assert_eq!(env::current_dir().unwrap(), cwd);
    assert!(env::var_os(UNSET).is_none());
}

#[test]
#[serial]
fn nested_guards_each_restore_what_they_found() {
    let cwd = env::current_dir().unwrap();
    let outer_dir = TempDir::new().unwrap();
    let mut outer = CwdEnvGuard::new();
    outer.set_current_dir(outer_dir.path());
    outer.set_var(UNSET, "outer");
    let outer_cwd = env::current_dir().unwrap();

    panic_message(|| {
        let inner_dir = TempDir::new().unwrap();
        let mut inner = CwdEnvGuard::new();
        inner.set_current_dir(inner_dir.path());
        inner.set_var(UNSET, "inner");
        panic!("on purpose");
    });
    assert_eq!(env::current_dir().unwrap(), outer_cwd);
    assert_eq!(env::var(UNSET).unwrap(), "outer");

    drop(outer);
    assert_eq!(env::current_dir().unwrap(), cwd);
    assert!(env::var_os(UNSET).is_none());
}

/// The guard still restores the working directory, then fails the test, so a
/// guard declared before its `TempDir` is caught where it is written.
#[test]
#[serial]
fn a_guard_declared_before_its_temp_dir_fails_the_test() {
    let cwd = env::current_dir().unwrap();

    let message = panic_message(|| {
        let mut guard = CwdEnvGuard::new();
        let dir = TempDir::new().unwrap();
        guard.set_current_dir(dir.path());
    });

    assert!(message.contains("after the TempDir"), "{message}");
    assert_eq!(env::current_dir().unwrap(), cwd);
}

/// A second panic in `drop` would abort the binary and hide the first one.
#[test]
#[serial]
fn a_panic_with_the_wrong_drop_order_keeps_its_message() {
    let cwd = env::current_dir().unwrap();

    let message = panic_message(|| {
        let mut guard = CwdEnvGuard::new();
        let dir = TempDir::new().unwrap();
        guard.set_current_dir(dir.path());
        panic!("on purpose");
    });

    assert_eq!(message, "on purpose");
    assert_eq!(env::current_dir().unwrap(), cwd);
}

#[test]
#[serial]
fn a_panic_keeps_its_message_when_the_original_cwd_is_gone() {
    let mut outer = CwdEnvGuard::new();
    let original = TempDir::new().unwrap();
    let other = TempDir::new().unwrap();
    outer.set_current_dir(original.path());

    let message = panic_message(|| {
        let mut guard = CwdEnvGuard::new();
        guard.set_current_dir(other.path());
        original.close().unwrap();
        panic!("on purpose");
    });

    assert_eq!(message, "on purpose");
    drop(outer);
}

#[test]
#[serial]
fn removing_a_variable_restores_its_value() {
    let mut outer = CwdEnvGuard::new();
    outer.set_var(PRESET, "before");

    let mut inner = CwdEnvGuard::new();
    inner.remove_var(PRESET);
    assert!(env::var_os(PRESET).is_none());
    drop(inner);

    assert_eq!(env::var(PRESET).unwrap(), "before");
}

/// `std` panics on such a name. The guard must not try to restore it.
#[test]
#[serial]
fn an_invalid_variable_name_panics_only_once() {
    let message = panic_message(|| CwdEnvGuard::new().set_var("A=B", "x"));
    assert!(message.contains("A=B"), "{message}");

    let message = panic_message(|| CwdEnvGuard::new().remove_var("A=B"));
    assert!(message.contains("A=B"), "{message}");
}

/// `#[serial]` must not pass a panic on: the next test takes the same lock from
/// another thread and still runs.
#[test]
fn a_panicking_serial_test_does_not_poison_the_next() {
    #[serial(poison_probe)]
    fn panics() {
        panic!("on purpose");
    }
    #[serial(poison_probe)]
    fn runs() {}

    assert!(std::thread::spawn(panics).join().is_err());
    assert!(std::thread::spawn(runs).join().is_ok());
}
