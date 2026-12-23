//! The helpers that make a program for a test to run at once must work however
//! busy the other test threads are (issue #86).

#![cfg(target_os = "linux")]

mod support;

use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};

/// A child forked while a file is still open for writing holds that descriptor
/// until it execs, and only Linux then refuses to run the file (`ETXTBSY`,
/// "Text file busy").
#[test]
fn a_fresh_copy_runs_while_other_threads_spawn() {
    let stop = AtomicBool::new(false);
    let dir = assert_fs::TempDir::new().unwrap();
    let failures: Vec<String> = std::thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| {
                while !stop.load(Ordering::Relaxed) {
                    let _ = Command::new("true").status();
                }
            });
        }
        let failures = (0..300)
            .filter_map(|i| {
                let copy = dir.path().join(format!("sh-{i}"));
                support::copy_executable("/bin/sh", &copy);
                match Command::new(&copy).args(["-c", "exit 0"]).status() {
                    Ok(status) if status.success() => None,
                    other => Some(format!("{other:?}")),
                }
            })
            .collect();
        stop.store(true, Ordering::Relaxed);
        failures
    });
    assert!(
        failures.is_empty(),
        "{} of 300: {}",
        failures.len(),
        failures[0]
    );
}
