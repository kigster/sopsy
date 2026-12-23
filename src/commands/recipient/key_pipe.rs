//! Handing a private key to a command of the user's on its standard input, the
//! one way in that no other process, log or shell history can see.

use std::io::{Read, Write};
use std::process::Command;

use crate::error::{Error, Result};

/// Run `command` with `sh` and give it `secret`, on one line. Its output goes
/// where sopsy's does; sopsy reads none of it.
///
/// It must exit with 0 and have read all of its input. A command that did not,
/// such as a mistyped `gh secret list`, stored no key, whatever its exit status.
/// No error names the command, which may hold a token.
pub(super) fn send(command: &str, secret: &str) -> Result<()> {
    // Keeping the reading end shows afterwards whether anything was left, and
    // the write cannot fail when the command ends early.
    let (mut unread, mut input) = std::io::pipe()?;
    let mut child = Command::new("/bin/sh")
        .args(["-c", command])
        .stdin(unread.try_clone()?)
        .spawn()?;
    // Smaller than any pipe's buffer, so this never waits for the command.
    input.write_all(secret.as_bytes())?;
    input.write_all(b"\n")?;
    drop(input);
    let status = child.wait()?;
    if !status.success() {
        return Err(not_stored(&format!("failed ({status})")));
    }
    if unread.read(&mut [0; 1])? > 0 {
        return Err(not_stored(
            "ended without reading the key from its standard input",
        ));
    }
    Ok(())
}

fn not_stored(problem: &str) -> Error {
    Error::Validation(format!(
        "the --pipe-to command {problem}. No recipient was added and no file was changed. If the \
         command stored the key all the same, that key decrypts nothing. Fix the command and run \
         this again: it makes a new key"
    ))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    const SECRET: &str = "AGE-SECRET-KEY-1FAKE";

    fn refused(command: &str) -> String {
        let err = send(command, SECRET).unwrap_err().to_string();
        assert!(!err.contains(SECRET), "{err}");
        assert!(err.contains("No recipient was added"), "{err}");
        err
    }

    #[test]
    fn the_command_reads_the_key_on_one_line() {
        let dir = tempfile::tempdir().unwrap();
        let stored = dir.path().join("stored");
        send(&format!("cat > '{}'", stored.display()), SECRET).unwrap();
        assert_eq!(
            std::fs::read_to_string(stored).unwrap(),
            format!("{SECRET}\n")
        );
        // A command that reads one line, rather than to the end.
        send("read -r key && test -n \"$key\"", SECRET).unwrap();
    }

    #[test]
    fn a_failing_command_is_an_error() {
        let err = refused("cat > /dev/null; echo secret-token > /dev/null; exit 3");
        assert!(err.contains("exit status: 3"), "{err}");
        assert!(!err.contains("secret-token"), "{err}");
        assert!(refused("kill -9 $$").contains("signal: 9"));
        assert!(refused("/nonexistent/command").contains("127"));
    }

    #[test]
    fn a_command_that_ignores_the_key_is_an_error() {
        for command in [
            "true",
            " ",
            "dd bs=5 count=1 > /dev/null 2>&1",
            "exec < /dev/null",
        ] {
            assert!(
                refused(command).contains("without reading the key"),
                "{command}"
            );
        }
    }
}
