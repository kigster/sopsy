//! `/bin/sh` sourcing the decrypted values from a short-lived file.
//!
//! sopsy writes the `export` lines (mode 0600) to the temporary directory and
//! replaces itself with `/bin/sh`, whose first act is to open the file on
//! descriptor 3 and delete it; only then does it source the open descriptor,
//! close it and run the command. A file the shell never reaches is deleted by
//! sopsy.

use std::ffi::OsString;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::error::Result;

/// The shell that sources the file and runs the command: POSIX, always there.
pub const SHELL: &str = "/bin/sh";

/// The script `/bin/sh -c` runs, with the plaintext file as `$0`: open it,
/// delete it, source it, close it, then run `command` as one command line. A
/// failure before the command exits 125 and the command never starts.
pub fn script(command: &[String]) -> String {
    format!(
        "exec 3<\"$0\" && /bin/rm -f -- \"$0\" && . /dev/fd/3 && exec 3<&- || exit 125\n{}",
        command.join(" ")
    )
}

/// Write `contents` to a new private temporary file and return its path. The
/// file is kept: the shell deletes it, or [`discard`] does.
pub fn write_temp_file(contents: &str) -> Result<PathBuf> {
    let mut file = tempfile::Builder::new()
        .prefix("sopsy-dotenv-")
        .tempfile()?;
    file.write_all(contents.as_bytes())?;
    file.flush()?;
    Ok(file.into_temp_path().keep().map_err(|e| e.error)?)
}

/// Delete a temporary file the shell never reached.
pub fn discard(path: &Path) {
    let _ = std::fs::remove_file(path);
}

/// `/bin/sh -c <script> <file>`, whose environment is exactly `inherited`,
/// or sopsy's own when `None`.
pub fn shell_command(
    file: &Path,
    command: &[String],
    inherited: Option<Vec<(OsString, OsString)>>,
) -> Command {
    let mut shell = Command::new(SHELL);
    shell.arg("-c").arg(script(command)).arg(file);
    if let Some(vars) = inherited {
        shell.env_clear();
        shell.envs(vars);
    }
    shell
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::dotenv::exports::export_lines;

    fn pairs(list: &[(&str, &str)]) -> Vec<(String, String)> {
        list.iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn the_script_deletes_the_file_before_sourcing_it() {
        let script = script(&["bin/dev".into(), "--port".into(), "3000".into()]);
        let delete = script.find("/bin/rm").unwrap();
        let source = script.find(". /dev/fd/3").unwrap();
        assert!(delete < source, "{script}");
        assert!(script.ends_with("\nbin/dev --port 3000"), "{script}");
    }

    #[test]
    fn the_temp_file_is_private_and_discardable() {
        let path = write_temp_file("export A='1'\n").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "export A='1'\n");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        discard(&path);
        assert!(!path.exists());
    }

    #[cfg(unix)]
    #[test]
    fn the_shell_sources_the_values_and_leaves_no_file() {
        let path = write_temp_file(&export_lines(&pairs(&[
            ("A", "it's $HOME # not a comment"),
            ("B", "two\nlines"),
        ])))
        .unwrap();
        let out = shell_command(
            &path,
            &[r#"printf '%s|%s|' "$A" "$B"; test -e "$0" && echo LEFT || echo GONE"#.into()],
            None,
        )
        .output()
        .unwrap();
        assert!(out.status.success(), "{out:?}");
        assert_eq!(
            String::from_utf8_lossy(&out.stdout),
            "it's $HOME # not a comment|two\nlines|GONE\n"
        );
        assert!(!path.exists());
    }

    #[cfg(unix)]
    #[test]
    fn a_file_that_fails_to_source_is_still_deleted_and_the_command_never_runs() {
        let path = write_temp_file("export A='unterminated\n").unwrap();
        let out = shell_command(&path, &["echo RAN".into()], None)
            .output()
            .unwrap();
        assert!(!out.status.success());
        assert!(!String::from_utf8_lossy(&out.stdout).contains("RAN"));
        assert!(!path.exists());
    }

    #[cfg(unix)]
    #[test]
    fn the_shell_sees_only_the_inherited_variables_it_is_given() {
        let path = write_temp_file(&export_lines(&pairs(&[("SECRET", "s")]))).unwrap();
        let inherited = vec![(OsString::from("KEPT"), OsString::from("k"))];
        let out = shell_command(
            &path,
            &[r#"printf '%s|%s|%s' "$KEPT" "$SECRET" "${HOME-unset}""#.into()],
            Some(inherited),
        )
        .output()
        .unwrap();
        assert!(out.status.success(), "{out:?}");
        assert_eq!(String::from_utf8_lossy(&out.stdout), "k|s|unset");
    }
}
