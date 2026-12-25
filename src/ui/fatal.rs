//! The one line the binary prints when a command fails.
//!
//! It is printed after [`crate::run`] returns, when no [`Ui`] is left, so
//! `run` records the `--no-color` choice with [`set_color_flag`]. The color
//! decision is [`Ui`]'s own, applied to stderr, where the line goes.

use std::fmt::Display;
use std::io::{IsTerminal, Write};
use std::sync::atomic::{AtomicBool, Ordering};

use owo_colors::Style;

use super::Ui;

/// The user's color preference: `false` after `--no-color`.
static COLOR_FLAG: AtomicBool = AtomicBool::new(true);

/// Whether the user asked for `--verbose`, for errors made where no [`Ui`] is.
static VERBOSE_FLAG: AtomicBool = AtomicBool::new(false);

/// Record the parsed `--verbose` for [`is_verbose`].
pub fn set_verbose_flag(verbose: bool) {
    VERBOSE_FLAG.store(verbose, Ordering::Relaxed);
}

/// Whether `run` recorded `--verbose`.
pub(crate) fn is_verbose() -> bool {
    VERBOSE_FLAG.load(Ordering::Relaxed)
}

/// Record the parsed color preference for [`print_fatal`].
pub fn set_color_flag(color: bool) {
    COLOR_FLAG.store(color, Ordering::Relaxed);
}

/// Print `err` to stderr as a red `✗` line, colored only when the recorded
/// preference, `NO_COLOR` and a terminal on stderr all allow it.
///
/// A failed write (stderr closed, a broken pipe) is ignored: the exit code
/// still reports the failure, and panicking here would replace it with 101.
pub fn print_fatal(err: &dyn Display) {
    let ui = stderr_ui(std::io::stderr().is_terminal(), super::no_color_env());
    let _ = writeln!(std::io::stderr(), "{}", line(&ui, err));
}

/// The [`Ui`] color decision for stderr, from the recorded preference.
pub(super) fn stderr_ui(stderr_tty: bool, no_color_env: bool) -> Ui {
    Ui::resolve(
        COLOR_FLAG.load(Ordering::Relaxed),
        false,
        false,
        stderr_tty,
        no_color_env,
    )
}

/// The failure line, painted the way [`Ui::failure`] paints its glyph.
fn line(ui: &Ui, err: &dyn Display) -> String {
    format!("{} {err}", ui.paint("✗", Style::new().red().bold()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `Ui::resolve` for the fatal line: `(flag, stderr_tty, no_color_env)`.
    fn ui(flag: bool, tty: bool, no_color_env: bool) -> Ui {
        Ui::resolve(flag, false, false, tty, no_color_env)
    }

    #[test]
    fn colored_only_when_wanted_on_a_terminal_without_no_color() {
        let err = "file not found: x";
        assert!(line(&ui(true, true, false), &err).contains("\x1b["));
        for plain in [
            ui(false, true, false),
            ui(true, false, false),
            ui(true, true, true),
        ] {
            assert_eq!(line(&plain, &err), "✗ file not found: x");
        }
    }

    /// `--no-color`, recorded by `run`, turns color off even on a terminal.
    #[test]
    fn the_recorded_flag_reaches_the_stderr_decision() {
        set_color_flag(false);
        assert!(!stderr_ui(true, false).color_enabled());
        set_color_flag(true);
        assert!(stderr_ui(true, false).color_enabled());
        assert!(!stderr_ui(true, true).color_enabled());
    }
}
