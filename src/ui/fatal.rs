//! The one line the binary prints when a command fails.
//!
//! It is printed after [`crate::run`] returns, when no [`Ui`] is left, so
//! `run` records the `--no-color` choice with [`set_color_flag`]. The color
//! decision is [`Ui`]'s own, applied to stderr, where the line goes.

use std::fmt::Display;
use std::io::IsTerminal;
use std::sync::atomic::{AtomicBool, Ordering};

use owo_colors::Style;

use super::Ui;

/// The user's color preference: `false` after `--no-color`.
static COLOR_FLAG: AtomicBool = AtomicBool::new(true);

/// Record the parsed color preference for [`print_fatal`].
pub fn set_color_flag(color: bool) {
    COLOR_FLAG.store(color, Ordering::Relaxed);
}

/// Print `err` to stderr as a red `✗` line, colored only when the recorded
/// preference, `NO_COLOR` and a terminal on stderr all allow it.
pub fn print_fatal(err: &dyn Display) {
    let ui = Ui::resolve(
        COLOR_FLAG.load(Ordering::Relaxed),
        false,
        false,
        std::io::stderr().is_terminal(),
        super::no_color_env(),
    );
    eprintln!("{}", line(&ui, err));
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
}
