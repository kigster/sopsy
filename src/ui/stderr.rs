//! Status lines on stderr, for notices printed before a command's own output
//! (the startup dependency check), so a command whose stdout is data
//! (`sopsy decrypt`) stays clean.
//!
//! Colored by the same rule as the fatal line: the `--no-color` choice
//! recorded with [`super::set_color_flag`], `NO_COLOR`, and a terminal on stderr.

use std::io::{IsTerminal, Write};

use owo_colors::Style;

use super::Ui;

/// Print a yellow `⚠` line to stderr.
pub fn warn(msg: impl AsRef<str>) {
    print("⚠", Style::new().yellow().bold(), msg.as_ref());
}

/// Print a green `✓` line to stderr.
pub fn success(msg: impl AsRef<str>) {
    print(super::CHECK_MARK, Style::new().green().bold(), msg.as_ref());
}

/// Print a blue `ℹ` line to stderr.
pub fn info(msg: impl AsRef<str>) {
    print("ℹ", Style::new().blue().bold(), msg.as_ref());
}

/// Print a line the user must act on: black on yellow and blinking, where the
/// terminal does that.
pub fn attention(msg: impl AsRef<str>) {
    let ui = super::fatal::stderr_ui(std::io::stderr().is_terminal(), super::no_color_env());
    let _ = writeln!(std::io::stderr(), "{}", attention_line(&ui, msg.as_ref()));
}

fn attention_line(ui: &Ui, msg: &str) -> String {
    if !ui.color_enabled() {
        return msg.to_string();
    }
    ui.paint(
        &format!(" {msg} "),
        Style::new().black().on_yellow().blink(),
    )
}

/// Write one line; a failed write (stderr closed) is ignored, as a notice
/// must never fail the command it precedes.
fn print(glyph: &str, style: Style, msg: &str) {
    let ui = super::fatal::stderr_ui(std::io::stderr().is_terminal(), super::no_color_env());
    let _ = writeln!(std::io::stderr(), "{}", line(&ui, glyph, style, msg));
}

/// `glyph msg`, the glyph painted when `ui` allows color.
fn line(ui: &Ui, glyph: &str, style: Style, msg: &str) -> String {
    format!("{} {msg}", ui.paint(glyph, style))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_without_color_and_painted_with_it() {
        let plain = Ui::resolve(false, false, false, true, false);
        assert_eq!(
            line(&plain, "⚠", Style::new().yellow(), "sops is old"),
            "⚠ sops is old"
        );
        let colored = Ui::resolve(true, false, false, true, false);
        let painted = line(&colored, "⚠", Style::new().yellow(), "sops is old");
        assert!(painted.contains('\u{1b}'), "{painted:?}");
        assert!(painted.ends_with(" sops is old"));
    }

    #[test]
    fn a_line_to_act_on_is_black_on_yellow_and_blinks_only_in_color() {
        let ui = |color| Ui::resolve(color, false, false, true, false);
        assert_eq!(attention_line(&ui(false), "Touch it"), "Touch it");
        assert_eq!(
            attention_line(&ui(true), "Touch it"),
            "\u{1b}[30;43;5m Touch it \u{1b}[0m"
        );
    }

    #[test]
    fn printing_never_panics() {
        attention("a call to act");
        warn("a warning");
        success("a success");
        info("an info");
    }
}
