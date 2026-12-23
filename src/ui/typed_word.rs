//! Waiting for a person to type a word, before something that cannot be undone.
//!
//! A bare ENTER is too easy to press by accident, and one pressed before the
//! question was on the screen is no answer to it.

use std::io::{IsTerminal, Write};

use owo_colors::Style;

use super::Ui;
use crate::error::{Error, Result};

impl Ui {
    /// Whether a person can read a question and type the answer: standard input
    /// must be a terminal too, since a pipe would answer for them.
    pub(crate) fn can_wait_for_a_word(&self) -> bool {
        #[cfg(test)]
        if self.script.is_some() {
            return true;
        }
        self.interactive && std::io::stdin().is_terminal()
    }

    /// Ask with `prompt` until the user types `word`, in any case. What was
    /// typed before now is dropped. Ctrl-D is a cancel.
    pub(crate) fn wait_for_word(&self, prompt: &str, word: &str) -> Result<()> {
        if !self.can_wait_for_a_word() {
            return Err(Error::NonInteractive {
                prompt: prompt.to_string(),
                flag: "an interactive terminal".into(),
            });
        }
        discard_typed_ahead();
        loop {
            print!("{} ", self.paint(prompt, Style::new().green()));
            std::io::stdout().flush()?;
            if self.read_answer(prompt)?.trim().eq_ignore_ascii_case(word) {
                return Ok(());
            }
        }
    }

    /// One typed line. The end of the input is a cancel.
    fn read_answer(&self, _prompt: &str) -> Result<String> {
        #[cfg(test)]
        if let Some(answer) = self.scripted_answer(_prompt) {
            return Ok(super::scripted_text(_prompt, answer?, ""));
        }
        let mut line = String::new();
        if std::io::stdin().read_line(&mut line)? == 0 {
            return Err(Error::Canceled);
        }
        Ok(line)
    }
}

fn discard_typed_ahead() {
    #[cfg(unix)]
    // SAFETY: tcflush takes no pointers. It fails harmlessly off a terminal.
    unsafe {
        libc::tcflush(libc::STDIN_FILENO, libc::TCIFLUSH);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::Answer;

    #[test]
    fn only_the_word_ends_the_wait() {
        let typed = |text: &str| Answer::Text(text.into());
        let ui = Ui::scripted(vec![typed(""), typed("yes"), typed(" Stored ")]);
        ui.wait_for_word("Type `stored`:", "stored").unwrap();
        let ui = Ui::scripted(vec![typed(""), Answer::Cancel]);
        let err = ui.wait_for_word("Type `stored`:", "stored").unwrap_err();
        assert!(matches!(err, Error::Canceled), "{err}");
    }

    #[test]
    fn it_needs_a_terminal() {
        let ui = Ui::new(false, false, false);
        let err = ui.wait_for_word("Type `stored`:", "stored").unwrap_err();
        assert!(matches!(err, Error::NonInteractive { .. }), "{err}");
    }
}
