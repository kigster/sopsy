//! The colorful, playful presentation layer for `sopsy`.
//!
//! This module centralises *all* terminal output and interactive prompting so
//! that command implementations stay focused on logic. It provides:
//!
//! - A [`Ui`] handle carrying global presentation flags (color, verbosity,
//!   interactivity).
//! - Status symbols ([`Ui::success`], [`Ui::failure`], [`Ui::warn`], …) using
//!   `owo_colors`.
//! - Section headers and an [`Ui::animated_line`] helper that cycles colors for
//!   a touch of delight (non-blocking and test-friendly).
//! - A spinner/progress helper backed by `indicatif`.
//! - Prompts that return a clear [`Error::NonInteractive`] when called in
//!   `--non-interactive` mode instead of blocking forever: [`Ui::select`] and
//!   [`Ui::multi_select`] (drawn by the `checklist` module), and
//!   [`Ui::confirm`] and [`Ui::text`] (thin wrappers over `inquire`).
//!
//! Color is suppressed when `--no-color` is passed, when the `NO_COLOR`
//! environment variable is set, or when stdout is not a TTY. The fatal-error
//! line the binary prints ([`print_fatal`]) follows the same rules for stderr.

use std::io::{IsTerminal, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use indicatif::{ProgressBar, ProgressStyle};
use inquire::ui::{Color, RenderConfig, StyleSheet};
use inquire::{Confirm, InquireError, Password, PasswordDisplayMode, Text};
use owo_colors::{OwoColorize, Style};

use crate::error::{Error, Result};

mod checklist;
mod fatal;
mod secret_screen;
mod printable;
pub mod stderr;

pub use fatal::{print_fatal, set_color_flag};

/// Whether the last line printed is blank, so a prompt doesn't add a second.
static AT_BLANK_LINE: AtomicBool = AtomicBool::new(false);

/// `println!` that keeps [`AT_BLANK_LINE`] up to date.
macro_rules! out {
    () => {{
        println!();
        AT_BLANK_LINE.store(true, Ordering::Relaxed);
    }};
    ($($arg:tt)*) => {{
        println!($($arg)*);
        AT_BLANK_LINE.store(false, Ordering::Relaxed);
    }};
}

/// Whether the `NO_COLOR` convention asks for plain output.
pub(crate) fn no_color_env() -> bool {
    std::env::var_os("NO_COLOR").is_some()
}

/// The color rule for output written to any stream, used by [`Ui::new`] and
/// the help screens: `wanted` (no `--no-color`), the stream is a terminal, and
/// `NO_COLOR` is unset.
pub(crate) fn color_for_stream(wanted: bool, stream_is_terminal: bool, no_color_env: bool) -> bool {
    wanted && stream_is_terminal && !no_color_env
}

/// When set, every confirmation sopsy would ask is taken as granted, as if
/// `--yes` had been passed. Intended for automation and tests.
pub const ASSUME_YES_ENV: &str = "SOPSY_ASSUME_YES";

/// Presentation handle threaded through commands.
///
/// Construct via [`Ui::new`] (usually from parsed global CLI flags).
#[derive(Debug, Clone)]
pub struct Ui {
    /// Whether ANSI color is enabled.
    color: bool,
    /// Whether verbose/debug output is enabled.
    verbose: bool,
    /// Whether interactive prompting is allowed. When `false`, prompt helpers
    /// return [`Error::NonInteractive`] rather than blocking.
    interactive: bool,
    /// Whether the user asked sopsy to stage its changes with `git add` and print
    /// commit/PR instructions (the global `--git` flag). Carried here because it
    /// is a resolved global flag like the others; consumed by
    /// [`crate::git::stage_and_advise`].
    git: bool,
    /// Whether the global `--yes`/`-y` (`--non-interactive`) flag was passed.
    /// Unlike `interactive`, this is never inferred from a missing TTY. It only
    /// grants consent to replace files (see [`Ui::consents_to_overwrite`]);
    /// trust gates ignore it. Set via [`Ui::with_yes_flag`].
    yes_flag: bool,
    /// Questions already answered with no, shared by every clone of this handle
    /// (see [`Ui::confirm_unless_declined`]).
    declined: Arc<Mutex<Vec<String>>>,
    /// Canned prompt answers, replayed in order instead of reading the
    /// terminal. Unit tests only; see [`Ui::scripted`].
    #[cfg(test)]
    script: Option<std::rc::Rc<std::cell::RefCell<std::collections::VecDeque<Answer>>>>,
}

/// A canned answer for one prompt of a [`Ui::scripted`] handle.
#[cfg(test)]
#[derive(Debug, Clone)]
pub(crate) enum Answer {
    /// Keys for a checklist or select, fed through the real widget logic.
    Keys(Vec<checklist::Key>),
    /// The answer to a yes/no question.
    Yes(bool),
    /// Typed text (an empty string takes the default, if there is one).
    Text(String),
    /// ENTER for [`Ui::press_enter`].
    Enter,
    /// Ctrl-C or Esc, at any prompt.
    Cancel,
    /// The prompt cannot be shown (no controlling terminal).
    NotShown,
}

#[cfg(test)]
pub(crate) use checklist::Key;
pub(crate) use printable::printable;

impl Ui {
    /// Total width, in columns, of the yellow band [`Ui::header`] paints.
    const HEADER_WIDTH: usize = 75;

    /// Build a [`Ui`] from the resolved global flags.
    ///
    /// `color` and `interactive` reflect the user's requested preference; this
    /// constructor additionally downgrades them based on the runtime
    /// environment (TTY detection and the `NO_COLOR` convention).
    pub fn new(color: bool, verbose: bool, interactive: bool) -> Self {
        let stdout_tty = std::io::stdout().is_terminal();
        Self::resolve(color, verbose, interactive, stdout_tty, no_color_env())
    }

    /// Apply the runtime downgrade rules. Factored out of [`Ui::new`] so the
    /// logic can be tested deterministically with explicit `tty` /
    /// `no_color_env` values, rather than depending on whether the test
    /// process's own stdout happens to be a terminal. `tty` is whether the
    /// stream this `Ui` writes to is a terminal (stdout for [`Ui::new`], stderr
    /// for the fatal-error line).
    fn resolve(
        color: bool,
        verbose: bool,
        interactive: bool,
        tty: bool,
        no_color_env: bool,
    ) -> Self {
        Self {
            color: color_for_stream(color, tty, no_color_env),
            verbose,
            // Interactive prompting only makes sense on a real terminal.
            interactive: interactive && tty,
            // Enabled explicitly via `with_git`; off by default so every test and
            // nested call starts without staging behavior.
            git: false,
            yes_flag: false,
            declined: Arc::default(),
            #[cfg(test)]
            script: None,
        }
    }

    /// Enable the `--git` staging behavior on this handle. Consuming builder,
    /// used once in [`crate::run`] from the parsed global flag.
    pub fn with_git(mut self, git: bool) -> Self {
        self.git = git;
        self
    }

    /// Record that the global `--yes`/`-y` (`--non-interactive`) flag was
    /// passed. Consuming builder, used once in [`crate::run`].
    pub fn with_yes_flag(mut self, yes_flag: bool) -> Self {
        self.yes_flag = yes_flag;
        self
    }

    /// Whether automation has opted in, with [`ASSUME_YES_ENV`], to have
    /// trust gates (vouching for a key, confirming a portable key is stored)
    /// taken as granted. Any value counts, `0` and an empty one included.
    ///
    /// The `--yes` / `--non-interactive` flag deliberately does not count: it
    /// means "fail instead of asking", so a CI job passing it must never vouch
    /// for a key as a side effect.
    pub fn assumes_yes(&self) -> bool {
        std::env::var_os(ASSUME_YES_ENV).is_some()
    }

    /// Whether the user consented in advance to replacing an existing file:
    /// the global `--yes`/`-y` flag or the [`ASSUME_YES_ENV`] opt-in. Used
    /// only where the old file is backed up first: by `encrypt`/`decrypt` for a
    /// plaintext file, and by `keys restore`.
    pub fn consents_to_overwrite(&self) -> bool {
        self.yes_flag || self.assumes_yes()
    }

    /// Whether the user accepted, with `-y/--yes` or [`ASSUME_YES_ENV`], what
    /// `init --overwrite` lists as lost.
    pub fn consents_to_starting_over(&self) -> bool {
        self.yes_flag || self.assumes_yes()
    }

    /// Whether the user consented in advance, with `-y/--yes` or
    /// [`ASSUME_YES_ENV`], to sopsy upgrading an outdated tool it depends on
    /// (`brew upgrade`, `cargo install`). A missing terminal alone never
    /// counts: a piped `sopsy decrypt` must not change the system.
    pub fn consents_to_tool_upgrade(&self) -> bool {
        self.yes_flag || self.assumes_yes()
    }

    /// Whether the user accepted, with `-y/--yes` or [`ASSUME_YES_ENV`], that
    /// a revoking or rotating command re-keys only the `encrypted_globs`
    /// matches when the `.sops.yaml` creation rules cannot be followed.
    pub fn accepts_fallback(&self) -> bool {
        self.yes_flag || self.assumes_yes()
    }

    /// A clone of this handle with `--git` disabled, for nested command calls
    /// that must not emit their own staging advice — e.g. `sopsy init` invoking
    /// the break-glass ceremony, since `init` stages the whole file set once at
    /// the end.
    pub fn without_git(&self) -> Self {
        Self {
            git: false,
            ..self.clone()
        }
    }

    /// An interactive, colorless handle that answers prompts from `answers`
    /// in order, for unit-testing interactive flows without a terminal.
    #[cfg(test)]
    pub(crate) fn scripted(answers: Vec<Answer>) -> Self {
        Self {
            color: false,
            verbose: false,
            interactive: true,
            git: false,
            yes_flag: false,
            declined: Arc::default(),
            script: Some(std::rc::Rc::new(std::cell::RefCell::new(answers.into()))),
        }
    }

    /// The next canned answer, when this handle is scripted.
    #[cfg(test)]
    fn scripted_answer(&self, prompt: &str) -> Option<Result<Answer>> {
        let script = self.script.as_ref()?;
        let answer = script.borrow_mut().pop_front();
        Some(
            match answer.unwrap_or_else(|| panic!("no scripted answer left for `{prompt}`")) {
                Answer::Cancel => Err(prompt_error(InquireError::OperationInterrupted)),
                Answer::NotShown => Err(prompt_error(InquireError::NotTTY)),
                answer => Ok(answer),
            },
        )
    }

    /// Whether the user requested `git add` + commit/PR advice (`--git`).
    pub fn stage_requested(&self) -> bool {
        self.git
    }

    /// Whether color output is currently enabled.
    pub fn color_enabled(&self) -> bool {
        self.color
    }

    /// Whether interactive prompting is currently allowed.
    pub fn is_interactive(&self) -> bool {
        self.interactive
    }

    /// Whether verbose output is enabled.
    pub fn is_verbose(&self) -> bool {
        self.verbose
    }

    /// Apply a style only when color is enabled, returning a plain string
    /// otherwise.
    fn paint(&self, text: &str, style: Style) -> String {
        if self.color {
            text.style(style).to_string()
        } else {
            text.to_string()
        }
    }

    /// Print a green `✔` success line.
    pub fn success(&self, msg: impl AsRef<str>) {
        out!(
            "{} {}",
            self.paint("✔", Style::new().green().bold()),
            msg.as_ref()
        );
    }

    /// Print a red `✗` failure line.
    pub fn failure(&self, msg: impl AsRef<str>) {
        out!(
            "{} {}",
            self.paint("✗", Style::new().red().bold()),
            msg.as_ref()
        );
    }

    /// Print a yellow `⚠` warning line.
    pub fn warn(&self, msg: impl AsRef<str>) {
        out!(
            "{} {}",
            self.paint("⚠", Style::new().yellow().bold()),
            msg.as_ref()
        );
    }

    /// Print a blue `ℹ` informational line.
    pub fn info(&self, msg: impl AsRef<str>) {
        out!(
            "{} {}",
            self.paint("ℹ", Style::new().blue().bold()),
            msg.as_ref()
        );
    }

    /// Print a dimmed line, only when verbose mode is enabled.
    pub fn debug(&self, msg: impl AsRef<str>) {
        if self.verbose {
            out!("{}", self.paint(msg.as_ref(), Style::new().dimmed()));
        }
    }

    /// Print a copy-pasteable shell command, indented and highlighted.
    ///
    /// Unlike [`Ui::info`] it carries no leading status glyph, so the line can be
    /// selected and run as-is. Used to present the `git`/`gh` commands the
    /// `--git` flow suggests.
    pub fn command(&self, cmd: impl AsRef<str>) {
        out!("  {}", self.paint(cmd.as_ref(), Style::new().bold().cyan()));
    }

    // ----- Full-width banner boxes -----------------------------------------

    /// Print a green full-width success banner (major happy endings: `init`
    /// finished, members approved, all checks passed).
    pub fn banner_success(&self, msg: impl AsRef<str>) {
        self.banner("✔", msg.as_ref(), Style::new().black().on_green().bold());
    }

    /// Print a blue full-width informational banner.
    pub fn banner_info(&self, msg: impl AsRef<str>) {
        self.banner("ℹ", msg.as_ref(), Style::new().white().on_blue().bold());
    }

    /// Print a yellow full-width warning banner (action required, but nothing
    /// is broken).
    pub fn banner_warn(&self, msg: impl AsRef<str>) {
        self.banner("⚠", msg.as_ref(), Style::new().black().on_yellow().bold());
    }

    /// Print a red full-width alert banner (something failed or is unsafe).
    pub fn banner_alert(&self, msg: impl AsRef<str>) {
        self.banner("✗", msg.as_ref(), Style::new().white().on_red().bold());
    }

    /// Render a screen-wide banner box: with color, padded lines on a solid
    /// background; without color (pipes, CI, `NO_COLOR`), a plain bordered box
    /// so the emphasis still survives in logs. The message is word-wrapped to
    /// the terminal width.
    fn banner(&self, glyph: &str, msg: &str, style: Style) {
        let width = term_width().max(20);
        let lines = wrap_text(msg, width - 6);
        out!();
        if self.color {
            let pad = " ".repeat(width);
            out!("{}", self.paint(&pad, style));
            for (i, line) in lines.iter().enumerate() {
                let lead = if i == 0 {
                    format!("  {glyph} ")
                } else {
                    "    ".into()
                };
                let used = lead.chars().count() + line.chars().count();
                let text = format!("{lead}{line}{}", " ".repeat(width.saturating_sub(used)));
                out!("{}", self.paint(&text, style));
            }
            out!("{}", self.paint(&pad, style));
        } else {
            out!("┌{}┐", "─".repeat(width - 2));
            for (i, line) in lines.iter().enumerate() {
                let lead = if i == 0 {
                    format!("{glyph} ")
                } else {
                    "  ".into()
                };
                let used = 4 + lead.chars().count() + line.chars().count();
                out!("│ {lead}{line}{} │", " ".repeat(width.saturating_sub(used)));
            }
            out!("└{}┘", "─".repeat(width - 2));
        }
        out!();
    }

    /// Print a section header — bold white text on a yellow band padded to
    /// [`Self::HEADER_WIDTH`] columns — framed by two blank lines above and one
    /// below. Longer titles are not truncated — the band simply extends.
    /// Without color the title is printed plainly (no invisible padding for
    /// logs/pipes).
    /// Print an empty line.
    pub fn blank(&self) {
        out!();
    }

    pub fn header(&self, title: impl AsRef<str>) {
        let title = title.as_ref();
        // Two blank lines above the band, counting one a prompt already left.
        if !AT_BLANK_LINE.load(Ordering::Relaxed) {
            out!();
        }
        out!();
        if self.color {
            // HEADER_WIDTH columns total: two leading spaces (title starts on
            // column 3) + title + padding out to the edge.
            let pad = Self::HEADER_WIDTH.saturating_sub(title.chars().count() + 2);
            let band = format!("  {title}{}", " ".repeat(pad));
            out!(
                "{}",
                // Two separate SGR sequences with the background opened FIRST:
                // a single combined `38;2;R;G;B;43;1` run-on can trip up SGR
                // parsers (owo_colors always emits fg first in one sequence, so
                // this is done as nested paints). Truecolor white because ANSI
                // white/bright-white (SGR 37/97) are palette slots that themes
                // can remap to dark tones; an RGB literal cannot be remapped.
                self.paint(
                    &self.paint(&band, Style::new().truecolor(255, 255, 255).bold()),
                    Style::new().on_yellow(),
                )
            );
        } else {
            out!("{title}");
        }
        out!();
    }

    /// Print a line whose characters cycle through a rainbow of colors.
    ///
    /// This is the "animated color line" the spec calls for, rendered as a
    /// single static (but multi-colored) line so it stays non-blocking and
    /// fully test-friendly. When color is disabled the text is printed plainly.
    pub fn animated_line(&self, text: impl AsRef<str>) {
        let text = text.as_ref();
        if !self.color {
            out!("{text}");
            return;
        }
        // A small palette cycled per-character for a playful gradient effect.
        let palette = [
            Style::new().red(),
            Style::new().yellow(),
            Style::new().green(),
            Style::new().cyan(),
            Style::new().blue(),
            Style::new().magenta(),
        ];
        let mut out = String::new();
        for (i, ch) in text.chars().enumerate() {
            let style = palette[i % palette.len()];
            out.push_str(&ch.to_string().style(style).to_string());
        }
        out!("{out}");
    }

    /// Create an `indicatif` spinner with a playful message.
    ///
    /// The returned [`ProgressBar`] should be finished by the caller (e.g. via
    /// [`ProgressBar::finish_and_clear`]). In non-interactive / no-color mode a
    /// hidden spinner is returned so output stays clean in CI logs.
    pub fn spinner(&self, message: impl Into<String>) -> ProgressBar {
        if !self.color {
            return ProgressBar::hidden();
        }
        let pb = ProgressBar::new_spinner();
        pb.set_style(
            ProgressStyle::with_template("{spinner:.cyan} {msg}")
                .unwrap_or_else(|_| ProgressStyle::default_spinner())
                .tick_strings(&["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏", "✔"]),
        );
        pb.set_message(message.into());
        pb.enable_steady_tick(Duration::from_millis(80));
        pb
    }

    /// Flush stdout (useful before launching a child process that writes to the
    /// terminal, e.g. an editor).
    pub fn flush(&self) {
        let _ = std::io::stdout().flush();
    }

    /// Pause for `duration` so the user can read what was just printed.
    ///
    /// Only sleeps in interactive mode; in non-interactive runs (CI, pipes) the
    /// pause is skipped so scripts never block on a cosmetic delay.
    pub fn pause(&self, duration: Duration) {
        if self.interactive {
            std::thread::sleep(duration);
        }
    }

    /// Wait for the user to press ENTER, displaying `prompt` first.
    ///
    /// Returns [`Error::NonInteractive`] when prompting is disabled: this is a
    /// blocking confirmation that cannot be satisfied without a terminal.
    pub fn press_enter(&self, prompt: &str) -> Result<()> {
        if !self.interactive {
            return Err(Error::NonInteractive {
                prompt: prompt.to_string(),
                flag: "an interactive terminal (this step cannot be scripted)".to_string(),
            });
        }
        if !AT_BLANK_LINE.load(Ordering::Relaxed) {
            out!();
        }
        print!("{} ", self.paint(prompt, Style::new().green()));
        let _ = std::io::stdout().flush();
        #[cfg(test)]
        if let Some(answer) = self.scripted_answer(prompt) {
            let answer = answer?;
            assert!(
                matches!(answer, Answer::Enter),
                "`{prompt}` expects Enter, got {answer:?}"
            );
            out!();
            return Ok(());
        }
        let confirmed = confirm_enter(&mut std::io::stdin().lock());
        out!();
        confirmed
    }

    /// Show `prompt` and wait for one keypress: ENTER returns `None`, one of
    /// `keys` returns `Some(key)`, Esc or Ctrl-C cancels. Other keys are ignored.
    ///
    /// Returns [`Error::NonInteractive`] when prompting is disabled.
    pub fn key_choice(&self, prompt: &str, flag: &str, keys: &[char]) -> Result<Option<char>> {
        if !self.interactive {
            return Err(Error::NonInteractive {
                prompt: prompt.to_string(),
                flag: flag.to_string(),
            });
        }
        if !AT_BLANK_LINE.load(Ordering::Relaxed) {
            out!();
        }
        print!("{} ", self.paint(prompt, Style::new().green()));
        let _ = std::io::stdout().flush();
        #[cfg(test)]
        if let Some(answer) = self.scripted_answer(prompt) {
            let answer = answer?;
            let Answer::Text(text) = answer else {
                panic!("`{prompt}` expects a key (Text), got {answer:?}");
            };
            out!();
            return Ok(text.chars().next());
        }
        let picked = {
            use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
            let _raw = checklist::RawMode::enter()?;
            loop {
                let Event::Key(key) = event::read()? else {
                    continue;
                };
                if key.kind != KeyEventKind::Press {
                    continue;
                }
                let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
                match key.code {
                    KeyCode::Enter => break None,
                    KeyCode::Esc => return Err(Error::Canceled),
                    KeyCode::Char('c' | 'd') if ctrl => return Err(Error::Canceled),
                    KeyCode::Char(c) if keys.contains(&c.to_ascii_lowercase()) => {
                        break Some(c.to_ascii_lowercase());
                    }
                    _ => {}
                }
            }
        };
        out!();
        Ok(picked)
    }

    // ----- Interactive prompt wrappers ------------------------------------

    /// Ask the user to pick one option from `options`.
    ///
    /// Returns [`Error::NonInteractive`] when prompting is disabled.
    pub fn select(&self, prompt: &str, flag: &str, options: Vec<String>) -> Result<String> {
        let picked = self.checklist(prompt, flag, checklist::Checklist::single(options))?;
        picked
            .into_iter()
            .next()
            .ok_or_else(|| Error::Validation("nothing to choose from".into()))
    }

    /// Ask the user to pick zero or more options from `options`.
    ///
    /// Returns [`Error::NonInteractive`] when prompting is disabled.
    pub fn multi_select(
        &self,
        prompt: &str,
        flag: &str,
        options: Vec<String>,
    ) -> Result<Vec<String>> {
        self.checklist(
            prompt,
            flag,
            checklist::Checklist::new(options, &[], Vec::new()),
        )
    }

    /// Like [`Ui::multi_select`], with every option selected to start with.
    pub fn multi_select_all(
        &self,
        prompt: &str,
        flag: &str,
        options: Vec<String>,
    ) -> Result<Vec<String>> {
        let all: Vec<usize> = (0..options.len()).collect();
        self.checklist(
            prompt,
            flag,
            checklist::Checklist::new(options, &all, Vec::new()),
        )
    }

    /// Like [`Ui::multi_select`], with a column marking each option
    /// available on this machine (✅) or not (`[ｘ]`). `selected` indexes are
    /// pre-checked.
    pub fn multi_select_marked(
        &self,
        prompt: &str,
        flag: &str,
        options: Vec<(String, bool)>,
        selected: &[usize],
    ) -> Result<Vec<String>> {
        let (options, available) = options.into_iter().unzip();
        self.checklist(
            prompt,
            flag,
            checklist::Checklist::new(options, selected, available),
        )
    }

    /// Like [`Ui::multi_select_marked`], with every option selected to start with.
    pub fn multi_select_all_marked(
        &self,
        prompt: &str,
        flag: &str,
        options: Vec<(String, bool)>,
    ) -> Result<Vec<String>> {
        let all: Vec<usize> = (0..options.len()).collect();
        self.multi_select_marked(prompt, flag, options, &all)
    }

    // Irreducible interactive tail: the key handling and rendering are
    // unit-tested in `checklist`; this needs a real TTY.
    fn checklist(
        &self,
        prompt: &str,
        flag: &str,
        list: checklist::Checklist,
    ) -> Result<Vec<String>> {
        self.ensure_interactive(prompt, flag)?;
        self.spaced(|| {
            #[cfg(test)]
            if let Some(answer) = self.scripted_answer(prompt) {
                let answer = answer?;
                let Answer::Keys(keys) = answer else {
                    panic!("`{prompt}` expects keys, got {answer:?}");
                };
                let mut keys = keys.into_iter();
                let picked = checklist::drive(
                    prompt,
                    list,
                    self.color,
                    &mut std::io::sink(),
                    || 100,
                    || Ok(keys.next().unwrap_or(checklist::Key::Cancel)),
                )?;
                return picked.ok_or(Error::Canceled);
            }
            checklist::run(prompt, list, self.color)?.ok_or(Error::Canceled)
        })
    }

    /// Run a prompt with a blank line before the question and after the answer.
    /// Consecutive prompts share one blank line.
    fn spaced<T>(&self, prompt: impl FnOnce() -> Result<T>) -> Result<T> {
        if !AT_BLANK_LINE.load(Ordering::Relaxed) {
            eprintln!();
        }
        let answer = prompt()?;
        eprintln!();
        AT_BLANK_LINE.store(true, Ordering::Relaxed);
        Ok(answer)
    }

    /// `inquire` styling: the question in green, like the checklist's.
    fn render_config(&self) -> RenderConfig<'static> {
        if !self.color {
            return RenderConfig::empty();
        }
        let mut config = RenderConfig::default_colored();
        config.prompt = StyleSheet::new().with_fg(Color::DarkGreen);
        config
    }

    /// Ask the user a yes/no question with a default.
    ///
    /// Returns [`Error::NonInteractive`] when prompting is disabled.
    pub fn confirm(&self, prompt: &str, flag: &str, default: bool) -> Result<bool> {
        self.ensure_interactive(prompt, flag)?;
        self.spaced(|| {
            #[cfg(test)]
            if let Some(answer) = self.scripted_answer(prompt) {
                let answer = answer?;
                let Answer::Yes(yes) = answer else {
                    panic!("`{prompt}` expects yes/no, got {answer:?}");
                };
                return Ok(yes);
            }
            Confirm::new(prompt)
                .with_default(default)
                .with_render_config(self.render_config())
                .prompt()
                .map_err(prompt_error)
        })
    }

    /// [`Ui::confirm`], but a question the user already answered with no in this
    /// run is not asked again: the answer is still no.
    pub fn confirm_unless_declined(&self, prompt: &str, flag: &str, default: bool) -> Result<bool> {
        let declined = || self.declined.lock().unwrap_or_else(|err| err.into_inner());
        if declined().iter().any(|question| question == prompt) {
            return Ok(false);
        }
        let agreed = self.confirm(prompt, flag, default)?;
        if !agreed {
            declined().push(prompt.to_string());
        }
        Ok(agreed)
    }

    /// Ask the user for a free-form text value.
    ///
    /// Returns [`Error::NonInteractive`] when prompting is disabled.
    pub fn text(&self, prompt: &str, flag: &str) -> Result<String> {
        self.ensure_interactive(prompt, flag)?;
        self.spaced(|| {
            #[cfg(test)]
            if let Some(answer) = self.scripted_answer(prompt) {
                let answer = answer?;
                return Ok(scripted_text(prompt, answer, ""));
            }
            Text::new(prompt)
                .with_render_config(self.render_config())
                .prompt()
                .map_err(prompt_error)
        })
    }

    /// Ask for a secret value without echoing it.
    ///
    /// Returns [`Error::NonInteractive`] when prompting is disabled.
    pub fn secret(&self, prompt: &str, flag: &str) -> Result<String> {
        self.ensure_interactive(prompt, flag)?;
        self.spaced(|| {
            #[cfg(test)]
            if let Some(answer) = self.scripted_answer(prompt) {
                let answer = answer?;
                return Ok(scripted_text(prompt, answer, ""));
            }
            Password::new(prompt)
                .without_confirmation()
                .with_display_mode(PasswordDisplayMode::Hidden)
                .with_render_config(self.render_config())
                .prompt()
                .map_err(prompt_error)
        })
    }

    /// Ask the user for a free-form text value, offering `default` when they
    /// press ENTER without typing anything.
    ///
    /// Returns [`Error::NonInteractive`] when prompting is disabled.
    pub fn text_with_default(&self, prompt: &str, flag: &str, default: &str) -> Result<String> {
        self.ensure_interactive(prompt, flag)?;
        self.spaced(|| {
            #[cfg(test)]
            if let Some(answer) = self.scripted_answer(prompt) {
                let answer = answer?;
                return Ok(scripted_text(prompt, answer, default));
            }
            Text::new(prompt)
                .with_default(default)
                .with_render_config(self.render_config())
                .prompt()
                .map_err(prompt_error)
        })
    }

    /// Guard that converts a disallowed prompt into a clear error.
    fn ensure_interactive(&self, prompt: &str, flag: &str) -> Result<()> {
        if self.interactive {
            Ok(())
        } else {
            Err(Error::NonInteractive {
                prompt: prompt.to_string(),
                flag: flag.to_string(),
            })
        }
    }
}

/// The terminal width in columns, falling back to 80 when stdout is not a
/// terminal (pipes, CI logs) so banners stay a sane width in captured output.
fn term_width() -> usize {
    terminal_size::terminal_size()
        .map(|(w, _)| w.0 as usize)
        .unwrap_or(80)
}

/// Word-wrap `text` to at most `max` characters per line, preserving explicit
/// newlines and hard-splitting words longer than a whole line.
fn wrap_text(text: &str, max: usize) -> Vec<String> {
    let max = max.max(1);
    let mut lines = Vec::new();
    for raw in text.lines() {
        let mut current = String::new();
        let mut count = 0usize;
        for word in raw.split_whitespace() {
            // Hard-split words that cannot fit on any line by themselves.
            let chars: Vec<char> = word.chars().collect();
            for piece in chars.chunks(max) {
                let piece: String = piece.iter().collect();
                let sep = usize::from(count > 0);
                if count + sep + piece.chars().count() > max {
                    lines.push(std::mem::take(&mut current));
                    count = 0;
                }
                if count > 0 {
                    current.push(' ');
                    count += 1;
                }
                count += piece.chars().count();
                current.push_str(&piece);
            }
        }
        lines.push(current);
    }
    if lines.is_empty() {
        lines.push(String::new());
    }
    lines
}

/// The error an `inquire` prompt ends with. Esc and Ctrl-C are the user's
/// decision to stop ([`Error::Canceled`]); anything else means the prompt could
/// not be shown or read.
fn prompt_error(error: InquireError) -> Error {
    match error {
        InquireError::OperationCanceled | InquireError::OperationInterrupted => Error::Canceled,
        other => Error::Other(other.into()),
    }
}

/// Read the line that answers a [`Ui::press_enter`] prompt from `input`.
///
/// End of input (a closed stdin, `</dev/null`, Ctrl-D on an empty line) is not
/// a confirmation: nobody pressed ENTER, so the prompt counts as canceled. The
/// portable-key ceremony relies on this, because what follows the prompt is the
/// deletion of the only local copy of a private key.
fn confirm_enter(input: &mut impl std::io::BufRead) -> Result<()> {
    let mut line = String::new();
    if input.read_line(&mut line)? == 0 {
        return Err(Error::Canceled);
    }
    Ok(())
}

/// A scripted text answer, with an empty one taking `default`.
#[cfg(test)]
fn scripted_text(prompt: &str, answer: Answer, default: &str) -> String {
    let Answer::Text(text) = answer else {
        panic!("`{prompt}` expects text, got {answer:?}");
    };
    if text.is_empty() {
        default.to_string()
    } else {
        text
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A `Ui` with everything off (the typical CI / `--non-interactive` shape).
    fn noninteractive_ui() -> Ui {
        Ui {
            color: false,
            verbose: false,
            interactive: false,
            git: false,
            yes_flag: false,
            declined: Arc::default(),
            script: None,
        }
    }

    /// A `Ui` with color, verbosity, and interactivity all forced on.
    ///
    /// Constructed directly (bypassing [`Ui::new`], which downgrades these based
    /// on TTY detection) so the color-on rendering paths are exercised even when
    /// tests run with stdout redirected to a pipe.
    fn color_ui() -> Ui {
        Ui {
            color: true,
            verbose: true,
            interactive: true,
            git: false,
            yes_flag: false,
            declined: Arc::default(),
            script: None,
        }
    }

    #[test]
    fn resolve_applies_tty_and_no_color_downgrades() {
        // No TTY: color and interactivity are disabled regardless of request,
        // but verbosity (terminal-independent) is preserved.
        let ui = Ui::resolve(true, true, true, false, false);
        assert!(!ui.color_enabled());
        assert!(!ui.is_interactive());
        assert!(ui.is_verbose());

        // TTY, no NO_COLOR: both honored.
        let ui = Ui::resolve(true, false, true, true, false);
        assert!(ui.color_enabled());
        assert!(ui.is_interactive());

        // NO_COLOR disables color even on a TTY; interactivity is unaffected.
        let ui = Ui::resolve(true, false, true, true, true);
        assert!(!ui.color_enabled());
        assert!(ui.is_interactive());

        // The caller opting out is always honored.
        let ui = Ui::resolve(false, false, false, true, false);
        assert!(!ui.color_enabled());
        assert!(!ui.is_interactive());
    }

    #[test]
    fn new_constructs_from_ambient_environment() {
        // Exercises `Ui::new`'s real TTY/NO_COLOR detection. The resolved color
        // and interactivity depend on the environment, so we only assert it
        // builds and preserves the terminal-independent verbosity flag.
        assert!(Ui::new(true, true, true).is_verbose());
        assert!(!Ui::new(true, false, true).is_verbose());
    }

    #[test]
    fn accessors_reflect_constructed_flags() {
        let ui = color_ui();
        assert!(ui.color_enabled());
        assert!(ui.is_verbose());
        assert!(ui.is_interactive());
    }

    #[test]
    fn git_flag_is_off_by_default_and_toggled_by_builder() {
        // Fresh handles never stage; `with_git` opts in; `without_git` opts a
        // clone back out (the nested-call path) while preserving other flags.
        assert!(!color_ui().stage_requested());
        let staging = color_ui().with_git(true);
        assert!(staging.stage_requested());
        let nested = staging.without_git();
        assert!(!nested.stage_requested());
        assert!(nested.color_enabled());
        assert!(nested.is_interactive());
    }

    #[test]
    fn command_prints_without_a_status_glyph() {
        // Smoke test for the copy-pasteable command line in both color modes.
        noninteractive_ui().command("git commit -m \"x\"");
        color_ui().command("git push -u origin HEAD");
    }

    #[test]
    #[serial_test::serial]
    fn yes_flag_consents_to_overwrite_but_never_assumes_yes() {
        let env = crate::test_support::EnvGuard::new().remove(ASSUME_YES_ENV);
        let ui = Ui::new(false, false, false).with_yes_flag(true);
        assert!(ui.consents_to_overwrite());
        assert!(!ui.assumes_yes(), "--yes must not open trust gates");

        let plain = Ui::new(false, false, false);
        assert!(!plain.consents_to_overwrite());
        let _env = env.set(ASSUME_YES_ENV, "1");
        assert!(plain.assumes_yes());
        assert!(plain.consents_to_overwrite());
    }

    #[test]
    fn all_prompts_error_in_non_interactive_mode() {
        let ui = noninteractive_ui();
        assert!(matches!(
            ui.select("Pick one", "--choice", vec!["a".into(), "b".into()])
                .expect_err("select should refuse to prompt"),
            Error::NonInteractive { .. }
        ));
        assert!(matches!(
            ui.multi_select("Pick some", "--choices", vec!["a".into()])
                .expect_err("multi_select should refuse to prompt"),
            Error::NonInteractive { .. }
        ));
        assert!(matches!(
            ui.confirm("Proceed?", "--yes", true)
                .expect_err("confirm should refuse to prompt"),
            Error::NonInteractive { .. }
        ));
        assert!(matches!(
            ui.text("Name?", "--name")
                .expect_err("text should refuse to prompt"),
            Error::NonInteractive { .. }
        ));
        assert!(matches!(
            ui.text_with_default("Name?", "--name", "default")
                .expect_err("text_with_default should refuse to prompt"),
            Error::NonInteractive { .. }
        ));
        assert!(matches!(
            ui.press_enter("Press ENTER:")
                .expect_err("press_enter should refuse without a terminal"),
            Error::NonInteractive { .. }
        ));
        assert!(matches!(
            ui.secret("Secret?", "VALUE")
                .expect_err("secret should refuse to prompt"),
            Error::NonInteractive { .. }
        ));
    }

    #[test]
    fn pause_is_a_noop_when_not_interactive() {
        // Must return immediately (no sleep) in non-interactive mode.
        noninteractive_ui().pause(Duration::from_secs(3600));
    }

    #[test]
    fn ensure_interactive_is_ok_when_interactive() {
        let ui = color_ui();
        assert!(ui.ensure_interactive("Proceed?", "--yes").is_ok());
    }

    #[test]
    fn formatters_render_plainly_without_color() {
        let ui = noninteractive_ui();
        ui.success("done");
        ui.failure("nope");
        ui.warn("careful");
        ui.info("fyi");
        ui.header("Section");
        // `debug` is a no-op when verbose is off; assert it stays silent-safe.
        ui.debug("hidden");
        assert_eq!(ui.paint("plain", Style::new().red()), "plain");
    }

    #[test]
    fn formatters_render_with_color() {
        let ui = color_ui();
        ui.success("done");
        ui.failure("nope");
        ui.warn("careful");
        ui.info("fyi");
        ui.header("Section");
        // With verbose on, `debug` actually prints (covering its body).
        ui.debug("verbose detail");
        // The colored `paint` branch must wrap the text in ANSI escapes.
        let painted = ui.paint("plain", Style::new().red());
        assert!(painted.contains("plain"));
        assert_ne!(painted, "plain");
    }

    #[test]
    fn animated_line_is_plain_without_color() {
        // Smoke test: must not panic and must handle empty input.
        let ui = noninteractive_ui();
        ui.animated_line("");
        ui.animated_line("hello sopsy");
    }

    #[test]
    fn animated_line_colorizes_each_character() {
        // Covers the per-character palette loop; with more than the palette's
        // length of characters it also exercises the wrap-around indexing.
        let ui = color_ui();
        ui.animated_line("");
        ui.animated_line("the quick brown fox jumps");
    }

    #[test]
    fn hidden_spinner_when_no_color() {
        let ui = noninteractive_ui();
        let pb = ui.spinner("working");
        pb.finish_and_clear();
    }

    #[test]
    fn real_spinner_when_color_enabled() {
        let ui = color_ui();
        let pb = ui.spinner("working");
        pb.finish_and_clear();
    }

    #[test]
    fn flush_does_not_panic() {
        noninteractive_ui().flush();
    }

    #[test]
    fn wrap_text_wraps_at_word_boundaries() {
        assert_eq!(wrap_text("a bb ccc", 5), vec!["a bb", "ccc"]);
        // A short message stays on one line.
        assert_eq!(wrap_text("hello", 80), vec!["hello"]);
        // Explicit newlines (and blank lines) are preserved.
        assert_eq!(wrap_text("one\n\ntwo", 80), vec!["one", "", "two"]);
        // Empty input still yields a single (blank) banner line.
        assert_eq!(wrap_text("", 80), vec![""]);
    }

    #[test]
    fn wrap_text_hard_splits_overlong_words() {
        assert_eq!(wrap_text("abcdefghij", 4), vec!["abcd", "efgh", "ij"]);
        // ...also when surrounded by normal words.
        assert_eq!(wrap_text("x abcdefgh y", 4), vec!["x", "abcd", "efgh", "y"]);
    }

    #[test]
    fn banners_render_in_both_color_modes() {
        // Smoke tests: every banner kind must render without panicking, both as
        // a bordered box (no color) and as a background-painted block (color),
        // including messages long enough to wrap.
        let plain = noninteractive_ui();
        let color = color_ui();
        for ui in [&plain, &color] {
            ui.banner_success("all set");
            ui.banner_info("for your information");
            ui.banner_warn("action required — store the key offline");
            ui.banner_alert(
                "this message is intentionally long enough that it must wrap onto \
                 several lines inside the banner box regardless of terminal width",
            );
        }
    }

    #[test]
    fn only_esc_and_ctrl_c_cancel_a_prompt() {
        for canceled in [
            InquireError::OperationCanceled,
            InquireError::OperationInterrupted,
        ] {
            assert!(matches!(prompt_error(canceled), Error::Canceled));
        }
        for not_shown in [
            InquireError::NotTTY,
            InquireError::IO(std::io::Error::other("boom")),
        ] {
            assert!(matches!(prompt_error(not_shown), Error::Other(_)));
        }
    }

    // ----- Scripted prompts ----------------------------------------------

    fn pick(down: usize) -> Answer {
        let mut keys = vec![Key::Down; down];
        keys.push(Key::Submit);
        Answer::Keys(keys)
    }

    #[test]
    #[serial_test::serial]
    fn scripted_prompts_answer_through_the_real_widgets() {
        let opts = || vec!["a".to_string(), "b".to_string(), "c".to_string()];
        let ui = Ui::scripted(vec![
            pick(1),
            Answer::Keys(vec![
                Key::Toggle,
                Key::Down,
                Key::Down,
                Key::Toggle,
                Key::Submit,
            ]),
            Answer::Keys(vec![Key::Down, Key::Toggle, Key::Submit]),
            Answer::Keys(vec![Key::Toggle, Key::Submit]),
            Answer::Keys(vec![Key::Submit]),
            Answer::Yes(true),
            Answer::Text("typed".into()),
            Answer::Text(String::new()),
            Answer::Enter,
            Answer::Text("hidden".into()),
        ]);
        assert_eq!(ui.select("pick one", "--x", opts()).unwrap(), "b");
        assert_eq!(ui.multi_select("pick", "--x", opts()).unwrap(), ["a", "c"]);
        assert_eq!(
            ui.multi_select_all("drop one", "--x", opts()).unwrap(),
            ["a", "c"]
        );
        let marked = vec![("a".to_string(), true), ("b".to_string(), false)];
        assert_eq!(
            ui.multi_select_all_marked("marked", "--x", marked.clone())
                .unwrap(),
            ["b"]
        );
        // Only the first option is pre-checked; submitting keeps just that.
        assert_eq!(
            ui.multi_select_marked("partial", "--x", marked, &[0])
                .unwrap(),
            ["a"]
        );
        assert!(ui.confirm("ok?", "--x", false).unwrap());
        assert_eq!(ui.text("name?", "--x").unwrap(), "typed");
        assert_eq!(
            ui.text_with_default("name?", "--x", "dflt").unwrap(),
            "dflt"
        );
        ui.press_enter("press ENTER").unwrap();
        ui.pause(Duration::from_millis(1));
        assert_eq!(ui.secret("Secret?", "--value").unwrap(), "hidden");
    }

    #[test]
    fn enter_confirms_a_press_enter_prompt() {
        assert!(confirm_enter(&mut "\n".as_bytes()).is_ok());
        assert!(confirm_enter(&mut "done\n".as_bytes()).is_ok());
    }

    #[test]
    fn end_of_input_cancels_a_press_enter_prompt() {
        let err = confirm_enter(&mut "".as_bytes()).unwrap_err();
        assert!(err.to_string().contains("prompt canceled"), "{err}");
    }

    #[test]
    fn a_no_holds_for_the_rest_of_the_run() {
        let ui = Ui::scripted(vec![
            Answer::Yes(false),
            Answer::Yes(true),
            Answer::Yes(true),
        ]);
        let ask = |ui: &Ui, question| ui.confirm_unless_declined(question, "--yes", true).unwrap();
        assert!(!ask(&ui, "Upgrade age?"));
        assert!(!ask(&ui.without_git(), "Upgrade age?"), "not asked again");
        assert!(ask(&ui, "Upgrade sops?"), "another question");
        assert!(ask(&ui, "Upgrade sops?"), "a yes is asked again");
    }

    #[test]
    #[serial_test::serial]
    fn a_canceled_or_empty_select_is_an_error() {
        let ui = Ui::scripted(vec![Answer::Keys(vec![Key::Cancel]), pick(0)]);
        let err = ui.select("pick", "--x", vec!["a".into()]).unwrap_err();
        assert!(err.to_string().contains("prompt canceled"), "{err}");
        assert!(ui.select("pick", "--x", Vec::new()).is_err());
    }

    #[test]
    fn press_enter_needs_a_terminal() {
        let err = noninteractive_ui().press_enter("press ENTER").unwrap_err();
        assert!(matches!(err, Error::NonInteractive { .. }));
    }
}
