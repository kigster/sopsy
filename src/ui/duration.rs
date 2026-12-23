//! Lengths of time, as sopsy prints them.

use std::time::Duration;

/// `time` in words: `3 days 2h 5m`. `humantime` writes `3days 2h 5m`.
pub(crate) fn duration(time: Duration) -> String {
    largest_units(time, usize::MAX)
}

/// The same, in its `count` largest units.
pub(crate) fn largest_units(time: Duration, count: usize) -> String {
    let text = humantime::format_duration(time).to_string();
    let units: Vec<String> = text.split(' ').take(count).map(spaced).collect();
    units.join(" ")
}

/// `3days` as `3 days`. The short units, as in `2h`, stay as they are.
fn spaced(unit: &str) -> String {
    let digits = unit.trim_end_matches(|character: char| !character.is_ascii_digit());
    let name = &unit[digits.len()..];
    match name.trim_end_matches('s') {
        "day" | "month" | "year" => format!("{digits} {name}"),
        _ => unit.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // As `humantime` counts them.
    const DAY: u64 = 86_400;
    const MONTH: u64 = 2_630_016;
    const YEAR: u64 = 31_557_600;

    #[test]
    fn a_number_and_a_word_have_a_space_between_them() {
        for (seconds, text) in [
            (0, "0s"),
            (3600, "1h"),
            (DAY, "1 day"),
            (3 * DAY, "3 days"),
            (3 * DAY + 2 * 3600 + 5 * 60 + 4, "3 days 2h 5m 4s"),
            (MONTH, "1 month"),
            (2 * YEAR + 2 * MONTH + DAY, "2 years 2 months 1 day"),
        ] {
            assert_eq!(duration(Duration::from_secs(seconds)), text);
        }
        assert_eq!(duration(Duration::from_millis(1500)), "1s 500ms");
    }

    #[test]
    fn the_largest_units_are_counted_with_their_words() {
        let time = Duration::from_secs(3 * DAY + 2 * 3600 + 5 * 60);
        assert_eq!(largest_units(time, 1), "3 days");
        assert_eq!(largest_units(time, 2), "3 days 2h");
    }
}
