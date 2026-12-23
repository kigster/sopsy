//! Reading the version an external tool prints for `--version`.

/// `sops 3.13.2 (latest)` → `(3, 13, 2)`: the first word that starts with a
/// digit, after an optional `v`. A missing patch number is 0.
pub(crate) fn parse_version(text: &str) -> Option<(u32, u32, u32)> {
    let word = text
        .split_whitespace()
        .map(|w| w.trim_start_matches('v'))
        .find(|w| w.chars().next().is_some_and(|c| c.is_ascii_digit()))?;
    let mut parts = word.split('.').map(|p| {
        p.chars()
            .take_while(char::is_ascii_digit)
            .collect::<String>()
            .parse::<u32>()
            .ok()
    });
    Some((
        parts.next()??,
        parts.next()??,
        parts.next().flatten().unwrap_or(0),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tool_versions_are_parsed() {
        assert_eq!(parse_version("sops 3.13.2 (latest)\n"), Some((3, 13, 2)));
        assert_eq!(parse_version("sops 3.9.4"), Some((3, 9, 4)));
        assert_eq!(parse_version("sops v3.11.0-rc1"), Some((3, 11, 0)));
        assert_eq!(parse_version("sops 3.12"), Some((3, 12, 0)));
        assert_eq!(parse_version("age-plugin-yubikey 0.5.1"), Some((0, 5, 1)));
        assert_eq!(parse_version("no version here"), None);
    }
}
