//! Glob expansion: the `encrypted_globs` of `.sopsy.yml`, expanded one path
//! segment at a time against the working tree.

use std::path::{Path, PathBuf};

use crate::config::encrypted_glob_problem;

/// [`expand_glob_into`] without the link report.
#[cfg(test)]
fn expand_glob(repo: &Path, pattern: &str) -> Vec<PathBuf> {
    expand_glob_into(repo, pattern, &mut Vec::new())
}

/// Expand a glob `pattern` against the filesystem under `repo`, one path segment
/// at a time. A literal segment is joined without listing a directory; a segment
/// containing `*`/`?` lists exactly its parent directory and keeps the matches.
/// There is no `**`, and `*` never crosses `/`, so the work is bounded to the
/// directories the pattern actually names — no recursive descent.
///
/// A segment that is a symbolic link, to a file or a directory, is never
/// crossed: it is recorded in `links` and neither returned nor listed.
/// Callers have already refused `..` and `.` segments, so nothing leaves
/// `repo`.
pub(super) fn expand_glob_into(
    repo: &Path,
    pattern: &str,
    links: &mut Vec<PathBuf>,
) -> Vec<PathBuf> {
    let mut current = vec![repo.to_path_buf()];
    for segment in pattern.split('/').filter(|s| !s.is_empty()) {
        let mut next = Vec::new();
        let mut keep = |path: PathBuf, is_link: bool| {
            if is_link {
                links.push(path);
            } else {
                next.push(path);
            }
        };
        if segment.contains(['*', '?']) {
            for dir in &current {
                let Ok(entries) = std::fs::read_dir(dir) else {
                    continue;
                };
                for entry in entries.flatten() {
                    let name = entry.file_name();
                    if !glob_match(segment, &name.to_string_lossy()) {
                        continue;
                    }
                    // `DirEntry::file_type` does not follow symlinks.
                    if let Ok(kind) = entry.file_type() {
                        keep(dir.join(&name), kind.is_symlink());
                    }
                }
            }
        } else {
            for dir in &current {
                let candidate = dir.join(segment);
                if let Ok(meta) = std::fs::symlink_metadata(&candidate) {
                    keep(candidate, meta.file_type().is_symlink());
                }
            }
        }
        current = next;
    }
    current
}

/// Whether one of `globs` selects the repository-relative path `rel`, as
/// discovery would. A glob [`encrypted_glob_problem`] refuses selects nothing.
pub(crate) fn globs_select(globs: &[String], rel: &str) -> bool {
    globs.iter().any(|glob| {
        // Expansion skips empty segments (`a//b`, a trailing `/`); so does this.
        let normalized = glob
            .split('/')
            .filter(|segment| !segment.is_empty())
            .collect::<Vec<_>>()
            .join("/");
        encrypted_glob_problem(glob).is_none() && glob_match(&normalized, rel)
    })
}

/// Minimal glob matcher: `*` matches any run of characters except `/`, `?`
/// matches a single non-`/` character, everything else is literal. This avoids
/// a glob-crate dependency; the encrypted-artifact patterns never need `**`.
fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star, mut resume) = (None, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' && t[ti] != '/' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            resume = ti;
            pi += 1;
        } else if let Some(s) = star {
            // Backtrack: let the last `*` consume one more char — but never `/`.
            if t[resume] == '/' {
                return false;
            }
            pi = s + 1;
            resume += 1;
            ti = resume;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::recipient::discovery::test_support::{found, repo_and_outside};
    use assert_fs::TempDir;

    #[test]
    fn glob_match_handles_stars_and_slashes() {
        assert!(glob_match("*.encrypted", "deep.encrypted"));
        assert!(glob_match(".env.encrypted", ".env.encrypted"));
        assert!(glob_match(
            "config/*.yaml.encrypted",
            "config/db.yaml.encrypted"
        ));
        // `*` must not cross a path separator.
        assert!(!glob_match("*.encrypted", "nested/deep.encrypted"));
        assert!(!glob_match("*.encrypted", "deep.txt"));
        assert!(!glob_match("config/*.yaml", "config/sub/db.yaml"));
    }

    #[test]
    fn expand_glob_is_bounded_and_segment_wise() {
        let dir = TempDir::new().unwrap();
        let repo = dir.path();
        std::fs::write(repo.join(".env.encrypted"), "x").unwrap();
        std::fs::create_dir(repo.join("config")).unwrap();
        std::fs::write(repo.join("config/db.yaml.encrypted"), "x").unwrap();
        std::fs::create_dir(repo.join("nested")).unwrap();
        std::fs::write(repo.join("nested/deep.encrypted"), "x").unwrap();

        // `*` stays within one directory level — it must NOT reach nested/.
        let mut top = expand_glob(repo, "*.encrypted");
        top.sort();
        assert_eq!(top, vec![repo.join(".env.encrypted")]);

        // A literal directory segment followed by a wildcard.
        assert_eq!(
            expand_glob(repo, "config/*.yaml.encrypted"),
            vec![repo.join("config/db.yaml.encrypted")]
        );

        // A fully literal pattern just checks existence.
        assert_eq!(
            expand_glob(repo, ".env.encrypted"),
            vec![repo.join(".env.encrypted")]
        );
        assert!(expand_glob(repo, "missing.encrypted").is_empty());
    }

    /// Review of #39: a `..`, `.` or absolute glob selects nothing, with no
    /// link involved.
    #[test]
    fn a_glob_that_leaves_the_repo_selects_nothing() {
        let (_dir, repo, outside) = repo_and_outside();
        std::fs::write(outside.join("victim.encrypted"), "B=ENC[y]\n").unwrap();
        std::fs::write(repo.join("own.encrypted"), "A=ENC[x]\n").unwrap();
        let absolute = format!("{}/*.encrypted", outside.display());

        for pattern in ["../outside/*.encrypted", "./*.encrypted", absolute.as_str()] {
            assert!(
                found(&repo, &[pattern]).is_empty(),
                "`{pattern}` selected a file"
            );
        }
    }

    /// Review of #35: `globs_select` reads a glob as discovery expands it,
    /// ignoring empty segments, so `encrypt -o` agrees with discovery.
    #[test]
    fn globs_select_ignores_empty_segments_like_discovery() {
        for glob in [
            "config//*.encrypted",
            "config/*.encrypted/",
            "/config/*.encrypted",
        ] {
            assert_eq!(
                globs_select(&[glob.to_string()], "config/app.yaml.encrypted"),
                encrypted_glob_problem(glob).is_none(),
                "{glob}"
            );
        }
        assert!(globs_select(
            &["config//*.encrypted".to_string()],
            "config/app.yaml.encrypted"
        ));
    }
}
