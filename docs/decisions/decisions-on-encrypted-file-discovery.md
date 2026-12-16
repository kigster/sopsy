# Decisions on encrypted file naming and discovery

Issues #35 and #40.

## One suffix rule

- Every encrypted artifact ends in `.encrypted`: `<name>.<ext>.encrypted`, at any depth (`.env.encrypted`, `config/app.yaml.encrypted`).
- The `config/*.encrypted.yaml` layout is gone: no default glob, no docs. Init's creation rule (`\.encrypted$`) never covered it.
- Default `encrypted_globs`: `*.encrypted`, `.env.encrypted`. `init` writes them.
- A `.sopsy.yml` with no `encrypted_globs` key also keeps `config/*.encrypted.yaml`, so older repositories do not drop those files on upgrade. An explicit key means exactly what it lists.
- `encrypt -o` writes any name. Recipients come from the destination (`.encrypted` appended when missing), so path-scoped rules apply.
- `encrypt -o` warns when the destination is outside the managed set below (not re-keyed; `decrypt` may need `--type`), when git ignores it, and when a glob selects a name no creation rule covers (re-keying would fail).

## Discovery follows the sops rules

Membership changes (`recipient add/remove/rotate`, `approve`, break-glass and CI ceremonies) and `rotate-data-key` re-key the union of:

- files the `encrypted_globs` select in the working tree (single level, gitignored files included);
- `*.encrypted` files git lists (`ls-files --cached --others --exclude-standard`), at any depth, that a `.sops.yaml` creation rule covers. A rule without `path_regex` covers every path, as in sops. The name filter keeps a broad rule (`.*`) from selecting a README or fixture that contains `ENC[`.

Only files carrying sops ciphertext count. `.sops.yaml` never does.

```mermaid
flowchart LR
  G[encrypted_globs<br/>working tree] --> U((union))
  L[git ls-files<br/>tracked + unignored<br/>*.encrypted] --> R{path_regex<br/>covers it?}
  R -- yes --> U
  U --> P[link rules<br/>repo containment]
  P --> C{ENC ciphertext?}
  C -- yes --> S[sops updatekeys / rotate]
```

- Both sources go through the same link rules: no symlink out of the repository, no untracked symlink target, no hard links, canonical path inside the repository, and the re-check right before each rewrite.
- No `.sops.yaml`: globs only, silently.
- Discovery is incomplete when the rules cannot be followed (unreadable `.sops.yaml`, no creation rule, a `path_regex` with syntax the matcher cannot read, a git failure), when a listed file is missing from the working tree (sparse checkout, unstaged deletion), or when a selected file cannot be read.
  - `recipient add`, `approve`, break-glass and CI ceremonies: warn, re-key what was found, succeed.
  - `recipient remove`, `recipient rotate` (and `--new-data-key`), `rotate-data-key`: fail with an error, unless `-y/--yes` (or `SOPSY_ASSUME_YES`) accepts it. A missed file there keeps a revoked key silently. `remove` and `rotate` check before changing anything, so a refusal needs no rollback and `rotate` generates no key.
- Regex matching is sopsy's small matcher, shared with `sopsy check` in `src/sops/rules.rs`. It reads a `path_regex` exactly as Go's [`regexp`](https://pkg.go.dev/regexp/syntax) does (sops is written in Go), or refuses it. It supports:
  - a `^` as the first character and a `$` as the last, anchoring the path's start and end;
  - `.`, any character but a newline;
  - `*` after a character, `.`, class or escape, repeating it zero or more times;
  - the classes `\d \w \s \D \W \S`, with Go RE2's ASCII meaning;
  - `\` before ASCII punctuation, as that literal character (`\.`, `\$`, `\^`, `\\`);
  - any other character, including non-ASCII, as itself.
- Any other syntax makes the rules unfollowable rather than matching differently from sops:
  - `( ) | [ ] { } + ?`;
  - `\` before any other letter or digit (`\b`, `\A`, `\pL`, `\1`, `\t`) or before a non-ASCII character, or a trailing `\`;
  - a `^` anywhere but first or a `$` anywhere but last (`a$b`, `^^x`, `x$$`): Go reads it as an anchor, never as a literal;
  - a `*` with nothing to repeat: first, right after the leading `^` (`^*x`), or right after another `*` (`a**`).
- `sopsy check` examines the glob matches plus every `*.encrypted` path git lists, covered or not. Its coverage and metadata invariants then fail an uncovered or plaintext one. It skips the link rules and does not require ciphertext, because it reports files that lack it.

## A symlink re-keys under its target's rule

Issue #79. Owner default; the owner may still overturn it before release.

- When a tracked symlink and the file it resolves to match different creation rules, re-keying uses the **target's** rule and recipients.
- sopsy never re-keys through a link (#39): discovery resolves an admitted link to its canonical target inside the repository and hands `sops` that path. `sops` picks the creation rule from the path it is given, so the target's rule applies.
- The file has one set of recipients no matter how many names point at it, and that set is decided by where the file lives. A rule written for the link's path does not apply to it.
- Pinned by `a_symlinked_file_is_rekeyed_under_its_targets_rule` in `tests/recipient.rs`: the link's rule adds a key the target's rule lacks, and the re-keyed target never receives it.
