# Decisions on encrypted file naming and discovery

Issues #35, #40, #95 and #99.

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
  U --> P[real files only<br/>a symlink refuses]
  P --> C{ENC ciphertext?}
  C -- yes --> S[sops updatekeys / rotate]
```

- Both sources go through the same link rules: a symlink refuses the command (see below), a hard-linked file is skipped with a note, and each file is re-checked right before it is rewritten.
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
- `sopsy check` examines the glob matches plus every `*.encrypted` path git lists, covered or not. Its coverage and metadata invariants then fail an uncovered or plaintext one. It does not require ciphertext, because it reports files that lack it, and it fails every symlinked one (`symlinked-encrypted`).

## sopsy works on real files only

Issues #95 and #99.

- sopsy never follows a symlink. It refuses one, with an error naming the link and the real file at its end, wherever it reads or writes a file:
  - a command's file argument: `encrypt`, `decrypt`, `edit`, `set`, `unset`, `run`, `rotate-data-key FILE`;
  - an `-o`/`-w` destination, so no plaintext or ciphertext and no backup lands through a link;
  - the repository's own files: `.sopsy.yml`, `.sopsy.sha`, `.sops.yaml`, and the `.gitignore` sopsy edits (`init` checks them all before it generates a key);
  - the `.sops.yaml` sops would read, found as sops finds it (the working directory, then each one above), before every sops run, decrypt included, since sops reads its `stores:` settings every time; `sops::command` builds every such run. It is refused only when it lies in a repository (see below);
  - every encrypted file discovery meets, tracked or not, and every symlinked directory a glob names.
- The error says what to do: "use `X` itself" for an argument or destination, "replace the link with the file it points at" for a file sopsy finds by name ("the directory it points at" when the target is a directory), and "remove the link" when the link leads to nothing. Several links are one error, one line each.
- A symlink refusal is never downgraded to a warning, a default or a fallback, and `-y` does not accept it.
- `recipient add/remove/rotate`, `approve`, the break-glass and CI ceremonies and `rotate-data-key` refuse before changing anything. A symlinked `.sops.yaml` met while following the creation rules is a refusal too.
- `check` fails, as `symlinked-encrypted`, every link re-keying would refuse, in the same words.
- A wildcard directory segment (`*/app.encrypted`) refuses a symlinked directory only when the rest of the glob selects something through it, so an unrelated `node_modules` or `vendor` link never blocks re-keying. A literal segment naming a linked directory is always refused.
- Destinations are opened with `O_NOFOLLOW` and narrowed to 0600 through the open descriptor, so a link swapped in after the check is refused, not written through. The break-glass and CI ceremonies' `*.public` half is a destination too, opened the same way but left at the default mode, since a public key is not secret. `decrypt` refuses a symlinked `.gitignore` before any backup it might edit it for.
- Every write to a repository file sopsy finds by name is opened with `O_NOFOLLOW` too (`fs_guard::write_real_repo_file`): `.sopsy.yml` and `.sopsy.sha` on every save, doctor's `.sopsy.sha` repair, `.sops.yaml` edits, the `.gitignore` sopsy edits, `init`'s files, and a rollback's restores. These files are committed, so each keeps its mode, and a new one gets the mode `std::fs::write` would give it (0644 under the usual umask), never 0600. None is written through a temporary file and a rename.
- A link's target is re-keyed only when a glob or creation rule selects it as a real file in its own right. A file has one set of recipients, decided by its own path.
- Only the last component of a path is checked: a real file reached through a linked directory outside the repository (macOS `/var`, a linked home) is a real file. `encrypt -o` through a linked directory inside the repository warns, since discovery refuses that link.
- Hard links are real files: commands accept them, and discovery skips a file with more than one link, with a note.
- The rule covers files in the repository. A file outside it that only the user controls may be a symlink:
  - the per-user age keys file: dotfile managers link it, and it holds only non-secret hardware handles;
  - a `.sops.yaml` outside every repository, such as a dotfile manager's `~/.sops.yaml` above the project.
- Whether a symlinked `.sops.yaml` sops would read lies in a repository is asked of its own directory (`git rev-parse --show-toplevel`), not of the file worked on or the working directory. Those resolve to the nearest repository, so a link committed in an outer repository would be followed from a nested clone or a submodule. Any repository holding the link refuses it.
- When git cannot tell, the link is refused rather than followed: git fails for another reason than "not a git repository" (git missing, an unsafe repository), or says "not a git repository" while a `.git` file or directory sits at or above the link (a gitfile pointing nowhere, a broken `.git`).
- A home directory that is itself a git repository (a `~/.git` for dotfiles) refuses a symlinked `~/.sops.yaml`: the link is in a repository.
- git is asked only when the config found is a symlink, so an ordinary run costs no git call.
- One module enforces the rule: `fs_guard` (`require_real_file`, `require_real_repo_file`, `create_real_file`). `sops::refuse_linked_config` applies it to the `.sops.yaml` sops reads.
- Pinned by `tests/real_files.rs` and by `a_tracked_symlinked_encrypted_file_makes_recipient_add_refuse_and_check_fail` in `tests/recipient.rs`.
