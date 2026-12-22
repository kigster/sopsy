# sopsy - Engineering & Security Critique

This document lists the open engineering and security issues in sopsy. It merges a security assessment and a staff-engineer review. Every issue was re-verified against the code on 2026-12-20 (sopsy 2.2.0). Issues that have been fixed are not listed; git history is the record.

sopsy is a security-conscious wrapper. It drives `sops`, `age` and the age plugins through argv (no shell, so no command injection). It never puts key material on the command line. It locks its keystore to `0600`/`0700`. It is honest in code and docs about the crypto reality it cannot change: reading equals re-granting, Enclave keys cannot sign, and roles are soft guardrails. Clippy is clean, and the integration suite drives real `sops`, `age` and `git`. The issues below are mostly about failure paths and lifecycle edges, not novel crypto.

## Summary

| #   | Issue                                                                        | Severity                     |
| --- | ---------------------------------------------------------------------------- | ---------------------------- |
| 1   | `recipient remove` re-wraps but never rotates the data key, and says nothing | Medium                       |
| 2   | Mid-mutation failures (before `updatekeys`) bypass rollback                  | Medium                       |
| 3   | Approver is never checked to be an active member                             | Medium                       |
| 4   | `check` mis-evaluates `path_regex` syntax its matcher does not support       | Medium                       |
| 5   | Changing recipients destroys `.sops.yaml` comments and formatting            | Medium                       |
| 6   | `.sopsy.sha` sidecar: friction-heavy, weak evidence, guards the wrong file   | Medium (UX) / Low (security) |
| 7   | Portable break-glass/CI key lifecycle on disk                                | Medium                       |
| 8   | `Config::save` is a non-atomic two-file write                                | Low-Medium                   |
| 9   | `init` appends `.env.*` after an existing `!*.encrypted`, ignoring secrets   | Low-Medium                   |
| 10  | `just` release gate is weaker than CI and mutates the tree                   | Low                          |
| 11  | Unpinned and unverified tool downloads in CI and docs                        | Low                          |
| 12  | `SOPSY_ASSUME_YES` is a presence check (`=false`/`=0` still enable)          | Low                          |
| 13  | `doctor` silently re-blesses a tampered config                               | Low                          |
| 14  | Join-request TTL freshness trivially bypassed                                | Low                          |
| 15  | `approved_by` derived from spoofable `$USER`; "audit trail" oversold         | Low                          |
| 16  | No `--` end-of-options guard before file paths passed to `sops`              | Low                          |
| 17  | `recipient list` truncates public keys to 24 chars                           | Low                          |
| 18  | Weak format validation of supplied age public keys                           | Low                          |
| 19  | Global gitleaks allowlist for `age1...` can mask real secrets                | Info                         |

______________________________________________________________________

## Medium

### 1. `recipient remove` re-wraps but never rotates the data key, and says nothing

`remove` (`src/commands/recipient/mod.rs:245-316`) runs `sops updatekeys`, which re-encrypts the *existing* data key for the new recipient set. It does not generate a new data key. A removed member who ever decrypted a file can keep the data key and read every *future* revision until someone rotates it. The success line "recipient `X` removed" (`mod.rs:313`) reads stronger than the guarantee.

sopsy now has `sopsy rotate-data-key` (`src/commands/env/rotate.rs`), which runs `sops rotate`. But `remove` neither runs it nor mentions it.

**Impact:** This is the documented "reading equals re-granting" reality, not a crypto bug. The gap is that the one command meant for revocation neither rotates nor warns. Rotation rewrites file bodies and makes bigger diffs, so rotating by default may not be wanted.

**Fix:** At minimum, print an unmissable warning on `remove`: the data key was re-wrapped, not rotated, so a member who decrypted before may read future revisions; run `sopsy rotate-data-key` to rotate it. Optionally add a `--rotate` flag that runs it.

### 2. Mid-mutation failures before `updatekeys` bypass the rollback

The `ConfigSnapshot` is restored only when `run_updatekeys` fails. The fallible steps between the snapshot and the re-key return through `?` without restoring it: `config.save_to_dir(&repo)?` and then `add_key_to_sops_yaml(...)?` or `remove_key_from_sops_yaml(...)?`. The same structure is in:

- `recipient add` (`src/commands/recipient/mod.rs:216`, then `:220`)
- `recipient remove` (`mod.rs:295`, then `:298`)
- `recipient rotate` (`src/commands/recipient/rotate.rs:73`, then `:74-75`)
- the portable-key ceremony (`src/commands/recipient/ceremony.rs:288`, then `:291`)
- `approve` (`src/commands/approve.rs:118`, then `:127`)

Concrete trigger: `.sops.yaml` exists but has a YAML syntax error. `recipient add --no-updatekeys` records the recipient in `.sopsy.yml` and `.sopsy.sha`, then `mutate_sops_yaml` fails to parse `.sops.yaml` (`mod.rs:714-717`). The command exits with an error and leaves `.sopsy.yml` listing a recipient that `.sops.yaml` does not have. Reproduced on 2026-12-20.

**Impact:** The two config files become inconsistent. No secret is exposed and no access is granted, because nothing was re-keyed. It is recoverable by hand, but confusing.

**Fix:** Wrap the whole mutation phase so any `Err` triggers the rollback before returning. Also parse-validate `.sops.yaml` up front, so the common failure never mutates anything.

### 3. Nothing checks that the approver is an active member

`approve.rs` says "any **active** member can approve" (`src/commands/approve.rs:3`) but enforces nothing. Normally the crypto gate provides it: `updatekeys` needs the approver to decrypt. But `sopsy approve <me> --no-updatekeys` skips exactly that gate. A pending member could flip themselves to `active`, add their key to `.sops.yaml`, vouch for themselves (with `SOPSY_ASSUME_YES` or their own terminal), and record themselves as `approved_by`. The next legitimate re-key then grants them the data key.

`resolve_approver` (`approve.rs:165-175`) only builds a label from `$USER`. It falls back to the bare username when no active recipient matches, and nothing refuses the approval.

**Impact:** The attacker needs repo write access and a poisoned commit merged, so git review is the real backstop, as the docs note. Still, this is an invariant the tool *can* check locally and does not.

**Fix:** In `approve::run`, require the approver to map (by `username`, or an explicit `--as <name>`) to an active recipient. Refuse self-approval. Warn loudly when `--no-updatekeys` skips the crypto gate.

### 4. `check` mis-evaluates `path_regex` syntax its matcher does not support

`regex_is_match` (`src/sops/rules.rs:242`) is a small Kernighan/Pike matcher. It supports `^`, `$`, `.`, `*`, the classes `\d \w \s \D \W \S` and escaped punctuation. Other syntax, such as `? ( | ) [ ] { } +`, is read as *literal characters*.

Re-key discovery is safe: `CreationRules::unfollowable` (`rules.rs:76-90`) spots unsupported syntax, and discovery (`src/commands/recipient/discovery/rule_source.rs:39`) falls back to the globs with a warning. But invariant 4 of `sopsy check` (`src/commands/check.rs:112-128`) calls `covers()` directly and never asks `unfollowable()`.

Example: with `path_regex: '(dev|prod)\.encrypted$'` and a `prod.encrypted` file, `sopsy check` reports "encrypted file `prod.encrypted` matches no .sops.yaml creation rule" and fails. Reproduced on 2026-12-20. Patterns such as `\.ya?ml$` and `[^/]+\.encrypted$` fail the same way. The reverse can also happen: a pattern that should flag a gap can pass by accident.

**Impact:** A CI gate that is confidently wrong on valid input. The defaults sopsy generates (`\.encrypted$`) are fine.

**Fix:** In `check`, report a rule that `unfollowable()` rejects as "unsupported path_regex - cannot evaluate this rule", rather than as a missing match. Or use a real engine (`regex-lite`).

### 5. Changing recipients destroys `.sops.yaml` comments and formatting

`mutate_sops_yaml` (`src/commands/recipient/mod.rs:708-743`) round-trips the file through `serde_yaml_ng::Value` whenever it changes a key list. That drops every comment, including the `# Managed by sopsy.` header that `init` writes (`src/commands/init.rs:563`). It also resolves anchors and rewrites quoting and indentation. It leaves an unchanged file alone (`mod.rs:739-742`), but every real `add`, `remove`, `rotate`, `approve` or ceremony changes it. The doc comment on `add_key_to_sops_yaml` (`mod.rs:664-666`) still says "preserving all other YAML".

**Impact:** No security impact: the rules and keys survive. It is a correctness and UX papercut. Teams that annotate rules lose those notes on every recipient change, and the doc comment is misleading.

**Fix:** Minimal: correct the doc comment and re-emit the managed-by header after serializing. Better: splice the new `age:` value into the text, and fall back to the serde round-trip with a warning only when the structure is unrecognizable.

### 6. `.sopsy.sha`: high friction, weak evidence, guards the metadata not the grant

Three related problems with the integrity sidecar:

- **Guards the wrong file.** `.sopsy.sha` covers only `.sopsy.yml`, which is metadata (`src/config.rs:314-319`). The file `sops` actually uses to decide who can decrypt is `.sops.yaml`, which has **no** sidecar. Appending a rogue recipient to `.sops.yaml` triggers no integrity warning.
- **Merge friction.** `Config::load` hard-fails on a checksum mismatch (`config.rs:338-355`). Two concurrent join PRs both rewrite the one-line sidecar, so merging the second conflicts in both files. After any hand-resolve, every sopsy command fails with "edited outside sopsy" until someone runs `doctor`.
- **Weak evidence and auto-bless.** The checksum has no key: it is the SHA-256 of the raw bytes plus the *public* admin key (`config.rs:314-319`), so anyone can recompute it. And `doctor` re-blesses whatever is on disk (see #13). By the project's own admission it is "evidence, not proof".

**Impact:** The security value was always modest and is documented as such: Enclave keys cannot sign, and git history is the real audit trail. The concrete harm is UX. Honest users hit a scary error on routine merges and learn to run the command that blesses any edit.

**Fix:** Make `Config::load` *warn* on a mismatch, and keep hard failure for an explicit `check`. Hash a canonical serialization instead of raw bytes, so a clean merge does not invalidate it. Ship a `.gitattributes` or doc note that points conflicts at `doctor`. If the integrity of `.sops.yaml` matters, the real control is a required human review of recipient changes: say so plainly rather than implying the sidecar provides it.

### 7. Portable break-glass / CI private key lifecycle on disk

The ceremony (`src/commands/recipient/ceremony.rs:144-320`) writes the `AGE-SECRET-KEY-1...` private half to `<output>.private` in the working directory, waits for the operator to store it and press ENTER, then deletes it. The file is created `0600` from the start (`write_private_key`, `ceremony.rs:338-354`). A `KeyFileGuard` (`ceremony.rs:110-135`) and a signal handler (`ceremony.rs:88-102`) remove both halves on error, panic, SIGINT, SIGTERM and SIGHUP. End of input at the prompt cancels (`src/ui.rs:842-848`).

Two problems remain:

- **No secure erase.** Deletion is a plain `remove_file` (`ceremony.rs:277-278`, `:96`, `:130`). On copy-on-write SSDs the blocks may stay recoverable, and while the file exists it can be picked up by Time Machine, Spotlight or iCloud sync.
- **Delete before register.** The local copies are removed (`ceremony.rs:277-278`) *before* the recipient is recorded and the secrets re-keyed (`ceremony.rs:283-299`). If registration fails, the only copy is already off the machine, in a store the operator may not have checked.

**Impact:** Each remaining problem needs local access to the disk or an operator mistake. Real, but bounded.

**Fix:** Overwrite the file before unlinking it (best effort). Delete the local copies only *after* the recipient is registered and re-keyed. Document that any key that ever hit disk should be treated as rotatable.

______________________________________________________________________

## Low

### 8. `Config::save` is a non-atomic two-file write

`save` (`src/config.rs:388-399`) writes `.sopsy.yml` and then `.sopsy.sha`, each opened with truncate and written in place (`write_real_repo_file`, `src/fs_guard.rs:85-89`). A crash between the two writes, or in the middle of one, makes the next `load` fail the integrity check for a file sopsy half-wrote. The crate already depends on `tempfile`.

**Fix:** Write each file to a temp file in the same directory and rename it over the target, keeping the `O_NOFOLLOW` and mode guarantees. With #6's warn-not-fail posture, a sidecar one save behind would cost a warning, not an outage.

### 9. `init` appends `.env.*` after an existing `!*.encrypted`, so `.env.encrypted` is ignored

`ensure_gitignored` (`src/git/mod.rs:332-357`) only appends a pattern that is missing. `init` feeds it `.env`, `.env.*`, `!.env.example`, `!*.encrypted` and more, in that order (`src/commands/init.rs:121-137`). In git, the last matching rule wins. If a repository's `.gitignore` already contains `!*.encrypted`, `init` skips that line and appends `.env.*` after it. `.env.encrypted` then matches `.env.*` last and is ignored.

Reproduced on 2026-12-20 with the real binary:

```bash
git init -q repo && cd repo
printf '!*.encrypted\n' > .gitignore
sopsy -y init -p "$PUB" --no-generate --skip-deps -A any --no-emergency-keys
git check-ignore -v .env.encrypted   # .gitignore:3:.env.*   .env.encrypted
git status --porcelain --ignored     # !! .env.encrypted
```

**Impact:** No plaintext is exposed. But the encrypted artifact is silently left out of `git add -A`, so teammates never receive it, and `init` reports that `.gitignore` protects the secrets.

**Fix:** Make sure every negation sopsy needs comes after the patterns it overrides: append the whole block as a unit when any line is missing, or move an existing `!*.encrypted` to the end. Then check the result with `git check-ignore` on `.env.encrypted`.

### 10. `just` release gate is weaker than CI and mutates the tree

`just warnings` runs `cargo clippy -- -D warnings` (`justfile`), while CI runs `cargo clippy --all-targets --all-features -- -D warnings`. So tests and feature-gated code are not linted by `build`, `publish-dry-run` or `publish`. Those recipes also depend on `fmt`, which runs `cargo fmt` and *changes* the tree right before `cargo publish`, so the published crate can differ from the committed code.

**Fix:** `warnings: cargo clippy --all-targets --all-features -- -D warnings` to match CI, and make `build`/`publish` depend on a non-mutating `fmt-check: cargo fmt --all -- --check`.

### 11. Unpinned and unverified tool downloads in CI and docs

`ci.yml` installs `sops` and `age` with `curl -fsSL -o ...` and then `chmod +x` or `install` (`.github/workflows/ci.yml:42-56` and `:84-94`), with no checksum or signature check. `secret-scan.yml` does the same for gitleaks (`.github/workflows/secret-scan.yml:52-60`). The README's deploy workflow downloads `sops` the same way and runs an unpinned `cargo install sopsy` ([Using sopsy in CI](../ci.md), both workflow examples). The actions in `ci.yml` are pinned by tag (`@v7`, `@v2`, `@v5`, `@stable`), not by SHA, while `release.yml` and `secret-scan.yml` do SHA-pin theirs, so the discipline exists but is applied unevenly.

**Fix:** Download to a temp path and verify a pinned SHA-256 before installing. SHA-pin third-party actions. Pin `sopsy` in docs (`--version x.y.z --locked`).

### 12. `SOPSY_ASSUME_YES` is a presence check

`Ui::assumes_yes` (`src/ui.rs:177-179`) returns true whenever the variable is set, so `SOPSY_ASSUME_YES=false`, `=0` and `=""` all *enable* the bypass. It auto-vouches in `approve` (`src/commands/approve.rs:288`), skips the portable-key storage confirmation (`src/commands/recipient/ceremony.rs:178`), and also grants consent to overwrite, to upgrade sops, and to re-key from the glob fallback (`ui.rs:185-202`).

**Impact:** Low. It takes a user setting the variable to the "wrong" falsey value.

**Fix:** Parse truthiness: treat `""`, `0`, `false`, `no` and `off` as disabled.

### 13. `doctor` silently re-blesses a tampered config

`checksum_check` (`src/commands/doctor.rs:382-408`) rewrites `.sopsy.sha` to match whatever is on disk and only prints a yellow warning that asks the user to review `git diff`. Since `doctor` is documented as safe and is run by reflex, a tampered `.sopsy.yml` gets "verified".

**Fix:** Report a stale or mismatched sidecar as a prominent failure, and repair it only behind an explicit `--repair-checksum` flag (or an interactive confirm that shows `git diff` first). Closely tied to #6: if `load` only warns, this matters less.

### 14. Join-request TTL freshness is trivially bypassed

`check_freshness` (`src/commands/approve.rs:221-266`) proceeds when `requested_at` is **missing** (`:229-234`) or cannot be parsed (`:261-263`), with only a warning. `request_age` (`:269-276`) maps a **future** timestamp to `Duration::ZERO`, which is always fresh. The joiner writes the timestamp in an editable YAML file.

**Impact:** Advisory by design: the vouch and PR review are the real gate. So this is low, but it should not be described as an access-control window.

**Fix:** In strict (named) mode, make a missing or unparsable `requested_at` a hard stop, and reject implausible future timestamps instead of treating them as fresh.

### 15. `approved_by` is derived from spoofable `$USER`; "audit trail" is oversold

`resolve_approver` (`src/commands/approve.rs:165-175`) reads `$USER`/`$LOGNAME` (`src/commands/recipient/mod.rs:49-59`) and writes the result into the committed record as "Full Name (username)". Both variables are user-controlled, so the "who approved" column can name anyone. The code calls it a soft record, but the README calls it "a built-in audit trail" ([README Features](../../README.md#features)) and says the approval "is recorded in `.sopsy.yml` for the audit trail" ([`sopsy approve`](../commands.md#sopsy-approve)).

**Fix:** Label the field in output as self-reported. Point to signed commits and branch-protection review as the authoritative record, and soften the README wording.

### 16. No `--` end-of-options guard before file paths passed to `sops`

The `sops` wrappers append the file path as a positional argument with no `--` before it:

- `src/sops/mod.rs`: `edit` (`:216-222`), `encrypt_in_place` (`:242-248`), `encrypt_to_bytes` (`:260-271`), `decrypt_checked_bytes` (`:289-294`), `decrypt_checked_as_json` (`:384-389`), `set_value` (`:398-419`), `unset_value` (`:436-442`), `rotate_in_place` (`:449-461`)
- `updatekeys_file` (`src/commands/recipient/mod.rs:635-641`)

A path that starts with `-` is parsed by `sops` as an option.

**Impact:** Low: the attacker already controls a filename. But `--` is free defense in depth.

**Fix:** Push `"--"` before the file argument in each call (after any forwarded `sops_args` in `edit`).

### 17. `recipient list` truncates public keys to 24 characters

`KEY_COL_MAX = 24` (`src/commands/recipient/mod.rs:517`) shows a small fraction of an age key. A classic key is 62 characters, and post-quantum and plugin keys are much longer. Two keys can render the same in the very table an approver reads while vouching. `truncate` (`mod.rs:655-662`) also yields `max` characters plus an ellipsis, so the cap is not one; the test at `mod.rs:781-792` encodes that.

**Fix:** Show the full key (this table is the audit surface), or keep both a prefix *and* a suffix.

### 18. Weak format validation of supplied age public keys

`recipient add` (`src/commands/recipient/mod.rs:160-169`) checks only that the key is not empty. `join --public-key` (`src/commands/join.rs:134`) and `init --age-public-key` (`src/commands/init.rs:459`, `:484`) call `validate_public_key` (`src/commands/keys.rs:551-560`), which checks only for an `age1` prefix and no whitespace: no bech32 charset, checksum or length check. A garbage key is saved, and then makes *every* later re-key fail (and roll back) until someone edits it by hand, which then trips #6's tamper error.

**Fix:** Call `validate_public_key` from `recipient add` too, and make it check the bech32 charset and a sane length per prefix (`age1`, `age1pq1`, `age1se1`, `age1yubikey1`).

______________________________________________________________________

## Info

### 19. Global gitleaks allowlist for `age1...` can mask real secrets

`.gitleaks.toml:35-46` allowlists the regex `age1[0-9a-z]{8,}` at global scope, so it applies to every rule. It does not match private `AGE-SECRET-KEY-...` or `AGE-PLUGIN-SE-...` material. gitleaks tests the allowlist against the secret each rule extracts (not the whole line), and the regex is unanchored. So any finding whose secret merely *contains* `age1` followed by eight lowercase letters or digits is suppressed.

Verified with gitleaks 8.30.1: `api_token = "zq8m3kx7vpage1w9t4r6y2u5i0o3p8a"` is not reported, while the same line with one letter changed (`vpXge1`) is reported as `generic-api-key`. A line that only has an `age1...` key *next to* a real secret is still reported.

**Fix:** Anchor the regex to a whole public key (`^age1[0-9a-z]{58,}$`), or scope the allowlist to the paths where public keys belong (tests, fixtures, `.sops.yaml`, `.sopsy.yml`). Verify with a seeded test secret.
