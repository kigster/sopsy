# Decisions on post-quantum age keys

Decided 2026-12-20, for release 2.3.0.

## Why this came up

- age 1.4.0 (2026-12-01) made `age-keygen` generate post-quantum hybrid keys (ML-KEM-768 + X25519) by default: an `age1pq1…` recipient of about 2,000 characters and an `AGE-SECRET-KEY-PQ-1…` secret. `age-keygen -pq=false` still makes a classic X25519 pair.
- sops reads those recipients from **3.12.0** on: that is where its `age/keysource.go` `parseRecipient` gained an `age1pq1` case (`age.ParseHybridRecipient`), on `filippo.io/age` 1.3.1. sops 3.11.0 only parses X25519.
- Hardware stores are unaffected: `age-plugin-se` and `age-plugin-yubikey` make their own key types.

## Post-quantum is the default; `--pq` / `--no-pq` choose

- Every command that generates a `keychain`, `file`, break-glass or CI key takes `--pq` / `--no-pq` (`cli::PostQuantumArgs`, flattened into `StoreArgs` and the ceremony arguments). The last one given wins.
- Neither flag (`age::KeyType::PreferPostQuantum`): post-quantum when sops reads it and age makes it, classic otherwise.
- `--pq` (`KeyType::PostQuantum`): post-quantum or an error naming what to upgrade (sops or age), never a silent downgrade. Refused for the `enclave` and `yubikey` stores, which make their own key types.
- `--no-pq` (`KeyType::Classic`): classic X25519 for a team that cannot upgrade sops yet.
- sopsy passes `-pq` or `-pq=false` explicitly and drops the flag only when age rejects it (before 1.3.0). The key type never depends on which default the installed age has: age 1.3 defaults to classic, 1.4 to post-quantum.
- Rejected: following age's default. The same command would make different keys on age 1.3 and 1.4.
- Rejected: always classic. It gives up post-quantum protection for every team to suit the oldest sops.

## Existing repositories keep working

- Nothing is migrated. Classic and post-quantum recipients mix in one `.sops.yaml`: sops wraps the data key for each, so a classic key keeps decrypting after a post-quantum member is approved (`a_classic_repository_accepts_a_post_quantum_member`, real sops and age).
- A member moves to post-quantum with `sopsy recipient rotate` when the team chooses.
- CI installs age 1.4.0, so the post-quantum paths run there too.

## sops is checked before every command

- `preflight::run` compares `sops --version` (with `SOPS_DISABLE_VERSION_CHECK=1`: about 10 ms, no network) with 3.12.0 before dispatch.
- Skipped for `doctor` and `deps` (they report it) and `completion` (its stdout is a script to source).
- A missing sops is not reported there; the command that needs it fails as before.

## An outdated sops is upgraded with Homebrew

- Only when Homebrew installed the sops on `PATH`: `brew list --versions sops` succeeds **and** that binary lives under `brew --prefix`. Upgrading Homebrew's copy would not fix a sops installed another way.
- At a terminal, sopsy asks first (default yes). Unattended (`-y`, or no terminal), it upgrades without asking, as `init` already installs missing tools.
- Everything the check prints, Homebrew's output included, goes to stderr, so the stdout of `sopsy decrypt` stays clean.
- `sopsy deps` offers the same upgrade with the same question (`deps::confirm_sops_upgrade`, shared with the startup check): asked at a terminal, unasked under `--yes` or without one. Missing tools are still installed without a prompt; an upgrade changes a tool the user already has. `deps --check` fails on an outdated sops.

## Declining falls back to classic keys

- When sops stays older than 3.12.0 (declined, not Homebrew's, or the upgrade failed), sopsy warns on stderr and carries on.
- Without a flag, `age::generate_keypair_for` then asks age for a classic pair (`-pq=false`); no post-quantum pair is made. With `--pq` it fails instead.
- If the repository's `.sops.yaml` already lists an `age1pq1` recipient, the warning says encrypting, editing and re-keying fail until sops is upgraded; `doctor` reports the same as a failure.
- Rejected: aborting. It would block decrypting, which an old sops can still do with a classic identity.

```mermaid
flowchart TD
  start([any command but doctor, deps, completion]) --> v{sops ≥ 3.12.0?}
  v -- yes --> run([run the command])
  v -- "missing or unreadable" --> run
  v -- no --> brew{Homebrew installed this sops?}
  brew -- no --> warn[warn on stderr:<br/>new keys are classic X25519]
  brew -- yes --> ask{terminal?}
  ask -- "no (-y, CI, pipe)" --> up[brew upgrade sops<br/>output to stderr]
  ask -- yes --> q{user agrees?}
  q -- yes --> up
  q -- no --> warn
  up -- "now ≥ 3.12.0" --> run
  up -- failed --> warn
  warn --> run
```

## Verified

- sops 3.13.3 encrypts to and decrypts with both a post-quantum and a classic age key.
- The macOS keychain stores and returns a post-quantum secret under a 1,959-character account name through `security -i`, the way the `keychain` store writes it. The Linux Secret Service (`secret-tool`) is not yet verified with a post-quantum account name.
