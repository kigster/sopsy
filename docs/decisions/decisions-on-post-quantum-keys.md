# Decisions on post-quantum age keys

Decided 2026-12-20, for release 2.3.0.

## Why this came up

- age 1.4.0 (2026-12-01) made `age-keygen` generate post-quantum hybrid keys (ML-KEM-768 + X25519) by default: an `age1pq1…` recipient of about 2,000 characters and an `AGE-SECRET-KEY-PQ-1…` secret. `age-keygen -pq=false` still makes a classic X25519 pair.
- sops reads those recipients from **3.12.0** on: that is where its `age/keysource.go` `parseRecipient` gained an `age1pq1` case (`age.ParseHybridRecipient`), on `filippo.io/age` 1.3.1. sops 3.11.0 only parses X25519.
- age-plugin-se 0.3.0 makes post-quantum Secure Enclave keys with `--pq`: always an age tag recipient, `age1tagpq1…`. sops 3.13.3 cannot parse tag recipients (it looks for an `age-plugin-tagpq` binary); getsops/sops#2266 adds them on `main` (merged 2026-12-13), unreleased.
- A YubiKey (PIV) makes P-256 keys only, so it has no post-quantum key.

## Post-quantum is the default; `--pq` / `--no-pq` choose

- Every command that generates a `keychain`, `file`, break-glass or CI key takes `--pq` / `--no-pq` (`cli::PostQuantumArgs`, flattened into `StoreArgs` and the ceremony arguments). The last one given wins.
- Neither flag (`age::KeyType::PreferPostQuantum`): post-quantum when sops reads it and age makes it, classic otherwise.
- `--pq` (`KeyType::PostQuantum`): post-quantum or an error naming what to upgrade (sops or age), never a silent downgrade. Refused together with `--store yubikey`. When sopsy picks a YubiKey itself, `--pq` is a note for that key and still governs the portable ones, so `sopsy init --pq` with a YubiKey makes a post-quantum break-glass key.
- `--no-pq` (`KeyType::Classic`): classic X25519 for a team that cannot upgrade sops yet.
- sopsy passes `-pq` or `-pq=false` explicitly and drops the flag only when age rejects it (`flag provided but not defined`, before 1.3.0); any other `age-keygen` failure is reported as is. The key type never depends on which default the installed age has: age 1.3 defaults to classic, 1.4 to post-quantum.
- Without a flag, an age older than 1.3.0 gives a classic key with a warning to `brew upgrade age`.
- Rejected: following age's default. The same command would make different keys on age 1.3 and 1.4.
- Rejected: always classic. It gives up post-quantum protection for every team to suit the oldest sops.

## Secure Enclave keys wait for a sops release

- `hardware::enclave_pq::wants_post_quantum` decides whether to pass `--pq` to `age-plugin-se keygen`, with the same `--pq` / `--no-pq` rules: the default is post-quantum when sops reads tag recipients and the plugin is 0.3.0+, `--pq` insists or fails naming what is missing, `--no-pq` keeps `age1se1…`.
- sops support is a pinned release, `sops::TAG_RECIPIENTS_SINCE`, not a probe: no sops command reports whether it parses tag recipients. It is `None` until a release ships getsops/sops#2266, so every Enclave key stays classic until then.
- Arguments forwarded after `--` that choose the type (`--pq`, `--recipient-type`) win; sopsy adds nothing.
- `Store::from_recipient` maps `age1tagpq1…` to the Secure Enclave; `age1tag1…` stays a YubiKey.
- Rejected: enabling it now. A member whose Enclave key sops cannot read loses access to every secret.

## Existing repositories keep working

- Nothing is migrated. Classic and post-quantum recipients mix in one `.sops.yaml`: sops wraps the data key for each, so a classic key keeps decrypting after a post-quantum member is approved (`a_classic_repository_accepts_a_post_quantum_member`, real sops and age).
- A member moves to post-quantum with `sopsy recipient rotate` when the team chooses.
- CI installs age 1.4.0, so the post-quantum paths run there too.

## sops is checked before every command

- `preflight::run` compares `sops --version` (with `SOPS_DISABLE_VERSION_CHECK=1`: about 10 ms, no network) with 3.12.0 before dispatch (`sops::post_quantum_support`).
- Skipped for `doctor` and `deps` (they report it) and `completion` (its stdout is a script to source).
- A missing sops is not reported there; the command that needs it fails as before. New keys stay post-quantum, since `sopsy deps` installs a current sops.
- A sops whose version cannot be read gets a warning, and new keys are classic: sopsy cannot tell whether it reads post-quantum keys.

## An outdated sops is upgraded with Homebrew

- Only when Homebrew installed the sops on `PATH`: `brew list --versions sops` succeeds **and** that binary resolves into `brew --prefix sops` (its `Cellar` keg). Upgrading Homebrew's copy would not fix a sops installed another way, even one in `/usr/local/bin`.
- Only with consent (`sops::upgrade::confirm`): `-y`/`--yes` or `SOPSY_ASSUME_YES`, or a yes at a terminal (default yes). With no terminal and no `--yes` (a pipe, direnv's `eval "$(sopsy decrypt …)"`, a git hook) it never upgrades: a missing terminal is not consent to change the system.
- Notices and Homebrew's output go to stderr, so the stdout of `sopsy decrypt` stays clean.
- `sopsy deps` offers the same upgrade through the same code (`sops::upgrade`). Missing tools are still installed without a prompt; an upgrade changes a tool the user already has.
- Backwards compatible: an old sops is a warning, not a failure. `deps` still succeeds when sops is not Homebrew's or the upgrade is declined, and `deps --check` fails on an old sops only when the repository's `.sops.yaml` lists a post-quantum recipient.

## Declining falls back to classic keys

- When sops stays older than 3.12.0 (declined, no consent, not Homebrew's, or the upgrade failed), sopsy warns on stderr and carries on.
- Without a flag, `age::generate_keypair_for` then asks age for a classic pair (`-pq=false`); no post-quantum pair is made. With `--pq` it fails instead.
- If the repository's `.sops.yaml` already lists an `age1pq1` recipient, the warning says encrypting, editing and re-keying fail until sops is upgraded; `doctor` reports the same as a failure.
- Rejected: aborting. It would block decrypting, which an old sops can still do with a classic identity.

```mermaid
flowchart TD
  start([any command but doctor, deps, completion]) --> v{sops ≥ 3.12.0?}
  v -- yes --> run([run the command])
  v -- missing --> run
  v -- unreadable --> warn
  v -- no --> brew{Homebrew installed this sops?}
  brew -- no --> warn[warn on stderr:<br/>new keys are classic X25519]
  brew -- yes --> yes{-y or SOPSY_ASSUME_YES?}
  yes -- yes --> up[brew upgrade sops<br/>output to stderr]
  yes -- no --> ask{terminal?}
  ask -- "no (pipe, direnv, CI)" --> warn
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
