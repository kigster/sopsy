# Decisions on post-quantum age keys

Decided 2026-12-20, for release 2.3.0.

## Why this came up

- age 1.4.0 (2026-12-01) made `age-keygen` generate post-quantum hybrid keys (ML-KEM-768 + X25519) by default: an `age1pq1…` recipient of about 2,000 characters and an `AGE-SECRET-KEY-PQ-1…` secret. `age-keygen -pq=false` still makes a classic X25519 pair.
- sops reads those recipients from **3.12.0** on: that is where its `age/keysource.go` `parseRecipient` gained an `age1pq1` case (`age.ParseHybridRecipient`), on `filippo.io/age` 1.3.1. sops 3.11.0 only parses X25519.
- `age-plugin-yubikey` 0.6.0 (2026-12-03) makes post-quantum hybrid keys (ML-KEM-768 + P-256, `age1tagpq1…`) by default and P-256 ones (`age1tag1…`) with `--type tag`.
- `age-plugin-se` makes the same two kinds since 0.2.0, with `keygen --pq` and `--recipient-type tag`. 0.3.0 (2026-12-01) is the first that decrypts what age 1.4.0's helpers write.

## Post-quantum is the default; `--pq` / `--no-pq` choose

- Every command that generates a `keychain`, break-glass or CI key takes `--pq` / `--no-pq` (`cli::PostQuantumArgs`, flattened into `StoreArgs` and the ceremony arguments). The last one given wins.
- Neither flag (`age::KeyType::PreferPostQuantum`): post-quantum when sops reads it and age makes it, classic otherwise.
- `--pq` (`KeyType::PostQuantum`): post-quantum or an error naming what to upgrade (sops or age), never a silent downgrade. Refused together with `--store enclave` or `--store yubikey` when the plugin, or the Mac, is too old for it. When sopsy picks such a store itself, `--pq` is a note for that key and still governs the portable ones, so `sopsy init --pq` on a Mac before macOS 26 makes a post-quantum break-glass key.
- `--no-pq` (`KeyType::Classic`): classic X25519 for a team that cannot upgrade sops yet.
- sopsy passes `-pq` or `-pq=false` explicitly and drops the flag only when age rejects it (`flag provided but not defined`, before 1.3.0); any other `age-keygen` failure is reported as is. The key type never depends on which default the installed age has: age 1.3 defaults to classic, 1.4 to post-quantum.
- Without a flag, an age older than 1.3.0 gives a classic key after an offer to upgrade it.
- Rejected: following age's default. The same command would make different keys on age 1.3 and 1.4.
- Rejected: always classic. It gives up post-quantum protection for every team to suit the oldest sops.

## YubiKey keys follow the same flags

- With `age-plugin-yubikey` 0.6.0 or newer, sopsy passes `--type=tagpq`, or `--type=tag` under `--no-pq`, so the key never depends on the plugin's default. 0.5.x does not know the flag and is not passed it. A `--type` the user forwards after `--` replaces sopsy's, and is refused when it contradicts `--pq` or `--no-pq`.
- Post-quantum is the default here too. Both types need the same thing of a team (age's `age-plugin-tag` or `age-plugin-tagpq` on `PATH`), so classic buys no compatibility.
- The trade-off is accepted and documented: no YubiKey does ML-KEM, so that half's seed can be read off the device. The P-256 half cannot, so the key is never weaker than a classic one.
- `--pq` and `--no-pq` never reuse a key of the other type. Without a flag any existing key is reused.
- `age1tag1…` and `age1tagpq1…` do not say which store holds the key, since `age-plugin-se` makes them too. The declared `store:` decides, and it must be a hardware store. Without a declaration, such a key is refused where the repository allows only one of the two stores, or neither, since then the answer decides. Where it allows both, or has no restriction, the key is accepted with no store recorded. With both allowed, a hint says that `--store` records where the key lives.
- Rejected: recording the only hardware store the policy allows. That writes down the answer that passes the check, which nobody gave. The policy relies on honest declarations, so sopsy asks.
- Rejected: reading `age1tag1…` as a YubiKey key and `age1tagpq1…` as a Secure Enclave one. Each plugin makes both.

## Secure Enclave keys follow the same flags

- The default is `keygen --pq` (`hardware/enclave_pq.rs`, settled by `key_tools::enclave_key_type`): macOS 26 on Apple Silicon, `age-plugin-se` 0.3.0 and `age-plugin-tagpq` on `PATH`. If one is missing and not upgraded, the key is an `age1se1…` one, with a warning. A YubiKey on plugin 0.6.0 has no such fallback; the Enclave does.
- Both halves are Secure Enclave keys (`SecureEnclave.P256` and `SecureEnclave.MLKEM768` in CryptoKit), so nothing is given up for the ML-KEM half.
- 0.3.0 is the minimum although 0.2.0 has `--pq`: a 0.2.x key stops decrypting once a teammate re-keys with age 1.4.0.
- `keygen --pq` prints two public keys, the classic name first. sopsy registers the post-quantum one: the other would leave out the ML-KEM half without a word.
- The first `age1tagpq1…` Enclave key in a repository comes with a warning that everyone who encrypts needs the helper. An `age1se1…` key needs `age-plugin-se` there instead.
- `-- --recipient-type=tag` is refused on a plugin older than 0.3.0: `rotate` would swap a working key for one that plugin cannot decrypt with.
- An existing key is never replaced: `recipient rotate` is the only way to a new type.
- Rejected: waiting for a sops release that reads tag recipients itself (getsops/sops#2266). sops 3.13.3 already runs age's helpers.

## Existing repositories keep working

- Nothing is migrated. Classic and post-quantum recipients mix in one `.sops.yaml`: sops wraps the data key for each, so a classic key keeps decrypting after a post-quantum member is approved (`a_classic_repository_accepts_a_post_quantum_member`, real sops and age).
- A member moves to post-quantum with `sopsy recipient rotate` when the team chooses.
- CI installs age 1.4.0, so the post-quantum paths run there too.

## sops is checked before every command

- `preflight::run` compares `sops --version` (with `SOPS_DISABLE_VERSION_CHECK=1`: about 10 ms, no network) with 3.12.0 before dispatch (`sops::post_quantum_support`).
- Skipped for `doctor` and `deps` (they report it), `keys` (it runs no sops) and `completion` (its stdout is a script to source).
- A missing sops is not reported there; the command that needs it fails as before. New keys stay post-quantum, since `sopsy deps` installs a current sops.
- A sops whose version cannot be read gets a warning, and new keys are classic: sopsy cannot tell whether it reads post-quantum keys. One that does not answer in time is asked again, and then no key is made: see [decisions on outdated tools](decisions-on-tool-versions.md#consent).

## An outdated sops is upgraded with consent

- With Homebrew, when Homebrew installed it, and only under `-y`/`SOPSY_ASSUME_YES` or after a yes at a terminal. The same code serves age, `age-plugin-se` and `age-plugin-yubikey`, the only one Cargo may have installed: see [decisions on outdated tools](decisions-on-tool-versions.md).
- Backwards compatible: an old sops is a warning, not a failure. `deps` still succeeds when sopsy cannot tell how sops was installed or the upgrade is declined, and `deps --check` fails on an old sops only when the repository's `.sops.yaml` lists a post-quantum recipient.

## Declining falls back to classic keys

- When sops stays older than 3.12.0 (declined, no consent, installed some other way, or the upgrade failed), sopsy warns on stderr and carries on.
- Without a flag, `age::generate_keypair_for` then asks age for a classic pair (`-pq=false`); no post-quantum pair is made. With `--pq` it fails instead.
- If the repository's `.sops.yaml` already lists an `age1pq1` recipient, the warning says encrypting, editing and re-keying fail until sops is upgraded; `doctor` reports the same as a failure.
- Rejected: aborting. It would block decrypting, which an old sops can still do with a classic identity.

```mermaid
flowchart TD
  start([any command but doctor, deps, keys, completion]) --> v{sops ≥ 3.12.0?}
  v -- yes --> run([run the command])
  v -- missing --> run
  v -- unreadable --> warn
  v -- no --> brew{installed with Homebrew?}
  brew -- no --> warn[warn on stderr:<br/>new keys are classic X25519]
  brew -- yes --> yes{-y or SOPSY_ASSUME_YES?}
  yes -- yes --> up[upgrade sops<br/>output to stderr]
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
- sops 3.13.3 with age 1.4.0 encrypts one file to an `age1tag1…`, an `age1tagpq1…` and an X25519 recipient together. Decrypting with a real YubiKey is not yet verified.
- The macOS keychain stores and returns a post-quantum secret under a 1,959-character account name through `security -i`, the way the `keychain` store writes it. The Linux Secret Service (`secret-tool`) is not yet verified with a post-quantum account name.
