# `sopsy` - the missing developer experience for [SOPS](https://github.com/getsops/sops)

[![crates](https://img.shields.io/crates/v/sopsy?logo=rust&style=flat-square&color=E05D44)](https://crates.io/crates/sopsy) [![CI](https://github.com/kigster/sopsy/actions/workflows/ci.yml/badge.svg)](https://github.com/kigster/sopsy/actions/workflows/ci.yml) [![codecov](https://codecov.io/gh/kigster/sopsy/graph/badge.svg)](https://codecov.io/gh/kigster/sopsy) [![repository](https://img.shields.io/badge/repo-kigster/sopsy-1370D3?style=flat-square&logo=github)](https://github.com/kigster/sopsy) ![License](https://img.shields.io/crates/l/sopsy?style=flat-square&color=1370D3) [![docs](https://img.shields.io/badge/docs-sopsy-1370D3?style=flat-square&logo=rust)](https://docs.rs/crate/sopsy/latest)

Your team's .env lives encrypted in Git. Developers unlock it with Touch ID or a YubiKey. Sopsy enforces a chain of trust: only existing members can grant access to new ones. No more sending plain text secrets over Slack, or email or USPS.

## Quick Install

```bash
brew install kigster/tap/sopsy      # or: cargo install sopsy
cd my-repo                          # cd into your team's project repo
sopsy init                          # set up your repo and your hardware key
sopsy edit .env.encrypted           # edit secrets, saved encrypted

# run a command with the secrets in its environment; nothing is written to disk
sopsy run -- bin/rails server

# run a shell command line that expands the secrets itself
sopsy dotenv run -- 'psql "$DATABASE_URL"'
```

Load the secrets into your shell with [direnv](https://direnv.net), by putting this in `.envrc`:

```bash
sopsy_env="$(sopsy dotenv decrypt)" || exit 1
eval "$sopsy_env"; unset sopsy_env
```

For instance:

```bash
# e.g., say .env.encrypted (the file sopsy run decrypts by default) holds some API keys.
# --pristine passes the command only those values, without the inherited environment
# (not even PATH).
sopsy run --pristine -- bash -c "set | grep API_KEY | cut -d '=' -f 1"
ANTHROPIC_API_KEY
OPENAI_API_KEY
```

- Private keys are created in a Mac's Secure Enclave chip (Apple Silicon, or Intel with a T2 chip), or on a YubiKey
- Software storage, such as the macOS Keychain or 1Password, is also supported
- New keys are post-quantum by default, in every store that can make them (ML-KEM-768 with X25519 or P-256); `--no-pq` makes a classic one
- New teammates run `sopsy join`, and any active member approves them with `sopsy approve`
- `sopsy run` hands secrets to your app without a plaintext file on disk
- `sopsy dotenv decrypt` prints safe `export` lines for direnv, and `sopsy dotenv run` runs a shell command line that can expand `$NAME`
- `sopsy check` fails CI when a plaintext secret file, such as `.env`, is tracked

sopsy does not replace SOPS. It sits on top of SOPS and age and handles the team side: keys, onboarding, rotation and safety checks.

## Demo

Watch sopsy in action: the [Asciinema demo](https://asciinema.org/a/IEWV1JX2Qh12mwbs), or the site's [animation simulation](https://sopsy-cli.dev/#demo) and [terminal demo](https://sopsy-cli.dev/start/#demo).

**In a terminal:** Grace sets up a repository with a YubiKey, Alan joins with the Secure Enclave of his Mac, and Grace approves. The hardware is simulated for the recording.

![Terminal recording: Grace sets up a repository with a YubiKey, Alan joins with a Secure Enclave key, Grace approves, and Alan uses the secret](https://sopsy-cli.dev/demos/terminal.gif?v=2.4)

**Who holds which key, and what goes into Git:**

<p align="center">
  <img src="https://sopsy-cli.dev/demos/diagram.gif?v=2.4" width="432" alt="Animated diagram: Grace's YubiKey and Alan's Secure Enclave each hold a private key, and only public keys and encrypted secrets go into the Git repository">
</p>

<details>
<summary>Screenshot: a <code>sopsy init</code> session on a MacBook Pro</summary>

![init](docs/sopsy-init.png)

</details>

These and more features are described and demonstrated at <https://sopsy-cli.dev>.

## Latest Release: Backwards Compatibility

> [!WARNING]
>
> <details>
> <summary><h4>Breaking changes between 2.0.0 → 2.4.2</h4></summary>
>
> **Breaking changes between 2.4.1 → 2.4.2**
>
> - **A script that searches sopsy's output for `✔` has to look for `✓` now.** The old sign is also an emoji, which some programs draw grey and too wide.
> - **When none of your keys is on a file's list, sopsy says so in its own words** and names who can open the file, instead of passing on the message from `sops`. It also says when it can't tell. Other errors from `sops` keep their words, but long public keys are cut to their start. The exit code is the same. `--verbose` still shows the original.
>
> **Breaking changes between 2.4.0 → 2.4.1**
>
> - **`sopsy edit` refuses when a damaged `keys.txt` holds a private key,** such as `AGE-SECRET-KEY-…`, since your editor would inherit it. Repair the line the error names. With only Secure Enclave and YubiKey handles in the file, `edit` works as before.
> - **`sopsy init` with a `SOPSY_KEYS_FILE` that supplies no key stops before it writes to the repository,** when it is about to make the break-glass key. Correct the path, or unset the variable. With `--no-emergency-keys` or `-y` it goes on as before.
> - **A folder of your own for the keys file is no longer closed to mode 0700.** This is the folder of a file that `SOPSY_KEYS_FILE` or `SOPS_AGE_KEY_FILE` names, unless sopsy creates it. `sopsy doctor` warns when other users can write there. The default folder is closed as before.
>
> **Breaking changes between 2.3.0 → 2.4.0**
>
> **Keys and stores**
>
> - **New hardware keys are post-quantum (`age1tagpq1…`), and whoever encrypts to one needs `age-plugin-tagpq`.** It comes with age: 1.4.0 from Homebrew, or 1.3.2 and newer from age's release archive. This holds for a Secure Enclave key on Apple Silicon with macOS 26, and for a YubiKey key with `age-plugin-yubikey` 0.6.0. Existing `age1se1…` and `age1yubikey1…` keys stay as they are.
>   - **Before the first such key joins,** have every member, and every CI job that encrypts or re-keys, upgrade sopsy and run `sopsy deps`. Without the helper they can still decrypt, `edit` and `set`, but not `encrypt`, `approve`, change recipients or run `rotate-data-key`.
>   - **sopsy 2.3.0 cannot `approve` or `recipient add` such a key.** Upgrade the approver, or make the key with `--no-pq`. For a YubiKey that key still needs `age-plugin-tag`, which comes with age too.
>   - **The owner of an `age1tag1…` or `age1tagpq1…` key needs `age-plugin-se` 0.3.0 or `age-plugin-yubikey` 0.6.0.** With an older plugin, files that a teammate re-keys with age 1.4.0 stop opening until the plugin is upgraded. See [which plugin version decrypts a tag key](docs/key-stores.md#which-plugin-version-decrypts-a-tag-key).
> - **The plaintext `file` key store is removed.** `file` is an error in `--store`, `--allow-stores` and `SOPSY_PRIVATE_KEY_STORE_PRIORITY`. A key already in your `keys.txt` still decrypts.
>   - **If you have such a key,** `sopsy doctor` says so. Run `sopsy recipient rotate`, then remove the old line: see [Moving off the `file` store](docs/key-stores.md#moving-off-the-file-store).
>   - **If `.sopsy.yml` names `file`,** it still loads, with a warning. Where `key_policy.allowed` lists only `file`, nobody can join until you allow other stores, for example with `sopsy init --allow-stores keychain`. It makes no key and changes no other setting. After an edit by hand, run `sopsy doctor` to accept it, and do not leave the list empty: that allows every store. A pending request with a `file` key cannot be approved: run `sopsy recipient remove NAME`, and that person joins again.
>   - **On a headless Linux machine** no store is left for a member's key but [1Password with a service account](docs/key-stores.md#1password-on-a-headless-machine). A pipeline uses `sopsy recipient ci`.
> - **`sopsy recipient ci` no longer writes `ci.private` and `ci.public`.** `-o`/`--output` and `--overwrite` are gone. In a script, pass the command that stores the key: `sopsy recipient ci --pipe-to 'gh secret set SOPS_AGE_KEY'`. Without a terminal `--pipe-to` is required, and `SOPSY_ASSUME_YES` does not replace it.
> - **The break-glass ceremony waits for the word `stored`,** not for ENTER, in `sopsy recipient break-glass` and in `sopsy init`. Standard input must be a terminal: a script that piped a newline in must set `SOPSY_ASSUME_YES`, which works as before. `sopsy init` with other input at a terminal needs `--no-emergency-keys`. If the private file changed or was moved meanwhile, sopsy registers nothing.
> - **A `SOPSY_KEYS_FILE` that supplies no key is an error** for every command that decrypts or re-keys: when the file is missing, cannot be read, or holds no valid key. sopsy used to go on, and `sops` then used the key in its own default `keys.txt`, if there was one. Correct the path, or unset the variable; an empty one now counts as unset. See [A keys file of your own](docs/key-stores.md#a-keys-file-of-your-own). sopsy still goes on:
>   - when a keychain or 1Password key is listed beside the named file;
>   - when `SOPS_AGE_KEY`, `SOPS_AGE_SSH_PRIVATE_KEY_FILE`, `SOPS_AGE_SSH_PRIVATE_KEY_CMD` or a `SOPS_AGE_KEY_CMD` of your own is set (`SOPS_AGE_KEY_FILE` does not count: `SOPSY_KEYS_FILE` wins over it);
>   - when every encrypted file concerned also lists a PGP key, a cloud KMS or HashiCorp Vault key, or an SSH key (`ssh-…`);
>   - when the named path is a pipe, such as `<(…)`.
> - **`--store auto` stops on a Mac whose Secure Enclave needs `age-plugin-se` installed by hand,** instead of using the keychain: Apple Silicon on macOS 13 to 15, Intel Macs with a T2 chip, and virtual Macs such as CI runners. [Install the plugin](docs/key-stores.md#installing-the-plugin-by-hand), or pass `--store keychain`, also next to `sopsy init -y --allow-stores any`.
> - **`key_policy.allowed: software` now also allows the new `1password` store.** To keep members to the OS keychain, run `sopsy init --allow-stores keychain`, which changes no other setting.
> - **A repository that uses `1password` needs sopsy 2.4.0 for every member,** once `.sopsy.yml` records such a key or lists the store. Upgrade everyone first.
> - **An `age1tag1…` or `age1tagpq1…` key made elsewhere may need `--store enclave` or `--store yubikey`** on `join -p`, `recipient add -p` and `init -p`, since both make such keys. It does unless the repository allows both stores. `approve` refuses a request that does not say: run `sopsy recipient remove NAME`, and that person joins again with `--store`. Members who are already recorded with a store are not affected.
>
> **`init` and the configuration files**
>
> - **`sopsy init` in a repository that has members makes no key and lets nobody in.** It used to replace the member list with a new admin. Use `sopsy join`, or `sopsy recipient rotate` for a new key. Members and settings stay, and a flag changes only its own setting.
> - **`sopsy init --overwrite` lists what will be lost and asks.** In a script, add `-y`.
> - **A damaged `.sopsy.yml` or `.sopsy.sha` stops more commands.** Correct the file, or run `sopsy doctor` to accept an edit made by hand. `decrypt` and `run` still work.
>   - `init` and `recipient keygen` stop when `.sopsy.yml` does not load. `init` used to replace it, and `keygen` ignored its key policy.
>   - A setting given twice in one section, or a whole number beyond 64 bits, is an error even where sopsy does not know the setting.
>   - A `.sopsy.sha` that cannot be read is an error. It used to count as missing.
>
> **Tools and scripts**
>
> - **`-y`/`--yes` and `SOPSY_ASSUME_YES` now also upgrade `age`, `age-plugin-yubikey` and `age-plugin-se`,** not only `sops`, when they are too old for the key at hand. Homebrew does it, or Cargo for an `age-plugin-yubikey` it installed, which compiles for minutes. To keep your versions, leave both out: `SOPSY_ASSUME_YES=0` counts as a yes too. See [Outdated tools](docs/key-stores.md#outdated-tools).
> - **`sopsy deps` and `init` install a missing `age-plugin-yubikey` with Cargo** when Cargo's `bin` comes before Homebrew's on `PATH`. To avoid compiling it, run `brew install age-plugin-yubikey` first.
> - **`sopsy deps --check` can fail where it passed:** on Linux without `age-plugin-se`, and wherever a tool is missing or too old for a key the repository lists. Run `sopsy deps` first.
> - **While the 1Password app runs, its command-line tool `op` counts as a dependency.** If it is missing, `sopsy deps --check` fails, and `sopsy deps -y` and `sopsy init -y` install `1password-cli` with Homebrew without asking. Run `sopsy deps` first, or quit the app before `--check` or `-y`.
> - **`sopsy deps --dry-run` exits non-zero where the real run would fail,** for example without Homebrew.
> - **Ctrl-C or Esc at an upgrade prompt ends the command.** It used to count as a no. Answer no to go on with the older tool.
>
> **Breaking changes between 2.2.0 → 2.3.0**
>
> - **New software and portable keys are post-quantum by default.** With sops 3.12.0+ and age 1.3.0+, sopsy asks `age-keygen` for hybrid ML-KEM-768 + X25519 keys: an `age1pq1…` recipient of about 2,000 characters and an `AGE-SECRET-KEY-PQ-1…` secret. This covers the `keychain` and `file` stores and the break-glass and CI keys. Every member then needs sops 3.12.0 or newer to encrypt, edit or re-key. Pass `--no-pq` for a classic key. Existing classic keys and repositories keep working unchanged. See [Post-quantum keys need sops 3.12.0](docs/key-stores.md#post-quantum-keys-need-sops-3120).
> - **sopsy checks the sops version before every command, and may upgrade it.** When sops is older than 3.12.0 and Homebrew installed it, sopsy offers `brew upgrade sops` first: it asks at a terminal, and upgrades without asking only under `-y`/`--yes` (or `SOPSY_ASSUME_YES=1`). A run with neither (CI without `-y`, `sopsy decrypt` piped into another program, direnv) never upgrades: it warns on stderr, and new keys fall back to classic X25519. Homebrew's output goes to stderr.
>
> **Breaking changes between 2.1.1 → 2.2.0**
>
> - **sopsy works on real files only.** A symlink is refused with an error that names the link and its target. This covers a file you pass to a command, an `-o`/`-w` destination, the repository's `.sopsy.yml`, `.sopsy.sha`, `.sops.yaml` and `.gitignore`, and every encrypted file that membership changes or `rotate-data-key` would re-key. Replace each link with the real file. A `.sops.yaml` outside every repository, such as `~/.sops.yaml`, may be a symlink. See [Why sopsy works on real files only](docs/how-it-works.md#why-sopsy-works-on-real-files-only).
> - **`--force` flags are renamed to name what they allow:** `recipient break-glass` / `recipient ci --overwrite`, `init --overwrite` (replace existing setup files) and `init --allow-ancestor-repo` (run when the repository root is a parent directory), `approve --allow-expired`. `--force` is no longer accepted.
> - **`--[no-]external-symlinks` is removed.** Scripts that pass it now fail with an unknown-flag error. Hard-linked files found while re-keying are always skipped, with a note.
> - **`sopsy check` has a ninth invariant:** a symlinked encrypted file, or a symlinked directory a glob reaches one through, fails it, so CI that passed on 2.1 can now fail.
>
> **Breaking changes between 2.1.0 → 2.1.1**
>
> - **`sopsy check` has an eighth invariant:** a tracked plaintext backup (`FILE.YYYY-MM-DD.HHMMSS.bak`) fails it.
> - **Creation-rule regexes match what sops does.** A `path_regex` that Go reads differently (a `^` or `$` in the middle, a leading `*`, `a**`, a trailing `\`) now makes the rules unfollowable. `recipient remove`, `recipient rotate` and `rotate-data-key` then refuse without `-y`.
>
> **Breaking changes between 2.0.1 → 2.1.0**
>
> - **`decrypt` and `run` refuse a file that is not SOPS-encrypted** (plaintext, or a raw age file).
> - **Re-keying follows `.sops.yaml`.** When its rules cannot be followed, `recipient remove`, `recipient rotate` and `rotate-data-key` refuse without `-y`.
> - **`sopsy check` judges every tracked `*.encrypted` file.** One that no creation rule covers fails `unmatched-rule`.
> - **`set` refuses an empty value on piped stdin.** `set -y` with no value fails at once instead of waiting for input. `sopsy set KEY ""` still stores an empty value.
> </details>

______________________________________________________________________

## Table of Contents

- [What it is](#what-it-is)
- [Philosophy](#philosophy)
- [Features](#features)
- [Compatible Hardware](#compatible-hardware)
- [Prerequisites](#prerequisites)
- [Install](#install)
- [Quick Start](#quick-start)
- [Commands](#commands)
- [Documentation](#documentation)
- [Scope and roadmap](#scope-and-roadmap)
- [Further reading](#further-reading)

## What it is

`sopsy` is a small, fast, colorful Rust CLI that makes it delightful to keep encrypted secrets in Git. It bootstraps a repository in minutes, generates hardware-backed identities in the macOS **Secure Enclave** or on a **YubiKey** (macOS and Linux), manages the team's recipients, and ships a CI gate that fails the build when a plaintext secret file, such as `.env`, is tracked.

> [!NOTE]
>
> **sopsy does not replace SOPS. It makes SOPS delightful.** SOPS remains the encryption engine; `age` remains the cryptography; your hardware (a Mac's Secure Enclave or a YubiKey) holds the private key. sopsy orchestrates and enhances them with safe defaults, great diagnostics, and a scriptable interface.

`sopsy` combines **SOPS**, **age**, **age-plugin-se** and **age-plugin-yubikey** into a seamless, hardware-protected way to encrypt application secrets that can be safely committed to a repository. It is built for developer settings and API keys, but works equally well for staging and production secrets.

The killer property: the secret values live in Git in *encrypted* form, while the private key that can decrypt them stays in hardware you hold.

Each member's private key lives in one of four **key stores**, strongest first. A repository lists the stores its members may use, in order of preference (`sopsy init --allow-stores`), and `--store auto` picks the first one that works on your machine (see [How sopsy picks a key store](docs/key-stores.md#how-sopsy-picks-a-key-store)). The default is hardware only (Secure Enclave, then YubiKey); to accept the weaker keychain as well, pass `--allow-stores any` or a list that adds the `software` group, such as `onchip,exthardware,software`. The list replaces the default, so `--allow-stores software` alone accepts only the keychain and 1Password:

| Store      | Where the key lives                                  | Unlocked by                     | Details                                                                |
| ---------- | ---------------------------------------------------- | ------------------------------- | ---------------------------------------------------------------------- |
| `enclave`  | The Secure Enclave of a Mac: Apple Silicon, or Intel with a T2 chip | Touch ID (or none, if chosen)   | [Secure Enclave](docs/key-stores.md#the-secure-enclave-security-model) |
| `yubikey`  | A PIV slot on a YubiKey (works on Intel Macs, Linux) | PIN once per session, a touch   | [YubiKey keys](docs/key-stores.md#yubikey-keys)                        |
| `keychain` | The macOS Keychain or the Linux Secret Service       | Your login session              | [Keychain keys](docs/key-stores.md#keychain-keys)                      |
| `1password` | Your own 1Password vault. Only `--store 1password` picks it, never `auto` | The 1Password app (Touch ID)  | [1Password keys](docs/key-stores.md#1password-keys)                    |

The hardware stores never let the private key out, with one exception: an `age1tagpq1…` YubiKey key has a P-256 half that never leaves, but the seed of its post-quantum half can be read off the YubiKey, with the PIN, or without one if the PIN policy is `never` ([details](docs/key-stores.md#which-yubikey-key-types-sopsy-makes)). The keychain is for machines with neither, and sopsy warns when it uses it. No store writes your private key to disk in plaintext.

A new Secure Enclave key is **post-quantum** too, on macOS 26 with `age-plugin-se` 0.3.0: hybrid ML-KEM-768 + P-256, with both halves inside the Enclave. See [its key types](docs/key-stores.md#which-secure-enclave-key-types-sopsy-makes).

Software and portable keys (`keychain`, `1password`, break-glass and CI) are **post-quantum** by default: hybrid ML-KEM-768 + X25519, which needs sops 3.12.0 or newer. sopsy checks sops before most commands and can upgrade it with `brew upgrade sops`; `--no-pq` makes a classic X25519 key. See [Post-quantum keys need sops 3.12.0](docs/key-stores.md#post-quantum-keys-need-sops-3120).

Secrets reach your programs without a plaintext file: `sopsy run` puts them in one command's environment, `sopsy dotenv decrypt` prints safe `export` lines for direnv, and `sopsy dotenv run` hands them to a `/bin/sh` command line that can expand `$NAME`, with the inherited environment filtered by the allow and disallow lists in `.sopsy.yml`.

## Philosophy

- **Sopsy does not replace SOPS** - it orchestrates and enhances it. That keeps the scope crisp and the maintenance burden low.
- **Opinionated, safe defaults** - the right thing should be the easy thing. Plaintext `.env` files are gitignored automatically; a CI gate stops mistakes.
- **Fully scriptable** - every interactive prompt has an equivalent flag, so the same tool serves a human at a terminal and an unattended CI job.
- **Great diagnostics** - `sopsy doctor` produces a report you can paste straight into a GitHub issue.

## Features

- **Secure Enclave-backed identities** - on a Mac with Apple Silicon or a T2 chip, the private key is bound to the chip, protected by Touch ID, and impossible to exfiltrate.
- **YubiKey-backed identities** - the private key lives in a YubiKey PIV slot (via `age-plugin-yubikey`), works on Intel Macs and Linux, and needs your PIN and a touch to decrypt.
- **Key stores and repo policy** - Secure Enclave, YubiKey, OS keychain or 1Password; `sopsy init --allow-stores` decides which ones members may use (default: hardware only).
- **Repository bootstrap** - one command writes `.sops.yaml`, `.env.example`, an encrypted `.env.encrypted`, `.gitignore` safety rules, and `.sopsy.yml`.
- **`doctor` health checks** - the platform, the external tools, which key stores this machine can use and which one `auto` would pick, repo health, and a break-glass reminder.
- **`edit`** - open an encrypted file in your editor through SOPS, with nicer errors and automatic file-type detection (including `dotenv`).
- **Self-service onboarding** - newcomers `sopsy join` to generate a key and request access via a pull request; any active member `sopsy approve`s them.
- **A built-in audit trail** - every member carries their full name, `username`, when they requested access (`requested_at`), and who granted it and when (`approved_by` as `"Grace Hopper (grace)"`, `approved_at`). `sopsy recipient list` shows it all in one table.
- **Recipient management** - add, remove, and list the people (and machines) who can decrypt.
- **`encrypt`/`decrypt`** - one-shot encrypt/decrypt of `.env`/YAML/JSON/INI files to stdout (or `-o`), for scripts and process wrappers. For `direnv`, use `sopsy dotenv decrypt`.
- **`run`** - decrypt into one command's environment, with nothing written to disk; exit codes and signals are the command's own.
- **`dotenv`** - `sopsy dotenv decrypt` prints single-quoted `export` lines that are safe to `eval` in `.envrc`; `sopsy dotenv run` runs a `/bin/sh` command line with the values sourced, so it can expand `$NAME`, and passes on only the inherited variables `.sopsy.yml`'s allow and disallow lists permit.
- **Post-quantum keys by default** - new `keychain`, `1password`, break-glass and CI keys are hybrid ML-KEM-768 + X25519 (`--pq` insists, `--no-pq` makes a classic key). They need sops 3.12.0+, which sopsy checks before most commands and can upgrade with `brew upgrade sops`.
- **One-value edits and data-key rotation** - `sopsy set` / `unset` change one value without an editor (the value travels on stdin); `sopsy rotate-data-key` re-encrypts every file under a new data key.
- **Break-glass ceremony** - `sopsy recipient break-glass` generates a portable emergency key, hands it off for offline storage, then deletes the local copy.
- **CI decryption ceremony** - `sopsy recipient ci` gives your pipeline a portable decryption key: one CI secret (`SOPS_AGE_KEY`) and your workflows can decrypt. The key goes straight into your CI's secret store (`--pipe-to 'gh secret set SOPS_AGE_KEY'`), never to disk - [CI setup guide](docs/ci.md).
- **Config integrity checksum** - `.sopsy.sha` (SHA-256 of `.sopsy.yml` + the admin public key) is refreshed on every write and verified on every read, so hand edits are surfaced instead of silently trusted; `sopsy doctor` repairs it.
- **SOPS key rotation** - every membership change re-wraps the existing secrets via `sops updatekeys`.
- **Safe defaults & a CI gate** - `sopsy check` enforces nine hygiene invariants and exits non-zero on any violation.
- **A list of your projects** - sopsy notes, on your machine only, the folders you use it in, so a later release can rotate your key in all of them. It holds no secrets; `SOPSY_REMEMBER_PROJECTS=0` turns it off ([details](docs/how-it-works.md#the-list-of-your-projects)).
- **`--git` staging** - a global flag that `git add`s exactly the files a command changed and prints ready-to-paste commit/push/PR instructions ([details](docs/commands.md#global-flags)).
- **Readable, colorful output** - key moments (init complete, members approved, ceremony hand-offs, check failures) render as full-width colored banners; with `--no-color`, pipes, or `NO_COLOR` they degrade to plain bordered boxes so logs stay clean.

______________________________________________________________________

## Compatible Hardware

| Your hardware | Can it hold a sopsy key? |
| --- | --- |
| Mac with Apple Silicon, macOS 26 or newer | **yes**, in the Secure Enclave, with a post-quantum key |
| Mac with Apple Silicon on macOS 13 to 15, or Intel Mac with a T2 chip | **yes**, in the Secure Enclave, once `age-plugin-se` is [installed by hand](docs/key-stores.md#installing-the-plugin-by-hand) |
| YubiKey 5 series, YubiKey 4 series | **yes**, on macOS and Linux |
| YubiKey 5 FIPS series, YubiKey Bio - Multi-protocol Edition | has what sopsy needs, not tried |
| YubiKey Bio - FIDO Edition, Security Key series | **no**, they have no PIV |
| YubiKey NEO | **no**, the plugin does not support it |

A YubiKey holds several separate applications, and sopsy needs the one called **PIV**. One that only signs you in to websites is not enough. See [what a YubiKey needs, and the full chart](docs/key-stores.md#which-yubikeys-work).

Without such hardware, sopsy can keep your key in the [OS keychain](docs/key-stores.md#keychain-keys) or in [1Password](docs/key-stores.md#1password-keys), if your repository allows it.

## Prerequisites

`sopsy` runs on **macOS** (Apple Silicon and Intel) and **Linux** (x86_64 and arm64). It orchestrates a few external tools, all installable with [Homebrew](https://brew.sh). `sopsy deps` installs whichever are missing, and `sopsy init` runs the same step first (it asks; with `-y` it just installs):

```bash
sopsy deps
# or by hand:
brew install sops age age-plugin-se age-plugin-yubikey ykman   # age-plugin-se: Linux, or Apple Silicon on macOS 26+
```

> [!TIP]
>
> If you installed sopsy via `brew install kigster/tap/sopsy`, these are pulled in automatically - you can skip this section.

| Tool                 | Purpose                                                          |
| -------------------- | ---------------------------------------------------------------- |
| `sops`               | The encryption engine sopsy drives for every crypto op.          |
| `age`                | The modern encryption library SOPS uses under the hood.          |
| `age-plugin-se`      | Secure Enclave keys on a Mac with Apple Silicon or a T2 chip; on Linux, encrypts to them. |
| `age-plugin-yubikey` | YubiKey-backed `age` identities (PIV slot, PIN + touch).         |
| `ykman`              | YubiKey Manager; sets a separate PUK, tells if a key has PIV.    |
| `git`                | sopsy is repository-aware (already present on most Macs).        |

> [!IMPORTANT]
>
> Your private key lives in a **key store**: the Secure Enclave, a YubiKey, the OS keychain or 1Password. `--store auto` (the default) picks the first store your repository allows and your machine supports; `sopsy doctor` shows which one that is. Details: [How sopsy picks a key store](docs/key-stores.md#how-sopsy-picks-a-key-store).

New software and portable keys are post-quantum, and every member needs **sops 3.12.0 or newer** to encrypt, edit or re-key a file that lists one. sopsy checks the installed sops before every command except `doctor`, `deps`, `keys` and `completion`, and offers to upgrade it when Homebrew installed it. Details: [Post-quantum keys need sops 3.12.0](docs/key-stores.md#post-quantum-keys-need-sops-3120).

> [!TIP]
>
> Not sure what's installed? Run `sopsy doctor` - it prints exactly which tools were found on your `PATH` and where.

## Install

### Homebrew (recommended)

```bash
brew install kigster/tap/sopsy
```

This is the simplest path: it installs a **prebuilt binary** (no Rust toolchain required) **and** pulls the tools sopsy orchestrates - `sops`, `age`, `age-plugin-yubikey`, `ykman` and, on macOS 26 or newer, `age-plugin-se` - automatically, on macOS and on Linux (Homebrew on Linux). On Linux the formula installs `age-plugin-se` too, which encrypts to a teammate's `age1se1…` key. You can skip the [Prerequisites](#prerequisites) step.

> [!IMPORTANT]
>
> **If your Homebrew enforces tap trust** (the `HOMEBREW_REQUIRE_TAP_TRUST` environment variable is set), third-party formulae like this one must be trusted before Homebrew will load them. Trust the tap and the formula once, before installing:
>
> ```bash
> brew trust --tap kigster/tap
> brew trust --formula kigster/tap/sopsy
> brew install kigster/tap/sopsy
> ```
>
> The trust is recorded against the formula you approved, so **when a new sopsy version is released you must re-run the `brew trust` command before upgrading**:
>
> ```bash
> brew trust --formula kigster/tap/sopsy && brew upgrade sopsy
> ```
>
> Without the re-trust, `brew upgrade sopsy` fails to load the updated formula. If `HOMEBREW_REQUIRE_TAP_TRUST` is not set on your machine, none of this applies and plain `brew install`/`brew upgrade` works as usual.

### From crates.io (requires Rust)

```bash
cargo install sopsy
```

You'll still need `sops`, `age`, and `age-plugin-se` or `age-plugin-yubikey` for a hardware key on your `PATH` (see [Prerequisites](#prerequisites), or run `sopsy deps`).

### Docker (Linux, amd64 and arm64)

To try sopsy, or run it in CI, without installing anything, run `docker build -t sopsy - < Dockerfile` in a clone of this repository: see [sopsy in Docker](docs/docker.md).

### From source

```bash
git clone https://github.com/kigster/sopsy.git
cd sopsy
cargo build --release
# binary at ./target/release/sopsy
```

______________________________________________________________________

## Quick Start

```bash
# 1. Start (or enter) a git repository.
git init my-app && cd my-app

# 2. Bootstrap everything: tools check, a hardware identity (Secure Enclave or YubiKey), config files.
sopsy init

# 3. Put real secrets in. sopsy decrypts to your editor and re-encrypts on save.
sopsy edit .env.encrypted

# 4. Verify hygiene before you commit (also your CI command).
sopsy check

# 5. Commit the *encrypted* artifacts. Plaintext .env is already gitignored.
git add .sops.yaml .sopsy.yml .sopsy.sha .env.example .env.encrypted .gitignore
git commit -m "Add encrypted secrets managed by sopsy"
```

> [!CAUTION]
>
> Never `git add .env` or any plaintext secret. `sopsy init` configures `.gitignore` to prevent this, and `sopsy check` will fail the build if a plaintext secret is ever tracked - but the first line of defense is you.

The `sopsy init` run prints your **public recipient** prominently. That string (`age1tagpq1...` for a Secure Enclave or YubiKey key, `age1se1...` or `age1yubikey1...` for a classic one) is what your teammates and admins need to grant you access - it is safe to share. The matching private key **never leaves the hardware**, with one exception: of a YubiKey's `age1tagpq1...` key only the P-256 half never leaves. The seed of its post-quantum half can be read off the YubiKey, with the PIN, or without one if the PIN policy is `never`.

> [!TIP]
>
> **Joining a repo someone else bootstrapped?** Don't run `init`. Run `sopsy join <your-name>` to generate your key and record a pending request, open a pull request, and ask any current member to run `sopsy approve <your-name>`. See the [Member guide](docs/guide-member.md).

______________________________________________________________________

## Commands

The CLI is `clap`-based, so `sopsy --help` and `sopsy <command> --help` are always authoritative. Every interactive prompt has an equivalent flag. The [command reference](docs/commands.md) covers each one in full, with the [global flags](docs/commands.md#global-flags) (`-y`, `--no-color`, `-v`, `--git`) and the [environment variables](docs/commands.md#environment-variables) sopsy reads.

| Command | Purpose |
| --- | --- |
| [`sopsy init`](docs/commands.md#sopsy-init) | Bootstrap a repository: tools, your key, `.sops.yaml`, `.sopsy.yml`, `.gitignore` rules and an encrypted `.env.encrypted`. |
| [`sopsy doctor`](docs/commands.md#sopsy-doctor) | Print a health report of the machine, its key stores, the tools and the repository; repairs `.sopsy.sha`. |
| [`sopsy edit`](docs/commands.md#sopsy-edit) | Edit an encrypted file in your editor through `sops`. |
| [`sopsy join`](docs/commands.md#sopsy-join) (`request-access`) | Generate your key and record a pending request to join. |
| [`sopsy approve`](docs/commands.md#sopsy-approve) | Approve pending members and re-key the secrets for them. |
| [`sopsy recipient add` / `remove` / `list`](docs/commands.md#sopsy-recipient) | Manage who can decrypt, and re-key the secrets after each change. |
| [`sopsy recipient keygen`](docs/commands.md#recipient-keygen) | Generate a key in any store without changing the repository. |
| [`sopsy recipient rotate`](docs/commands.md#recipient-rotate) | Swap your key for a new one under the same name, and re-key. |
| [`sopsy recipient break-glass`](docs/commands.md#recipient-break-glass) | Create the offline emergency key in one guided ceremony. |
| [`sopsy recipient ci`](docs/commands.md#recipient-ci) | Give a CI pipeline its own portable decryption key. |
| [`sopsy encrypt` / `decrypt`](docs/commands.md#sopsy-encrypt--sopsy-decrypt) | Encrypt or decrypt one file, to stdout or a file. |
| [`sopsy types`](docs/commands.md#sopsy-types) | List the file types sopsy understands, for `--type`. |
| [`sopsy check`](docs/commands.md#sopsy-check) | The CI gate: nine hygiene invariants, no keys needed. |
| [`sopsy run`](docs/commands.md#sopsy-run) | Run a command with the secrets in its environment; nothing on disk. |
| [`sopsy dotenv decrypt` / `run`](docs/commands.md#sopsy-dotenv) | Print safe `export` lines for direnv, or run a `/bin/sh` command line with the secrets. |
| [`sopsy set` / `unset`](docs/commands.md#sopsy-set--sopsy-unset) | Change or remove one value without an editor. |
| [`sopsy rotate-data-key`](docs/commands.md#sopsy-rotate-data-key) | Re-encrypt files under a new data key, for the same recipients. |
| [`sopsy keys restore`](docs/commands.md#sopsy-keys) | Restore your keys file from one of the backups sopsy makes of it. |
| [`sopsy yubikey` / `enclave`](docs/commands.md#sopsy-yubikey--sopsy-enclave) | Pass arguments straight to `age-plugin-yubikey` or `age-plugin-se`. |
| [`sopsy deps`](docs/commands.md#sopsy-deps) | Install the external tools with Homebrew or Cargo; `--upgrade` brings them all to their latest release. |
| [`sopsy completion`](docs/commands.md#sopsy-completion) | Print a shell completion script. |

## Documentation

| Document | What it covers |
| --- | --- |
| [How sopsy works](docs/how-it-works.md) | The [encryption and team onboarding flow](docs/how-it-works.md#encryption--team-onboarding-flow), the architecture, the `init` bootstrap flow, how encryption flows, the files sopsy manages, the list of your projects, and why it works on real files only. |
| [Key stores](docs/key-stores.md) | How sopsy picks a key store; Secure Enclave, YubiKey, keychain and 1Password keys; moving off the old `file` store; break-glass keys; post-quantum keys. |
| [Team scenarios](docs/team-scenarios.md) | One team, several key stores: the repository's store policy, and cutting down Touch ID and PIN prompts across worktrees with direnv. |
| [Command reference](docs/commands.md) | Every command and flag, the global flags and the environment variables. |
| [sopsy in Docker](docs/docker.md) | The image with sopsy and its tools: using it on Linux and in CI, keys, and file ownership. |
| [Using sopsy in CI](docs/ci.md) | The `sopsy check` gate, and decrypting secrets in a pipeline with `sopsy recipient ci`. |
| [Member guide](docs/guide-member.md) | Joining a sopsy-managed repo with `sopsy join`, day-to-day workflow, and troubleshooting. |
| [Owner guide](docs/guide-owner.md) | Bootstrapping, break-glass, the join/approve membership lifecycle, and offboarding. |
| [Design decisions](docs/decisions/) | Why sopsy picks key stores, discovers encrypted files, makes post-quantum keys and parses dotenv files the way it does, and the project's stack. |

______________________________________________________________________

## Scope and roadmap

`sopsy` runs on macOS and Linux, and `sopsy check` and CI decryption via `recipient ci` work on any Linux runner. Members can keep their key in the Secure Enclave, a YubiKey, the OS keychain (macOS Keychain or Linux Secret Service) or 1Password, and a repository restricts which of those it accepts (`key_policy.allowed`; hardware only by default). Deliberately **out of scope** until requested: TPM, KMS, HashiCorp Vault, a native-Rust SOPS, and a Ratatui TUI.

## Further reading

- Repository: <https://github.com/kigster/sopsy>
- Crate: <https://crates.io/crates/sopsy>
- [SOPS](https://github.com/getsops/sops) · [age](https://github.com/FiloSottile/age) · [age-plugin-se](https://github.com/remko/age-plugin-se) · [age-plugin-yubikey](https://github.com/str4d/age-plugin-yubikey)
