# `sopsy` - the missing developer experience for [SOPS](https://github.com/getsops/sops)

[![crates](https://img.shields.io/crates/v/sopsy?logo=rust&style=flat-square&color=E05D44)](https://crates.io/crates/sopsy) [![CI](https://github.com/kigster/sopsy/actions/workflows/ci.yml/badge.svg)](https://github.com/kigster/sopsy/actions/workflows/ci.yml) [![codecov](https://codecov.io/gh/kigster/sopsy/graph/badge.svg)](https://codecov.io/gh/kigster/sopsy) [![repository](https://img.shields.io/badge/repo-kigster/sopsy-1370D3?style=flat-square&logo=github)](https://github.com/kigster/sopsy) ![License](https://img.shields.io/crates/l/sopsy?style=flat-square&color=1370D3) [![docs](https://img.shields.io/badge/docs-sopsy-1370D3?style=flat-square&logo=rust)](https://docs.rs/crate/sopsy/latest)

Your team’s .env lives encrypted in Git. Developers unlock it with Touch ID or a YubiKey. Sopsy enforces a chain of trust — only existing members can grant access to new ones. No more sending plain text secrets over Slack, or email or USPS.

## Quick Install

```bash
brew install kigster/tap/sopsy      # or: cargo install sopsy
cd my-repo                          # cd into your team's project repo
sopsy init                          # set up your repo and your hardware key
sopsy edit .env.encrypted           # edit secrets, saved encrypted

# pass environment variables from the encrypted dotenv file to a command
sopsy run [ options ] command
```

For instance:

```bash
# e.g., say .env.encrypted (the file sopsy run decrypts by default) holds some API keys.
# --pristine passes the command only those values, without the inherited environment
# (not even PATH).
sopsy run --pristine bash -c "set | grep API_KEY | cut -d '=' -f 1"
ANTHROPIC_API_KEY
OPENAI_API_KEY
```

- Private keys are created in the Secure Enclave chip of an Apple Silicon Mac, or on a YubiKey
- Software storage, such as the macOS Keychain, is also supported
- New teammates run `sopsy join`, and any active member approves them with `sopsy approve`
- `sopsy run` hands secrets to your app without a plaintext file on disk
- `sopsy check` fails CI when a plaintext secret file, such as `.env`, is tracked

sopsy does not replace SOPS. It sits on top of SOPS and age and handles the team side: keys, onboarding, rotation and safety checks.

[Asciicinema Demo](https://asciinema.org/a/IEWV1JX2Qh12mwbs)

![Inline Demo](docs/images/sopsy-key-flow.gif)

These and more features are described and demonstrated at <https://sopsy-cli.dev>.

## Latest Release: Backwards Compatibility

> [!WARNING]
>
> <details>
> <summary><h4>Breaking changes between 2.0.0 → 2.3.0</h4></summary>
>
> **Breaking changes between 2.2.0 → 2.3.0**
>
> - **New software and portable keys are post-quantum by default.** With sops 3.12.0+ and age 1.3.0+, sopsy asks `age-keygen` for hybrid ML-KEM-768 + X25519 keys: an `age1pq1…` recipient of about 2,000 characters and an `AGE-SECRET-KEY-PQ-1…` secret. This covers the `keychain` and `file` stores and the break-glass and CI keys. Every member then needs sops 3.12.0 or newer to encrypt, edit or re-key. Pass `--no-pq` for a classic key. Existing classic keys and repositories keep working unchanged. See [Post-quantum keys need sops 3.12.0](#post-quantum-keys-need-sops-3120).
> - **sopsy checks the sops version before every command, and may upgrade it.** When sops is older than 3.12.0 and Homebrew installed it, sopsy offers `brew upgrade sops` first: it asks at a terminal, and upgrades without asking only under `-y`/`--yes` (or `SOPSY_ASSUME_YES=1`). A run with neither (CI without `-y`, `sopsy decrypt` piped into another program, direnv) never upgrades: it warns on stderr, and new keys fall back to classic X25519. Homebrew's output goes to stderr.
>
> **Breaking changes between 2.1.1 → 2.2.0**
>
> - **sopsy works on real files only.** A symlink is refused with an error that names the link and its target. This covers a file you pass to a command, an `-o`/`-w` destination, the repository's `.sopsy.yml`, `.sopsy.sha`, `.sops.yaml` and `.gitignore`, and every encrypted file that membership changes or `rotate-data-key` would re-key. Replace each link with the real file. A `.sops.yaml` outside every repository, such as `~/.sops.yaml`, may be a symlink. See [Why sopsy works on real files only](#why-sopsy-works-on-real-files-only).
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
- [Demo](#demo)
- [Encryption & Team Onboarding Flow](#encryption--team-onboarding-flow)
- [Prerequisites](#prerequisites)
- [Install](#install)
- [Quick Start](#quick-start)
- [Screenshot](#screenshot)
- [Architecture](#architecture)
- [How encryption flows](#how-encryption-flows)
- [How sopsy picks a key store](#how-sopsy-picks-a-key-store)
- [Team scenarios](#team-scenarios)
- [The Secure Enclave security model](#the-secure-enclave-security-model)
- [YubiKey keys](#yubikey-keys)
- [Keychain keys](#keychain-keys)
- [Plaintext key file](#plaintext-key-file)
- [Break-glass keys](#break-glass-keys)
- [Files sopsy manages](#files-sopsy-manages)
- [Why sopsy works on real files only](#why-sopsy-works-on-real-files-only)
- [Command Reference](#command-reference)
- [Using sopsy in CI](#using-sopsy-in-ci)
- [Environment variables](#environment-variables)
- [Scope and roadmap](#scope-and-roadmap)
- [Further reading](#further-reading)

## What it is

`sopsy` is a small, fast, colorful Rust CLI that makes it delightful to keep encrypted secrets in Git. It bootstraps a repository in minutes, generates hardware-backed identities in the macOS **Secure Enclave** or on a **YubiKey** (macOS and Linux), manages the team's recipients, and ships a CI gate that fails the build when a plaintext secret file, such as `.env`, is tracked.

> [!NOTE]
>
> **sopsy does not replace SOPS. It makes SOPS delightful.** SOPS remains the encryption engine; `age` remains the cryptography; your hardware (a Mac's Secure Enclave or a YubiKey) holds the private key. sopsy orchestrates and enhances them with safe defaults, great diagnostics, and a scriptable interface.


`sopsy` combines **SOPS**, **age**, and **age-plugin-se** into a seamless, hardware-protected way to encrypt application secrets that can be safely committed to a repository. It is built for developer settings and API keys, but works equally well for staging and production secrets.

The killer property: the secret values live in Git in *encrypted* form, while the private key that can decrypt them stays in hardware you hold.

Each member's private key lives in one of four **key stores**, strongest first. A repository lists the stores its members may use, in order of preference (`sopsy init --allow-stores`), and `--store auto` picks the first one that works on your machine (see [How sopsy picks a key store](#how-sopsy-picks-a-key-store)). The default is hardware only (Secure Enclave, then YubiKey); pass `--allow-stores software` or `--allow-stores any` to allow weaker stores:

| Store      | Where the key lives                                    | Unlocked by                    | Details                                               |
| ---------- | ------------------------------------------------------ | ------------------------------ | ----------------------------------------------------- |
| `enclave`  | The Secure Enclave of an Apple Silicon Mac             | Touch ID (or none, if chosen)  | [Secure Enclave](#the-secure-enclave-security-model)  |
| `yubikey`  | A PIV slot on a YubiKey (works on Intel Macs, Linux)   | PIN once per session, a touch  | [YubiKey keys](#yubikey-keys)                         |
| `keychain` | The macOS Keychain or the Linux Secret Service         | Your login session             | [Keychain keys](#keychain-keys)                       |
| `file`     | A plaintext `keys.txt` (mode `0600`)                   | Nothing: anyone who can read it | [Plaintext key file](#plaintext-key-file)             |

The hardware stores never let the private key out. The two software stores are for machines with neither, and sopsy warns when it uses them.

## Philosophy

- **Sopsy does not replace SOPS** - it orchestrates and enhances it. That keeps the scope crisp and the maintenance burden low.
- **Opinionated, safe defaults** - the right thing should be the easy thing. Plaintext `.env` files are gitignored automatically; a CI gate stops mistakes.
- **Fully scriptable** - every interactive prompt has an equivalent flag, so the same tool serves a human at a terminal and an unattended CI job.
- **Great diagnostics** - `sopsy doctor` produces a report you can paste straight into a GitHub issue.

## Features

- **Secure Enclave-backed identities** - on Apple Silicon Macs, the private key is bound to the chip, protected by Touch ID, and impossible to exfiltrate.
- **YubiKey-backed identities** - the private key lives in a YubiKey PIV slot (via `age-plugin-yubikey`), works on Intel Macs and Linux, and needs your PIN and a touch to decrypt.
- **Key stores and repo policy** - Secure Enclave, YubiKey, OS keychain or a plaintext file; `sopsy init --allow-stores` decides which ones members may use (default: hardware only).
- **Repository bootstrap** - one command writes `.sops.yaml`, `.env.example`, an encrypted `.env.encrypted`, `.gitignore` safety rules, and `.sopsy.yml`.
- **`doctor` health checks** - the platform, the external tools, which key stores this machine can use and which one `auto` would pick, repo health, and a break-glass reminder.
- **`edit`** - open an encrypted file in your editor through SOPS, with nicer errors and automatic file-type detection (including `dotenv`).
- **Self-service onboarding** - newcomers `sopsy join` to generate a key and request access via a pull request; any active member `sopsy approve`s them.
- **A built-in audit trail** - every member carries their full name, `username`, when they requested access (`requested_at`), and who granted it and when (`approved_by` as `"Grace Hopper (grace)"`, `approved_at`). `sopsy recipient list` shows it all in one table.
- **Recipient management** - add, remove, and list the people (and machines) who can decrypt.
- **`encrypt`/`decrypt`** - one-shot encrypt/decrypt of `.env`/YAML/JSON/INI files to stdout (or `-o`), ideal for `direnv` and process wrappers.
- **Break-glass ceremony** - `sopsy recipient break-glass` generates a portable emergency key, hands it off for offline storage, then deletes the local copy.
- **CI decryption ceremony** - `sopsy recipient ci` runs the same guided flow to give your pipeline a portable decryption key: one CI secret (`SOPS_AGE_KEY`) and your workflows can decrypt - [setup guide below](#using-sopsy-in-ci).
- **Config integrity checksum** - `.sopsy.sha` (SHA-256 of `.sopsy.yml` + the admin public key) is refreshed on every write and verified on every read, so hand edits are surfaced instead of silently trusted; `sopsy doctor` repairs it.
- **SOPS key rotation** - every membership change re-wraps the existing secrets via `sops updatekeys`.
- **Safe defaults & a CI gate** - `sopsy check` enforces nine hygiene invariants and exits non-zero on any violation.
- **`--git` staging** - a global flag that `git add`s exactly the files a command changed and prints ready-to-paste commit/push/PR instructions ([details](#global-flags)).
- **Readable, colorful output** - key moments (init complete, members approved, ceremony hand-offs, check failures) render as full-width colored banners; with `--no-color`, pipes, or `NO_COLOR` they degrade to plain bordered boxes so logs stay clean.

## Demo

> [!IMPORTANT]
>
> Watch the demo of sopsy in action in the site's [animation simulation](https://sopsy-cli.dev/#demo) or the [terminal demo](https://sopsy-cli.dev/start/#demo).

______________________________________________________________________

## Encryption & Team Onboarding Flow

Sopsy's killer feature (besides decryption gated by hardware: Touch ID, or a YubiKey PIN and touch) is the fact that each developer on the team must be onboarded to be allowed to decrypt the secrets file. This means that a random person who acquires your repo with all the encrypted files in it can never decrypt the file, since they have not been officially admitted into the select group of decryptors.

The first encryptor is considered the **prime** encryptor, and they are also given the "break-glass" in-case-of-emergency pair of private and public keys to be placed in some exec-only 1Password Vault, because you should hopefully never need those keys unless somehow all of the laptops were stolen from the company.

The next person must request to join with `sopsy join "First Last"` or its synonym `sopsy request-access "Full Name"`.

By default, a key minted in the Secure Enclave requires Touch ID every time it's used, and a YubiKey key asks for a touch (and its PIN once per session). This is good security but may get old if you are using, say, `direnv` or many windows with your project there. If you prefer to trade the security of your thumb for convenience, pass `-t` / `--without-touch-id` to `sopsy join`: the Enclave key is made with `--access-control none`, the YubiKey key with touch policy `never` (its PIN stays). The private key still never leaves the device. The example below uses a Mac; on a machine without a Secure Enclave, `sopsy join` puts the key on a plugged-in YubiKey instead:

```bash
# Alan Turing's MacBook:
git fetch
git checkout main
git checkout -b sopsy/add/alan-turing

# standard request to join, will require Touch ID (or a YubiKey touch)
# on every decryption
sopsy request-access "Alan Turing"

# or the alias:
sopsy join "Alan Turing"

# And in this request to join, the private key is still in hardware,
# but no Touch ID or YubiKey touch is required to decrypt
sopsy join "Alan Turing" --without-touch-id
# (equivalent, forwarding the raw age flag)
sopsy join "Alan Turing" -- --access-control none

git add -A .
git commit -m 'Requesting access to the .env.encrypted'
git push origin sopsy/add/alan-turing
# create a PR

# ---------------------------------------------------------
# Alan's Manager or the "Prime Radiant", or any existing
# already approved engineer, on their MacBook:
git fetch
git checkout sopsy/add/alan-turing
sopsy approve "Alan Turing"
# or simply like so - this will allow you to interactively
# approve or deny every pending request on that branch.
sopsy approve
....
git add -A .
git commit -m 'Approving Alan Turing for encryption'
git push

# Either Alan, or the manager or anyone else:
# merges the PR to the main branch. Now they can decrypt the file.
```

The same flow in short:

```mermaid
sequenceDiagram
    actor New as Alan (newcomer)
    actor Member as Any active member
    participant Repo as Git branch / PR
    New->>New: sopsy join "Alan Turing"<br/>(key generated in the Secure Enclave or on a YubiKey)
    New->>Repo: push .sopsy.yml with a pending entry
    Member->>Repo: check out the branch
    Member->>Member: sopsy approve "Alan Turing"<br/>(Touch ID or YubiKey, sops updatekeys)
    Member->>Repo: push .sops.yaml + re-wrapped secrets
    Repo-->>New: PR merged - Alan can decrypt
```

Here is the full sequence diagram with not one but two people using the same branch to add themselves for approval (NOTE: to encrypt `.env` you would run `sopsy encrypt .env -o .env.encrypted`).

![sopsy-workflow](docs/sopsy-workflow.png)

______________________________________________________________________

## Prerequisites

`sopsy` runs on **macOS** (Apple Silicon and Intel) and **Linux** (x86_64 and arm64). It orchestrates a few external tools, all installable with [Homebrew](https://brew.sh). `sopsy deps` installs whichever are missing, and `sopsy init` runs the same step first (it asks; with `-y` it just installs):

```bash
sopsy deps
# or by hand:
brew install sops age age-plugin-se age-plugin-yubikey ykman   # age-plugin-se: Apple Silicon only
```

> [!TIP]
>
> If you installed sopsy via `brew install kigster/tap/sopsy`, these are pulled in automatically - you can skip this section.

| Tool                 | Purpose                                                          |
| -------------------- | ---------------------------------------------------------------- |
| `sops`               | The encryption engine sopsy drives for every crypto op.          |
| `age`                | The modern encryption library SOPS uses under the hood.          |
| `age-plugin-se`      | Secure Enclave-backed `age` identities (Apple Silicon).          |
| `age-plugin-yubikey` | YubiKey-backed `age` identities (PIV slot, PIN + touch).         |
| `ykman`              | YubiKey Manager; sets a PUK separate from the PIN.               |
| `git`                | sopsy is repository-aware (already present on most Macs).        |

> [!IMPORTANT]
>
> Your private key lives in a **key store**. `--store auto` (the default) picks the first allowed store your machine supports:
>
> | Store      | Kind      | Where the private key lives                                   |
> | ---------- | --------- | ------------------------------------------------------------- |
> | `enclave`  | hardware  | Apple Secure Enclave (Apple Silicon); never leaves the chip   |
> | `yubikey`  | hardware  | A YubiKey PIV slot; never leaves the key                      |
> | `keychain` | software  | macOS Keychain / Linux Secret Service, encrypted at rest      |
> | `file`     | plaintext | `keys.txt` (mode `0600`); last resort, with a loud warning    |
>
> `sopsy init` records a hardware-only policy by default (`onchip,exthardware`). `--allow-stores yubikey,keychain` (or the groups `onchip`, `exthardware`, `software`) changes that, and its order is also the order `auto` tries; `--allow-stores any` (or `all`) records no restriction. `SOPSY_PRIVATE_KEY_STORE_PRIORITY` reorders or narrows that list for you personally. `sopsy doctor` shows what is available here and which store `auto` would use. Details: [How sopsy picks a key store](#how-sopsy-picks-a-key-store).

> [!TIP]
>
> Not sure what's installed? Run `sopsy doctor` - it prints exactly which tools were found on your `PATH` and where.

### Post-quantum keys need sops 3.12.0

Since age 1.4.0, `age-keygen` makes **post-quantum hybrid** keys (ML-KEM-768 + X25519) by default: an `age1pq1…` public key and an `AGE-SECRET-KEY-PQ-1…` private key. sops reads them from **3.12.0** on; an older sops fails to encrypt, edit or re-key a file with such a recipient.

sopsy checks the installed sops before every command except `doctor` and `deps`, which report it, and `completion` (one `sops --version`, about 10 ms, no network):

- **Homebrew installed sops:** sopsy offers `brew upgrade sops`. It asks at a terminal, and upgrades without asking only under `-y`/`--yes` (or `SOPSY_ASSUME_YES=1`). Without a terminal and without `-y` (a pipe, direnv, a git hook) it never upgrades. Homebrew's output goes to stderr, so the output of `sopsy decrypt` stays clean for whatever reads it.
- **sops came from elsewhere, you decline, or there is no terminal and no `-y`:** sopsy warns on stderr and carries on. New `keychain`, `file`, break-glass and CI keys are then **classic X25519** (`age-keygen -pq=false`), which every sops reads. If the repository's `.sops.yaml` already lists a post-quantum recipient, the warning says what will fail.

Every command that generates a `keychain`, `file`, break-glass or CI key takes `--pq` / `--no-pq`:

| Flags | Key |
| --- | --- |
| neither | Post-quantum when sops reads it (3.12.0+) and age makes it (1.3.0+); classic X25519 otherwise, with a warning naming the tool to upgrade. |
| `--pq` | Post-quantum, or an error naming what to upgrade. |
| `--no-pq` | Classic X25519, which every sops reads: for a team whose members cannot upgrade sops yet. |

**Existing repositories keep working.** Classic and post-quantum recipients mix freely in one `.sops.yaml`: sops wraps the data key for each, so a classic key still decrypts after a post-quantum member is approved. Nothing is migrated; rotate a key to post-quantum with `sopsy recipient rotate` when you choose to.

`sopsy doctor` reports whether your sops reads post-quantum keys, and `sopsy deps` offers to upgrade it. `sopsy deps --check` fails on an old sops only in a repository whose `.sops.yaml` already lists a post-quantum recipient; elsewhere it warns, because an old sops still reads classic keys. Hardware keys (`enclave`, `yubikey`) are unaffected: their plugins make their own key types. `--pq` together with `--store enclave` or `--store yubikey` is refused; when sopsy picks a hardware store itself, `--pq` only applies to the portable keys (`init`'s break-glass key).

## Install

### Homebrew (recommended)

```bash
brew install kigster/tap/sopsy
```

This is the simplest path: it installs a **prebuilt binary** (no Rust toolchain required) **and** pulls the tools sopsy orchestrates - `sops`, `age`, and, on macOS, `age-plugin-se` - automatically, on macOS and on Linux (Homebrew on Linux). You can skip the [Prerequisites](#prerequisites) step entirely; Homebrew handles them.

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

You'll still need `sops`, `age`, and `age-plugin-se` on your `PATH` (see [Prerequisites](#prerequisites), or run `sopsy deps`).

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

The `sopsy init` run prints your **public recipient** prominently. That string (`age1se1...` for a Secure Enclave key, `age1yubikey1...` for a YubiKey) is what your teammates and admins need to grant you access - it is safe to share. The matching **private key never leaves the hardware**.

> [!TIP]
>
> **Joining a repo someone else bootstrapped?** Don't run `init`. Run `sopsy join <your-name>` to generate your key and record a pending request, open a pull request, and ask any current member to run `sopsy approve <your-name>`. See the [Member guide](docs/guide-member.md).

## Screenshot

The following is a screenshot from the `sopsy init` session on a MacBook Pro:

![init](docs/sopsy-init.png)

______________________________________________________________________

## Architecture

`sopsy` is a thin, well-factored Rust crate: a `clap` CLI dispatches to one module per command, and the commands lean on small helper modules that wrap the external tools. All terminal output and prompting funnels through a single `ui` layer.

```mermaid
flowchart TD
    main["main.rs<br/>exit-code mapping"] --> cli["cli.rs<br/>clap commands + flags"]
    cli --> commands["commands/<br/>init · doctor · edit · join · approve<br/>recipient · encrypt/decrypt · check · deps · completion"]
    commands --> ui["ui.rs + help.rs<br/>output, prompts, colored help"]
    commands --> config["config.rs<br/>.sopsy.yml + .sopsy.sha"]
    commands --> sops["sops/"] --> sopsbin([sops])
    commands --> hardware["hardware/<br/>enclave.rs · yubikey.rs · keychain.rs"]
    hardware --> sebin([age-plugin-se])
    hardware -.-> ykbin([age-plugin-yubikey])
    commands --> age["age.rs"] --> agebin([age-keygen])
    commands --> keystore["keystore.rs<br/>keys.txt + SOPS_AGE_KEY_FILE"]
    commands --> git["git/"] --> gitbin([git])
    sops --> keystore
```

| Module        | Responsibility                                                                                                   |
| ------------- | ---------------------------------------------------------------------------------------------------------------- |
| `cli.rs`      | Authoritative `clap` definition of every command and flag.                                                       |
| `ui.rs`, `ui/checklist.rs` | All output and prompts; the crossterm checklist/select widget; color/TTY/`NO_COLOR` logic. |
| `help.rs`     | Colors clap's plain help text (commands and options in different colors).                                        |
| `config.rs`   | The serde model for `.sopsy.yml` (members, states, globs, TTL, …) and the `.sopsy.sha` checksum.                 |
| `commands/`   | One module per subcommand (`init`, `join`, `approve`, `recipient`, `secrets`, `check`, `deps`, …).               |
| `sops/`       | Wraps `sops` (`encrypt`, `decrypt`, `edit`, `updatekeys`).                                                       |
| `hardware/`   | Private-key stores: `enclave.rs` wraps `age-plugin-se`, `yubikey.rs` wraps `age-plugin-yubikey` (and `ykman`), `keychain.rs` wraps `security` / `secret-tool`. |
| `keystore.rs` | The per-user `keys.txt` that holds identity handles, and the `SOPS_AGE_KEY_FILE` it points `sops` at.            |
| `age.rs`      | Wraps `age-keygen` for portable keys (break-glass and CI).                                                       |
| `git/`        | Repo root, tracked files, ignore status, `.gitignore` editing.                                                   |
| `error.rs`    | `Error`/`Result`; the binary maps any `Err` to a non-zero exit.                                                  |

### The `init` bootstrap flow

![sequence-01](docs/sopsy-sequence-01.png)

> [!NOTE]
>
> `init` is **idempotent**: existing files are preserved unless you pass `--overwrite`. Re-running it is always safe.

> [!TIP]
>
> In **interactive** mode `init` sets up the break-glass key right then - the moment you're most likely to actually do it. It prints a yellow prompt to copy the generated `break-glass.private` / `.public` into 1Password, waits for you, then deletes the local copies. Pass `--no-emergency-keys` to skip it. Unattended runs (`-y`) always skip it, since nobody is there to store it; run `sopsy recipient break-glass` afterwards.

______________________________________________________________________

## How encryption flows

`sopsy` never touches ciphertext itself - it shells out to `sops`, which uses `age` recipients drawn from `.sops.yaml`'s `creation_rules`. The primary path is the dotenv format: a plaintext `.env` becomes an encrypted `.env.encrypted`.

![sopsy-process](docs/sopsy-process.png)

Decrypting with a Secure Enclave key, step by step (a YubiKey key takes the same path through `age-plugin-yubikey`, with its PIN and a touch in place of Touch ID; see [YubiKey keys](#yubikey-keys)):

```mermaid
sequenceDiagram
    actor You
    participant Sopsy as sopsy
    participant Sops as sops
    participant Plugin as age-plugin-se
    participant SE as Secure Enclave
    You->>Sopsy: sopsy decrypt .env.encrypted
    Sopsy->>Sops: sops --decrypt (SOPS_AGE_KEY_FILE = keys.txt)
    Sops->>Plugin: unwrap the file's data key for age1se1…
    Plugin->>SE: decrypt request
    SE->>You: Touch ID prompt
    You-->>SE: fingerprint
    SE-->>Plugin: data key
    Plugin-->>Sops: data key
    Sops-->>Sopsy: plaintext KEY=value lines
    Sopsy-->>You: stdout (or -o file)
```

- **Encrypt** - `sops --encrypt --input-type dotenv --output-type dotenv --in-place .env.encrypted`. The recipients come from `.sops.yaml`.
- **Decrypt / edit** - `sopsy edit` runs `EDITOR=<editor> sops <file>`, which decrypts into a temp file, opens your editor, then re-encrypts on save. This requires a private key one of the recipients holds.
- **File-type detection** - `.env`, `.env.*`, and `*.env` map to `dotenv`; `.yaml`/`.yml` to `yaml`; `.json` to `json`; `.ini` to `ini`; everything else to `binary`.

> [!IMPORTANT]
>
> Only **encrypted** files (`.env.encrypted`, `*.encrypted`, `config/app.yaml.encrypted`: every one ends in `.encrypted`) and **public** metadata (`.sops.yaml`, `.sopsy.yml`, `.env.example`) belong in Git. The plaintext `.env` must always stay local.

______________________________________________________________________

## How sopsy picks a key store

Three settings decide where a new key goes (`init`, `join`, `recipient keygen`). Each one wins over the next:

| Setting | Set by | Applies to | What it does |
| --- | --- | --- | --- |
| `--store <STORE>` | the command line | this run | Uses exactly that store. It must be allowed and work on this machine, or the command fails. |
| `SOPSY_PRIVATE_KEY_STORE_PRIORITY` | your shell | you | Your own order for `--store auto`, e.g. `yubikey,enclave`. It can reorder or narrow the repository's list, never widen it. |
| `--allow-stores` (`key_policy.allowed`) | `sopsy init`, committed in `.sopsy.yml` | everyone | Which stores members may use, **and** the default order for `auto` within each tier: hardware stores always come before software, software before plaintext. |

With none of them set (`--allow-stores any`, no env var), `auto` tries `enclave, yubikey, keychain, file`.

The tier rule keeps a committed list from steering members onto a weaker key: `--allow-stores file,keychain,enclave` still tries `enclave` first. Only you can rank a weaker store first, with the env var or `--store`.

`auto` walks the resulting list and takes the first store that works here. Stores this machine cannot support are skipped:

- **Secure Enclave:** skipped on Linux and Intel Macs. On an Apple Silicon Mac without `age-plugin-se` sopsy stops and tells you to install it (`sopsy deps`) rather than quietly falling back to a weaker store.
- **YubiKey:** skipped unless a PIV-capable YubiKey is plugged in. With one plugged in but no `age-plugin-yubikey`, it is skipped if a store earlier in the list already works, and sopsy stops otherwise.
- In an interactive run with several usable stores, sopsy asks, listing them in this order.

For example, after `sopsy init --allow-stores yubikey,enclave`:

| Machine | `auto` uses |
| --- | --- |
| Any Mac or Linux box with a YubiKey plugged in | `yubikey` |
| Apple Silicon Mac, no YubiKey | `enclave` |
| Intel Mac or Linux, no YubiKey | nothing: the command fails, since no allowed store works |
| Any machine, with `SOPSY_PRIVATE_KEY_STORE_PRIORITY=enclave` | `enclave` (where available) |

The allow list is a soft guardrail: it lives in `.sopsy.yml` like everything else sopsy records. A hand edit breaks the `.sopsy.sha` checksum, so every command refuses to run until `sopsy doctor` accepts the change. Review `.sopsy.yml` changes in pull requests. Break-glass and CI keys are portable by design and exempt from the list.

______________________________________________________________________

## Team scenarios

One team, four people:

- **Ada**, the VP of Engineering, sets the policy.
- **Alan** prefers a YubiKey.
- **Grace** prefers the Secure Enclave on her MacBook.
- **Dennis** works on Linux and does not want hardware keys.

Ada's `--allow-stores` choice is the one that decides whether Dennis can join at all, and with what.

### 1. Ada initializes the repository and stores the break-glass key

```bash
sopsy init -A onchip,exthardware     # hardware only: Enclave or YubiKey (unattended runs default to it; interactive runs ask)
```

- Ada's own key goes in the best store her Mac has (`-s yubikey` to choose hers).
- Interactive `init` also creates the **break-glass** key. Ada saves it in the team vault (for example 1Password) and presses ENTER; sopsy deletes the local copy.
- CI never runs `init`. It gets its own portable key, stored as the `SOPS_AGE_KEY` CI secret: `sopsy recipient ci`.
- She commits `.sops.yaml`, `.sopsy.yml`, `.sopsy.sha` and `.env.encrypted`.

The policy is now committed: every member's key must live in one of the allowed stores, and their `auto` choice follows Ada's order within each tier.

### 2. Alan joins with a YubiKey

```bash
sopsy join "Alan Turing" -s yubikey -c cached -b cached
```

- `-c cached`: the PIN is asked once per session, until the YubiKey is unplugged.
- `-b cached`: after the PIN, a touch is needed, then not again for 15 seconds.
- He pushes the pending entry; any active member (Ada) runs `sopsy approve "Alan Turing"`.

### 3. Grace joins with the Secure Enclave

```bash
sopsy join "Grace Hopper" -s enclave
```

Every decryption asks for Touch ID. That is fine for an occasional `sopsy edit`, and a problem once tools decrypt on their own: see [scenario 5](#5-caching-many-worktrees-many-prompts).

### 4. Dennis joins from Linux: Ada's policy decides

| Ada ran `init` with | Dennis runs | Result |
| --- | --- | --- |
| `-A onchip,exthardware` (default) | `sopsy join "Dennis Ritchie"` | Refused: no allowed store works on his machine. He needs a YubiKey, or Ada widens the policy. |
| `-A onchip,exthardware,keychain` | `sopsy join "Dennis Ritchie" -s keychain` | His key is kept in the Secret Service keyring (GNOME Keyring, KWallet), encrypted at rest. No plaintext key on disk. |
| `-A any` (or adding `file`) | `sopsy join "Dennis Ritchie" -s file` | His key is a plaintext file in `keys.txt`. Anyone who can read his home directory can decrypt every secret. |

The repository order never puts a weaker store first: even under `-A any`, Grace's and Alan's `auto` still picks hardware. Changing the policy later means editing `key_policy.allowed` in `.sopsy.yml` through a reviewed pull request (`sopsy doctor` then refreshes the checksum).

### 5. Caching: many worktrees, many prompts

Grace's team works in git worktrees, and each worktree's `.envrc` runs `sopsy decrypt`. Every new worktree, every `direnv reload` and every new shell means another Touch ID, which is not workable. What each key asks for on every decryption:

| Key | Asks for | Fix |
| --- | --- | --- |
| Enclave (default) | Touch ID, every time. `age-plugin-se` has no cache. | `sopsy recipient rotate -s enclave -t`, or the worktree script below. |
| Enclave, made with `-t` | Nothing. The key still never leaves the chip, but any program running as Grace can decrypt silently. | |
| YubiKey `-c cached -b cached` | PIN once per session; a touch when 15 seconds have passed since the last one. | `-b never` to drop the touch. |
| YubiKey `-c cached -b never` (or `-t`) | PIN once per session, then nothing until it is unplugged. | |

PIN and touch policies are fixed when a key is generated. To change them, swap the key in place; the secrets are re-encrypted for the new key:

```bash
sopsy recipient rotate -s enclave -t                # Grace: Enclave key without Touch ID
sopsy recipient rotate -s yubikey -c cached -b never   # Alan: PIN once per session, no touch
```

#### A worktree script that decrypts once

If you keep Touch ID, decrypt once per worktree instead of once per shell. This script creates the worktree and gives it a plaintext `.env` (gitignored, mode 0600): copied from the main checkout when that copy is current, so there is no prompt at all, or decrypted once otherwise.

"Current" is decided by content, not timestamps: next to each `.env` sits `.env.source`, the `git hash-object` of the `.env.encrypted` it was decrypted from (`.env.*` is gitignored, so it never gets committed). Timestamps can't be trusted: editing `.env` after a `git pull` makes it newer than the pulled `.env.encrypted`, and a teammate's new keys would be silently ignored.

```bash
#!/usr/bin/env bash
# bin/worktree-create <branch> [path]: a new worktree with its secrets, at most one decryption.
set -euo pipefail
branch="${1:?usage: worktree-create <branch> [path]}"
main="$(git rev-parse --show-toplevel)"
path="${2:-$main/../$(basename "$main")-${branch//\//-}}"

git worktree add -b "$branch" "$path"
current="$(git -C "$path" hash-object .env.encrypted)"
if [[ -f "$main/.env" && "$(cat "$main/.env.source" 2>/dev/null)" == "$current" ]]; then
  install -m 600 "$main/.env" "$path/.env"        # current copy: no prompt
else
  (cd "$path" && umask 077 && sopsy decrypt .env.encrypted -o .env)   # one Touch ID / PIN
fi
echo "$current" > "$path/.env.source"
direnv allow "$path" 2>/dev/null || true
```

Seed the main checkout the same way, once and after each pull that changes `.env.encrypted`:

```bash
sopsy decrypt -w -O .env.encrypted && git hash-object .env.encrypted > .env.source
```

Pair it with an `.envrc` that uses the local `.env` while it is current, and otherwise decrypts into memory:

```bash
watch_file .env.encrypted   # reload after a pull changes it
if [[ -f .env && -f .env.encrypted && "$(cat .env.source 2>/dev/null)" == "$(git hash-object .env.encrypted)" ]]; then
  dotenv .env
elif [[ -f .env.encrypted ]]; then
  sopsy_env="$(sopsy dotenv decrypt)" || exit 1   # fail the load if decryption fails
  eval "$sopsy_env"; unset sopsy_env
fi
```

`sopsy dotenv decrypt` prints one `export NAME='value'` line per value, single-quoted, with comments and blank lines gone, so `eval` exports every value exactly as the dotenv file defines it, quotes removed and `${…}` expanded (see [`sopsy dotenv`](#sopsy-dotenv)). Don't hand-roll it with `sed 's/^/export /'`: a comment line becomes a bare `export`, which prints every exported variable, secrets included, and a value with spaces, `$` or quotes breaks or runs as code. direnv's `dotenv` parser is no fix either: it cuts a value at an unquoted `#` or `$`, and prints a line it rejects, secret included, on stderr.

The trade-off: each worktree holds a plaintext `.env` until it is removed. That is the price of keeping Touch ID; without the plaintext copies, use a key without a presence gate, as above.

#### Or skip `.env` entirely: `sopsy run`

`sopsy run` decrypts into the environment of one command and writes nothing to disk. One Touch ID per launch, not per shell or per worktree:

```bash
sopsy run -- bin/rails server
sopsy run -f .env.encrypted -f config/dev.yaml.encrypted -- bin/dev   # several files; later ones win
```


## The Secure Enclave security model

Each developer owns an individual key pair. On macOS Apple Silicon the private key is generated *inside* the Secure Enclave and is bound to that hardware - it cannot be read, copied, or exported by anyone or anything. Only the **public recipient** is ever shared or committed.

![enclave-model](docs/enclave-security-model.png)

> [!WARNING]
>
> Because the private key is bound to one device, **losing that device means losing that key**. The repository stays decryptable as long as *another* recipient - a teammate or the break-glass key - can still read it. This is why a break-glass key is mandatory in `sopsy check`.

### Where your identity lives

When `sopsy init` or `sopsy join` generates a Secure Enclave identity, the **identity handle** (`AGE-PLUGIN-SE-1…`) is written to your per-user `sops` age keys file:

| Platform       | Location                                          |
| -------------- | ------------------------------------------------- |
| macOS          | `~/Library/Application Support/sops/age/keys.txt` |
| Linux / others | `${XDG_CONFIG_HOME:-~/.config}/sops/age/keys.txt` |

That handle is **not** secret key material - the private key never leaves the Secure Enclave, and the handle only works on *this* device, behind Touch ID - so keeping it on disk is safe. `sops` reads this file automatically (sopsy also points at it explicitly via `SOPS_AGE_KEY_FILE`), and that is what lets `sopsy edit` and `sopsy decrypt` unlock your secrets. Override the path with `SOPSY_KEYS_FILE` if you keep identities elsewhere.

> [!NOTE]
>
> Lose this file and you lose the *reference* to your Enclave key - re-run `sopsy join` (or `init`) to mint a fresh identity and get re-approved. The portable **break-glass** key is the repo-wide safety net.

### Console session, Touch ID, and one-laptop testing

Secure Enclave keys can only be **used to decrypt** from the user's *active GUI login session*. `sudo`, `su`, and SSH cannot raise the Touch ID prompt, so decryption from those contexts fails with `no identity matched any of the recipients` - often with no prompt at all. Encryption and key generation are unaffected (they never touch the private key).

You are prompted for Touch ID on every operation that **decrypts** an encrypted file - `sopsy decrypt`, `sopsy edit`, and `sopsy approve` (once per encrypted file - so approve can prompt more than once). There is no time-based "remember me"; to prompt less often, decrypt once per shell with [direnv](#sopsy-encrypt--sopsy-decrypt).

This matters when simulating a **team on a single Mac** - e.g. exercising the owner → member (`join` / `approve`) flow with two accounts:

- Switch with **Fast User Switching** (log the second account in at the login screen). Do **not** `sudo`/`su` into it - the Enclave won't be reachable.
- Touch ID is enrolled **per macOS account**. The second user must add a fingerprint in *System Settings → Touch ID & Password*, or the default `any-biometry-or-passcode` policy falls back to that account's **login password**.
- Each account has its **own** keystore and its **own** Enclave keys - an identity minted by one user cannot be unwrapped by another. That is the whole point: every member holds a private key only they can use.

> [!NOTE]
>
> Because Enclave identities only work interactively at the console, they are useless for CI, automation, and headless/SSH use - which is exactly what the portable **break-glass** key (next section) is for.

## YubiKey keys

A YubiKey keeps your private key in one of its PIV slots, so it never touches the disk. That suits machines without a Secure Enclave: Intel Macs and Linux. sopsy drives [`age-plugin-yubikey`](https://github.com/str4d/age-plugin-yubikey) to make the key, and `sops` calls the same plugin to decrypt with it. Only the public recipient (`age1yubikey1…`) is committed.

```bash
brew install age-plugin-yubikey ykman   # ykman is only needed to set a separate PUK
sopsy doctor                            # check that the YubiKey is seen
```

```text
# illustrative output on an Intel Mac
Key stores
  ℹ enclave (Secure Enclave, hardware): age-plugin-se has no Intel build (a T2 Enclave works once the plugin is built by hand)
  ✔ yubikey (YubiKey, hardware): available
  ✔ keychain (macOS Keychain, software): available
  ⚠ file (plaintext key file, plaintext): available (last resort)
  ℹ auto order (default): enclave, yubikey, keychain, file
  ✔ auto would use: yubikey
```

```mermaid
sequenceDiagram
    participant U as You
    participant S as sopsy
    participant P as age-plugin-yubikey
    participant Y as YubiKey
    U->>S: sopsy init -s yubikey
    S->>U: which YubiKey? reuse a slot or make a new one? separate PUK?
    S->>P: generate (slot, PIN policy, touch policy)
    P->>Y: create the key in a PIV slot (PIN, touch)
    Y-->>P: public key
    P-->>S: age1yubikey1… + identity handle
    S->>S: handle → keys.txt, recipient → .sops.yaml
    Note over U,Y: later: sopsy decrypt → sops → plugin → YubiKey (PIN once per session, touch)
```

**Forgot to plug it in?** At a terminal, sopsy asks you to insert the YubiKey and waits, instead of failing:

- `sopsy init -s yubikey`, `join -s yubikey` and `recipient keygen -s yubikey` ask before making the key.
- With `--store auto` and the YubiKey first in your order, sopsy asks you to insert it **or press `e`** to use the Secure Enclave hardware chip instead (`k` for the keychain, `f` for a key file, whichever comes next and works). Someone without their YubiKey is not stuck.
- `sopsy decrypt`, `edit` and re-keying (`approve`, `recipient add` / `remove`) ask when every active key you have in the repository (matched by `$USER`) is on a YubiKey.
- Before decrypting it reminds you to touch the key after the PIN, and how to cache the PIN.
- `sopsy encrypt` never asks: it uses only public keys.
- Unattended runs (`-y`, no terminal) and `SOPS_AGE_KEY` skip the prompt.

### Set up a repository with a YubiKey

The output below is illustrative; prompts are interactive menus (↑↓ moves, Space toggles, Enter confirms).

```text
$ sopsy init -A exthardware,software -s yubikey

    If your YubiKey has a default factory PUK (the 'forgot PIN' special recovery PIN), would you like
    to set it to something different than your YubiKey PIN?
       Yes, set PUK separately.
       No, it's ok to keep them the same, just not the factory value.

  ℹ Talking to your YubiKey: enter its PIN when asked.
  ℹ Nothing is shown while you type a PIN or PUK; the plugin prints [hidden] afterwards.
  ℹ After entering your PIN, you must touch the YubiKey (its light blinks); nothing happens until you do.
  ℹ > [!NOTE] To be asked for the PIN only once per session, generate your YubiKey key with `-c cached` (`--yubikey-pin-policy cached`, the default) on `sopsy init`, `join` or `recipient keygen`. The policy is fixed in the key; to change it, `sopsy recipient rotate -s yubikey -c cached` swaps in a new key.

🔐 Enter PIN for YubiKey with serial 12345678 (default is 123456): [hidden]
👆 Please touch the YubiKey
✔ Created .sops.yaml, .sopsy.yml, .env.example and .env.encrypted

$ sopsy recipient list
NAME   USERNAME  PUBLIC KEY            STORE                BREAK-GLASS  APPROVED BY
admin  alex      age1yubikey1qg8v…     yubikey (hardware)
```

Everything has a flag, so the same setup runs without prompts:

```bash
sopsy init -y -s yubikey --always-new-slot \
  --yubikey-pin-policy cached --yubikey-touch-policy always
sopsy recipient break-glass     # unattended init skips the emergency key
```

- With several YubiKeys plugged in, sopsy asks which one to use (by serial). Without a terminal it stops and asks you to unplug all but one.
- When the YubiKey already holds age keys, sopsy offers to reuse one. `-a` / `--always-new-slot` skips the question and fills the next free slot.
- `-A` / `--allow-stores` records the allowed stores, in order of preference, in `.sopsy.yml` (`key_policy.allowed`). Non-interactive init without the flag records hardware only (`onchip,exthardware`). `--allow-stores any` (or `all`) records no restriction. Members whose key comes from another store are refused by `join`, `recipient add` and `approve`.

### Join with a YubiKey

```bash
git switch -c sopsy/add/alex
sopsy join "Alex Example" -s yubikey      # PIN + touch, then a pending entry in .sopsy.yml
git add .sopsy.yml .sopsy.sha && git commit -m "join: request access for Alex" && git push
# any active member: sopsy approve "Alex Example"
```

After approval, decrypting asks for the PIN (once per session, with the default `cached` policy) and a touch:

```text
$ sopsy decrypt .env.encrypted
🔐 Enter PIN for YubiKey with serial 12345678: [hidden]
👆 Please touch the YubiKey
DATABASE_URL=postgres://localhost:5432/myapp
API_KEY=…
```

To have every member's `auto` prefer a plugged-in YubiKey over the Secure Enclave, list it first when you create the repository: `sopsy init --allow-stores yubikey,enclave`. For just yourself, set your own order: `export SOPSY_PRIVATE_KEY_STORE_PRIORITY=yubikey,enclave`.

### Several keys on one YubiKey

A YubiKey holds up to 20 age keys, one per PIV slot, each with its own PIN and touch policy. Which one decrypts a repository depends on which public key the repository lists, so switching keys means switching the recipient:

```bash
sopsy yubikey --list                              # every key on the YubiKey: slot, PIN and touch policy
sopsy recipient rotate -s yubikey -c cached       # pick an existing key or make a new one; re-keys the secrets
sopsy recipient rotate -s yubikey --yubikey-slot 3   # scripted: use the key in slot 3
```

`rotate` keeps your name, username and approval, swaps the public key in `.sopsy.yml` and `.sops.yaml`, and re-wraps every secret's data key for the new key. The old key is no longer a recipient; its line in `keys.txt` is harmless. Switching keys is all this is for: see [`recipient rotate`](#recipient-rotate) when a key was lost or stolen.

### PIN, PUK and touch

| Term  | What it is                                                                                                   | Factory value |
| ----- | ------------------------------------------------------------------------------------------------------------ | ------------- |
| PIN   | Unlocks the key for use. 6–8 characters; 3 wrong tries lock it.                                              | `123456`      |
| PUK   | PIN Unblock Key: resets a locked PIN. 3 wrong tries lock it for good; only a PIV reset (which wipes the keys) recovers. | `12345678`    |
| Touch | Proof that a person is present. `cached` remembers a touch for 15 seconds; that window is fixed by the YubiKey. | -             |

On a YubiKey still at factory settings, `age-plugin-yubikey` makes you choose a new PIN and then sets the PUK to that same PIN. If you answer **Yes, set PUK separately**, sopsy runs `ykman piv access change-puk` and `change-pin` first, so the PUK stays a separate recovery secret. Keep the PUK in your password manager.

> [!WARNING]
>
> A YubiKey key is bound to that YubiKey: lose the key and you lose that identity, just like a laptop's Secure Enclave. Keep a break-glass key (next section) or a second recipient.

## Keychain keys

With no Secure Enclave and no YubiKey, the next choice is the OS keyring: the macOS login Keychain (through `security`) or the Linux Secret Service, i.e. GNOME Keyring or KWallet (through `secret-tool`). sopsy generates a regular age key with `age-keygen` and files it under the service `sopsy`, with the public key as the account name.

- The secret goes in through stdin, so it never shows up in a process list, and it is never written to disk in plaintext. `keys.txt` holds only a marker line.
- To decrypt, sopsy reads the key from the keyring and hands it to `sops` in the `SOPS_AGE_KEY` environment variable of that one child process.
- No PIN or touch is asked: the keyring is unlocked with your login session.

```text
$ sopsy join "Alex Example" -s keychain        # illustrative output
⚠ Using the macOS Keychain: a software key, weaker than a Secure Enclave or YubiKey.
…
```

> [!WARNING]
>
> Any program running as you can read a keyring item. Use this store when no hardware store is available. `sopsy init` already records a hardware-only policy by default; pass `--allow-stores software` (or `--allow-stores any`) only when the repository should accept software keys.

## Plaintext key file

The last resort: the age private key sits in your per-user `keys.txt` (see [Where your identity lives](#where-your-identity-lives)), readable only by you (mode `0600`). It needs no extra tools, so it works on any machine, including containers and headless servers, but anyone who can read the file can decrypt.

```text
$ sopsy init --allow-stores any -s file --no-emergency-keys        # illustrative output, on Linux
╭──────────────────────────────────────────────────────────────╮
│ Your private key will be a PLAINTEXT file on this machine.   │
╰──────────────────────────────────────────────────────────────╯
⚠   enclave not used: no Secure Enclave on this platform
⚠   yubikey not used: no YubiKey with PIV (CCID) is plugged in
```

`auto` reaches this store only when nothing better is available. `SOPSY_PRIVATE_KEY_STORE_PRIORITY` lets you leave it out (for example `enclave,yubikey,keychain`). A repository refuses it by default (`sopsy init` records hardware only); pass `--allow-stores software` or `--allow-stores any` to allow it.

## Break-glass keys

A **break-glass key** is a separate emergency `age` key pair stored *offline* (for example in 1Password) and shared with only a few admins. It is your disaster-recovery path: if every developer's hardware key (a Mac's Secure Enclave or a YubiKey) is lost, the break-glass key can still decrypt and re-key the repository. It is a **portable** age key (bound to no hardware), precisely so it can survive the loss of any device. `sopsy recipient break-glass` runs the whole ceremony - generate, hand off, delete, register - in one command:

```bash
sopsy recipient break-glass -o break-glass
#  1. generates a portable age key pair
#  2. writes break-glass.private and break-glass.public
#  3. prompts you to copy them into 1Password, then WAITS for ENTER
#  4. deletes both local files and registers the key, re-keying every secret
```

> [!CAUTION]
>
> If you lose your Mac or YubiKey **and** have no break-glass key, every secret in the repository becomes permanently undecryptable. Set up break-glass on day one. `sopsy doctor` and `sopsy check` both nag you until you do, and sopsy refuses to remove the *sole* break-glass recipient.

The same guided ceremony - generate a portable key, hand it off, wait for confirmation, delete the local copies, register and re-key - also powers [`sopsy recipient ci`](#recipient-ci), which provisions a decryption key for your CI pipeline instead of an offline vault. The two keys must never be shared: break-glass is offline/few-hands, CI is online/every-run - opposite threat models.

______________________________________________________________________

## Files sopsy manages

| File             | Committed? | Purpose                                                                                                                                                                                                              |
| ---------------- | ---------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `.sops.yaml`     | ✅ yes     | SOPS `creation_rules`: maps file patterns → `age` recipients.                                                                                                                                                        |
| `.sopsy.yml`     | ✅ yes     | sopsy's own state: member names, usernames, `pending`/`active` state, request/approval provenance (`requested_at`, `approved_at`, `approved_by`), break-glass marker, `join_request_ttl`, sops version.              |
| `.sopsy.sha`     | ✅ yes     | SHA-256 integrity checksum of `.sopsy.yml` (+ the admin public key). Refreshed on every sopsy write, verified on every read; `sopsy doctor` repairs it after a legitimate manual edit. Tamper *evidence*, not proof. |
| `.env.example`   | ✅ yes     | Placeholder variables; the template for a real `.env`.                                                                                                                                                               |
| `.env.encrypted` | ✅ yes     | The encrypted secrets (`KEY=ENC[…]` + sops metadata).                                                                                                                                                                |
| `.gitignore`     | ✅ yes     | Updated to ignore plaintext secrets and un-ignore the safe files.                                                                                                                                                    |
| `.env`           | 🚫 never   | Your real plaintext secrets - gitignored, never committed.                                                                                                                                                           |

The `.gitignore` rules `sopsy init` ensures are present:

```gitignore
.env
.env.*
!.env.example
!*.encrypted
*.key
*.pem
*.private
*.public
*.bak
```

`*.private` and `*.public` cover a break-glass or CI key left behind by an interrupted ceremony; `*.bak` covers the plaintext backups that `decrypt -w -O`, and `encrypt -O` over plaintext, make.

A minimal generated `.sops.yaml` looks like:

```yaml
# Managed by sopsy. Maps encrypted files to their age recipients.
creation_rules:
  - path_regex: '\.env\.encrypted$'
    age: 'age1se1qg8vw…'
  - path_regex: '\.encrypted$'
    age: 'age1se1qg8vw…'
```

______________________________________________________________________

## Why sopsy works on real files only

sopsy guards a team's secrets: passwords, API keys, the `.env` file nobody should ever paste into Slack. Every safety promise it makes depends on one assumption: **the file it is looking at is the file it is working on.** A symlink breaks that assumption quietly. The name sits in the repository, but the contents live somewhere else, and nothing on screen shows the difference.

That matters because a repository is shared ground. Git saves symlinks like any other file, so anyone who can get a pull request merged can add one, and it lands on every teammate's laptop at their next `git pull`. Following such a link would let sopsy be tricked into four things:

- **Writing your secrets somewhere unexpected.** You run `sopsy decrypt -w` to produce your local `.env`. If `.env` were secretly a link to, say, your shell's startup file or a shared folder, sopsy would write your plaintext secrets *there*, overwriting that file or leaving the secrets where other people can read them.
- **Reading a file from outside the project and publishing it.** If `config/app.yaml` were a link to your personal cloud credentials, `sopsy encrypt` would encrypt *your* credentials and the result would get committed. Everyone on the team can decrypt it, so a one-line link turns into a leak.
- **Handing out access to the wrong secrets.** When a new teammate is approved, sopsy re-keys every encrypted file so they can read it. A link pointing into *another* project would silently give that person the other project's secrets too.
- **Hiding the rules that decide who can read what.** `.sops.yaml` and `.sopsy.yml` list who may decrypt. If either were a link, a reviewer would see only "link changed" in the pull request, while the real rules lived in a file nobody reviewed.

None of this needs a clever attacker. A well-meaning shortcut, such as linking a config file to a copy in another project, causes the same damage by accident.

So sopsy does the simple, predictable thing: **it works on real files only.** When it meets a symlink, it stops and says exactly which link points where, so the fix is obvious and nothing is read, written or shared first.

Three things are allowed:

- **Hard links** work when you name the file directly. Git cannot store them, so a pull request cannot plant one. They also cannot point at folders or across drives.
- **Your personal keys file** (outside the project) may be a symlink. Dotfile managers often link it, it lives only on your machine, and teammates cannot change it.
- **A `.sops.yaml` outside every repository**, such as the `~/.sops.yaml` a dotfile manager links, may be a symlink for the same reason; one inside any repository, yours or one around it, may not.

______________________________________________________________________

## Command Reference

The CLI is `clap`-based, so `sopsy --help` and `sopsy <command> --help` are always authoritative. Every interactive prompt has an equivalent flag.

```
sopsy [GLOBAL FLAGS] <COMMAND> [ARGS]
```

### Global flags

These apply to **every** subcommand (they are global and may appear before or after the subcommand):

| Flag                               | Description                                                                                                                                                                                            |
| ---------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `-y`, `--yes`, `--non-interactive` | Never prompt: a question that needs an answer fails with a clear error instead. Prompting is also off when stdout is not a TTY, but only the flag itself grants the consents below. For `encrypt`/`decrypt` it also allows replacing an existing output file. Passed explicitly (or with `SOPSY_ASSUME_YES=1`), it also lets sopsy upgrade a Homebrew sops older than 3.12.0 (`brew upgrade sops`) without asking; a piped run without it never upgrades. It never approves a key or confirms a portable key is stored; automation sets `SOPSY_ASSUME_YES=1` for those. |
| `--no-color`                       | Disable colored output. Also honored via the `NO_COLOR` environment variable.                                                                                                                          |
| `-v`, `--verbose`                  | Increase verbosity (show debug detail such as the resolved editor and file type).                                                                                                                      |
| `--git`                            | After a command changes files, `git add` exactly those files and print ready-to-paste `git commit` / `git push` / `gh pr create` instructions. A no-op for commands that don't modify committed files. |

> [!IMPORTANT]
>
> Membership changes and `rotate-data-key` re-key every encrypted file that `encrypted_globs` selects, plus every `*.encrypted` file git lists (tracked, or untracked and not ignored) that a `.sops.yaml` creation rule covers, at any depth. When sopsy cannot follow those rules (no git, an unreadable `.sops.yaml`, a `path_regex` using syntax beyond `^ $ . *` and `\` escapes), `recipient remove` and `rotate-data-key` stop unless `-y/--yes` accepts re-keying only the glob matches; `recipient add` and `approve` warn and carry on. Each one is handed to `sops` to rewrite, so sopsy only rewrites real files inside the repository: a file with more than one hard link is skipped, with a warning naming it, and globs with `..`, `.` or a leading `/` are rejected when `.sopsy.yml` loads.

> [!IMPORTANT]
>
> **sopsy works on real files only.** It never follows a symlink: it refuses one, naming the link and the real file at its end (`` `alias.env.encrypted` is a symlink to `.env.encrypted`; sopsy works on real files only, so use `.env.encrypted` itself ``). That holds for a file you pass to `encrypt`, `decrypt`, `edit`, `set`, `unset`, `run` or `rotate-data-key`, an `-o`/`-w` destination, the repository's `.sopsy.yml`, `.sopsy.sha`, `.sops.yaml` and `.gitignore`, and every encrypted file a glob or creation rule reaches. Every command that runs `sops`, `decrypt` included, refuses a symlinked `.sops.yaml` that sops would read (in the working directory or one above it) and that lies in any repository before it prompts for a key or writes anything. A file sopsy finds by name (a config file, or an encrypted file a glob or rule reaches) is refused with "replace the link with the file it points at" (or "the directory it points at"), a link to nothing with "remove the link", and several links are listed one per line. A symlinked encrypted file, a symlinked directory a glob names, or a symlinked `.sops.yaml` makes membership changes and `rotate-data-key` refuse before they change anything, even with `-y`, and fails `sopsy check`. A wildcard directory segment (`*/app.encrypted`) ignores a symlinked directory such as `node_modules` unless the rest of the glob selects something through it. Destinations, and every config file sopsy rewrites, are opened without following a link, so one swapped in mid-command is refused too; config files keep their mode. Hard links are real files. Files outside the repository that only you control may be symlinks: your per-user age keys file, which dotfile managers link and which holds only non-secret hardware handles, and a `.sops.yaml` outside every repository. Why: [Why sopsy works on real files only](#why-sopsy-works-on-real-files-only).

> [!TIP]
>
> `--git` saves you from hand-typing the `git add` line that each command otherwise suggests. It stages only the specific files sopsy touched (never `git add -A`), so it won't sweep up unrelated changes, and it prints a commit subject and branch-aware push/PR commands you can paste as-is. It works on `init`, `join`, `approve`, `edit`, and every `recipient` mutation.

> [!TIP]
>
> In CI you don't even need `-y`: when stdout is not a terminal, sopsy detects it and refuses to block on prompts automatically. Passing `-y` explicitly is still good hygiene and makes intent obvious in scripts.

### `sopsy init`

Bootstrap an encrypted repository. Verifies the toolchain, acquires an `age` recipient (an identity generated in your key store: Secure Enclave, YubiKey, keychain or file, see `--store`; or a supplied public key), and writes `.sops.yaml`, `.env.example`, an encrypted `.env.encrypted`, `.gitignore` safety rules, and `.sopsy.yml`.

Before anything else, `init` installs missing supporting tools (the `sopsy deps` step): it asks first, or installs straight away with `-y`; without Homebrew it warns and carries on. `--skip-deps` turns the step off.

**Repository options** are recorded for everyone using the repository:

| Flag | Description |
| --- | --- |
| `-A`, `--allow-stores <STORES>` | Key stores members may use, in order of preference within each tier (hardware, then software, then plaintext), comma-separated: `enclave`, `yubikey`, `keychain`, `file`, or the groups `onchip`, `exthardware`, `software`. The order is also the default order `auto` tries ([details](#how-sopsy-picks-a-key-store)). `any` or `all` records no restriction. Non-interactive default: hardware only (`onchip,exthardware`). Interactive runs ask, with hardware stores pre-selected. On a machine with no hardware store, init fails rather than weakening the policy: pass `--allow-stores software` or `--allow-stores any`. |
| `--no-emergency-keys` | Skip the break-glass emergency key that interactive runs create. Unattended runs (`-y`) always skip it; run `sopsy recipient break-glass` later. |

**Personal options** only shape the admin's (your) own key:

| Flag | Description |
| --- | --- |
| `-s`, `--store <STORE>` | Where your private key lives: `auto` (default), `enclave`, `yubikey`, `keychain`, `file`. Members choose their own with `sopsy join --store`. |
| `-n`, `--recipient-name <NAME>` | Name to record for your recipient (default: `admin`). |
| `-u`, `--username <NAME>` | Username of who generated the key, recorded in `.sopsy.yml`. When generating interactively, this is the default offered at the prompt (falls back to `$USER`). |
| `-p`, `--age-public-key <age1...>` | Use an existing `age` public key instead of generating a new identity. |
| `--no-generate` | Skip identity generation. Requires `--age-public-key`, else init errors. |
| `--pq` / `--no-pq` | A post-quantum key (the default) or a classic X25519 one, for the `keychain` and `file` stores and the break-glass key `init` offers. `--pq` fails when sops or age is too old instead of falling back. See [Post-quantum keys need sops 3.12.0](#post-quantum-keys-need-sops-3120). |

**YubiKey options** (also on `join` and `recipient keygen`):

| Flag | Description |
| --- | --- |
| `-c`, `--yubikey-pin-policy <POLICY>` | `always`, `cached` (once per session, until the key is unplugged; default) or `never`. |
| `-b`, `--yubikey-touch-policy <POLICY>` | `always`, `cached` (15 seconds, fixed by the YubiKey; default) or `never`. |
| `-a`, `--always-new-slot` | Generate a new YubiKey key even if a reusable one exists. Interactive runs list the existing keys (and the YubiKeys, when several are plugged in). |
| `--yubikey-slot <SLOT>` | Use the existing key in this slot (1–20) instead of asking. `sopsy yubikey --list` shows the slots. |

**Other options:**

| Flag | Description |
| --- | --- |
| `--overwrite` | Replace an existing `.sops.yaml`, recreate `.env.encrypted`, and reset `encrypted_globs` in `.sopsy.yml`. |
| `--allow-ancestor-repo` | Proceed when the nearest git repository is a parent directory (for example `$HOME`) rather than the current one. |
| `--skip-deps` | Do not install missing supporting tools. Useful on shared or managed machines where `brew install` must not run. |

`sopsy init --help` ends with more examples.

```bash
# Interactive: generate a Secure Enclave identity (Touch ID may prompt).
sopsy init

# Interactive but name the recipient:
sopsy init -n alice

# Prefer a plugged-in YubiKey over the Secure Enclave, for every member:
sopsy init --allow-stores yubikey,enclave

# Non-interactive / CI: bring your own age key, never touch the Enclave.
# `--allow-stores any` is required on machines with no hardware store (Linux CI).
sopsy init -y -n ci-bot --allow-stores any \
  --age-public-key age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p \
  --no-generate
```

> [!IMPORTANT]
>
> `init` must run inside a git repository - run `git init` first. It is idempotent: existing config files are kept unless `--overwrite` is given.

### `sopsy doctor`

Print a colorful, grouped health report and **always exit 0** - it is purely informational and safe to paste into a bug report. Takes no flags. Unlike the startup check, it never upgrades sops; it only reports.

It reports five groups:

- **System** - macOS version, Apple Silicon, Secure Enclave, Touch ID (macOS only; a neutral "n/a" line elsewhere).
- **Key stores** - which stores this machine can use (Secure Enclave, YubiKey, keychain, file), the `auto` order, and the store `auto` would pick.
- **Tools** - where `sops`, `age`, and `git` resolve on `PATH`, and whether sops reads post-quantum keys (3.12.0 or newer; ✗ with the upgrade command otherwise).
- **Repository** - git presence, `.sops.yaml` (and whether it lists post-quantum recipients your sops cannot read), `.sopsy.yml` presence and parsing, and the `.sopsy.sha` integrity checksum. A missing or stale checksum is **repaired** here - the doctor's one write - so after a legitimate manual edit of `.sopsy.yml`, run `sopsy doctor` and commit both files.
- **Recipients** - a loud reminder if no break-glass recipient is configured.

```bash
sopsy doctor
```

### `sopsy edit`

Edit an encrypted file with your editor through SOPS - "the missing DX" wrapper around `EDITOR=<editor> sops <file>`, with friendlier errors and automatic file-type detection.

| Argument / Flag     | Description                                                                                |
| ------------------- | ------------------------------------------------------------------------------------------ |
| `<file>`            | The encrypted file to edit (required).                                                     |
| `--editor <EDITOR>` | Editor to use. Overrides `$EDITOR`. Resolution: `--editor` → `$EDITOR` → `$VISUAL` → `vi`. |
| `-- <sops args>`    | Everything after `--` is forwarded verbatim to `sops` (can override sopsy's defaults).     |

```bash
# Use your $EDITOR (or vi):
sopsy edit .env.encrypted

# Force a specific editor:
sopsy edit .env.encrypted --editor "code --wait"

# Forward extra flags straight to sops:
sopsy edit config/db.yaml.encrypted -- --indent 4
```

> [!NOTE]
>
> sopsy detects the file type (`dotenv`/`yaml`/`json`/`binary`) and passes `--input-type`/`--output-type` to sops, because encrypted file names like `.env.encrypted` don't carry an extension sops recognizes. Anything you pass after `--` is appended afterward and can override these defaults.

### `sopsy join`

Request membership in a repo someone else bootstrapped. Generates your identity in your key store (`--store`, default `auto`: the Secure Enclave, a YubiKey, the keychain or a file, as the repository allows), or uses `--age-public-key`, and records a **pending** entry in `.sopsy.yml` with a timestamp. A pending entry is *not* added to `.sops.yaml`, so it grants no access - it is purely a request you then push as a pull request.

| Argument / Flag                    | Description                                                                           |
| ---------------------------------- | ------------------------------------------------------------------------------------- |
| `<name>`                           | Your name as recorded in `.sopsy.yml` - full name or first name (required).           |
| `--username <NAME>`                | System username recorded alongside the name (defaults to `$USER`).                    |
| `-s`, `--store <STORE>`            | Where to generate your key: `auto` (default), `enclave`, `yubikey`, `keychain`, `file`. |
| `-p`, `--age-public-key <age1...>` | Use an existing public key instead of generating a new identity.                      |
| `-t`, `--without-touch-id`         | No presence gate: an Enclave key without Touch ID, a YubiKey key without touch (PIN kept). |
| `--pq` / `--no-pq`                 | A post-quantum key (the default) or a classic X25519 one, for the `keychain` and `file` stores. |
| `--sopsy-file <FILE>`              | Path to the `.sopsy.yml` to update (defaults to the one in the repo root).            |
| `-- <age flags>`                   | Everything after `--` is forwarded to the store's plugin (`age-plugin-se` or `age-plugin-yubikey`). |

```bash
sopsy join alice                                   # generate a key, record a pending request
sopsy join "Ada Lovelace" --username ada            # full name + explicit username
sopsy join alice --without-touch-id                # no Touch ID / YubiKey touch on decryption
sopsy join alice -s yubikey                        # put the key on a YubiKey
sopsy join alice --age-public-key age1se1…         # reuse an existing public key
# then:
git add .sopsy.yml .sopsy.sha && git commit -m "join: request access for alice" && git push
```

> [!NOTE]
>
> After pushing, open a pull request and ask any active member to run `sopsy approve alice`. Approve promptly - the request expires after the repo's `join_request_ttl` (default 72h); just re-run `sopsy join` to refresh it.

### `sopsy approve`

Approve one or more pending members (run by **any active member**, on their PR branch). Checks each request is fresh, asks you to vouch that the key belongs to the person, adds the key to `.sops.yaml`, flips them to `active`, and runs `sops updatekeys` so every encrypted file gains a stanza they can open. Rolls back atomically if the re-key fails - both config files *and* any already-re-wrapped encrypted files are restored. The approval is recorded in `.sopsy.yml` for the audit trail: `approved_by` (resolved to `"Full Name (username)"` from your `$USER`) and `approved_at`, while `requested_at` is kept - `recipient list` shows all of it.

| Argument / Flag   | Description                                                                                                                                      |
| ----------------- | ------------------------------------------------------------------------------------------------------------------------------------------------ |
| `[names]...`      | The pending member(s) to approve. Pass several to approve them together and re-key once; with no names, walk every pending member interactively. |
| `--allow-expired` | Approve even if a join request is older than `join_request_ttl`.                                                                                 |
| `--no-updatekeys` | Skip the `sops updatekeys` re-encryption step after editing `.sops.yaml`.                                                                        |

```bash
git fetch origin pull/123/head:join-alice && git switch join-alice
sopsy approve alice                       # vouch, re-key, activate (Touch ID or YubiKey prompts)
sopsy approve annie colin                 # approve several at once, re-keying once
sopsy approve                             # walk every pending request interactively
git add -A && git commit -m "approve: alice" && git push   # then merge the PR
```

> [!WARNING]
>
> Encrypted files do **not** merge. If `.env.encrypted` changes on `main` between your `approve` and the merge, the PR will conflict - rebase onto latest `main` right before approving, and merge promptly. In non-interactive contexts the vouch step requires `SOPSY_ASSUME_YES` (it cannot be left unattended).

### `sopsy recipient`

Manage the repository's recipients. `add`/`remove` keep `.sopsy.yml` and `.sops.yaml` in sync and then re-wrap the existing encrypted files for the new recipient set (`sops updatekeys`, per file). `keygen` and `break-glass` are key generation helpers.

#### `recipient add`

| Argument / Flag                    | Description                                                                 |
| ---------------------------------- | --------------------------------------------------------------------------- |
| `[name]`                           | Positional recipient name (equivalent to `--name`).                         |
| `--name <NAME>`                    | Recipient name (prompted if omitted in interactive mode).                   |
| `-p`, `--age-public-key <age1...>` | The recipient's `age` public key (prompted if omitted in interactive mode). |
| `--break-glass`                    | Mark this recipient as the offline emergency break-glass key.               |
| `--no-updatekeys`                  | Skip the `sops updatekeys` re-encryption step after editing `.sops.yaml`.   |

```bash
# Interactive: prompts for name + key.
sopsy recipient add

# Non-interactive: add a teammate by positional name.
sopsy recipient add bob --age-public-key age1se1qg8vw…

# Register the break-glass emergency key.
sopsy recipient add break-glass --age-public-key age1q… --break-glass
```

> [!WARNING]
>
> `recipient add` rejects duplicate names and duplicate public keys. With `--no-updatekeys`, the config is changed but existing secrets are **not** re-encrypted for the new recipient - they cannot decrypt until you run `sops updatekeys` (or re-add without the flag).

#### `recipient remove`

| Argument / Flag   | Description                                                               |
| ----------------- | ------------------------------------------------------------------------- |
| `[name]`          | Positional recipient name (equivalent to `--name`).                       |
| `--name <NAME>`   | Recipient to remove (a selection prompt is shown if omitted).             |
| `--no-updatekeys` | Skip the `sops updatekeys` re-encryption step after editing `.sops.yaml`. |

```bash
sopsy recipient remove alice
sopsy recipient remove --name alice   # equivalent
```

> [!CAUTION]
>
> sopsy refuses to remove the **last remaining recipient** (the repo would become undecryptable) or the **sole break-glass recipient**. Removing a person re-wraps the data key for the remaining recipients, but the **data key itself stays the same**, so someone who ever decrypted a file can keep reading new versions of it. When offboarding:
>
> 1. `sopsy recipient remove <name>`
> 2. `sopsy rotate-data-key` to re-encrypt every file under a new data key.
> 3. Rotate the secret values themselves (`sopsy set API_KEY`): old ciphertext in git history still opens with the old key.

#### `recipient list`

Print all configured recipients as a colorful aligned table: name (capped at 21 chars), username (capped at 12), truncated public key, break-glass marker, and approval provenance (`Grace Hopper (grace) on 2026-07-01`; pending members show `(pending)`). Takes no flags.

```bash
sopsy recipient list
```

#### `recipient keygen`

Generate a fresh identity in any store (`-s enclave|yubikey|keychain|file`) and print its public key, without changing the repository (register the key with `recipient add`, or use `recipient rotate` to swap it in). The identity is saved to your `keys.txt`, so `sops` finds it: for the Enclave and YubiKey that is a non-secret handle to the device. Trailing args after `--` are forwarded to the store's plugin. `--no-pq` makes a classic X25519 key instead of a post-quantum one for the `keychain` and `file` stores (see [Post-quantum keys need sops 3.12.0](#post-quantum-keys-need-sops-3120)).

```bash
sopsy recipient keygen
sopsy recipient keygen -s file --no-pq
sopsy recipient keygen -s yubikey -c cached -a
sopsy recipient keygen -- --access-control=any-biometry-or-passcode
```

#### `recipient rotate`

Replace your key with a new one under the same name, and re-wrap every secret's data key for it. Use it to move to another store or YubiKey slot, or to change a YubiKey's PIN or touch policy. Takes the same key options as `keygen`; with a YubiKey, interactive runs offer the keys already on it.

| Argument / Flag | Description |
| --- | --- |
| `[NAME]` | The recipient to rotate. Defaults to your own key (matched by `$USER`); with several, interactive runs ask. |
| `--new-data-key` | Also re-encrypt every secret under a new data key (`sops rotate`). Use it when the old key was lost or stolen. |
| `--skip-owner-check` | Rotate a key whose owner is unknown: no `username` in `.sopsy.yml` (older configs), or `$USER` unset. |

> [!CAUTION]
>
> On its own, `rotate` only changes **who can unwrap** the data key; the data key stays the same. Whoever holds the old key can still read the current files and every version in git history. After a lost or stolen key:
>
> 1. `sopsy recipient rotate --new-data-key`, so the current files use a data key the old one never saw.
> 2. Change the secret values themselves: the old ciphertext in git history still opens with the old key.

```bash
sopsy recipient rotate -s yubikey -c cached   # a YubiKey key that asks for the PIN once per session
sopsy recipient rotate -s enclave             # move from a YubiKey to the Secure Enclave
```

Only your own key can be rotated (`username` must match `$USER`; when either is unknown sopsy refuses unless `--skip-owner-check` is passed), and not the break-glass key: make a new one with `recipient break-glass`, then remove the old one. A failed re-encryption rolls the configuration back.

#### `recipient break-glass`

Generate the offline emergency key in one guided ceremony: write `<output>.private` / `<output>.public`, prompt you to copy them into a secure store, wait for ENTER, then delete the local files and register the key as the break-glass recipient (re-keying every secret).

| Argument / Flag       | Description                                                       |
| --------------------- | ----------------------------------------------------------------- |
| `-o, --output <FILE>` | Output prefix; writes `<output>.private` and `<output>.public`.   |
| `--name <NAME>`       | Recipient name to record (defaults to `break-glass`).             |
| `--overwrite`         | Overwrite the `.private` / `.public` files if they already exist. |
| `--no-updatekeys`     | Skip the `sops updatekeys` re-encryption step.                    |
| `--pq` / `--no-pq`    | A post-quantum key (the default) or a classic X25519 one.         |

```bash
sopsy recipient break-glass -o break-glass
```

> [!IMPORTANT]
>
> This step is interactive by design (it waits for you to confirm the key is stored safely before deleting it). For automation set `SOPSY_ASSUME_YES`, which assumes the confirmation - use it only when something else handles secure storage.

#### `recipient ci`

Give your CI pipeline decryption access, in the same guided ceremony as break-glass: generate a **portable** age key (CI runners have no Secure Enclave), write `<output>.private` / `<output>.public`, walk you through storing the key as a CI secret, wait for ENTER, then delete the local files and register the key as an ordinary recipient (re-keying every secret). Only **one** CI secret is needed - `SOPS_AGE_KEY`, holding the *private* half (that's the variable `sops` reads identities from, and sopsy never overrides it). The public half needs no secret: it isn't sensitive, and the ceremony commits it to `.sopsy.yml` / `.sops.yaml` as the recipient.

| Argument / Flag       | Description                                                                  |
| --------------------- | ---------------------------------------------------------------------------- |
| `-o, --output <FILE>` | Output prefix (default `ci`); writes `<output>.private` / `<output>.public`. |
| `--name <NAME>`       | Recipient name to record (defaults to `ci`).                                 |
| `--overwrite`         | Overwrite the `.private` / `.public` files if they already exist.            |
| `--no-updatekeys`     | Skip the `sops updatekeys` re-encryption step.                               |
| `--pq` / `--no-pq`    | A post-quantum key (the default) or a classic X25519 one: use `--no-pq` while CI pins a sops older than 3.12.0. |

```bash
sopsy recipient ci                                  # ceremony: generate → store → delete → register
gh secret set SOPS_AGE_KEY < ci.private             # (the ceremony prints this for you)
```

A workflow can then decrypt with nothing but `sops` installed - no `age`, no `age-plugin-se`, and it works on Linux runners:

```yaml
- name: Test with secrets
  env:
    SOPS_AGE_KEY: ${{ secrets.SOPS_AGE_KEY }}
  run: |
    sopsy run -- bin/test   # secrets only in this command's environment, never in the log
```

> [!CAUTION]
>
> The CI key can decrypt **every** sopsy-managed secret, and reading == re-granting. Treat a compromised runner like a lost laptop: `sopsy recipient remove ci`, re-run `sopsy recipient ci`, and rotate the underlying secret values. Do **not** reuse the break-glass key for CI - offline/few-hands and online/every-run are opposite threat models. Note that `sopsy check` needs no keys at all; only jobs that consume secrets need `SOPS_AGE_KEY`.

### `sopsy encrypt` / `sopsy decrypt`

One-shot encrypt/decrypt of a single file, defaulting to **stdout** so it composes in pipelines. Unlike `edit` (which opens an editor) these are non-interactive and scriptable. The encrypted artifact always ends in `.encrypted`, so the default `.sops.yaml` rule covers it.

> [!NOTE]
>
> These were previously `sopsy secrets encrypt` / `sopsy secrets decrypt`. That `secrets` form still works as a hidden, deprecated alias, but `sopsy encrypt` / `sopsy decrypt` are now the documented commands.

#### `encrypt`

| Argument / Flag       | Description                                                                                       |
| --------------------- | ------------------------------------------------------------------------------------------------- |
| `<file>`              | The plaintext file to encrypt (`.env`/`.yaml`/`.json`/`.ini`/…).                                  |
| `-o, --output <FILE>` | Write ciphertext to a file instead of stdout. Name it `<name>.<ext>.encrypted`; see below.        |
| `-w, --write`         | Write to `FILE.encrypted`, next to the input.                                                     |
| `-O, --overwrite`     | Replace an existing output file without asking; one that is not SOPS ciphertext is backed up first. |
| `--type <T>`          | Override the format (`dotenv`/`yaml`/`json`/`ini`/`binary`) if the name lacks a usable extension. |

```bash
sopsy encrypt .env -o .env.encrypted        # the committed artifact
sopsy encrypt config/app.yaml -o config/app.yaml.encrypted
sopsy encrypt config.json > config.json.encrypted
```

Name every encrypted artifact `<name>.<ext>.encrypted`. That is the name the generated `.sops.yaml` rule (`\.encrypted$`) covers. Membership changes and `rotate-data-key` re-key the files `.sopsy.yml`'s `encrypted_globs` select, plus every file git lists (tracked, or untracked and not ignored) that a `.sops.yaml` creation rule covers, at any depth. A `.sopsy.yml` with no `encrypted_globs` key also keeps the older `config/*.encrypted.yaml` layout. So `config/app.yaml.encrypted` is re-keyed and checked like `.env.encrypted`; a gitignored one is not. `-o` accepts any name, and sopsy warns when membership changes will not re-key the file, or would fail on it, and when `sopsy decrypt` will need `--type`.

When `-O`, `-y` or `SOPSY_ASSUME_YES` replaces an output file that `sops filestatus` does not confirm is SOPS ciphertext (say, plaintext saved under the `.encrypted` name), encrypt first keeps it as `FILE.YYYY-MM-DD.HHMMSS.bak`, as decrypt does: mode `0600`, and inside a git repository `*.bak` is added to `.gitignore`. An output that sops 3.10+ confirms is ciphertext, of any type, is replaced without a backup. When sops cannot tell (an older sops, or a file it cannot read), sopsy backs the file up and says why.

#### `decrypt`

| Argument / Flag       | Description                                                  |
| --------------------- | ------------------------------------------------------------ |
| `<file>`              | The encrypted file to decrypt.                               |
| `-o, --output <FILE>` | Write plaintext to a file instead of stdout.                 |
| `-w, --write`         | Write to `FILE`, the input name without `.encrypted`.        |
| `-O, --overwrite`     | Replace an existing file without asking, after a backup.     |
| `--type <T>`          | Override the format (rarely needed; inferred from the name). |

```bash
sopsy decrypt .env.encrypted                 # → plaintext on stdout
sopsy decrypt config.json.encrypted -o config.json
sopsy decrypt config.yaml.encrypted -w -O    # → config.yaml, old copy kept as a .bak
```

Before decrypting, sopsy asks `sops filestatus` whether the input is SOPS-encrypted (no key needed), whatever the output mode, and before any output file is touched. A plaintext file, a raw `age` file, or a file sops can't read as its type fails with a clear message instead of a low-level sops error; `sopsy run` does the same check. The check needs sops 3.10 or newer and a regular file: with an older sops, or a pipe such as `<(…)`, the file goes straight to `sops --decrypt` as before.

When the output file already exists, a terminal asks first; a script fails unless it passes `-O` or `-y`. Decrypt keeps the old plaintext as `FILE.YYYY-MM-DD.HHMMSS.bak` before replacing it. The plaintext and every backup are written mode `0600`, and `init`'s `*.bak` rule keeps backups out of git.

> [!TIP]
>
> **Load secrets into your shell with `direnv`** - drop this in `.envrc` so the decrypted values live only in memory, only inside the project directory:
>
> ```bash
> sopsy_env="$(sopsy dotenv decrypt)" || exit 1
> eval "$sopsy_env"; unset sopsy_env
> ```
>
> Capture the output first: a bare `eval "$(sopsy dotenv decrypt)"` loses sopsy's exit status, so a failed decrypt (missing file, missing key) would load no secrets while direnv still reports success. Every value arrives as the dotenv file defines it, `#`, `$` and spaces included. To start your app (Rails, etc.) with the secrets in its environment, use `sopsy run -- bin/rails server` - nothing is ever written to disk in plaintext.

> [!NOTE]
>
> Structured formats (`dotenv`/`yaml`/`json`/`ini`) encrypt **values only**, so keys and structure stay readable and diffable in Git. Everything else is `binary` (the whole file is encrypted as one opaque blob).

### `sopsy types`

Print the file formats sopsy understands (the valid values for `--type`) and which extensions auto-detect to each. Takes no flags. The command's original, longer name `sopsy list-supported-types` still works as a hidden backwards-compatibility alias (not shown in help or completions).

```bash
sopsy types
#   dotenv   .env, .env.*, *.env
#   yaml     .yaml, .yml
#   json     .json
#   ini      .ini
#   binary   anything else (whole-file)
```

### `sopsy check`

The CI gate. Runs nine hygiene invariants over the repository, prints a pass/fail checklist, and **exits non-zero if any invariant fails**. It never needs a decryption key - encrypted files are validated by their on-disk sops metadata, not by decrypting them. Takes no flags.

![sopsy-check](docs/sopsy-check.png)

The nine invariants:

1. `.env` is **not** tracked by git.
1. `.env` **is** gitignored.
1. `.sops.yaml` exists and parses with at least one `creation_rules` entry.
1. Every encrypted file (matching `.sopsy.yml`'s `encrypted_globs`, or any `*.encrypted` file git lists, at any depth) matches at least one `.sops.yaml` `path_regex`.
1. No plaintext secrets are tracked (`.env`/`.env.*` that isn't `.env.example`/`*.encrypted`, or any `*.key`/`*.pem`/`*.private`).
1. Every encrypted file carries sops metadata (`sops` section + `ENC[`).
1. A break-glass recipient exists in `.sopsy.yml`.
1. No plaintext backup that `encrypt`/`decrypt` made (`FILE.YYYY-MM-DD.HHMMSS.bak`, or `-N.bak` for a same-second collision) is tracked; untrack one with `git rm --cached -- FILE`.
1. No encrypted file is a symlink, and nothing re-keying would refuse is: a symlinked directory a glob reaches files through fails too, worded exactly as `rotate-data-key` refuses it. sopsy works on real files only. A symlinked `.sopsy.yml` or `.sops.yaml` fails the check outright.

```bash
sopsy check && echo "secrets hygiene: OK"
```

> [!NOTE]
>
> If `.sopsy.yml` is absent, the repository is not sopsy-managed, so `check` prints a notice and exits **0** rather than failing unrelated repositories.

______________________________________________________________________

### `sopsy run`

Run a command with the decrypted values in its environment. Nothing is written to disk. sopsy decrypts through `sops` (any file type, converted to `KEY=value`) and then replaces itself with the command, so exit codes and signals are the command's own.

| Flag | Description |
| --- | --- |
| `-f, --file <FILE>` | Encrypted file to load; repeat for several, later ones win. Default `.env.encrypted`. |
| `--pristine` | Pass only the decrypted values: no inherited environment, not even `PATH`. sopsy prints, on stderr, which common variables (`PATH`, `HOME`, `LANG`, …) it dropped. |
| `--type <TYPE>` | Override the detected file type of every `-f` file, for a name that does not say it: `sopsy run -f app.encrypted --type dotenv -- bin/dev`. To mix types, give each file a telling name instead. |

Values reach the command exactly as stored, including backslashes and newlines. Only top-level names are loaded; a nested value is an error. A dotenv line `export TOKEN=…` sets `TOKEN`, as it does when a shell sources the file. A name assigned more than once takes its last value, within one file as across `-f` files. A name no environment variable can have (empty, or containing `=` or whitespace) is an error.

sopsy finds the command with your own `PATH`, before any decrypted value applies, and searches only absolute directories: an empty or `.` entry never starts a program from the repository. `run` refuses a file that sets a variable which changes the code a program loads, since anyone who can edit the file would otherwise run code on every member's machine:

| Refused | Why |
| --- | --- |
| `LD_*`, `DYLD_*` | Inject libraries through the dynamic loader. |
| `PATH` | Picks the programs a command starts, including `#!/usr/bin/env` interpreters. |
| `RUBYOPT`, `RUBYLIB`, `NODE_OPTIONS`, `PYTHONPATH`, `PYTHONSTARTUP`, `PERL5OPT`, `PERL5LIB`, `JAVA_TOOL_OPTIONS` | Make an interpreter load extra code. |
| `BASH_ENV`, `ENV` | Name a startup file a shell runs. |

```bash
sopsy run -- npm test
sopsy run bin/rails console        # `--` is optional when the command comes last
```

### `sopsy dotenv`

Work with an encrypted dotenv file as shell `export` lines. `FILE` defaults to `.env.encrypted` and is always read as dotenv.

```bash
sopsy dotenv decrypt [-o OUTPUT] [FILE]
sopsy dotenv run [--with-current-env [--ignore-disallow-list]] [FILE] -- COMMAND
```

Values follow dotenv syntax, as the dotenv libraries read it ([dotenvy](https://github.com/allan2/dotenvy)'s parser, vendored):

| Stored in the file | Arrives as |
| --- | --- |
| `DB_URL="postgres://user@host/app"` | quotes removed |
| `GREETING='single $quoted'` | literal: nothing inside single quotes is special |
| `QUOTE="she said \"hi\""`, `PATH_ISH="C:\\tmp"`, `LINES="a\nb"` | `\"`, `\\`, `\'`, `\$` and `\n` unescaped inside double quotes |
| `TOKEN=value # note` | `value`: a `#` after whitespace starts a comment |
| `PASSWORD=pa#ss$word` | `pa#ss$word`: a bare `#` or `$` is literal |
| `URL="postgres://${DB_HOST}/app"` | `${…}` expands, outside single quotes |
| `LOG_DIR=${LOG_DIR:-/tmp/log}` | dotenvx's `${N:-d}`, `${N-d}`, `${N:+a}`, `${N+a}` forms |
| `WHO=$(whoami)` | literal: command substitution never runs |

`.sopsy.yml` decides which of your shell's own (inherited) variables `sopsy dotenv` lets through:

```yaml
# .sopsy.yml (defaults shown; edit through a reviewed pull request, then run `sopsy doctor`)
dotenv:
  environment:
    allowlist: [HOME, USER, LOGNAME, SHELL, PATH, PWD, TMPDIR, LANG, "LC_*", TERM, LD_LIBRARY_PATH]
    disallowlist: []   # e.g. ["AWS_*", GITHUB_TOKEN, GH_TOKEN]
```

- **`allowlist`**: the inherited variables `sopsy dotenv run` passes to the command, and the only ones a `${NAME}` in a value may read. `${NAME}` reads values defined earlier in the file first. So a file author cannot copy a teammate's own secrets (an `AWS_SECRET_ACCESS_KEY` in their shell, say) into a value.
- **`disallowlist`**: inherited variables that never reach the command, even under `--with-current-env`.
- An entry is a variable name, or a prefix ending in `*` (`LC_*`, `AWS_*`). A name that both lists match (`AWS_REGION` allowed, `AWS_*` disallowed) is an error: `.sopsy.yml` then fails to load.

A `${…}` default or alternate word may nest another (`${PORT:-${DEFAULT_PORT}}`), up to 8 levels deep, and expands only when the word is used. An unset `${NAME}` expands to empty, with a warning on stderr; that includes a name the file defines only *later*, since a value reads only what precedes it. Leading and trailing spaces around an unquoted value are dropped, as dotenv libraries do (`KEY=  padded` gives `padded`); quote the value to keep them. A value that is not valid dotenv syntax (an unquoted space, an unknown `\` escape, an unclosed quote) is used exactly as stored, as sopsy always did, with a warning naming its key; quote it to silence the warning. Warnings go to stderr and name keys, never values, so `eval` never sees them.

**`sopsy dotenv decrypt`** prints one `export NAME='value'` line per value to stdout. Every value is single-quoted (a `'` inside becomes `'\''`), and comments and blank lines are dropped, so a shell reads each value exactly as sopsy parsed it. Inside `eval` it exports the secrets into the current shell, with no `sed` and no plaintext on disk; in `.envrc`:

```bash
sopsy_env="$(sopsy dotenv decrypt)" || exit 1
eval "$sopsy_env"; unset sopsy_env
```

Capture the output before `eval`ing it, as above. In `eval "$(sopsy dotenv decrypt)"` the shell discards sopsy's exit status, so a failed decrypt (missing file, missing key, a refused name) loads nothing while direnv reports success. With `|| exit 1`, direnv reports the error.

`-o OUTPUT` writes the lines to a file instead, with the rules of `sopsy decrypt -o`: mode `0600`, never through a link, and an existing file replaced only with consent, after a `.bak` backup.

**`sopsy dotenv run`** runs `COMMAND` through `/bin/sh` with the values sourced, so the command line can expand them, which `sopsy run` cannot:

```bash
sopsy dotenv run -- 'psql "$DATABASE_URL"'
sopsy dotenv run staging.env.encrypted -- 'curl -H "Authorization: Bearer $API_TOKEN" https://api.example.com'
```

The command comes after `--`, and its words are joined with spaces into one shell command line: quote it to keep `$NAME` for the shell. Because the words are joined, quoting you applied to separate arguments is lost (`sopsy dotenv run -- printf '%s' 'a  b'` passes `a` and `b`); write the whole command line as one quoted string instead. sopsy writes the `export` lines to a private (`0600`) temporary file and replaces itself with `/bin/sh`. The shell opens that file and deletes it before reading it, then runs the command, so the plaintext is on disk only until the shell starts, never while the command runs. The shell starts with a clean environment: the decrypted values plus the inherited variables on the allowlist, and nothing else.

| Flags | Inherited variables the command gets |
| --- | --- |
| none | only the `allowlist` |
| `--with-current-env` | all of them except the `disallowlist` |
| `--with-current-env --ignore-disallow-list` | all of them |

A decrypted value always arrives, even when its name is on the disallowlist: the team put it in the file. If `.sopsy.yml` cannot be read (it failed its integrity check, say), the clean default warns and uses the default allowlist, but `--with-current-env` refuses to run, since without the repository's disallowlist it would pass the very variables it holds back.

| | `sopsy run` | `sopsy dotenv run` |
| --- | --- | --- |
| Starts | the program itself | `/bin/sh -c COMMAND` |
| `$NAME` in the command | not expanded | expanded |
| Files | any type, several with `-f` | one dotenv file |
| Inherited environment | all of it (`--pristine`: none) | the allowlist (`--with-current-env`: all but the disallowlist) |
| Plaintext on disk | never | a `0600` temp file, deleted before the command starts |

Both commands refuse the variables `sopsy run` refuses, and also variables that change how a shell runs what follows (`IFS`, `CDPATH`, `OPTIND`, `SHELLOPTS`, `BASHOPTS`, `GLOBIGNORE`, `PPID`, `UID`, `EUID`), that run code at an interactive prompt (`PROMPT_COMMAND`, `PS0`–`PS4`, zsh's `PROMPT`, `PROMPT2`–`PROMPT4`, `RPROMPT`, `RPROMPT2`, `RPS1`, `RPS2`, `SPROMPT`, `PROMPT_EOL_MARK`), that make zsh load code from elsewhere (`ZDOTDIR`, `FPATH`, `MODULE_PATH`), that name files the shell reads or writes (`INPUTRC`, `HISTFILE`, `MAILPATH`), that say where git and other tools find their configuration (`HOME`, `XDG_CONFIG_HOME`, `XDG_CONFIG_DIRS`, `XDG_DATA_HOME`, `XDG_DATA_DIRS`), or whose value another program runs as a command (every `GIT_*` name, which covers `GIT_CONFIG_COUNT`, `GIT_SSH_COMMAND` and the rest, plus `PAGER`, `MANPAGER`, `LESSOPEN`, `LESSCLOSE`, `EDITOR`, `VISUAL`, `BROWSER`, `SSH_ASKPASS`, `SUDO_ASKPASS`). An `eval` in `.envrc` leaves these in your interactive shell, so a value there would run as code on every teammate's machine: `GIT_CONFIG_KEY_0=core.fsmonitor` runs at the next `git status`, which a git-aware prompt runs at every prompt. The list is a guardrail, not a sandbox: decrypting a file means trusting everyone who can write it. A name a shell cannot export (anything but letters, digits and `_`, or starting with a digit) is an error.

### `sopsy set` / `sopsy unset`

Change one value in an encrypted file without opening an editor. The value reaches `sops` on stdin, never in a process listing. `set` therefore needs sops 3.11 or newer; sopsy says so on an older one.

| Argument / Flag | Description |
| --- | --- |
| `KEY` | A top-level name (`API_KEY`), or a full sops path for nested files (`'["db"]["password"]'`). A key that starts with `[` is passed to sops as a path, unchecked. An empty or blank key is refused, and the file is left unchanged. |
| `[VALUE]` | `set` only. Omit it to be asked with hidden input, or, without a terminal, to read it from stdin. With prompts off (`-y`) and stdin still a terminal, `set` fails at once rather than wait for input; pipe the value in (`printf %s "$TOKEN" \| sopsy -y set API_KEY`). An empty pipe is refused, so an unset variable cannot blank a secret; store an empty value explicitly with `sopsy set API_KEY ""`. A value typed on the command line lands in your shell history. |
| `-f, --file <FILE>` | The encrypted file. Default `.env.encrypted`. |
| `--type <TYPE>` | Override the detected file type. |

```bash
sopsy set API_KEY                          # asks for the value, hidden
op read op://dev/api/key | sopsy set API_KEY   # from a password manager
sopsy unset LEGACY_TOKEN
```

### `sopsy rotate-data-key`

Re-encrypt files under a brand-new data key, for the same recipients (`sops rotate`). With no arguments, every encrypted file the repository's `encrypted_globs` match or a `.sops.yaml` creation rule covers. Run it after `recipient remove`, then commit the files.

```bash
sopsy rotate-data-key
sopsy rotate-data-key .env.encrypted
```

### `sopsy yubikey` / `sopsy enclave`

Run `age-plugin-yubikey` or `age-plugin-se` with your arguments, passed through unchanged, so you never need the plugin's own name. `--help` shows the plugin's help.

```bash
sopsy yubikey --list        # the age keys on your YubiKey: slot, name, PIN and touch policy
sopsy yubikey --identity    # print the identity lines (non-secret handles)
sopsy enclave --help        # age-plugin-se's own help
```

### `sopsy deps`

Install the external tools sopsy needs (`sops`, `age`, `age-plugin-se` on Apple Silicon, `age-plugin-yubikey` and `ykman`) with [Homebrew](https://brew.sh). It probes for each tool first and only installs the ones that are missing, so it is safe to run repeatedly. A sops older than 3.12.0 counts as outdated: `deps` offers to upgrade it with `brew upgrade sops`, asking first at a terminal and upgrading unasked only under `--yes` (see [Post-quantum keys need sops 3.12.0](#post-quantum-keys-need-sops-3120)). One Homebrew did not install gets a warning to upgrade it yourself; `deps` still succeeds. This is the *remedy* that pairs with `sopsy doctor`'s *diagnosis*.

| Flag        | Effect                                                        |
| ----------- | ------------------------------------------------------------- |
| `--check`   | Report status only; exit **non-zero** if anything is missing or sops is older than 3.12.0. |
| `--dry-run` | Print the `brew install …` / `brew upgrade sops` commands without running them.        |

```bash
sopsy deps              # install whatever is missing; asks before upgrading sops
sopsy deps --yes        # the same, upgrading an outdated sops without asking
sopsy deps --check      # CI / pre-flight: fail if a dependency is absent, or sops is too old for this repository's post-quantum keys
sopsy deps --dry-run    # preview the brew command without touching the system
```

> [!NOTE]
>
> `git` is intentionally **not** installed here - it ships with macOS / the Xcode Command Line Tools. If `brew` itself is missing, `deps` points you to <https://brew.sh>.

> [!TIP]
>
> `sopsy doctor` tells you *what* is missing; `sopsy deps` *fixes* it. For tests and sandboxes, the `brew` binary can be overridden with `SOPSY_BREW_BIN`.

______________________________________________________________________

### `sopsy completion`

Generate a shell completion script. Completions are derived directly from the CLI definition, so they never drift from the real commands and flags. Supports `bash`, `zsh`, `fish`, `powershell`, and `elvish`. The script is written to **stdout**.

```bash
# zsh - write into a directory on your $fpath
sopsy completion zsh > "${fpath[1]}/_sopsy"

# bash - into Homebrew's bash-completion directory
sopsy completion bash > "$(brew --prefix)/etc/bash_completion.d/sopsy"

# fish
sopsy completion fish > ~/.config/fish/completions/sopsy.fish

# …or load it ephemerally from your shell rc
eval "$(sopsy completion zsh)"
```

> [!TIP]
>
> After installing a zsh completion you may need to restart your shell (or run `compinit`) for it to take effect.

______________________________________________________________________

## Using sopsy in CI

CI touches sopsy in two very different ways, with very different key requirements:

1. **The hygiene gate** (`sopsy check`) - validates the repo on every push. Needs **no keys at all**.
1. **Decrypting secrets** (deploys, integration tests) - needs its own recipient, because hardware keys (Secure Enclave, YubiKey) are bound to a developer's device and cannot travel to a runner.

### The hygiene gate: `sopsy check` (no keys needed)

`sopsy check` inspects on-disk metadata and never decrypts, so it needs **no private key and no hardware key** - it runs perfectly on a Linux runner. Put it in every pipeline:

```yaml
name: secrets-hygiene
on: [push, pull_request]
jobs:
  check:
    runs-on: macos-latest
    steps:
      - uses: actions/checkout@v4
      - run: brew install sops age age-plugin-se
      - run: cargo install sopsy
      - run: sopsy check          # non-interactive auto-detected; exits 1 on failure
```

…and in a pre-commit hook:

```bash
# .git/hooks/pre-commit
#!/bin/sh
exec sopsy check
```

### Decrypting secrets in CI: setup

One-time setup, performed by **any active member** (someone who can already decrypt):

```bash
# 1. Run the guided ceremony. It generates a portable age key, walks you
#    through storing it as a CI secret, then deletes the local files and
#    registers the key as the `ci` recipient (re-keying every secret).
sopsy recipient ci

# 2. When prompted, add ONE secret to your CI provider - the private half,
#    under the name `sops` actually reads identities from:
gh secret set SOPS_AGE_KEY < ci.private
#    (or GitHub UI: Settings → Secrets and variables → Actions → New repository secret)

# 3. Press ENTER - sopsy deletes ci.private / ci.public locally.
#    The public half needs no secret: it is committed to .sopsy.yml/.sops.yaml
#    as the recipient.

# 4. Commit the registration and the re-wrapped secrets.
git add .sopsy.yml .sopsy.sha .sops.yaml *.encrypted
git commit -m "Add CI recipient"
```

### Decrypting secrets in CI: usage

Only jobs that actually consume secrets need the key. The runner needs just `sops` - no `age`, no `age-plugin-se`, no macOS (the CI identity is a plain portable key, so the Enclave plugin is never invoked):

```yaml
name: deploy
on: [push]
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: |                       # install sops + sopsy for your platform
          SOPS_VERSION=v3.13.3       # 3.12.0+ reads post-quantum (age1pq1) keys
          curl -fsSLo /usr/local/bin/sops \
            "https://github.com/getsops/sops/releases/download/${SOPS_VERSION}/sops-${SOPS_VERSION}.linux.amd64"
          chmod +x /usr/local/bin/sops
          cargo install sopsy
      - name: Deploy with secrets
        env:
          SOPS_AGE_KEY: ${{ secrets.SOPS_AGE_KEY }}
        run: |
          # Pass the secrets to one command's environment, never to the log…
          sopsy run -- bin/deploy
          # …or materialize a plaintext file for tooling that wants one:
          sopsy decrypt .env.encrypted -o .env
```

> [!CAUTION]
>
> The CI key can decrypt **every** sopsy-managed secret, and in SOPS reading == re-granting (any recipient holds the data key). Treat a compromised runner like a lost laptop: `sopsy recipient remove ci`, re-run `sopsy recipient ci`, and rotate the underlying secret **values**. Never reuse the break-glass key for CI - offline/few-hands and online/every-run are opposite threat models.

______________________________________________________________________

## Environment variables

| Variable                           | Effect                                                                                                                                |
| ---------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------- |
| `EDITOR` / `VISUAL`                | Editor for `sopsy edit` (after `--editor`, before the `vi` default).                                                                  |
| `NO_COLOR`                         | Disables colored output (same as `--no-color`).                                                                                       |
| `SOPSY_POINTER`                    | One-cell glyph marking the current row in checklists (default `❯`), e.g. a Nerd Font arrow.                                           |
| `SOPSY_PRIVATE_KEY_STORE_PRIORITY` | Your own key store order for `--store auto`, e.g. `yubikey,enclave`; overrides the repository's `--allow-stores` order, and stores left out are not used. It cannot add stores the repository does not allow. |
| `SOPSY_KEYS_FILE`                  | Override where sopsy stores/reads the age identity (default: the per-user `sops` keys file). Wins over `SOPS_AGE_KEY_FILE`.           |
| `SOPS_AGE_KEY_FILE`                | Standard `sops` var for the age identity file; unless `SOPSY_KEYS_FILE` is set, sopsy honors it and stores there.                     |
| `SOPS_AGE_KEY`                     | Standard `sops` var holding a literal age identity - how CI decrypts (see [`recipient ci`](#recipient-ci)). sopsy never overrides it. |
| `SOPSY_SOPS_BIN`                   | Override the `sops` binary path (primarily for testing).                                                                              |
| `SOPSY_GIT_BIN`                    | Override the `git` binary path (for testing).                                                                                         |
| `SOPSY_AGE_PLUGIN_SE_BIN`          | Override the `age-plugin-se` binary path (primarily for testing).                                                                     |
| `SOPSY_AGE_PLUGIN_YUBIKEY_BIN`     | Override the `age-plugin-yubikey` binary path (for testing).                                                                          |
| `SOPSY_YKMAN_BIN`                  | Override the `ykman` binary that sets a separate YubiKey PUK (for testing).                                                           |
| `SOPSY_USB_LIST_BIN`               | Override the USB device listing used to count plugged-in YubiKeys (for testing).                                                      |
| `SOPSY_KEYCHAIN_BIN`               | Override the Keychain / Secret Service tool (`security` / `secret-tool`) used by the keychain store (for testing).                    |
| `SOPSY_AGE_KEYGEN_BIN`             | Override the `age-keygen` binary path (used by break-glass; for testing).                                                             |
| `SOPSY_BREW_BIN`                   | Override the `brew` binary that `sopsy deps`, `init` and the startup sops check run (for testing).                                    |
| `SOPSY_ASSUME_YES`                 | Assume interactive confirmations (break-glass press-ENTER, `approve` vouch, upgrading an outdated Homebrew sops). For automation/CI only. |

______________________________________________________________________

## Scope and roadmap

`sopsy` runs on macOS and Linux, and `sopsy check` and CI decryption via `recipient ci` work on any Linux runner. Members can keep their key in the Secure Enclave, a YubiKey, the OS keychain (macOS Keychain or Linux Secret Service), or a plaintext file, and a repository restricts which of those it accepts (`key_policy.allowed`; hardware only by default). Deliberately **out of scope** until requested: TPM, KMS, 1Password/Vault integration, a native-Rust SOPS, and a Ratatui TUI.

## Further reading

- **[Member guide](docs/guide-member.md)** - joining a sopsy-managed repo with `sopsy join`, day-to-day workflow, and troubleshooting.
- **[Owner guide](docs/guide-owner.md)** - bootstrapping, break-glass, the join/approve membership lifecycle, and offboarding.
- Repository: <https://github.com/kigster/sopsy>
- Crate: <https://crates.io/crates/sopsy>
- [SOPS](https://github.com/getsops/sops) · [age](https://github.com/FiloSottile/age) · [age-plugin-se](https://github.com/remko/age-plugin-se)
