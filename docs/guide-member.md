# Sopsy — Member Guide

You just cloned a repository whose secrets are managed by `sopsy`. This guide gets you from "I can't read `.env.encrypted`" to "I edit secrets every day without thinking about it."

> [!NOTE]
>
> sopsy does not replace SOPS — it wraps it. Everything here ultimately runs `sops` + `age`; sopsy just makes the workflow pleasant and hard to get wrong. For the full command/flag reference, see the [command reference](commands.md).

## Table of Contents

- [Mental model in 30 seconds](#mental-model-in-30-seconds)
- [One-time setup](#one-time-setup)
- [Getting access with `sopsy join`](#getting-access-with-sopsy-join)
- [Day-to-day workflow](#day-to-day-workflow)
- [Before you commit](#before-you-commit)
- [Troubleshooting with `sopsy doctor`](#troubleshooting-with-sopsy-doctor)
- [FAQ](#faq)

______________________________________________________________________

## Mental model in 30 seconds

- Secrets live in Git **encrypted** (`.env.encrypted`, `*.encrypted`).
- You can decrypt them only once your **public key** is listed as a recipient in `.sops.yaml`, because the matching **private key** lives in *your* Secure Enclave.
- Your private key never leaves your Mac (or your YubiKey, except for [the post-quantum half of an `age1tagpq1…` key](key-stores.md#which-yubikey-key-types-sopsy-makes)). You only ever share your public key.
- Plaintext `.env` is gitignored and must never be committed.

```mermaid
flowchart LR
    you["You<br/>(Secure Enclave private key)"] -- "sopsy edit" --> sops[sops + age]
    sops -- decrypt --> plain["plaintext in your editor"]
    plain -- save --> sops
    sops -- re-encrypt --> enc[".env.encrypted in Git"]
    repo[".sops.yaml lists your public key"] -. authorizes .-> sops
```

## One-time setup

Install the toolchain and sopsy (macOS):

```bash
# Simplest:
brew install kigster/tap/sopsy

# Requires Rust toolchain
cargo install sopsy
sopsy deps # installs the tools sopsy needs; `--upgrade` later brings them up to date
```

Confirm your machine is ready:

```bash
sopsy doctor
```

> [!TIP]
>
> You want green checks for `sops`, `age-plugin-se`, and `git` under **Tools**, and (on a Mac with Apple Silicon) "Secure Enclave available" under **System**. If something is red, fix that first — every other command depends on it.

## Getting access with `sopsy join`

Onboarding is **self-service**: you generate your own key and open a pull request; any existing member approves you. You never have to email anyone your key or wait on one specific busy person.

```mermaid
sequenceDiagram
    actor You
    participant SE as Your Secure Enclave
    participant PR as Pull request
    actor Member as Any active member
    participant Repo as .sops.yaml / .sopsy.yml

    You->>SE: sopsy join alice  (generates key, Touch ID)
    SE-->>You: public key recorded as "pending" in .sopsy.yml
    You->>PR: commit + open a pull request
    Member->>PR: check out your branch
    Member->>Repo: sopsy approve alice
    Note over Member,Repo: vouches, adds your key, re-keys every secret
    Member->>PR: commit + merge
    You->>Repo: git pull && sopsy edit .env.encrypted ✅
```

### Step 1 — request access

From inside the cloned repo:

```bash
sopsy join alice          # use your own handle instead of "alice"
```

This generates your Secure Enclave identity (Touch ID may prompt; the private key never leaves the chip, and on macOS 26 it is [post-quantum](key-stores.md#which-secure-enclave-key-types-sopsy-makes)), shows your public key, and records a **pending** entry in `.sopsy.yml` with a timestamp. A pending entry is *not* in `.sops.yaml`, so it grants nothing yet — it is purely a request.

> [!TIP]
>
> Already have a Secure Enclave public key? Skip generation with `sopsy join alice --age-public-key age1se1…`.

> [!TIP]
>
> Tired of Touch ID on every decrypt (e.g. when using `direnv`)? Pass `-t` / `--without-touch-id` to mint the Enclave key with no biometric or passcode gate (`age-plugin-se --access-control none`). The private key still never leaves the Enclave and is device-bound — it just stops prompting. Drop the flag if you want the biometric protection.

### Step 2 — open a pull request

```bash
git add .sopsy.yml .sopsy.sha
git commit -m "join: request access for alice"
git push           # then open a PR, and ping any member to approve you
```

> [!TIP]
>
> Add `--git` to the `sopsy join` above and sopsy stages `.sopsy.yml` and its `.sopsy.sha` sidecar for you, then prints the exact `git commit` / `git push` commands to paste — no need to remember which files to add.

### Step 3 — get approved

Any active member checks out your branch and runs `sopsy approve alice`. That adds your key to `.sops.yaml`, re-keys every encrypted file so your key can open it, and flips you to `active`. They commit and merge.

> [!IMPORTANT]
>
> Approve promptly: your request expires after the repo's `join_request_ttl` (default 72h). If it goes stale, the approver can pass `--allow-expired` (`sopsy approve alice --allow-expired`), or you run `sopsy recipient remove alice` and `sopsy join` again — sopsy refuses to overwrite an existing request.

Once it's merged, `git pull` and you're in.

### Choosing where your key lives

`sopsy join` generates your key in the first **store** that works on your machine, trying them in the repository's order (`key_policy.allowed` in `.sopsy.yml`, set by `sopsy init --allow-stores`; the default is hardware only: `enclave`, then `yubikey`). Stores your machine cannot support are skipped. Without a repository restriction the order is `enclave` (a Mac with a Secure Enclave), `yubikey` (a plugged-in YubiKey), then `keychain` (macOS Keychain or Linux Secret Service). `1password` is never picked for you: name it with `--store 1password`. When none of them works, as on a headless Linux server, sopsy [says why](key-stores.md#machines-with-no-key-store) and makes no key. `SOPSY_PRIVATE_KEY_STORE_PRIORITY` sets your own order within what the repository allows. Run `sopsy doctor` to see which stores are available and which one `auto` would use. If it finds a plaintext private key that an older sopsy left in your `keys.txt`, [move off it](key-stores.md#moving-off-the-file-store).

```bash
sopsy join alice --store yubikey                     # PIN once per session, touch cached 15s
sopsy join alice --store yubikey --yubikey-pin-policy always --yubikey-touch-policy always
sopsy join alice --store keychain                    # software key, no hardware needed
sopsy join alice --store 1password                   # software key in your own 1Password vault
SOPSY_PRIVATE_KEY_STORE_PRIORITY=exthardware,software sopsy join alice
```

With 1Password, unlock the app first; `sopsy deps` installs its command-line tool, `op`. That is also why `sopsy deps` and `sopsy init` look at the names of your running programs: `op` is wanted only while the 1Password app runs. Never put your key in a **shared** 1Password vault: everyone in it can decrypt as you, so sopsy refuses one unless you pass `--allow-shared-vault`. See [1Password keys](key-stores.md#1password-keys).

With a YubiKey, the plugin asks for its PIN and, for a classic key, for a touch. On a YubiKey still at factory settings it also makes you choose a new PIN (6–8 characters) and asks for the **PUK** (PIN Unblock Key), which resets the PIN after 3 wrong tries. The factory PIN is `123456` and the factory PUK `12345678`; if your organization set the key up, ask them for the PUK. The plugin then sets the PUK to your new PIN. To keep a separate PUK, answer "Yes, set PUK separately." when sopsy asks: it changes the PUK and then the PIN with `ykman` (`brew install ykman`) before the plugin runs. Three wrong PUK entries lock it for good, and only a PIV reset (`ykman piv reset`, which erases the YubiKey's PIV keys and certificates) recovers. An existing sopsy-usable key with the same policies is reused; pass `--always-new-slot` for a fresh one. With several YubiKeys plugged in, sopsy asks which one to use. `--without-touch-id` drops the touch requirement (YubiKey) or Touch ID (Enclave).

## Day-to-day workflow

```bash
git pull                        # get the latest encrypted secrets
sopsy edit .env.encrypted       # decrypt → edit → re-encrypt on save
sopsy check                     # confirm hygiene before committing
git add .env.encrypted
git commit -m "Update API keys"
git push
```

> [!TIP]
>
> `sopsy edit .env.encrypted --git` stages just the re-encrypted file and prints the commit/push commands for you, so you can skip the manual `git add` above.

- **`sopsy edit <file>`** decrypts into a temp file, opens your `$EDITOR` (or `--editor`), and re-encrypts when you save and quit. A Touch ID prompt may appear — that's the Secure Enclave releasing your key for this operation.
- To read a value without editing, use `sopsy decrypt`: `sopsy decrypt .env.encrypted` (plaintext goes to stdout; the file type is auto-detected from the name).
- New encrypted file? Run `sopsy encrypt config/db.yaml -o config/db.yaml.encrypted` — end the name in `.encrypted` so it matches the `.sops.yaml` rule and membership changes re-key it at any depth; sopsy warns when they will not — or ask a teammate.

> [!WARNING]
>
> Never copy a decrypted value into a tracked file, and never `git add .env`. The plaintext `.env` is for your machine only. If you need a real local `.env`, generate it from the encrypted source: `sopsy decrypt .env.encrypted > .env`.

## Before you commit

Always run the same gate CI will run:

```bash
sopsy check
```

It verifies, among other things, that `.env` isn't tracked, that every encrypted file is genuinely encrypted, and that a break-glass key exists. A non-zero exit means **do not commit** until it's green. See the [CI gate diagram in the command reference](commands.md#sopsy-check) for the full list of the nine invariants.

> [!TIP]
>
> Wire it into a pre-commit hook so you never forget:
>
> ```bash
> echo 'exec sopsy check' > .git/hooks/pre-commit && chmod +x .git/hooks/pre-commit
> ```

## Troubleshooting with `sopsy doctor`

`sopsy doctor` is your first stop for anything weird. It never fails and never prints a secret, so you can paste its report into a Slack thread or GitHub issue. Leave out `--all` for that: it names your projects.

```mermaid
flowchart TD
    problem([Something's wrong]) --> doc[run: sopsy doctor]
    doc --> tools{Tools all green?}
    tools -- no --> brew["brew install sops age age-plugin-se"]
    tools -- yes --> repo{Inside a git repo<br/>with .sops.yaml?}
    repo -- no --> clone["cd into the repo / git init"]
    repo -- yes --> dec{sopsy edit fails to decrypt?}
    dec -- yes --> access["Your key isn't a recipient yet →<br/>run sopsy join and get approved"]
    dec -- no --> done([likely environment-specific —<br/>share doctor output])
```

| Symptom                                    | Likely cause & fix                                                          |
| ------------------------------------------ | --------------------------------------------------------------------------- |
| `sops` / `age-plugin-se` not found on PATH | `brew install sops age age-plugin-se`, then re-open your shell.             |
| `edit` fails: *no matching creation rules* | The file name doesn't match a `.sops.yaml` `path_regex`. Rename or ask.     |
| `edit` fails to decrypt (no key)           | Your key isn't in `.sops.yaml` yet — run `sopsy join` and get approved.     |
| *keys.txt is damaged (line 5)*             | A line of your keys file is malformed. sopsy goes on with the others. `sopsy doctor` says what is wrong; `sopsy keys restore` lists the [backups](key-stores.md#backups-of-your-keys-file) to repair it from. `sopsy edit` refuses instead when the file holds a private key: repair the line first. |
| Touch ID never prompts / decrypt hangs     | Enclave/Touch ID not enrolled. Check `sopsy doctor` **System** group.       |
| *Failed to decrypt YubiKey stanza*         | Perhaps a touch was missed. Run the command again, and touch the YubiKey when it blinks: see [Will it need a touch?](key-stores.md#yubikey-keys) |
| *You keep a key in 1Password, but …*       | sops got no key from 1Password. Open and unlock the app, run `op signin` in this terminal, approve its prompt and try again. `sopsy doctor` shows what is missing. |
| `not inside a git repository`              | Run commands from within the cloned repo (or `git init`).                   |
| `.sopsy.yml not found — run sopsy init`    | The repo wasn't bootstrapped with sopsy; the owner should run `sopsy init`. |
| *sops X is older than 3.12.0, which post-quantum age keys need* | Your sops cannot read post-quantum (`age1pq1…`) keys, so your new keys are classic. If `.sops.yaml` already lists an `age1pq1…` recipient, encrypting, editing and re-keying fail until you upgrade. Run `sopsy deps` (or `brew upgrade sops`). |
| *`sops --version` did not answer within 10 seconds, twice* | The first start of a new `sops` can be slow, and sopsy makes no key until it knows which keys your sops reads. Try again. If it stays silent, run `sops --version` yourself to see why. |
| *`age-plugin-tag` (or `age-plugin-tagpq`) is not on PATH* | sops runs it to encrypt to a hardware `age1tag…` key: a YubiKey's, or a Secure Enclave one. Run `sopsy deps`; age 1.4.0 ships both. If you are joining, this is only a warning: whoever approves you needs it. Decrypting works without them. |
| *age-plugin-se (or age-plugin-yubikey) X is older than Y, which … keys need* | Your key is an `age1tag…` one, and your plugin may not decrypt files that a teammate re-keys with age 1.4.0. Run `sopsy deps`; see [which plugin version decrypts a tag key](key-stores.md#which-plugin-version-decrypts-a-tag-key). |

## FAQ

**Do I ever run `sopsy init`?** No — that's the one-time owner action that bootstraps the repo. You join an already-initialized repo with `sopsy join`.

**Can I approve other people?** Yes. Any *active* member can run `sopsy approve` — the cryptography only requires that you can already decrypt. Vouch carefully: you're confirming the key really belongs to that person.

**Can I use VS Code?** Yes: `sopsy edit .env.encrypted --editor "code --wait"` (the `--wait` is essential so sops knows when you've finished editing).

**I rotated/lost my Mac.** Have a teammate `sopsy recipient remove` your old entry first (`sopsy join` refuses a name that is already registered), then run `sopsy join` on the new machine to request a fresh key and get approved. Your old device's key can no longer decrypt new commits once removed.

> [!CAUTION]
>
> If your Mac is the *only* recipient and it dies without a break-glass key in place, the secrets are gone for good. Make sure your team has a break-glass key — `sopsy check` fails until one exists precisely to prevent this.
