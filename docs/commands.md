# Command reference

Every subcommand, its flags and examples, the global flags, and the environment variables sopsy reads. Back to the [README](../README.md).

The CLI is `clap`-based, so `sopsy --help` and `sopsy <command> --help` are always authoritative. Every interactive prompt has an equivalent flag.

```
sopsy [GLOBAL FLAGS] <COMMAND> [ARGS]
```

## Global flags

These apply to **every** subcommand (they are global and may appear before or after the subcommand):

| Flag                               | Description                                                                                                                                                                                            |
| ---------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `-y`, `--yes`, `--non-interactive` | Never prompt: a question that needs an answer fails with a clear error instead. Prompting is also off when stdout is not a TTY, but only the flag itself grants the consents below. For `encrypt`/`decrypt` it also allows replacing an existing output file, and for `keys restore` changing your keys file. Passed explicitly (or with `SOPSY_ASSUME_YES=1`), it also lets sopsy upgrade a `sops`, `age`, `age-plugin-yubikey` or `age-plugin-se` that is too old for the key at hand, without asking: with Homebrew, or with Cargo for an `age-plugin-yubikey` that Cargo installed; a piped run without it never upgrades. `SOPSY_ASSUME_YES` counts as a yes whenever it is set, `SOPSY_ASSUME_YES=0` included. It never approves a key or confirms a portable key is stored; automation sets `SOPSY_ASSUME_YES=1` for those. |
| `--no-color`                       | Disable colored output. Also honored via the `NO_COLOR` environment variable.                                                                                                                          |
| `-v`, `--verbose`                  | Increase verbosity (show debug detail such as the resolved editor and file type).                                                                                                                      |
| `-g`, `--git`                      | After a command changes files, `git add` exactly those files and print ready-to-paste `git commit` / `git push` / `gh pr create` instructions. A no-op for commands that don't modify committed files. |

> [!IMPORTANT]
>
> Membership changes and `rotate-data-key` re-key every encrypted file that `encrypted_globs` selects, plus every `*.encrypted` file git lists (tracked, or untracked and not ignored) that a `.sops.yaml` creation rule covers, at any depth. When sopsy cannot follow those rules (no git, an unreadable `.sops.yaml`, a `path_regex` using syntax beyond `^ $ . *` and `\` escapes), `recipient remove` and `rotate-data-key` stop unless `-y/--yes` accepts re-keying only the glob matches; `recipient add` and `approve` warn and carry on. Each one is handed to `sops` to rewrite, so sopsy only rewrites real files inside the repository: a file with more than one hard link is skipped, with a warning naming it, and globs with `..`, `.` or a leading `/` are rejected when `.sopsy.yml` loads.

> [!IMPORTANT]
>
> **sopsy works on real files only.** It never follows a symlink: it refuses one, naming the link and the real file at its end (`` `alias.env.encrypted` is a symlink to `.env.encrypted`; sopsy works on real files only, so use `.env.encrypted` itself ``). That holds for a file you pass to `encrypt`, `decrypt`, `edit`, `set`, `unset`, `run` or `rotate-data-key`, an `-o`/`-w` destination, the repository's `.sopsy.yml`, `.sopsy.sha`, `.sops.yaml` and `.gitignore`, and every encrypted file a glob or creation rule reaches. Every command that runs `sops`, `decrypt` included, refuses a symlinked `.sops.yaml` that sops would read (in the working directory or one above it) and that lies in any repository before it prompts for a key or writes anything. A file sopsy finds by name (a config file, or an encrypted file a glob or rule reaches) is refused with "replace the link with the file it points at" (or "the directory it points at"), a link to nothing with "remove the link", and several links are listed one per line. A symlinked encrypted file, a symlinked directory a glob names, or a symlinked `.sops.yaml` makes membership changes and `rotate-data-key` refuse before they change anything, even with `-y`, and fails `sopsy check`. A wildcard directory segment (`*/app.encrypted`) ignores a symlinked directory such as `node_modules` unless the rest of the glob selects something through it. Destinations, and every config file sopsy rewrites, are opened without following a link, so one swapped in mid-command is refused too; config files keep their mode. Hard links are real files. Files outside the repository that only you control may be symlinks: your per-user age keys file, which dotfile managers link and which holds only non-secret hardware handles, and a `.sops.yaml` outside every repository. Why: [Why sopsy works on real files only](how-it-works.md#why-sopsy-works-on-real-files-only).

> [!TIP]
>
> `--git` saves you from hand-typing the `git add` line that each command otherwise suggests. It stages only the specific files sopsy touched (never `git add -A`), so it won't sweep up unrelated changes, and it prints a commit subject and branch-aware push/PR commands you can paste as-is. It works on `init`, `join`, `approve`, `edit`, and every `recipient` mutation.

> [!TIP]
>
> In CI you don't even need `-y`: when stdout is not a terminal, sopsy detects it and refuses to block on prompts automatically. Passing `-y` explicitly is still good hygiene and makes intent obvious in scripts.

## `sopsy init`

Bootstrap an encrypted repository. Verifies the toolchain, acquires an `age` recipient (an identity generated in your key store: Secure Enclave, YubiKey, keychain or 1Password, see `--store`; or a supplied public key), and writes `.sops.yaml`, `.env.example`, an encrypted `.env.encrypted`, `.gitignore` safety rules, and `.sopsy.yml`.

Before anything else, `init` installs missing supporting tools (the `sopsy deps` step, with the same choice between Homebrew and Cargo): it shows the commands and asks first, or installs straight away with `-y`; it warns about a tool it cannot install and carries on. `--skip-deps` turns the step off.

**Repository options** are recorded for everyone using the repository:

| Flag | Description |
| --- | --- |
| `-A`, `--allow-stores <STORES>` | Key stores members may use, in order of preference within each tier (hardware, then software), comma-separated: `enclave`, `yubikey`, `keychain`, `1password`, or the groups `onchip`, `exthardware`, `software`. The order is also the default order `auto` tries ([details](key-stores.md#how-sopsy-picks-a-key-store)). `any` or `all` records no restriction. Non-interactive default: hardware only (`onchip,exthardware`). Interactive runs ask, with hardware stores pre-selected. On a machine with no hardware store, init fails rather than weakening the policy: pass `--allow-stores software` or `--allow-stores any`. |
| `--no-emergency-keys` | Skip the break-glass emergency key that interactive runs create. Unattended runs (`-y`) always skip it; run `sopsy recipient break-glass` later. |

**Personal options** only shape the admin's (your) own key:

| Flag | Description |
| --- | --- |
| `-s`, `--store <STORE>` | Where your private key lives: `auto` (default), `enclave`, `yubikey`, `keychain`, `1password` (never picked by `auto`). Members choose their own with `sopsy join --store`. |
| `-n`, `--recipient-name <NAME>` | Name to record for your recipient (default: `admin`). |
| `-u`, `--username <NAME>` | Username of who generated the key, recorded in `.sopsy.yml`. When generating interactively, this is the default offered at the prompt (falls back to `$USER`). |
| `-p`, `--age-public-key <age1...>` | Use an existing `age` public key instead of generating a new identity. |
| `--no-generate` | Skip identity generation. Requires `--age-public-key`, else init errors. |
| `--pq` / `--no-pq` | A post-quantum key (the default) or a classic X25519 one, for the `keychain` and `1password` stores and the break-glass key `init` offers. `--pq` fails when sops or age is too old instead of falling back. For your own key, see the types of [Secure Enclave](key-stores.md#which-secure-enclave-key-types-sopsy-makes) and [YubiKey](key-stores.md#which-yubikey-key-types-sopsy-makes) keys. See [Post-quantum keys need sops 3.12.0](key-stores.md#post-quantum-keys-need-sops-3120). |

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
| `--overwrite` | Start over: replace `.sops.yaml` and `.env.encrypted`, and reset `.sopsy.yml`, members included. It lists what is lost and asks first; `-y` agrees. [Settings this sopsy does not know](how-it-works.md#settings-from-a-newer-sopsy) are kept. |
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
> `init` must run inside a git repository - run `git init` first.

### Running `init` again

Once `.sopsy.yml` has an active member, `init` keeps everything and only puts back what is missing:

- **It makes no key and admits nobody.** To ask for access, run `sopsy join`; to replace your key, run `sopsy recipient rotate`.
- **A flag changes its own setting only.** `--allow-stores` changes the allowed stores. `--recipient-name` and `--username` change the member whose key you pass with `--age-public-key`. A key or person who is not listed is refused.
- **A missing `.sops.yaml` or `.env.encrypted`** is written for every active member. The new `.env.encrypted` starts from `.env`, or from placeholders: restore the old one from git if you can.
- **It warns when `.sops.yaml` and `.sopsy.yml` name different people,** and changes neither.
- **It stops, and changes nothing,** when `.sopsy.yml` cannot be read or fails its checksum. After an edit by hand, run `sopsy doctor` first.

`--overwrite` starts over instead. It first lists the members and settings that are lost, by name, and asks. Without a terminal it needs `-y`. Other encrypted files are not re-keyed: the people who can read them now still can, and nobody else. If `.sopsy.yml` cannot be read, sopsy cannot tell whether its `encrypted_globs` select more files, and says so. It keeps a copy of that file beside it as `.sopsy.yml.<date>.<time>.bak`, unless your `.gitignore` lets git track `*.bak` files.

Without a `.sopsy.yml`, `init` sets the repository up from the start. If the repository already has files that are encrypted, but not for your key, it lists them before it asks anything about the setup. If sopsy was set up there before, restore `.sopsy.yml`, `.sopsy.sha` and `.sops.yaml` from git and run `sopsy join` instead.

That list holds only files with `.encrypted` in the name that git does not ignore and you may read. An encrypted `config/prod.yaml` or `secrets/app.enc` is not mentioned, so no list does not mean that there are no encrypted files.

## `sopsy doctor`

Print a colorful, grouped health report and **always exit 0** - it is purely informational. It never prints a secret, and it only counts your other projects, so you can paste it into a bug report. It does show where your keys file, backups and tools are, which usually includes your user name, and the name of the break-glass recipient. `-v` adds the names of files and variables in this project, never a value. Unlike the startup check, it never upgrades sops; it only reports.

It reports seven groups:

- **System** - macOS version, Apple Silicon, Secure Enclave, Touch ID (macOS only; a neutral "n/a" line elsewhere).
- **Key stores** - which stores this machine can use (Secure Enclave, YubiKey, keychain, 1Password), the `auto` order, and the store `auto` would pick. For a YubiKey without OTP in its USB name, sopsy [asks `ykman`](key-stores.md#which-yubikeys-work) whether it has PIV. The YubiKey then forgets its PIN, so your next decryption may ask for it once more. `doctor` also warns about a [plaintext private key](key-stores.md#moving-off-the-file-store) in the keys file sopsy uses, by path and line.
- **Keys file** - malformed lines (with the reason), keys listed twice, permissions that let other users in (of a folder `SOPSY_KEYS_FILE` names, only that others can write there), the number and age of the [backups](key-stores.md#backups-of-your-keys-file), and temporary files a killed sopsy left behind, which may hold a copy of your keys. It never prints an identity.
- **Tools** - where `sops`, `age`, `git` and the key-store plugins resolve on `PATH`, whether sops reads post-quantum keys (3.12.0 or newer; ✗ with the upgrade command otherwise), and which other tools are too old for a kind of key.
- **Repository** - git presence, `.sops.yaml` (and whether it lists post-quantum recipients your sops cannot read), `.sopsy.yml` presence and parsing (and whether it still names the removed `file` store), [settings this sopsy does not know](how-it-works.md#settings-from-a-newer-sopsy) by name, and the `.sopsy.sha` integrity checksum. A missing or stale checksum is **repaired** here - the doctor's one write - so after a legitimate manual edit of `.sopsy.yml`, run `sopsy doctor` and commit both files.
- **Recipients** - a loud reminder if no break-glass recipient is configured.
- **If this machine were lost** - whether anyone could still open this project, and how many of the other projects sopsy [has seen on this machine](how-it-works.md#the-list-of-your-projects). [What counts as another way in](key-stores.md#more-than-one-way-in).
  - ✓ a key known to be outside this machine opens every encrypted file sopsy manages. When that rests only on a key in 1Password, the line says "as long as the item is still in 1Password", since sopsy does not check.
  - ✗ every key of a file is on this machine, with the fix. A project that looks like a trial, as one straight from `sopsy init` does, gets a mild note instead.
  - ⚠ sopsy cannot tell: it does not know where a key is, or there is a file it did not look at. It says which.
  - It also reports files encrypted for other keys than `.sops.yaml` lists. A project on a network drive is never touched, only counted as skipped.

| Flag | Description |
| --- | --- |
| `--all` | List the other projects by path, with the answer for each, instead of only counting them. **This names your projects**: keep the output out of a public bug report. With `-v` it also names their files and variables. |

```bash
sopsy doctor
sopsy doctor --all    # which projects can only this machine open?
```

## `sopsy edit`

Edit an encrypted file with your editor through SOPS - "the missing DX" wrapper around `EDITOR=<editor> sops <file>`, with friendlier errors and automatic file-type detection.

| Argument / Flag     | Description                                                                                |
| ------------------- | ------------------------------------------------------------------------------------------ |
| `<file>`            | The encrypted file to edit (required).                                                     |
| `--editor <EDITOR>` | Editor to use. Overrides `$EDITOR`. Resolution: `--editor` → `$EDITOR` → `$VISUAL` → `vi`. |
| `-- <sops args>`    | Everything after `--` is forwarded verbatim to `sops` (can override sopsy's defaults).     |

`edit` refuses when your [keys file is damaged](key-stores.md#backups-of-your-keys-file) and holds a private key, such as `AGE-SECRET-KEY-…`: the editor would inherit that key. The error names the line to repair.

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

## `sopsy join`

Alias: `sopsy request-access`. Request membership in a repo someone else bootstrapped. Generates your identity in your key store (`--store`, default `auto`: the Secure Enclave, a YubiKey or the keychain, as the repository allows), or uses `--age-public-key`, and records a **pending** entry in `.sopsy.yml` with a timestamp. A pending entry is *not* added to `.sops.yaml`, so it grants no access - it is purely a request you then push as a pull request.

| Argument / Flag                    | Description                                                                           |
| ---------------------------------- | ------------------------------------------------------------------------------------- |
| `<name>`                           | Your name as recorded in `.sopsy.yml` - full name or first name (required).           |
| `--username <NAME>`                | System username recorded alongside the name (defaults to `$USER`).                    |
| `-s`, `--store <STORE>`            | Where to generate your key: `auto` (default), `enclave`, `yubikey`, `keychain`, `1password` (never picked by `auto`). |
| `--op-vault <VAULT>`               | The vault inside 1Password for a `--store 1password` key [default: your own built-in vault]. |
| `--allow-shared-vault`             | Accept a 1Password vault others may open: [everyone in it can decrypt as you](key-stores.md#1password-keys). |
| `-p`, `--age-public-key <age1...>` | Use an existing public key instead of generating a new identity.                      |
| `-t`, `--without-touch-id`         | No presence gate: an Enclave key without Touch ID, a YubiKey key without touch (PIN kept). |
| `--pq` / `--no-pq`                 | A post-quantum key (the default) or a classic one, in any store. See the types of [Secure Enclave](key-stores.md#which-secure-enclave-key-types-sopsy-makes) and [YubiKey](key-stores.md#which-yubikey-key-types-sopsy-makes) keys. |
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
> After pushing, open a pull request and ask any active member to run `sopsy approve alice`. Approve promptly - the request expires after the repo's `join_request_ttl` (default 72h). After that, the approver passes `--allow-expired`, or you run `sopsy recipient remove alice` and `sopsy join` again: sopsy does not overwrite a request.

## `sopsy approve`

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

## `sopsy recipient`

Manage the repository's recipients. `add`/`remove` keep `.sopsy.yml` and `.sops.yaml` in sync and then re-wrap the existing encrypted files for the new recipient set (`sops updatekeys`, per file). `keygen` and `break-glass` are key generation helpers.

### `recipient add`

| Argument / Flag                    | Description                                                                 |
| ---------------------------------- | --------------------------------------------------------------------------- |
| `[name]`                           | Positional recipient name (equivalent to `--name`).                         |
| `--name <NAME>`                    | Recipient name (prompted if omitted in interactive mode).                   |
| `-p`, `--age-public-key <age1...>` | The recipient's `age` public key (prompted if omitted in interactive mode). |
| `--store <STORE>`                  | Where the private half lives. Needed when the repository restricts key stores and the key does not tell: plain `age1…`, and `age1tag1…` / `age1tagpq1…` unless both `enclave` and `yubikey` are allowed, since both make such keys. |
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

### `recipient remove`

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

### `recipient list`

Print all configured recipients as a colorful aligned table: name (capped at 21 chars), username (capped at 12), truncated public key, break-glass marker, and approval provenance (`Grace Hopper (grace) on 2026-07-01`; pending members show `(pending)`). Takes no flags.

```bash
sopsy recipient list
```

### `recipient keygen`

Generate a fresh identity in any store (`-s enclave|yubikey|keychain|1password`) and print its public key, without changing the repository (register the key with `recipient add`, or use `recipient rotate` to swap it in). It is saved where `sops` finds it: a keychain or 1Password key in that vault, and for the Enclave and YubiKey a non-secret handle to the device in your `keys.txt`. Trailing args after `--` are forwarded to the store's plugin. `--no-pq` makes a classic X25519 key instead of a post-quantum one for the `keychain` and `1password` stores, and a P-256 one for [`enclave`](key-stores.md#which-secure-enclave-key-types-sopsy-makes) and [`yubikey`](key-stores.md#which-yubikey-key-types-sopsy-makes) (see [Post-quantum keys need sops 3.12.0](key-stores.md#post-quantum-keys-need-sops-3120)).

```bash
sopsy recipient keygen
sopsy recipient keygen -s keychain --no-pq
sopsy recipient keygen -s yubikey -c cached -a
sopsy recipient keygen -- --access-control=any-biometry-or-passcode
```

### `recipient rotate`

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
sopsy recipient rotate -s keychain            # move off a plaintext key in keys.txt
```

When the old key is in plaintext in your `keys.txt`, `rotate` says on which line and when it is safe to remove, and leaves it there: see [Moving off the `file` store](key-stores.md#moving-off-the-file-store).

Only your own key can be rotated (`username` must match `$USER`; when either is unknown sopsy refuses unless `--skip-owner-check` is passed), and not the break-glass key: make a new one with `recipient break-glass`, then remove the old one. A failed re-encryption rolls the configuration back.

### `recipient break-glass`

Generate the offline emergency key in one guided ceremony: write `<output>.private` / `<output>.public`, prompt you to copy them into a secure store, wait until you type `stored`, then delete the local files and register the key as the break-glass recipient (re-keying every secret).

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
> This step is interactive by design: it waits for you to type `stored` before it deletes the only local copy. A bare ENTER, or anything typed before the question, does not count. Input must be a terminal, and sopsy must run in its foreground. sopsy deletes the files only if they still hold the key it made. If the private file changed or is gone, sopsy cannot tell which key you stored, or whether you stored one, so it registers nothing: copy the file, do not move it.
>
> Ctrl-C deletes the files as well and registers nothing, and so does closing the terminal. Ctrl-Z only suspends sopsy, with both files still on disk: continue with `fg`.
>
> If re-keying fails after that, sopsy puts the repository files back and says so. The key you stored then opens nothing: do not keep it, and run the command again for a new one.
>
> For automation set `SOPSY_ASSUME_YES`, which assumes the confirmation - use it only when something else handles secure storage.

### `recipient ci`

Give your CI pipeline decryption access: generate a **portable** age key (CI runners have no Secure Enclave), hand its private half to your CI's secret store, then register its public half as an ordinary recipient and re-key every secret. Only **one** CI secret is needed, `SOPS_AGE_KEY`: that is the variable `sops` reads identities from, and sopsy never overrides it. The public half needs no secret: it is committed to `.sopsy.yml` / `.sops.yaml` as the recipient.

The private key is **never written to disk**. There are two ways to store it:

- **`--pipe-to '<command>'`** sends it to the command's standard input, on one line. sopsy runs the command with `sh`, and it works without a terminal too. sopsy never puts the key in an argument, an environment variable or its own output. The command's output is shown as it is, so do not use one that prints what it reads, such as `cat` or `tee`: the key would end up on the screen or in a CI log.
- **At a terminal, without the flag,** sopsy shows it once, waits until you type `stored`, then clears it from the screen. Ctrl-C, Ctrl-\\ and Ctrl-Z clear it too and end the command. Only `kill -9` leaves it there: run `reset` then. Your terminal's scrollback, tmux or a session recording may still hold it, so prefer `--pipe-to`. `SOPSY_ASSUME_YES` does not skip the wait.

Without `--pipe-to`, both input and output must be a terminal, and sopsy must run in its foreground. Otherwise the command refuses before it makes a key.

The new key may replace a CI secret that works, so sopsy first checks that `.sops.yaml` has a rule for age keys, that it can write every file, and that you can decrypt one of the encrypted files. That may cost one more touch or PIN.

| Argument / Flag         | Description                                                                  |
| ----------------------- | ---------------------------------------------------------------------------- |
| `--pipe-to <COMMAND>`   | Send the private key to this command's standard input.                       |
| `--name <NAME>`         | Recipient name to record (defaults to `ci`).                                 |
| `--no-updatekeys`       | Skip the `sops updatekeys` re-encryption step.                               |
| `--pq` / `--no-pq`      | A post-quantum key (the default) or a classic X25519 one: use `--no-pq` while CI pins a sops older than 3.12.0. |

```bash
sopsy recipient ci --pipe-to 'gh secret set SOPS_AGE_KEY'   # GitHub, with its CLI
sopsy recipient ci                                          # any CI: copy it off the screen
```

The recipient is registered only after the key was stored:

- **The command fails, or ends without reading the key:** nothing is registered and no file changes. In a pipeline such as `a | b`, only the exit status of the last command counts.
- **Re-keying fails, or you press Ctrl-C, after the key was stored:** sopsy puts the repository files back and says so. The stored key then decrypts nothing. Fix the cause and run the command again: it makes a new key, which must replace the stored one.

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

## `sopsy encrypt` / `sopsy decrypt`

One-shot encrypt/decrypt of a single file, defaulting to **stdout** so it composes in pipelines. Unlike `edit` (which opens an editor) these are non-interactive and scriptable. The encrypted artifact always ends in `.encrypted`, so the default `.sops.yaml` rule covers it.

> [!NOTE]
>
> These were previously `sopsy secrets encrypt` / `sopsy secrets decrypt`. That `secrets` form still works as a hidden, deprecated alias, but `sopsy encrypt` / `sopsy decrypt` are now the documented commands.

### `encrypt`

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

### `decrypt`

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

## When a file cannot be opened

`decrypt`, `run`, `dotenv`, `edit`, `set`, `unset`, `rotate-data-key` and the commands that re-encrypt files need one of your keys on the file's list. When sopsy knows that none is, it says so in place of the error of `sops`:

```text
✗ You can't open .env.encrypted yet: none of your keys is on its list.

  It opens for: Grace Hopper (YubiKey)

  To ask for access:  sopsy join "Your Name"
  To see the full message from sops, add --verbose
```

With a pending request of yours in `.sopsy.yml`, it says that the request is waiting, and how to approve it. When a member on the list has your user name, it says that the listed key is not on this machine.

When a key on this machine may be for the file and sopsy cannot prove which key it is, it says `sopsy can't tell whether one of your keys is on its list`, names who the file opens for, and says how to ask for access.

In every other case you get the error of `sops`, with each long public key cut to its start, after the member's name:

```text
Grace Hopper (age1tagpq15s7g9l…): FAILED
```

That is so when one of your keys is on the list (the YubiKey is not plugged in, a wrong PIN, Touch ID cancelled), when a plugin gave a reason, and when there may be keys sopsy does not see: `SOPS_AGE_KEY`, `SOPS_AGE_KEY_CMD` or `SOPS_KEYSERVICE` is set, `--keyservice` is passed, the file has an SSH or KMS recipient or key groups, or your keys file has a line sopsy cannot read. `--verbose` shows what `sops` said, unchanged.

## `sopsy types`

Print the file formats sopsy understands (the valid values for `--type`) and which extensions auto-detect to each. Takes no flags. The command's original, longer name `sopsy list-supported-types` still works as a hidden backwards-compatibility alias (not shown in help or completions).

```bash
sopsy types
#   dotenv   .env, .env.*, *.env
#   yaml     .yaml, .yml
#   json     .json
#   ini      .ini
#   binary   anything else (whole-file)
```

## `sopsy check`

The CI gate. Runs nine hygiene invariants over the repository, prints a pass/fail checklist, and **exits non-zero if any invariant fails**. It never needs a decryption key - encrypted files are validated by their on-disk sops metadata, not by decrypting them. Takes no flags.

![sopsy-check](sopsy-check.png)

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

It also **warns, without failing**, when one key alone opens an encrypted file of a project in real use. CI has no keys file, so it cannot tell whose key that is; run `sopsy doctor` on your machine to find out.

```bash
sopsy check && echo "secrets hygiene: OK"
```

> [!NOTE]
>
> If `.sopsy.yml` is absent, the repository is not sopsy-managed, so `check` prints a notice and exits **0** rather than failing unrelated repositories.

## `sopsy run`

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

## `sopsy dotenv`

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

## `sopsy set` / `sopsy unset`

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

## `sopsy rotate-data-key`

Re-encrypt files under a brand-new data key, for the same recipients (`sops rotate`). With no arguments, every encrypted file the repository's `encrypted_globs` match or a `.sops.yaml` creation rule covers. Run it after `recipient remove`, then commit the files.

```bash
sopsy rotate-data-key
sopsy rotate-data-key .env.encrypted
```

## `sopsy keys`

Look after your keys file, the per-user `keys.txt` that lists your own age identities.

### `keys restore`

```bash
sopsy keys restore [BACKUP] [--replace-existing] [-n]
```

Restore the keys file from one of the [backups](key-stores.md#backups-of-your-keys-file) sopsy saves before each change. Without `BACKUP` it lists them, newest first, with the names of the keys in each.

It shows by name and public key what it would add, keep and remove, and what happens to each malformed line. Then it asks. No line of the current file is lost: a malformed one becomes a comment starting with `# malformed:`, and only spaces around a key are removed. It saves the current file first, so a restore can be undone with another one.

| Flag | Description |
| --- | --- |
| `--replace-existing` | Make the file match the backup: whatever only the current file has is removed, comments included, and listed first. Without it everything is kept. Refused when the file holds a plaintext private key, commented out or not, which no backup has. |
| `-n`, `--dry-run` | Show what would change, and change nothing. |
| `-y`, `--yes` | Do not ask. |

## `sopsy yubikey` / `sopsy enclave`

Run `age-plugin-yubikey` or `age-plugin-se` with your arguments, passed through unchanged, so you never need the plugin's own name. `--help` shows the plugin's help.

```bash
sopsy yubikey --list        # the age keys on your YubiKey: slot, name, PIN and touch policy
sopsy yubikey --identity    # print the identity lines (non-secret handles)
sopsy enclave --help        # age-plugin-se's own help
```

## `sopsy deps`

Install the external tools sopsy needs (`sops`, `age`, `age-plugin-se`, `age-plugin-yubikey` and `ykman`), and upgrade them. It installs only what is missing, so it is safe to run repeatedly. This is the *remedy* that pairs with `sopsy doctor`'s *diagnosis*. `age-plugin-se` is left out where Homebrew has no build of it: Intel Macs, and Apple Silicon before macOS 26. [Install it by hand](key-stores.md#installing-the-plugin-by-hand) there. On Linux it only encrypts to a teammate's Secure Enclave key; it does not give the machine a key store.

| Flag        | Effect                                                        |
| ----------- | ------------------------------------------------------------- |
| `--upgrade` | Also upgrade every installed tool to its latest release, even one that is new enough. |
| `--check`   | Report status only; exit **non-zero** if anything is missing, or too old for a recipient this repository's `.sops.yaml` lists. Not together with `--upgrade`. |
| `--dry-run` | Print the install and upgrade commands without running them. Exits **non-zero** where the real run would, for example when a tool's installer cannot be determined. |

```bash
sopsy deps                      # install whatever is missing; asks before upgrading a tool that is too old
sopsy deps --yes                # the same, without asking
sopsy deps --upgrade            # and bring every tool to its latest release; never asks
sopsy deps --upgrade --dry-run  # print those commands
sopsy deps --check              # CI / pre-flight: fail if a dependency is absent, or too old for this repository's keys
```

**Which package manager installs a missing tool.** The one whose `bin` directory comes first on your `PATH`, so the copy just installed is the one that runs. [Homebrew](https://brew.sh) has every tool. Cargo is used for `age-plugin-yubikey` only, when its `bin` (`~/.cargo/bin`, or under `CARGO_INSTALL_ROOT` or `CARGO_HOME`) comes before Homebrew's or there is no Homebrew; it compiles from source and can take minutes. `ykman` always comes from Homebrew, because its crate has only pre-releases. sopsy warns when a tool it installed is not on `PATH`, or another copy comes before it.

**How a tool is upgraded.** The way the copy on `PATH` was installed: `brew upgrade`, or `cargo install --locked` for an `age-plugin-yubikey` from Cargo.

- Without `--upgrade`, sopsy offers this only for a `sops`, `age`, `age-plugin-yubikey` or `age-plugin-se` that is too old for a kind of key sopsy makes. It asks first at a terminal, and goes ahead unasked only under `--yes`. See [Outdated tools](key-stores.md#outdated-tools).
- With `--upgrade`, one failure does not stop the others: `deps` lists the failures at the end and exits non-zero.
- Homebrew never asks a question of its own: sopsy already has your consent.
- A copy is skipped, with a warning that says where it is, when Cargo built it from a git repository or a local path, or when sopsy cannot tell how it was installed. A pre-release installed with Cargo is left alone.
- An old copy on `PATH` that hides a newer Homebrew one gets a warning naming both.

**The 1Password CLI is optional.** `sopsy deps` (and `init`) installs `op`, from Homebrew's `1password-cli`, only while the 1Password app is running. To find that out, sopsy looks at the names of **your own running programs**, once; nothing is stored or sent. Without the app, a missing `op` is not reported and `--check` does not fail over it. While the app is running, or once you or the repository keep a key in 1Password, an installed `op` is upgraded like every other tool, with `--upgrade` too, and `--check` fails on one older than 2.44.0 only if such a key exists. Another program called `op` is reported and left alone.

### What sopsy installed: `deps-manifest.csv`

sopsy adds a row for every tool it installs or upgrades, in `$XDG_CONFIG_HOME/sopsy/deps-manifest.csv`, or `~/.config/sopsy/deps-manifest.csv` when that variable is unset, on macOS too. `SOPSY_CONFIG_DIR` names another directory. `deps` prints the path when it added a row.

- **Every way in counts:** `deps`, `deps --upgrade`, the tools `init` installs, and the upgrades other commands offer.
- **It starts empty.** Tools you installed earlier, or without sopsy, are not listed.
- **It is a record only.** sopsy never reads it, so it can be out of date once you change a tool yourself. Edit or delete it as you like.
- **Only what happened:** sopsy adds a row when it ran a command and the tool changed between just before and just after it. A declined, canceled or `--dry-run` change adds nothing, and neither does an upgrade of a tool that was already the latest. A command that changed the tool and then failed does add one.
- It holds no secrets. If sopsy cannot write it, you get a warning and the tool is installed all the same.

| Column | Value |
| --- | --- |
| `timestamp` | When, in UTC. |
| `action` | `install` or `upgrade`. |
| `tool` | The name `sopsy deps` uses. |
| `version` | The version after the change; empty when the tool tells none. |
| `previous_version` | The version before an upgrade; empty for an install. |
| `installer` | `homebrew` or `cargo`. |
| `package` | The Homebrew formula or the crate. |
| `path` | Where the executable is. |
| `sopsy_version` | The sopsy that did it. |

> [!NOTE]
>
> `git` is intentionally **not** installed here - it ships with macOS / the Xcode Command Line Tools. If a tool needs `brew` and it is missing, `deps` points you to <https://brew.sh>.

> [!TIP]
>
> `sopsy doctor` tells you *what* is missing; `sopsy deps` *fixes* it. For tests and sandboxes, the `brew` and `cargo` binaries can be overridden with `SOPSY_BREW_BIN` and `SOPSY_CARGO_BIN`. A debug build runs nothing else.

## `sopsy completion`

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

## Environment variables

| Variable                           | Effect                                                                                                                                |
| ---------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------- |
| `EDITOR` / `VISUAL`                | Editor for `sopsy edit` (after `--editor`, before the `vi` default).                                                                  |
| `NO_COLOR`                         | Disables colored output (same as `--no-color`).                                                                                       |
| `SOPSY_POINTER`                    | One-cell glyph marking the current row in checklists (default `❯`), e.g. a Nerd Font arrow.                                           |
| `SOPSY_PRIVATE_KEY_STORE_PRIORITY` | Your own key store order for `--store auto`, e.g. `yubikey,enclave`; overrides the repository's `--allow-stores` order, and stores left out are not used. It cannot add stores the repository does not allow. |
| `SOPSY_KEYS_FILE`                  | Override where sopsy stores/reads the age identity (default: the per-user `sops` keys file). Wins over `SOPS_AGE_KEY_FILE`. Keys in a keychain or 1Password count only when they are listed beside this file. If it supplies no key, sopsy stops. `sops` also reads its own default keys file, [and sopsy cannot turn that off](key-stores.md#a-keys-file-of-your-own). |
| `SOPS_AGE_KEY_FILE`                | Standard `sops` var for the age identity file; unless `SOPSY_KEYS_FILE` is set, sopsy honors it and stores there.                     |
| `SOPS_AGE_KEY`                     | Standard `sops` var holding a literal age identity - how CI decrypts (see [`recipient ci`](#recipient-ci)). sopsy never overrides it. |
| `SOPSY_CONFIG_DIR`                 | The directory for sopsy's own files, such as the list of projects, the list of your 1Password keys, `deps-manifest.csv` and the backups of your keys file (default: `$XDG_CONFIG_HOME/sopsy`, else `~/.config/sopsy`). It does not move the age identity file; `SOPSY_KEYS_FILE` does. |
| `SOPSY_REMEMBER_PROJECTS`          | Set it to `0` to stop sopsy keeping [a list of the projects you use it in](how-it-works.md#the-list-of-your-projects).                 |
| `SOPSY_SOPS_BIN`                   | Override the `sops` binary path (primarily for testing).                                                                              |
| `SOPSY_GIT_BIN`                    | Override the `git` binary path (for testing).                                                                                         |
| `SOPSY_AGE_PLUGIN_SE_BIN`          | Override the `age-plugin-se` binary path (for testing). A binary set here is taken as a working Secure Enclave, on any platform.      |
| `SOPSY_AGE_PLUGIN_YUBIKEY_BIN`     | Override the `age-plugin-yubikey` binary path (for testing).                                                                          |
| `SOPSY_YKMAN_BIN`                  | Override the `ykman` binary that sets a separate YubiKey PUK and tells whether a YubiKey has PIV (for testing).                       |
| `SOPSY_USB_LIST_BIN`               | Override the USB device listing used to count plugged-in YubiKeys (for testing).                                                      |
| `SOPSY_KEYCHAIN_BIN`               | Override the Keychain / Secret Service tool (`security` / `secret-tool`) used by the keychain store (for testing).                    |
| `SOPSY_OP_BIN`                     | Override the 1Password CLI (`op`) (for testing).                    |
| `SOPSY_VAULT_TIMEOUT`              | How many seconds sopsy waits for you to answer a prompt of 1Password or your keychain: a whole number above 0 (default: `120`). sopsy warns about anything else and uses the default. |
| `SOPSY_PROCESS_LIST_BIN`           | Override the command that lists your running programs, one per line, where sopsy looks for the 1Password app (for testing). |
| `SOPSY_AGE_KEYGEN_BIN`             | Override the `age-keygen` binary path (used by break-glass; for testing).                                                             |
| `SOPSY_BREW_BIN`                   | Override the `brew` binary that `sopsy deps`, `init` and the tool checks run (for testing). |
| `SOPSY_CARGO_BIN`                  | Override the `cargo` binary that upgrades a tool installed with Cargo (for testing). |
| `SOPSY_ASSUME_YES`                 | Assume interactive confirmations (the `stored` of break-glass, but not the one of `recipient ci`; `approve` vouch, upgrading an outdated tool). Any value counts, `0` included; unset it to be asked. For automation/CI only. |
