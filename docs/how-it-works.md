# How sopsy works

How a team onboards, how sopsy is built, how encryption flows, which files sopsy manages, and why it works on real files only. Back to the [README](../README.md).

## Encryption & Team Onboarding Flow

Sopsy's killer feature (besides decryption gated by hardware: Touch ID, or a YubiKey PIN and touch) is the fact that each developer on the team must be onboarded to be allowed to decrypt the secrets file. This means that a random person who acquires your repo with all the encrypted files in it can never decrypt the file, since they have not been officially admitted into the select group of decryptors.

The first encryptor is considered the **prime** encryptor, and they are also given the "break-glass" in-case-of-emergency pair of private and public keys to be placed in some exec-only 1Password Vault, because you should hopefully never need those keys unless somehow all of the laptops were stolen from the company.

The next person must request to join with `sopsy join "First Last"` or its synonym `sopsy request-access "Full Name"`.

By default, a key minted in the Secure Enclave requires Touch ID every time it's used, and a YubiKey key asks for a touch (and its PIN once per session). This is good security but may get old if you are using, say, `direnv` or many windows with your project there. If you prefer to trade the security of your thumb for convenience, pass `-t` / `--without-touch-id` to `sopsy join`: the Enclave key is made with `--access-control none`, the YubiKey key with touch policy `never` (its PIN stays). An Enclave or P-256 private key still never leaves the device. For an `age1tagpq1…` YubiKey key, the seed of its post-quantum half can be read off the YubiKey, with the PIN, or without one if the PIN policy is `never`; a touch never protected it. The example below uses a Mac; on a machine without a Secure Enclave, `sopsy join` puts the key on a plugged-in YubiKey instead:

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

![sopsy-workflow](sopsy-workflow.png)

## Architecture

`sopsy` is a thin, well-factored Rust crate: a `clap` CLI dispatches to one module per command, and the commands lean on small helper modules that wrap the external tools. All terminal output and prompting funnels through a single `ui` layer.

```mermaid
flowchart TD
    main["main.rs<br/>exit-code mapping"] --> cli["cli.rs<br/>clap commands + flags"]
    cli --> commands["commands/<br/>init · doctor · edit · join · approve · recipient<br/>encrypt/decrypt · run · dotenv · set/unset · rotate-data-key<br/>keys · check · deps · completion"]
    commands --> ui["ui.rs + help.rs<br/>output, prompts, colored help"]
    commands --> config["config.rs<br/>.sopsy.yml + .sopsy.sha"]
    commands --> sops["sops/"] --> sopsbin([sops])
    commands --> hardware["hardware/<br/>enclave.rs · yubikey.rs · vaults/"]
    hardware --> sebin([age-plugin-se])
    hardware --> ykbin([age-plugin-yubikey])
    hardware --> vaultbin([security · secret-tool · op])
    main --> preflight["preflight.rs<br/>tool check before a command"] --> tools
    commands --> tools["tools/<br/>versions, installs, upgrades"] --> pmbin([brew · cargo])
    commands --> age["age.rs"] --> agebin([age-keygen])
    commands --> keystore["keystore.rs<br/>keys.txt + SOPS_AGE_KEY_FILE"]
    commands --> git["git/"] --> gitbin([git])
    sops --> keystore
    keystore & tools & hardware --> userfiles["user_files/<br/>keys-backups/ · deps-manifest.csv<br/>vaults.txt · projects.csv"]
    main --> projects["projects/"] --> userfiles
```

| Module        | Responsibility                                                                                                   |
| ------------- | ---------------------------------------------------------------------------------------------------------------- |
| `cli.rs`      | Authoritative `clap` definition of every command and flag.                                                       |
| `ui.rs`, `ui/checklist.rs` | All output and prompts; the crossterm checklist/select widget; color/TTY/`NO_COLOR` logic. |
| `help.rs`     | Colors clap's plain help text (commands and options in different colors).                                        |
| `config.rs`   | The serde model for `.sopsy.yml` (members, states, globs, TTL, …) and the `.sopsy.sha` checksum.                 |
| `commands/`   | One module per subcommand (`init`, `join`, `approve`, `recipient`, `secrets`, `check`, `deps`, …).               |
| `sops/`       | Wraps `sops` (`encrypt`, `decrypt`, `edit`, `updatekeys`).                                                       |
| `hardware/`   | Private-key stores: `enclave.rs` wraps `age-plugin-se`, `yubikey.rs` wraps `age-plugin-yubikey` (and `ykman`), `vaults/` holds one adapter per software vault: `keychain.rs` wraps `security` / `secret-tool`, `one_password/` wraps `op`. |
| `tools/`      | Knows which version of each external tool a kind of key needs, and installs and upgrades them through `brew.rs` and `cargo.rs`. |
| `preflight.rs` | Checks sops, and the tools the repository's keys need, before a command runs. |
| `key_command.rs` | The hidden command through which `sops` gets a key from a vault, so sopsy does not hold it. |
| `keystore.rs` | The per-user `keys.txt` that holds identity handles, the `SOPS_AGE_KEY_FILE` it points `sops` at, and the [backups](key-stores.md#backups-of-your-keys-file) of it. |
| `age.rs`      | Wraps `age-keygen` for portable keys (break-glass and CI).                                                       |
| `access/`     | Who could still open a project without this machine, read from the encrypted files without decrypting them.      |
| `projects/`   | The [list of your projects](#the-list-of-your-projects), checked after a command succeeds.                       |
| `user_files/` | Finds sopsy's own per-user directory, and reads and appends to CSV files there.                                  |
| `git/`        | Repo root, tracked files, ignore status, `.gitignore` editing.                                                   |
| `error.rs`    | `Error`/`Result`; the binary maps any `Err` to a non-zero exit.                                                  |

### The `init` bootstrap flow

![sequence-01](sopsy-sequence-01.png)

> [!NOTE]
>
> Running `init` again is safe: it [keeps everything and puts back what is missing](commands.md#running-init-again). `--overwrite` starts over, after listing what is lost.

> [!TIP]
>
> In **interactive** mode `init` sets up the break-glass key right then - the moment you're most likely to actually do it. It prints a yellow prompt to copy the generated `break-glass.private` / `.public` into 1Password, waits until you type `stored`, then deletes the local copies. Pass `--no-emergency-keys` to skip it. Unattended runs (`-y`) always skip it, since nobody is there to store it; run `sopsy recipient break-glass` afterwards.

## How encryption flows

`sopsy` never touches ciphertext itself - it shells out to `sops`, which uses `age` recipients drawn from `.sops.yaml`'s `creation_rules`. The primary path is the dotenv format: a plaintext `.env` becomes an encrypted `.env.encrypted`.

![sopsy-process](sopsy-process.png)

Decrypting with a Secure Enclave key, step by step (a YubiKey key takes the same path through `age-plugin-yubikey`, with its PIN and a touch in place of Touch ID; see [YubiKey keys](key-stores.md#yubikey-keys)):

```mermaid
sequenceDiagram
    actor You
    participant Sopsy as sopsy
    participant Sops as sops
    participant Plugin as age-plugin-se
    participant SE as Secure Enclave
    You->>Sopsy: sopsy decrypt .env.encrypted
    Sopsy->>Sops: sops --decrypt (SOPS_AGE_KEY_FILE = keys.txt)
    Sops->>Plugin: unwrap the file's data key for your age1… key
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

### Settings from a newer sopsy

`.sopsy.yml` may hold settings your sopsy does not know, because a teammate with a newer version added them. sopsy keeps them, with their values, whenever it rewrites the file: at the top level, in `key_policy`, in `dotenv` and in each member. They are written after the settings it knows. Removing a member removes that member's own.

`sopsy init --overwrite` keeps them too, but a member's own only for the same person: someone else who uses the same name does not get them. A misspelt setting is kept the same way and does nothing, so `sopsy doctor` lists the settings it does not know, by name.

Comments are not kept: every command that changes `.sopsy.yml` writes it anew.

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

`*.private` and `*.public` cover a break-glass key left behind by an interrupted ceremony; `*.bak` covers the plaintext backups that `decrypt -w -O`, and `encrypt -O` over plaintext, make.

A minimal generated `.sops.yaml` looks like:

```yaml
# Managed by sopsy. Maps encrypted files to their age recipients.
creation_rules:
  - path_regex: '\.env\.encrypted$'
    age: 'age1tagpq1qg8v…'
  - path_regex: '\.encrypted$'
    age: 'age1tagpq1qg8v…'
```

## The list of your projects

sopsy remembers which projects you use it in, so that `sopsy doctor` can count those [only this machine can open](key-stores.md#more-than-one-way-in), and a later release can rotate your key in all of them at once. After a command succeeds in a git repository with a `.sopsy.yml`, sopsy checks that the repository is on the list and adds it if it is not.

**Where:** `projects.csv` in `$XDG_CONFIG_HOME/sopsy/`, or in `~/.config/sopsy/` when that variable is unset, on macOS too. `SOPSY_CONFIG_DIR` names another directory. Only you can read it (mode 0600). It may be a symlink, for example into your dotfiles.

**What:** one row per project, and nothing else about it.

| Column | Value |
| --- | --- |
| `first_used` | When sopsy added the project, in UTC. |
| `location` | The kind of storage it is on: `local`, `mounted`, `network` or `unknown`. |
| `mount_point` | Where that storage is mounted, for `mounted` and `network`. |
| `path` | The root of the repository. For a linked git worktree, the main checkout. |

**Privacy:** the list holds no secrets, keys or names, and sopsy never sends it anywhere. It does show anyone who can read your files which folders you keep secrets in. If you back up or publish your dotfiles, leave it out.

**Turning it off:** set `SOPSY_REMEMBER_PROJECTS=0`, and delete the file if you like. sopsy also skips it whenever `CI` is set.

During the same check, sopsy drops the projects that are gone, which depends on the location:

| Location | Meaning | Dropped when |
| --- | --- | --- |
| `local` | The volume that holds `/` or your home directory. | The folder or its `.sopsy.yml` is gone. |
| `mounted` | Any other volume of this machine, internal or external. | The same, but only while the volume is mounted. |
| `network` | NFS, SMB, sshfs and the like. | Never. sopsy does not even look, since a dead server could hang it. |
| `unknown` | sopsy could not tell. | Never. |

A project that comes back is added again the next time you use sopsy in it. Rows sopsy does not understand stay as they are. The check prints nothing, and if the file cannot be read or written, your command works as usual.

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
