# AGENTS.md

Guidance for AI coding agents (Claude Code, Codex and others) working in this repository. `CLAUDE.md` is a symlink to this file, so there is one copy to keep current.

## What this is

`sopsy` is a Rust CLI (`edition = "2024"`) that wraps [SOPS](https://github.com/getsops/sops) and [age](https://github.com/FiloSottile/age) to give a better developer experience for managing Git-stored encrypted secrets. It is "the missing developer experience for SOPS": it orchestrates and enhances SOPS, and never replaces it.

- On macOS it targets Secure Enclave-backed identities via the external `age-plugin-se` binary.
- A YubiKey wrapper (`age-plugin-yubikey`) lives in `src/hardware/yubikey.rs`.
- `age-keygen` makes portable (break-glass and CI) keys.
- It shells out to these external tools rather than reimplementing encryption.

All commands are implemented:

- `init`, `doctor`, `edit`, `join`, `approve`
- `recipient` (`add` / `remove` / `list` / `keygen` / `break-glass` / `ci`)
- `encrypt` / `decrypt`, which write to stdout by default for direnv and wrappers. `secrets encrypt|decrypt` is a hidden alias for both.
- `recipient rotate`: swap your key for a new one under the same name and re-key
- `keys restore`: put back a backup of the per-user `keys.txt`
- `yubikey` / `enclave`: pass arguments straight to `age-plugin-yubikey` / `age-plugin-se`
- `run` (secrets into a command's environment, nothing on disk), `set` / `unset` (one value, via `sops set --value-stdin` / `sops unset`), `rotate-data-key` (`sops rotate`). `run` decrypts with `--output-type dotenv` rather than `sops exec-env`, which cannot be told a `.env.encrypted` file's type.
- `types` (`list-supported-types` is a hidden alias), `check`, `deps`, `completion`

`recipient break-glass` and `recipient ci` share `commands/recipient/portable_key.rs`: `generate` makes an exportable key in memory, and `Registration` checks the repository before that and registers the public key after the private one was stored. They differ in how the private key leaves sopsy:

- `break-glass` (`ceremony.rs`) writes two files, waits until the operator typed `stored` (`ui/typed_word.rs`, which drops what was typed ahead), and deletes them. `key_files.rs` deletes only a file that still holds what sopsy wrote.
- `ci` (`ci_key.rs`) never writes the key to disk. `--pipe-to` sends it to a command's standard input (`key_pipe.rs`), and without it `ui/secret_screen.rs` shows it once, until the user types `stored`. `ci_preflight.rs` first checks whatever could fail later, since the new key may replace a working one. Keep it out of arguments, the environment, logs and errors. `secret_memory.rs` wipes sopsy's copies and turns off core dumps while they exist.

`sops::FileType` (dotenv / yaml / json / ini / binary) backs `--type` and auto-detects the type from the filename, stripping a trailing `.encrypted`.

## Commands

The `justfile` is the task runner (`just <recipe>`); its recipes wrap `cargo`:

- `just test`: `cargo test`
- `just fmt`: `cargo fmt`
- `just warnings`: `cargo clippy --all-targets --all-features -- -D warnings`, as CI does on Linux and on macOS.
- `just doctor`: runs `sopsy doctor`
- `just docker-build`, `just docker-run <args>`: the image of the released sopsy and its tools (`Dockerfile`, `docs/docker.md`), checked by `docker/smoke-test.sh`. It installs the release its `SOPSY_VERSION` names: after a release, set that and both `SOPSY_SHA256_*`.
- `just publish`: the full release gate (fmt → warnings → test → package → publish-dry-run → `cargo publish`)

Other commands:

- Run a single test: `cargo test <test_name>`.
- Run the CLI directly: `cargo run -- <subcommand>`, e.g. `cargo run -- edit secrets.yaml -- --in-place`.
- **Tests must never reach a real `brew` or `cargo`:** sopsy upgrades tools with them. Debug builds run only the installer `SOPSY_BREW_BIN` or `SOPSY_CARGO_BIN` names (`src/installer_guard.rs`), and `support::sopsy()` and `.cargo/config.toml` point both at a stand-in that refuses. Never weaken any of them; a test that needs an installer sets its own fake.
- **Tests must never reach a real hardware or vault tool** (`age-plugin-se`, `age-plugin-yubikey`, `ykman`, `op`, `security`, `secret-tool`): one could raise a Touch ID prompt, and `sops` starts the plugin of every identity in the keys file. `support::sopsy()` and `CwdEnvGuard` put `tests/support/refusing-tools/`, whose stand-ins refuse, first on `PATH`; `src/hardware_guard.rs` does it for unit tests. A test that needs such a tool sets its own fake, and builds a `PATH` from `private_home::search_path()`, never from its own `PATH`. Look a tool up through `hardware_guard`, not `which`, and add a new one to both lists.
- What CI runs (`.github/workflows/ci.yml`): `cargo fmt --all -- --check`, `cargo clippy --all-targets --all-features -- -D warnings`, `cargo test --all`, and coverage with `cargo llvm-cov`. A second job runs the same clippy on macOS. `.github/workflows/docker.yml` builds and tests the image only when its own files change.
- A test that changes the working directory or environment of its own process does it only through a guard that restores both when it drops, so a panic cannot break the tests after it: `test_support::EnvGuard` in `src/`, `support::cwd_env::CwdEnvGuard` under `tests/`, declared after the `TempDir` it enters. `clippy.toml` disallows `set_var`, `remove_var` and `set_current_dir` everywhere else. Such a test is `#[serial]`, or the guard panics. So is every test in the same binary that reads the working directory or a variable another test changes; running a program by its bare name reads `PATH`. Under `tests/`, prefer running `sopsy` as a child process with `.current_dir` and `.env`.
- **Tests must never reach a real `op`** either: it could ask for Touch ID or write to a developer's 1Password vault. The same guards cover `SOPSY_OP_BIN`, and `SOPSY_PROCESS_LIST_BIN` hides the machine's running programs. Use `support::fake_op::FakeOp`.
- Tests start sopsy with `support::sopsy()`, never `cargo_bin`: it gives sopsy a private `HOME`, so no test can reach your own keys. `src/real_home_guard.rs` backs it up: a unit test that resolves a per-user file outside the temp directory panics, even one you exported in `SOPSY_KEYS_FILE`, and a debug build refuses to write where sopsy looks by default. Pass every new per-user path through it. To use your own keys, use a release build.
- `.worktreeinclude` lists the git-ignored files Claude Code copies into the worktrees it creates. `git worktree add` does not read it, so copy them yourself there.
- Integration tests create git repositories and commits. If your git config signs commits, run them with `GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=commit.gpgsign GIT_CONFIG_VALUE_0=false`.

## Architecture

Library crate (`src/lib.rs::run` dispatches `Command`), with a thin binary in `src/main.rs` that maps errors to an exit code.

- **CLI:** defined with `clap` derive (`Cli`, `Command` in `src/cli.rs`). A new subcommand is a `Command` variant matched in `lib.rs::dispatch`, delegating to `commands::<name>::run`.
- **`doctor` is the model for checking external tooling.** It looks for required binaries on `PATH` with `hardware_guard::find_on_path` and reports presence with colored ✓ / ｘ output. Any feature that depends on an external tool verifies it the same way: `sops::ensure_available`, `hardware::enclave::ensure_available`, `hardware::yubikey::ensure_available`, `age::ensure_available`.
- **External-tool wrappers** live in their own modules. Each honors a `SOPSY_*_BIN` override so tests can inject fakes.
  - `sops/`: encrypt, decrypt, edit, updatekeys.
  - `hardware/`: private-key stores. `enclave.rs` wraps `age-plugin-se`, and `enclave_pq.rs` decides whether it is asked for a post-quantum key (`--pq`, 0.3.0 and macOS 26; `age1se1…` otherwise); `yubikey/piv.rs` tells which plugged-in YubiKeys have PIV, by USB name and then `ykman`; `yubikey.rs` wraps `age-plugin-yubikey`, and passes `--type tagpq` (or `tag` under `--no-pq`) to 0.6.0 and newer only. `yubikey_touch.rs` says on stderr, before `sops` starts, that a touch is needed: `sops::decrypting_command` calls it, so start every `sops` that needs a private key through that. `keystore/used_first.rs` decides whether the YubiKey is the key `sops` uses, without a process. `tag.rs` knows `age1tag1…` and `age1tagpq1…`: both plugins make them, so the prefix never decides the store; the declared `store:` does.
  - `age.rs`: `age-keygen`, portable keys. Post-quantum (`age1pq1…`, `-pq`) by default; `--no-pq` (`KeyType::Classic`) or a sops older than 3.12.0 gives classic X25519 (`-pq=false`), and `--pq` insists. Classic and post-quantum recipients mix in one repository.
  - `brew.rs`: Homebrew (`install`, `upgrade`, and `manages`, true only when Homebrew installed the binary on `PATH`). Its output on upgrade goes to stderr.
  - `cargo.rs`: its Cargo counterpart (`crate_providing` looks the crate up with `cargo install --list`; `install`).
  - `git/`.
- **`tools/`** knows which version of `sops`, `age`, `age-plugin-yubikey`, `age-plugin-se` and `op` each kind of key needs (`Requirement`), checks the installed one (`status`), and offers to upgrade it the way it was installed (`ensure`, `upgrade_outdated`). The tools `sopsy deps` installs are the entries of `tools/catalog.rs`: adding one there is enough to install, report and upgrade it, and `tools/install_choice.rs` picks Homebrew or Cargo for it. Every install and upgrade adds a row to `deps-manifest.csv` through `tools/manifest.rs`; never read that file to decide anything. To require a version of a tool, add a `Tool` and a `Requirement`. `commands/key_tools.rs` uses it before a key is made. See `docs/decisions/decisions-on-tool-versions.md`.
- **`preflight.rs`** runs before every command but `doctor`, `deps`, `keys` and `completion`. It checks sops every time, and age's helper plugins, `age-plugin-yubikey` and `age-plugin-se` only when the repository lists a recipient that needs them for this command, reading files before it starts a process. An outdated tool gets the offer from `tools::ensure`: asked at a terminal, unasked only under `-y` or `SOPSY_ASSUME_YES` (`Ui::consents_to_tool_upgrade`), never with neither. Otherwise it warns, and the command runs; only Ctrl-C or Esc at the prompt (`Error::Canceled`) ends it. Its notices go to stderr through `ui::stderr`, so the stdout of `sopsy decrypt` stays clean.
- **`platform.rs`** holds the OS, architecture and macOS release as a value, so platform rules are testable anywhere. `age-plugin-se` on `PATH` means an Enclave on a Mac only (`enclave::probe`). A Mac with an Enclave but no plugin is `MissingTool` where Homebrew installs it and `NeedsManualInstall` elsewhere; `auto` never moves past either to a software store by itself; at a terminal, `commands/enclave_offer.rs` offers to install the plugin for the first. On Linux `deps` installs it just to encrypt to Enclave recipients.
- **`keystore.rs`** owns the per-user age `keys.txt`. It holds non-secret hardware identity handles only: `store_identity` refuses secret key material, and no member key is ever written to disk in plaintext (`docs/decisions/decisions-on-key-store-selection.md`). A secret the removed `file` store left there still decrypts; `plaintext_keys` finds it by line, and `commands/file_key.rs` holds what `doctor` and `rotate` say about it. `hardware/retired.rs` reads a `file` in `.sopsy.yml`. `keystore.rs` points `sops` at that file through `SOPS_AGE_KEY_FILE`, unless `sops` reads it anyway. Portable private keys are never stored there. Its submodules in `keystore/` are private to it; everything goes through the facade:
  - `folder.rs` makes the folder of the file. It sets 0700 only on the default folder and on one it creates; `health.rs` reports another one others can write to.
  - `identity.rs` checks a line as `sops` does, `contents.rs` splits a file into entries, `files.rs` reads regular files only and replaces a file in one step.
  - `change.rs` is the only way to change the file: lock, backup (`backups.rs`), compare, rename. Never write `keys.txt` any other way.
  - `restore.rs` plans `sopsy keys restore` (`commands/keys_file.rs`), `health.rs` feeds `doctor` (`commands/doctor/keys_file.rs`).
  - With a malformed line in the file, `configure_sops_env` passes the valid identities in `SOPS_AGE_KEY` instead. The editor of `sops edit` inherits that, so `configure_sops_env_for_editor` (`keystore/editor.rs`) refuses when one of them may be a private key. Never print an identity: `Entry` holds a line number, a label and a public key only.
  - `file_order.rs` puts the identities for the opened file's recipients first, since `sops` stops at the first one its plugin cannot load. It does so only for a keys file `sops` does not read by itself, and of Secure Enclave and YubiKey handles alone, since any other identity may be a private key. Otherwise it names the entry to move. `sops_default.rs` says which file `sops` reads by itself; sopsy does not name that one to it as well, and passes its path to `sopsy vault-key` in `SOPSY_WITHHELD_KEYS_FILE`.
  - See `docs/decisions/decisions-on-keys-file-backups.md`. A fake plugin in a test must print a valid identity, such as `AGE-PLUGIN-SE-1VESKKEGWFK8LM` or `AGE-PLUGIN-YUBIKEY-1VESKKEGQRTNPX`.
- **`user_files/`** owns sopsy's per-user directory, `$XDG_CONFIG_HOME/sopsy/` or `~/.config/sopsy/` on every platform: `path` names a file there, `create_private_directory` makes a directory there, `append_row` adds a CSV row in one write, `prepare_directory_of` comes before any other write, `records` reads rows back as bytes. `SOPSY_CONFIG_DIR` names another directory, and moves nothing else, so the keys file stays put. `path`, `append_row` and `prepare_directory_of` go through `real_home_guard`, so a unit test cannot reach the real directory and a debug build does not write there.
- **`access/`** answers "if this machine died, could anyone still open this project?" for `doctor` (`commands/doctor/ways_in.rs`), and counts keys for `check`. `EncryptedFile` reads recipients and variable names from the file's own metadata; `ThisMachine` holds the keys that would be lost (`keystore::local_keys`; a YubiKey is not one, once its handle proves the public key) and weighs what `.sopsy.yml` declares; `Project` puts them together, reading other projects only through `regular_file` and `survey_encrypted_files`, whose limits keep a pipe or a huge file from hanging `doctor`. The answer is a `WaysIn`: `Elsewhere` needs evidence, and whatever sopsy does not know or did not look at is `CannotTell`. Never print a ✓ for anything but `Elsewhere`; `access/evidence_tests.rs` checks that over generated machines, so add a new key store or place to it. `keystore/sources.rs` lists every place `sops` reads a key from, and `keystore::contents::listing` is the only code that decides which public key belongs to which identity. A new vault says in `VaultKind::is_lost_with_this_machine` whether its keys die with the machine. It never decrypts, keeps no value, and names variables only under `--verbose`. See `docs/decisions/decisions-on-single-way-in.md`.
- **`projects/`** keeps `projects.csv` there, the projects sopsy is used in. `lib.rs::run` calls `projects::remember_current` after a command succeeds, and `doctor` reads the list through `projects::others`; `run` and `dotenv run` call it before sopsy is replaced by the command. It is silent, starts no process and never fails the command. The usual run only reads: one file, one `lstat` per `local` project, and the mount table when a project is `mounted`. Files are read through `regular_file::read`, which never waits for a pipe or a device. Never touch the path of a `network` row, since a dead mount hangs. A `mounted` path is touched, and its row dropped, only while the mount table lists its volume. The user's view is in `docs/how-it-works.md`.
- **Trailing arguments:** `edit` takes a file path plus `sops_args` (everything after `--`, via `#[arg(last = true)]`), forwarded to `sops`. `recipient keygen` and `join` forward trailing arguments to `age-plugin-se keygen` the same way.
- **`hardware/vaults/`** keeps software keys: `Store::Vault(VaultKind)`, one `SecretVault` adapter per vault (`keychain.rs`, `one_password/`). A new vault is one module and one `VaultKind` variant. `index.rs` owns the two lists of which vault holds which key: `sopsy-keychain.txt` beside the keys file, which older versions share, and `vaults.txt` in `user_files/`'s directory, or beside the file `SOPSY_KEYS_FILE` names. Every call of a vault's program goes through `patience.rs`, which limits it. Nothing outside the module names an adapter's internals.
- **`key_command.rs`**: `sops` gets a key in a vault from the hidden `sopsy vault-key` (`SOPS_AGE_KEY_CMD`), which starts the vault's program, such as `op read`, with its own stdout. sopsy must never hold a 1Password key, and a keychain key only for a `sops` that cannot run the command; and a secret must never be in arguments, a log, an error or a file. See `docs/decisions/decisions-on-vault-key-stores.md`.
- **Real files only** (#95). sopsy never follows a symlink. Every file it reads or writes in a repository, or takes as an argument or `-o`/`-w` destination, goes through `fs_guard` (`require_real_file` for an argument or destination, `require_real_repo_file` for a file found by name, `create_real_file` to open a destination with `O_NOFOLLOW`, `write_real_repo_file` to rewrite a committed repository file the same way while keeping its mode), which refuses a symlink with `Error::Symlink` (or `Error::Symlinks` for several) naming the link, its target and the fix. Never downgrade either error to a warning or a default. Discovery reports the links it meets, and the re-keying commands refuse on them before changing anything (`preflight_rekey`). Hard links are real files. Files outside the repository that only the user controls may be symlinks: the per-user keys file in `keystore.rs`, the files in `user_files/`, and a `.sops.yaml` outside every repository, decided by asking git about the link's own directory (`sops::refuse_linked_config`, #99).
- **`commands/init/`**: `init` in a repository with an active member goes to `rerun.rs`, which keeps everything, makes no key and applies flags to their own setting only. `existing.rs` refuses a `.sopsy.yml` it cannot read, or one with a stale checksum, before anything changes. `reset.rs` lists what `--overwrite` loses, by name, and asks. `unreadable_files.rs` lists, when there is no `.sopsy.yml`, the encrypted files the new admin cannot read. `agreement.rs` warns when `.sops.yaml` and `.sopsy.yml` differ; `init` never settles that itself.
- **`no_access/`** words a failure to open a file: its own message as far as `keystore::KeysHere` knows (a comment above a handle proves nothing; `enclave::public_keys_of` does, after `sops` failed), else the words of `sops` with long keys shortened. Never claim more than sopsy knows, and start nothing that asks for a PIN or a touch. See `docs/decisions/decisions-on-failed-opening.md`.
- **The check mark** is `ui::CHECK_MARK` (✓). U+2714 is also an emoji, which some programs draw two cells wide.
- **Errors** use the `Error` / `Result` in `error.rs` (thiserror), with `color_eyre` installed in `main()`.
- **Terminal output and prompting** all go through `ui.rs` (`owo_colors`, `inquire`, `indicatif`). `SOPSY_ASSUME_YES` bypasses interactive confirmations for automation and tests.
- **Commands printed for pasting** hold values from files that a pull request can change: a name or a path. Put each in with `shell_words::argument` or `option_value`, never with `{}` or `{:?}`, where a shell would run `$(…)`. Both give `None` for what a terminal cannot show; then say in words what to do. A path for git goes through `git::pathspec` first, and never print a branch name: git reads `+main` as a forced push. `recipient::how_to_remove` and `git::commit_command` do it for the two most common ones, and `tests/pasted_commands.rs` hands them to a real `sh`.
- **Shared recipient helpers** (`current_repo_root`, `load_config`, `add_key_to_sops_yaml`, `run_updatekeys`, `ConfigSnapshot`, `rewrap_error`) are `pub(crate)` in `commands/recipient/mod.rs` and reused by `join`, `approve` and `init`.

```mermaid
flowchart LR
  main[main.rs] --> lib[lib.rs::run]
  lib --> cli[cli.rs]
  lib --> cmds[commands/*]
  cmds --> ui[ui.rs]
  cmds --> config[config.rs<br/>.sopsy.yml + .sopsy.sha]
  cmds --> sops[sops/]
  cmds --> hw[hardware/<br/>enclave · yubikey · vaults]
  cmds --> age[age.rs]
  cmds --> git[git/]
  cmds --> access[access/] --> keystore
  sops --> noaccess[no_access/] --> access
  noaccess --> keystore
  lib --> projects[projects/] --> files[user_files/<br/>projects.csv · vaults.txt<br/>deps-manifest.csv · keys-backups/]
  lib --> pre[preflight.rs] --> tools[tools/]
  cmds --> tools --> brew[brew.rs]
  tools --> cargo[cargo.rs]
  cargo -.shells out.-> CARGO[(cargo)]
  tools --> sops
  tools --> files
  hw --> files
  keystore --> keycmd[key_command.rs]
  brew -.shells out.-> BREW[(brew)]
  sops --> keystore[keystore.rs<br/>keys.txt + its backups] --> files
  sops -.shells out.-> SOPS[(sops)]
  hw -.shells out.-> PLUG[(age-plugin-se · age-plugin-yubikey<br/>security · secret-tool · op)]
  age -.shells out.-> KEYGEN[(age-keygen)]
```

## Domain model

See `docs/guide-owner.md` and `docs/guide-member.md`. The secrets workflow sopsy automates:

- **Keys.** Each member holds a private age key. On macOS it lives in the Secure Enclave and never leaves the laptop. (So do both halves of an `age1tagpq1…` Enclave key. Of a YubiKey one only the P-256 half never leaves; the ML-KEM seed can be read off the device.) Only **public** keys are committed.
- **`.sops.yaml`.** Its `creation_rules` map a `path_regex` (e.g. `\.encrypted$`) to the list of recipient `age` public keys.
- **`.sopsy.yml`** is sopsy's own metadata:
  - each member's `name` (full or first name) and `username` (`$USER`)
  - lifecycle `state` (`pending` / `active`)
  - provenance: `requested_at` (kept after approval), `approved_at`, and `approved_by` as `"Full Name (username)"`
  - the `break_glass` marker, `encrypted_globs`, `join_request_ttl` and `sops_version`
  - `dotenv.environment.allowlist` / `disallowlist`: the inherited variables `sopsy dotenv` passes or holds back (`src/env_policy.rs`)

  Settings it does not know are kept, because a newer sopsy may have written them. `config/unknown.rs` reads them beside the typed `Config` and `Config::save` puts them back at the end of their section; the known names come from the serde structs, so a new field needs nothing there, but a new nested struct needs a line in `SECTIONS`. Change a `Config` you loaded; one built afresh, as in `init`, must take over `unknown`.

  The recipient `init` creates is named `admin` by default and is the first entry.
- **`.sopsy.sha`** is a committed sidecar holding the SHA-256 of `.sopsy.yml`'s raw bytes, a `\n`, then the admin (first recipient) public key.
  - `Config::save` refreshes it on every write.
  - `Config::load` verifies it; a missing sidecar counts as legacy and is accepted, one that cannot be read is an error.
  - A `.sopsy.yml` that is there but does not load never counts as absent (`recipient::find_config`): a command that needs its policy or globs stops. `decrypt`, `run`, `edit`, `set` and `doctor` go on, since they need neither; `encrypt` and `dotenv` go on with a warning.
  - `sopsy doctor` repairs it through `Config::load_unverified`; this is doctor's only mutation.
  - It is tamper *evidence* only: anyone can recompute it, and Enclave age keys cannot sign.
- **Onboarding is self-service.**
  - `sopsy join` records a **pending** member. The key is generated locally and is not yet in `.sops.yaml`, so it grants nothing.
  - Any active member runs `sopsy approve`. That adds the key to `.sops.yaml`, flips the member to `active`, records the provenance, and runs `sops updatekeys`.
  - `updatekeys` re-wraps the data key without re-encrypting the file bodies, so the approver must already be able to decrypt.
  - `recipient add` / `remove` are the direct equivalents.

```mermaid
sequenceDiagram
  participant N as Newcomer
  participant R as Repository (PR)
  participant M as Active member
  N->>N: sopsy join "Name" (key generated locally)
  N->>R: push .sopsy.yml with a pending entry
  M->>R: check out the branch
  M->>M: sopsy approve "Name"<br/>(.sops.yaml + sops updatekeys)
  M->>R: push the approval, merge
  N->>N: sopsy decrypt .env.encrypted
```

- **Crypto reality to honor.**
  - Reading equals re-granting: any recipient holds the data key and can re-wrap it, so roles are soft guardrails, not enforcement.
  - Enclave age keys cannot sign.
  - Break-glass keys are **portable** (`age-keygen`), stored offline, and registered with `recipient break-glass` or during `init`.
- **What gets committed.** Encrypted artifacts end in `.encrypted` (`.env.encrypted`, `config/app.yaml.encrypted`) and are committed. Plaintext (`.env`, `*.key`, `*.pem`, `*.private`, `*.public`, credentials) never is.

When changing membership or rotation:

- Never write plaintext secrets (or private keys) to a committed location.
- Drive recipients through `.sops.yaml`.

## Product principles

- **sopsy does not replace SOPS.** It orchestrates and enhances it; SOPS stays the encryption engine. That keeps the scope crisp and the maintenance burden low.
- **sopsy is the UX for every tool it wraps** (`sops`, `age`, `age-plugin-se`, `age-plugin-yubikey`, `ykman`, `op`). Messages, help and docs point to `sopsy …` commands, not the underlying binaries; where a user needs a tool directly, sopsy exposes it (`sopsy yubikey`, `sopsy enclave`).
- **Opinionated, safe defaults.** The right thing is the easy thing: plaintext `.env` is gitignored automatically, and `sopsy check` is the CI gate.
- **Fully scriptable.** Every interactive prompt has an equivalent flag, so one tool serves a human at a terminal and an unattended CI job.
- **Great diagnostics.** `sopsy doctor` output should be something people paste straight into a GitHub issue, so it names other projects only under `--all`, and prints text from a project through `ui::printable`.
- **Top-notch interaction.** Use color freely, and keep prompts clear and consistent. Output must degrade to plain text under `--no-color`, `NO_COLOR` or a pipe.
- **Breaking changes are declared in the README**, under `## Latest Release: Backwards Compatibility`: one `> [!WARNING]` alert holding a collapsed `<details>` toggle, never the other way round (inside a toggle GitHub shows `[!WARNING]` as plain text). The summary is `<summary><h4>Breaking changes between 2.0.0 → X.Y.Z</h4></summary>`; under it, one `**Breaking changes between A → B**` section per release, newest first. A release adds its section and moves the summary to its version. There is no separate changelog section.

## Plans

Feature work is planned in `.plans/` and managed with the `openlanes` CLI (`openlanes status`, `openlanes run <NNN>`). Each plan folder holds a `spec.md` and later a `plan.md`.
