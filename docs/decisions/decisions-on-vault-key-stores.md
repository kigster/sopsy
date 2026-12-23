# Decisions on vault key stores

Software vaults keep a member's age secret key encrypted at rest: the OS keyring (`keychain`) and 1Password (`1password`). The code is `src/hardware/vaults/`.

## One adapter per vault

- A vault is one module under `src/hardware/vaults/` that implements `SecretVault`, and one `VaultKind` variant. `--store`, `--allow-stores`, the `software` group, `doctor` and the index follow from the variant.
- `vaults.txt`, in sopsy's own directory (`~/.config/sopsy/`), lists `<vault> <public key> [<locator>]`. It holds no secret. It does not depend on `SOPSY_KEYS_FILE`, so sopsy warns when that names a missing file and only vault keys are left. Unknown vaults are kept and ignored.
- It is changed under a lock and replaced in one step. An index that cannot be read is never written over, and a change starts again when another program wrote to the file meanwhile. sopsy only ever adds lines, so there are no backups: the keys themselves stay in the vaults, and each 1Password item names its public key.
- sopsy 2.3's `sopsy-keychain.txt`, beside `keys.txt`, is copied into it on first read, and again when an older sopsy adds a key. The old file is not changed, so going back to an older sopsy works.

## Choosing 1Password

- **`auto` never picks it**, whatever the lists say. Which vault to trust is the user's decision. When nothing else works, the error names `--store 1password`.
- The `software` group allows it. `init` stays hardware-only by default.
- **Only a personal vault is accepted.** 1Password must report its type as `PERSONAL`; any other type, or none, counts as shared and needs `--allow-shared-vault`, which warns that everyone in that vault can decrypt as the member.
- The built-in vault is found by type, since its name depends on the account.

## What is checked first

In this order, before a key is made, and in `doctor`. The first failure is the one reported:

1. `op --help` names the "1Password CLI".
2. `op` is at least `one_password::MINIMUM_VERSION`.
3. The desktop app is among the user's own running processes. With `OP_SERVICE_ACCOUNT_TOKEN` set this is skipped: a headless machine has no app.

- Nothing is looked up online, and sopsy does not start the app.
- `decrypt` does not run the checks. When `sops` finds no key (exit code 128), they run to explain why.
- `doctor` adds whether `op whoami` succeeds, as information: `op` does not tell locked from signed out.

## The secret

- **Saving:** through `op`'s stdin only. sopsy reads the item back, compares it, and only then registers the public key. An error never quotes it.
- **Decrypting:** `sops` gets `SOPS_AGE_KEY_CMD='<sopsy>' vault-key`. The hidden `vault-key` prints nothing unless `SOPS_AGE_RECIPIENT` is the user's key, and otherwise replaces itself with `op read`. The secret never enters sopsy.
- That variable exists since sops 3.12.0. An older sops gets no command, and sopsy says why. Before 3.11 a failing command would also hide the user's hardware keys.
- A `SOPS_AGE_KEY_CMD` the user has set wins, with a notice. A `SOPS_AGE_KEY` turns every other source off.
- The keyring keeps its own path: sopsy reads the secret and passes it in `SOPS_AGE_KEY`.
- Items are found by ID, so names never clash. A named account (`OP_ACCOUNT`) is recorded with the key.

## 1Password as a third party

- sopsy never bundles `op`, uses no 1Password logo, and names the product only to say what it works with.
- Tests and debug builds cannot reach a real `op` (`src/installer_guard.rs`, `.cargo/config.toml`).
