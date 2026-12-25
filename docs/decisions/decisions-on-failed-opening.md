# Decisions on a file that cannot be opened

- **sopsy words the failure only when it knows the reason:** no key of this machine is a recipient of the file. Otherwise the words of `sops` stay.
- **"Cannot tell" is never "not on the list".** That covers `SOPS_AGE_KEY`, `SOPS_AGE_KEY_CMD`, SSH and KMS recipients, key groups, a damaged or encrypted keys file, an unmatched handle, and another plugin.
- **A plugin's reason is kept.** An error of `sops` that names a plugin is passed on.
- **Only files are read**, plus `age-keygen -y` for plaintext keys. Nothing can ask for a PIN, a touch or Touch ID.
- **A Secure Enclave handle is matched by the comment above it,** which may be stale. So `edit`, whose `sops` writes straight to the terminal, refuses before `sops` starts only when there is no such handle. With one, `sops` runs first, and the message follows what it printed.
- **Long public keys are shortened** in every error of `sops` that sopsy passes on: the first 16 characters, after the member's name.
- **`--verbose` shows the original.**
