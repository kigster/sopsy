# Decisions on a file that cannot be opened

- **sopsy words the failure only as far as it knows.** It says that none of your keys is listed only when it is sure of that. Otherwise it says that it cannot tell, or the words of `sops` stay.
- **A comment is no proof of whose a handle is.** A YubiKey handle holds a digest of its key. For a Secure Enclave handle, `age-plugin-se recipients` tells the key; it reads public halves only, so nothing is asked of you. A handle that stays unproven, or one of another plugin, gives "sopsy can't tell whether one of your keys is on its list", with the names and the next step.
- **A member on the list with your user name** means the headline does not say that none of your keys is listed: the listed key is not on this machine.
- **The words of `sops` stay** when a key here is listed, and when there may be keys sopsy does not see: `SOPS_AGE_KEY`, `SOPS_AGE_KEY_CMD`, a key service, SSH and KMS recipients, key groups, a damaged or encrypted keys file.
- **A plugin's reason is kept.** An error of `sops` that names a plugin is passed on. `<name> plugin: incorrect identity for recipient block` is not one: age says it of a key that does not fit.
- **Nothing can ask for a PIN, a touch or Touch ID.** Besides reading files, sopsy runs `age-keygen -y` for plaintext keys, and `age-plugin-se recipients` only after `sops` has failed.
- **`edit` refuses before `sops` starts only what is sure without a plugin,** since `sops` then writes straight to the terminal. With a key service it never does. After a failure, its message follows what `sops` printed.
- **Long public keys are shortened** in every error of `sops` that sopsy passes on: the first 16 characters, after the member's name.
- **`--verbose` shows the original.**
