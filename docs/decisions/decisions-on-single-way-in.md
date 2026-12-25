# Decisions on projects with one way in

A project whose every key is on one machine is lost with that machine. sopsy warns before that happens.

## The question

"If this machine died, could anyone still open this project?" It is not "how many keys are there?".

- **Keys of this machine are one way in, however many there are:** the Secure Enclave and plaintext keys in its keys file, and its keychain keys.
- **There are three answers:** a key elsewhere opens it, only this machine opens it, or sopsy cannot tell. A ✓ needs evidence of a key elsewhere, and "cannot tell" never comes with one. A project is as good as its worst file.
- **What sopsy sees comes first.** A key found on this machine is lost with it, whatever `.sopsy.yml` says. A YubiKey counts as elsewhere even when its handle is in this keys file, since it can be plugged in elsewhere. So does a key kept by a service, such as a cloud KMS, and one sopsy listed as kept in 1Password, whose account has it on every device, also when an old plaintext copy is here. sopsy does not open 1Password to check that the item is still there, and the ✓ says so when nothing else opens the file. Each vault states whether its keys die with the machine; those in the keychain do.
- **Then what `.sopsy.yml` declares**, which nobody checks: a break-glass key, a key in the `yubikey` or `1password` store, or a key of a member with another `username`. It counts only when sopsy can see every key of this machine.
- **Another `username` is taken for another person.** `sopsy join --username` lets one person record a name that is not their `$USER`. Their own lost Enclave key then looks like a teammate's, and gets a ✓. sopsy cannot tell these apart.
- **Not evidence:** a key nobody declared, a member without a `username`, the user's own key that is not on this machine, a PGP key, and a portable key without a store. The last may be a CI key, and CI does not show a secret again.
- An Enclave key cannot be stored offline, so a break-glass mark on one is ignored. A keychain or plaintext key of this machine with that mark is "cannot tell".
- One hardware key can have several public keys (`age1se1…`, `age1tag1…`, `age1tagpq1…`). They hold the same P-256 point, so sopsy compares that.
- **sopsy looks in every place where sops 3.13 finds a key:** `SOPSY_KEYS_FILE`, `SOPS_AGE_KEY_FILE`, and `sops/age/keys.txt` in `$XDG_CONFIG_HOME`, `~/.config` and `~/Library/Application Support`, each with the lists of keychain and 1Password keys beside it, and sopsy's own directory. When `SOPS_AGE_KEY` or `SOPS_AGE_KEY_CMD` is set, it cannot see every key; it never runs the command to find out. An SSH key opens only files for an `ssh-…` recipient, which is always "cannot tell".
- **A comment in a keys file proves nothing.** It belongs to the next identity unless a `# sopsy:` name comes between them or the identity is of another kind; the line it was about is then gone, and its key is "cannot tell". The handle of a YubiKey holds a digest of its public key, so sopsy checks that. For a plaintext private key, commented out or not, sopsy asks `age-keygen -y`, once for each file. The keys go to its standard input only, and why it failed is never shown, since its message can quote a part of a key. Without an answer that is a valid public key of the same kind (age is missing, older than 1.3.0 for a post-quantum key, or slow) sopsy cannot see every key, and names the file. **Known limit:** sopsy cannot notice a valid public key that is the wrong one, from a replaced `age-keygen` say; such a program is given the private key anyway.
- **What sopsy did not look at** makes the answer "cannot tell", and is named: a symlink, a hard link, a file missing from the working tree or larger than 64 MiB, and rules or globs it cannot follow.
- Each encrypted file is judged on its own, since files of one project may have different keys.
- **Recipients come from the encrypted files**, not from `.sops.yaml`, which only says what the next encryption would use. When the two differ, sopsy says so. The advice names `sops updatekeys FILE`, because no sopsy command re-keys a file without a change of members; `sopsy rotate-data-key` keeps the file's recipients.
- A file that needs keys from several key groups (Shamir secret sharing) is "cannot tell".

## Real use or a trial

The names of dotenv variables are readable without a key. A project is in real use when one of these holds; otherwise it is a trial:

- A name looks like a secret: `SECRET`, `TOKEN`, `API_KEY`, `PASSW…`, `PRIVATE`, `CREDENTIAL`, `DATABASE_URL`, `…_KEY`, `…_DSN`.
- It has more than two variables.
- It has an encrypted file that is not a dotenv file.

A file with no variable but those of the example `sopsy init` writes says nothing about use, so a project straight from `init` is a trial, although `DATABASE_URL` and `API_KEY` look like secrets. The names come from the template itself. One more variable in the file, or another file in real use, makes the project real. A real project that uses only those names still gets the mild note.

## Where sopsy warns

- **`sopsy doctor`** checks the current project, then the others in `projects.csv`. A real project gets a red line, a trial a mild note, each with the fix. The exit code stays 0.
- It never touches a project on a network drive, on a volume that is not mounted, or in an unknown place. It says that it skipped it, and that the list holds only what sopsy has seen on this machine.
- **`sopsy check`** runs in CI, where there is no keys file, so it cannot answer the question. It only counts: it warns, without failing, when one key alone opens a file of a project in real use.
- **The report is made to be pasted.** The current project is "this project", without its path, and the others are only counted. Only `--all` lists them, by path, and says that it names them. `--verbose` names files and variables, not projects. Values are never read into the report.
- **Another project cannot harm the report.** Control characters in its paths, names and errors are escaped. Its files are read without waiting and up to a limit, and git gets ten seconds, so a pipe or a huge file cannot hang `doctor`.
