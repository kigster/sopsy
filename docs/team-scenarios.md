# Team scenarios

How a repository's policy decides who can join and with what, and how to cut down on Touch ID and PIN prompts. Back to the [README](../README.md).

One team, four people:

- **Ada**, the VP of Engineering, sets the policy.
- **Alan** prefers a YubiKey.
- **Grace** prefers the Secure Enclave on her MacBook.
- **Dennis** works on Linux and does not want hardware keys.

Ada's `--allow-stores` choice is the one that decides whether Dennis can join at all, and with what.

## 1. Ada initializes the repository and stores the break-glass key

```bash
sopsy init -A onchip,exthardware     # hardware only: Enclave or YubiKey (unattended runs default to it; interactive runs ask)
```

- Ada's own key goes in the best store her Mac has (`-s yubikey` to choose hers).
- Interactive `init` also creates the **break-glass** key. Ada saves it in the team vault (for example 1Password) and types `stored`; sopsy deletes the local copy.
- CI never runs `init`. It gets its own portable key, stored as the `SOPS_AGE_KEY` CI secret: `sopsy recipient ci`.
- She commits `.sops.yaml`, `.sopsy.yml`, `.sopsy.sha` and `.env.encrypted`.

The policy is now committed: every member's key must live in one of the allowed stores, and their `auto` choice follows Ada's order within each tier.

## 2. Alan joins with a YubiKey

```bash
sopsy join "Alan Turing" -s yubikey -c cached -b cached
```

- `-c cached`: the PIN is asked once per session, until the YubiKey is unplugged.
- `-b cached`: after the PIN, a touch is needed, then not again for 15 seconds.
- He pushes the pending entry; any active member (Ada) runs `sopsy approve "Alan Turing"`.

## 3. Grace joins with the Secure Enclave

```bash
sopsy join "Grace Hopper" -s enclave
```

Every decryption asks for Touch ID. That is fine for an occasional `sopsy edit`, and a problem once tools decrypt on their own: see [scenario 5](#5-caching-many-worktrees-many-prompts).

## 4. Dennis joins from Linux: Ada's policy decides

| Ada ran `init` with | Dennis runs | Result |
| --- | --- | --- |
| `-A onchip,exthardware` (default) | `sopsy join "Dennis Ritchie"` | Refused: no allowed store works on his machine. He needs a YubiKey, or Ada widens the policy. |
| `-A onchip,exthardware,keychain` | `sopsy join "Dennis Ritchie" -s keychain` | His key is kept in the Secret Service keyring (GNOME Keyring, KWallet), encrypted at rest. No plaintext key on disk. |
| `-A any`, and his machine is a headless server | `sopsy join "Dennis Ritchie"` | Refused before a key is made: [no store works there](key-stores.md#machines-with-no-key-store). He needs a YubiKey, a machine with a keyring, or [1Password with a service account](key-stores.md#1password-on-a-headless-machine). |

If Dennis joined with sopsy 2.3.0 or older and `-s file`, his key is in plaintext in `keys.txt`. It still decrypts; he [moves off it](key-stores.md#moving-off-the-file-store) with `sopsy recipient rotate -s keychain`.

The repository order never puts a weaker store first: even under `-A any`, Grace's and Alan's `auto` still picks hardware. Changing the policy later means editing `key_policy.allowed` in `.sopsy.yml` through a reviewed pull request (`sopsy doctor` then refreshes the checksum).

## 5. Caching: many worktrees, many prompts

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

### A worktree script that decrypts once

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

`sopsy dotenv decrypt` prints one `export NAME='value'` line per value, single-quoted, with comments and blank lines gone, so `eval` exports every value exactly as the dotenv file defines it, quotes removed and `${…}` expanded (see [`sopsy dotenv`](commands.md#sopsy-dotenv)). Don't hand-roll it with `sed 's/^/export /'`: a comment line becomes a bare `export`, which prints every exported variable, secrets included, and a value with spaces, `$` or quotes breaks or runs as code. direnv's `dotenv` parser is no fix either: it cuts a value at an unquoted `#` or `$`, and prints a line it rejects, secret included, on stderr.

The trade-off: each worktree holds a plaintext `.env` until it is removed. That is the price of keeping Touch ID; without the plaintext copies, use a key without a presence gate, as above.

### Or skip `.env` entirely: `sopsy run`

`sopsy run` decrypts into the environment of one command and writes nothing to disk. One Touch ID per launch, not per shell or per worktree:

```bash
sopsy run -- bin/rails server
sopsy run -f .env.encrypted -f config/dev.yaml.encrypted -- bin/dev   # several files; later ones win
```
