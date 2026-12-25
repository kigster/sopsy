# Key stores

Where each member's private key lives, how sopsy picks a store, and the portable break-glass and post-quantum keys. Back to the [README](../README.md).

## How sopsy picks a key store

Three settings decide where a new key goes (`init`, `join`, `recipient keygen`). Each one wins over the next:

| Setting | Set by | Applies to | What it does |
| --- | --- | --- | --- |
| `--store <STORE>` | the command line | this run | Uses exactly that store. It must be allowed and work on this machine, or the command fails. |
| `SOPSY_PRIVATE_KEY_STORE_PRIORITY` | your shell | you | Your own order for `--store auto`, e.g. `yubikey,enclave`. It can reorder or narrow the repository's list, never widen it. |
| `--allow-stores` (`key_policy.allowed`) | `sopsy init`, committed in `.sopsy.yml` | everyone | Which stores members may use, **and** the default order for `auto` within each tier: hardware stores always come before software. |

With none of them set (`--allow-stores any`, no env var), `auto` tries `enclave, yubikey, keychain`. It never picks `1password`, wherever it is listed: only `--store 1password` does.

The tier rule keeps a committed list from steering members onto a weaker key: `--allow-stores keychain,enclave` still tries `enclave` first. Only you can rank a weaker store first, with the env var or `--store`.

`auto` walks the resulting list and takes the first store that works here. Stores this machine cannot support are skipped, and when that leaves a software store sopsy says why each hardware store was not used:

- **Secure Enclave:** skipped on Linux, even with `age-plugin-se` installed: there the plugin only encrypts to a teammate's Enclave key. On a Mac with the plugin it is used. On a Mac that has an Enclave but not the plugin, sopsy never falls back to a weaker store by itself. Where Homebrew can install the plugin, a run at a terminal offers to do it; after a no you can stop (the default), use a YubiKey, or choose the keychain by name. Without a terminal sopsy stops and gives the command. Where Homebrew cannot, it stops and says [how to install the plugin by hand](#installing-the-plugin-by-hand). A Mac with no Enclave (Intel without a T2 chip) skips it.
- **YubiKey:** skipped unless a [YubiKey with PIV](#which-yubikeys-work) is plugged in. With one plugged in but no `age-plugin-yubikey`, it is skipped if a store earlier in the list already works, and sopsy stops otherwise.
- **Keychain:** skipped on Linux without a D-Bus session, or when no keyring answers on it within 5 seconds.
- In an interactive run with several usable stores, sopsy asks, listing them in this order.
- When no store works, sopsy stops before making a key and gives each store's reason: see [Machines with no key store](#machines-with-no-key-store).

For example, after `sopsy init --allow-stores yubikey,enclave`:

| Machine | `auto` uses |
| --- | --- |
| Any Mac or Linux box with a YubiKey plugged in | `yubikey` |
| Apple Silicon Mac, no YubiKey | `enclave`; before macOS 26, once the plugin is [installed by hand](#installing-the-plugin-by-hand) |
| Intel Mac without a T2 chip, or Linux, no YubiKey | nothing: the command fails, since no allowed store works |
| Intel Mac with a T2 chip, no YubiKey | `enclave`, once the plugin is [installed by hand](#installing-the-plugin-by-hand) |
| Any machine, with `SOPSY_PRIVATE_KEY_STORE_PRIORITY=enclave` | `enclave` (where available) |

The allow list is a soft guardrail: it lives in `.sopsy.yml` like everything else sopsy records. A hand edit breaks the `.sopsy.sha` checksum, so every command refuses to run until `sopsy doctor` accepts the change. Review `.sopsy.yml` changes in pull requests. Break-glass and CI keys are portable by design and exempt from the list.

## The Secure Enclave security model

Each developer owns an individual key pair. On a Mac with a Secure Enclave (Apple Silicon, or Intel with a T2 chip) the private key is generated *inside* it and is bound to that hardware - it cannot be read, copied, or exported by anyone or anything. Only the **public recipient** is ever shared or committed.

![enclave-model](enclave-security-model.png)

> [!WARNING]
>
> Because the private key is bound to one device, **losing that device means losing that key**. The repository stays decryptable as long as *another* recipient - a teammate or the break-glass key - can still read it. This is why a break-glass key is mandatory in `sopsy check`.

### Which Secure Enclave key types sopsy makes

| Flags | Public key | Key |
| --- | --- | --- |
| none | `age1tagpq1…` where this Mac can make it, else `age1se1…` with a warning that says why | |
| `--pq` | `age1tagpq1…`, or an error naming what is missing | Post-quantum hybrid: ML-KEM-768 + P-256 |
| `--no-pq` | `age1se1…` | Classic P-256 |

- **What a post-quantum key takes here:** an Apple Silicon Mac with macOS 26 or newer, `age-plugin-se` 0.3.0 or newer, and `age-plugin-tagpq` on `PATH`, which comes with age. sopsy offers to upgrade the tools (see [Outdated tools](#outdated-tools)).
- **The Enclave protects both halves.** The ML-KEM-768 key and the P-256 key are both generated and used inside the Enclave, behind the same Touch ID or passcode rule, and neither can be read out. This is unlike a [YubiKey](#which-yubikey-key-types-sopsy-makes), whose ML-KEM half can. The handle in `keys.txt` is longer because it refers to two keys.
- **Older macOS, and Intel Macs:** the Enclave has [ML-KEM keys](https://developer.apple.com/documentation/cryptokit/secureenclave/mlkem768) only since macOS 26. Before that, `age-plugin-se` refuses to make one, so sopsy makes an `age1se1…` key. It does the same on an Intel Mac with a T2 chip, whatever its macOS.
- **Existing `age1se1…` keys keep working** and are never replaced by themselves. A classic key cannot be turned into a post-quantum one; `sopsy recipient rotate -s enclave` swaps in a new key when you choose to.
- **One key can have several names.** `age1se1…` and `age1tag1…` are the same P-256 key written two ways, and a post-quantum key also has an `age1se1…` name for its P-256 half. sopsy registers a post-quantum key only as `age1tagpq1…`: encrypting to the other name leaves out the ML-KEM half.
- **Teammates and CI:** everyone who encrypts or re-keys needs `age-plugin-tagpq` for an `age1tagpq1…` key, on Linux too, and `age-plugin-se` for an `age1se1…` one. Decrypting with their own key needs neither.
- Arguments after `--` go to the plugin and win: `-- --recipient-type=tag` makes a classic key named `age1tag1…`. That too needs `age-plugin-se` 0.3.0: an older one could not decrypt with it, so sopsy makes no such key.

### Where your identity lives

When `sopsy init` or `sopsy join` generates a Secure Enclave identity, the **identity handle** (`AGE-PLUGIN-SE-1…`) is written to your per-user `sops` age keys file:

| Platform       | Location                                          |
| -------------- | ------------------------------------------------- |
| macOS          | `~/Library/Application Support/sops/age/keys.txt` |
| Linux / others | `${XDG_CONFIG_HOME:-~/.config}/sops/age/keys.txt` |

That handle is **not** secret key material - the private key never leaves the Secure Enclave, and the handle only works on *this* device, behind Touch ID - so keeping it on disk is safe. `sops` reads this file automatically (for another keys file sopsy points it there with `SOPS_AGE_KEY_FILE`), and that is what lets `sopsy edit` and `sopsy decrypt` unlock your secrets. Override the path with `SOPSY_KEYS_FILE` if you keep identities elsewhere.

> [!NOTE]
>
> Lose this file and you lose the *reference* to your Enclave key. [Restore it from a backup](#backups-of-your-keys-file); without one, another member runs `sopsy recipient remove NAME`, then you run `sopsy join NAME` for a new key and a member approves it. The portable **break-glass** key is the repo-wide safety net.

### A key that cannot be loaded

An identity made on another Mac, or before the Secure Enclave was reset, cannot be loaded. `sops` stops at the first such identity, so a good key listed below it is not tried.

- In a keys file of your own (`SOPSY_KEYS_FILE` or `SOPS_AGE_KEY_FILE`) that holds only Secure Enclave and YubiKey handles, sopsy hands `sops` the key for the file first.
- It cannot do that for the default keys file, which `sops` reads by itself, or for a file that holds anything else. sopsy then names the lines of the entry to move to the top.

### A keys file of your own

`SOPSY_KEYS_FILE` names another keys file. sopsy adds new keys there, and uses only the keychain and 1Password keys listed beside it.

- **If it supplies no key, sopsy stops** before it decrypts or re-keys anything, and names the file: when it is missing, cannot be read, or holds no valid key.
- **It goes on when the key comes another way:**
  - a keychain or 1Password key is listed beside the file. If the path is a directory or cannot be read, you get a warning too;
  - `SOPS_AGE_KEY`, `SOPS_AGE_SSH_PRIVATE_KEY_FILE`, `SOPS_AGE_SSH_PRIVATE_KEY_CMD` or a `SOPS_AGE_KEY_CMD` of your own is set. `SOPS_AGE_KEY_FILE` does not count, since `SOPSY_KEYS_FILE` wins over it;
  - every encrypted file concerned also lists a key that no keys file can hold: a PGP key, a cloud KMS or HashiCorp Vault key, or an SSH key (`ssh-…`). `sops` may still open such a file with an age key from its default keys file;
  - the path is a pipe, such as `<(…)`, which sopsy leaves to `sops`.
- **`sops` also tries its own default keys file** (the table above), whatever sopsy tells it. So if the file you name holds a valid key that does not open a secret, but the default file has one that does, the secret is still decrypted. To keep two identities apart, do not leave either of them in the default file.

### Backups of your keys file

The keys file lists every hardware key you have, and a Secure Enclave key exists only as its line there. So sopsy looks after it:

- Before each change, it saves a dated copy in `keys-backups/` in sopsy's own directory (`$XDG_CONFIG_HOME/sopsy/`, or `~/.config/sopsy/`; `SOPSY_CONFIG_DIR` names another), readable only by you. It keeps the newest 20. If it cannot save a copy, it does not change the file.
- It saves only valid identities, and replaces the file in one step.
- If a line is malformed anyway, say after an edit by hand, `sops` rejects the whole file. sopsy warns with the line number and decrypts with the valid identities. This needs sops 3.11 or newer. `sopsy edit` is the exception: when one of those identities may be a private key, it refuses until the file is repaired, since your editor would inherit the key.

```bash
sopsy keys restore                                          # list the backups
sopsy keys restore keys-2026-12-23T01-50-00.000Z.txt -n     # show what would change
sopsy keys restore keys-2026-12-23T01-50-00.000Z.txt        # add what is missing, comment out malformed lines
```

The copies are not encrypted, because an Enclave or YubiKey entry is useless without the hardware. A plaintext private key (`AGE-SECRET-KEY-…`) is not, so sopsy leaves it out of the copy and tells you.

> [!NOTE]
>
> A backup brings back the *reference* to a key, not the key. A Secure Enclave entry works only on the Mac that made it, and a YubiKey entry only with that YubiKey. On a new Mac, a restored Enclave entry is useless. Get a new key: another member runs `sopsy recipient remove NAME`, since `join` refuses a name that is already listed, then you run `sopsy join NAME` and a member approves it. When the hardware itself is gone, that is what the break-glass key is for.

### Installing the plugin by hand

Homebrew installs `age-plugin-se` only on Apple Silicon with macOS 26 or newer. Other Macs with a Secure Enclave can run it too, from the macOS zip on its [releases page](https://github.com/remko/age-plugin-se/releases), which holds a build for Apple Silicon and Intel:

| macOS | Release |
| --- | --- |
| 26 or newer (Intel with a T2 chip) | [the latest](https://github.com/remko/age-plugin-se/releases/latest) |
| 13 to 15 | [0.1.4](https://github.com/remko/age-plugin-se/releases/tag/v0.1.4); newer releases need macOS 26 |

Follow the plugin's own steps for a [pre-built binary](https://github.com/remko/age-plugin-se#pre-built-binary). The downloads are not notarized by Apple, so macOS may block the file until you do the step for trusting it. On all these Macs a new key is a classic `age1se1…` one: release 0.1.4 makes no other kind, and sopsy makes a post-quantum `age1tagpq1…` key only on Apple Silicon with macOS 26 or newer.

Once `age-plugin-se` is on your `PATH`, `sopsy doctor` shows the Enclave as available. Until you do, `--store auto` stops on such a Mac instead of using the keychain:

- It uses a YubiKey that is plugged in, because that is a hardware store too.
- `--store keychain` uses the keychain on purpose. CI runners and virtual machines usually need it: a virtual Mac may have no usable Secure Enclave, and sopsy cannot tell before it makes a key. To make that your default, leave `enclave` out of your own order: `export SOPSY_PRIVATE_KEY_STORE_PRIORITY=yubikey,keychain`.

### Console session, Touch ID, and one-laptop testing

Secure Enclave keys can only be **used to decrypt** from the user's *active GUI login session*. `sudo`, `su`, and SSH cannot raise the Touch ID prompt, so decryption from those contexts fails with `no identity matched any of the recipients` - often with no prompt at all. Encryption and key generation are unaffected (they never touch the private key).

You are prompted for Touch ID on every operation that **decrypts** an encrypted file - `sopsy decrypt`, `sopsy edit`, and `sopsy approve` (once per encrypted file - so approve can prompt more than once). There is no time-based "remember me"; to prompt less often, decrypt once per shell with direnv and [`sopsy dotenv decrypt`](commands.md#sopsy-dotenv).

This matters when simulating a **team on a single Mac** - e.g. exercising the owner → member (`join` / `approve`) flow with two accounts:

- Switch with **Fast User Switching** (log the second account in at the login screen). Do **not** `sudo`/`su` into it - the Enclave won't be reachable.
- Touch ID is enrolled **per macOS account**. The second user must add a fingerprint in *System Settings → Touch ID & Password*, or the default `any-biometry-or-passcode` policy falls back to that account's **login password**.
- Each account has its **own** keystore and its **own** Enclave keys - an identity minted by one user cannot be unwrapped by another. That is the whole point: every member holds a private key only they can use.

> [!NOTE]
>
> Because Enclave identities only work interactively at the console, they are useless for CI, automation, and headless/SSH use - which is exactly what the portable [break-glass key](#break-glass-keys) is for.

## YubiKey keys

A YubiKey keeps your private key on the device, so it never touches the disk. That suits machines without a Secure Enclave: Intel Macs and Linux. sopsy drives [`age-plugin-yubikey`](https://github.com/str4d/age-plugin-yubikey) to make the key, and `sops` calls the same plugin to decrypt with it. Only the public recipient (`age1tagpq1…`, `age1tag1…` or `age1yubikey1…`) is committed.

```bash
brew install age-plugin-yubikey ykman   # ykman sets a separate PUK, and tells whether a YubiKey has PIV
sopsy doctor                            # check that the YubiKey is seen
```

```text
# illustrative output on an Intel Mac
Key stores
  ℹ enclave (Secure Enclave, hardware): no Secure Enclave on this Mac (no Apple T2 chip)
  ✔ yubikey (YubiKey, hardware): available
  ✔ keychain (macOS Keychain, software): available
  ℹ auto order (default): enclave, yubikey, keychain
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
    P->>Y: create the key in a PIV slot (PIN, and a touch for a classic key)
    Y-->>P: public key
    P-->>S: age1tagpq1… + identity handle
    S->>S: handle → keys.txt, recipient → .sops.yaml
    Note over U,Y: later: sopsy decrypt → sops → plugin → YubiKey (PIN once per session, touch)
```

**Forgot to plug it in?** At a terminal, sopsy asks you to insert the YubiKey and waits, instead of failing:

- `sopsy init -s yubikey`, `join -s yubikey` and `recipient keygen -s yubikey` ask before making the key.
- With `--store auto` and the YubiKey first in your order, sopsy asks you to insert it **or press `e`** to use the Secure Enclave hardware chip instead (`k` for the keychain, when that comes next and works). Someone without their YubiKey is not stuck.
- `sopsy decrypt`, `edit` and re-keying (`approve`, `recipient add` / `remove`) ask when every active key you have in the repository (matched by `$USER`) is on a YubiKey.
- `sopsy encrypt` never asks: it uses only public keys.
- Unattended runs (`-y`, no terminal) and `SOPS_AGE_KEY` skip the prompt.

**Will it need a touch?** `sops` shows nothing while the YubiKey waits, so sopsy says it first, on stderr, for every command that uses your private key:

```text
Your YubiKey needs your PIN (once per session), then a touch when it blinks.
```

- In a terminal the line is black on yellow, and blinks where the terminal allows it.
- It appears only when `sops` will use a key on your YubiKey and that key wants a touch. `sops` tries the recipients in the order they have in the file, and the first one that is a key of yours decides: when that is your Enclave or vault key, nothing is said.
- With the touch policy `always`, each file needs its own touch, so each gets a line with its name.
- **"may need"** means that sopsy does not know. It notes the PIN and touch policy above the handle in `keys.txt` when it saves a key. A key saved by sopsy 2.3.0 or older has no such note. `sopsy yubikey --identity` prints the two lines, `# PIN policy: …` and `# Touch policy: …`; copy them to just above the handle. It also says so when a key it cannot identify, such as one in `SOPS_AGE_KEY`, may come first.
- A missed touch makes `sops` fail with `Failed to decrypt YubiKey stanza`. Run the command again, and touch the YubiKey when it blinks. The plugin gives the same error for other failures too.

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
admin  alex      age1tagpq1qg8v…       yubikey (hardware)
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
Your YubiKey needs your PIN (once per session), then a touch when it blinks.
🔐 Enter PIN for YubiKey with serial 12345678: [hidden]
DATABASE_URL=postgres://localhost:5432/myapp
API_KEY=…
```

To have every member's `auto` prefer a plugged-in YubiKey over the Secure Enclave, list it first when you create the repository: `sopsy init --allow-stores yubikey,enclave`. For just yourself, set your own order: `export SOPSY_PRIVATE_KEY_STORE_PRIORITY=yubikey,enclave`.

### Which YubiKeys work

One YubiKey is several devices in one: it holds separate applications, each with its own keys. An age key lives in the **PIV** application, so sopsy needs a model that has it. A YubiKey that signs you in to websites is not enough: that is FIDO2.

**What a YubiKey needs for sopsy**

- **PIV,** the smart card application, switched on for USB.
- **P-256 keys in PIV.** The YubiKey 4 and 5 series have them.
- **One free slot** for each key. sopsy uses the 20 "retired" PIV slots, 82 to 95 in hexadecimal, and numbers them 1 to 20.
- **A PIV PIN that you know.** It is not the PIN of your passkeys, except on a Bio - Multi-protocol Edition, where both share one.

It does not need FIDO2, OATH, OpenPGP or a fingerprint reader. A YubiKey Bio - FIDO Edition has the fingerprint reader but no PIV, so sopsy cannot use it.

**YubiKey compatibility chart**

| Model | Works with sopsy | PIV | Passkeys (FIDO2) | TOTP codes (OATH) | OpenPGP |
| --- | --- | --- | --- | --- | --- |
| YubiKey 5 series, all shapes | **yes** | yes | yes | yes | yes |
| YubiKey 5 FIPS series | should, not tried | yes | yes | yes | yes |
| YubiKey 4 series | **yes**, but it asks for the PIN at every decryption | yes | no, only the older U2F | yes | yes |
| YubiKey Bio - Multi-protocol Edition | has PIV, not tried. It has [no PUK](https://docs.yubico.com/hardware/yubikey/yk-tech-manual/yk5-bio-specifics.html), so setting up a key may fail | yes | yes | | |
| YubiKey Bio - FIDO Edition, YubiKey C Bio - FIDO Edition | **no** | no | yes | | |
| Security Key series | **no** | no | yes | no | no |
| YubiKey NEO | **no**, the plugin does not support it | yes | no, only the older U2F | yes | yes |

An empty cell means that Yubico's pages contradict each other. Sources: Yubico's [technical manual](https://docs.yubico.com/hardware/yubikey/yk-tech-manual/yk5-intro.html) and its pages on the [YubiKey 4](https://support.yubico.com/s/article/YubiKey-4) and the [NEO](https://support.yubico.com/s/article/YubiKey-NEO), and the models that [`age-plugin-yubikey` supports](https://github.com/str4d/age-plugin-yubikey#manual-setup-and-technical-details).

What the main applications are for:

| Application | What it does | Used by sopsy |
| --- | --- | --- |
| PIV | Smart card with keys and certificates, behind a PIN | yes |
| FIDO2 and U2F | Passkeys, and the second step when you sign in | no |
| OATH | One-time codes, usually six digits, shown by Yubico Authenticator | no |
| OpenPGP | Keys for GPG: signing commits, encrypting mail | no |
| Yubico OTP | The long line of letters it types when you touch it by accident | no |

So your sopsy keys can share a YubiKey with your passkeys and codes. Using one of the others in between makes the YubiKey forget the PIN, so sopsy asks for it again. On a Bio - Multi-protocol Edition, a reset erases the sopsy keys and the passkeys together.

- **Which one do I have?** `sopsy doctor` says whether yours has PIV. `ykman info` shows the model, the firmware and its applications. It prints the serial number too, so cut that before you share the output.
- **Firmware cannot be upgraded.** A YubiKey keeps the version it was made with.
- **Recognizing one.** The USB name is enough for most YubiKeys. A FIDO Edition with firmware 5.8 and a YubiKey 5 with OTP switched off are both called `YubiKey FIDO+CCID`, so sopsy asks `ykman` about those.
- **No PIV.** `sopsy doctor` and `--store yubikey` say so and name the model, and `auto` goes on to the next store. sopsy does not count such a YubiKey when it asks which one to use.
- **PIV switched off.** `ykman config usb --enable PIV` switches it on. With more than one YubiKey plugged in, say which: `ykman --device SERIAL config usb --enable PIV`, where `ykman list` shows each serial.
- **sopsy cannot tell,** because `ykman` is not installed or gives no clear answer: `doctor` says so instead of "available". `auto` and `--store yubikey` use the YubiKey after a warning. If it has no PIV after all, making the key fails. Pick another store with `--store`, or install `ykman` with `sopsy deps`.

### Which YubiKey key types sopsy makes

| Plugin | Flags | Public key | Key |
| --- | --- | --- | --- |
| `age-plugin-yubikey` 0.6.0+ | none, or `--pq` | `age1tagpq1…` | Post-quantum hybrid: ML-KEM-768 + P-256 |
| `age-plugin-yubikey` 0.6.0+ | `--no-pq` | `age1tag1…` | Classic P-256 |
| `age-plugin-yubikey` 0.5.x | none, or `--no-pq` | `age1yubikey1…` | Classic P-256. `--pq` fails and says what to upgrade |

- sopsy names the type to the plugin (`--type`), so a change of the plugin's default changes nothing. A `--type` of your own after `--` wins, for a new key.
- `--pq` and `--no-pq` also limit which existing keys sopsy offers to reuse. With neither, any key with the same PIN and touch policies is reused, so an `age1yubikey1…` key made by 0.5.x keeps working under its own public key.
- **Everyone who encrypts or re-keys needs age's tag plugins** once a repository lists an `age1tag1…` or `age1tagpq1…` key: sops 3.13.3 runs `age-plugin-tag` or `age-plugin-tagpq` from `PATH`. Homebrew's `age` 1.4.0 installs both. Decrypting does not need them.
- **What a post-quantum key protects.** The P-256 half is a PIV key that never leaves the YubiKey. No YubiKey does ML-KEM yet, so the plugin keeps that half's seed on the YubiKey as data that can be read off it: encrypted behind the PIN, or in plain form with the PIN policy `never`. A touch does not protect it. Whoever copies the seed still needs the YubiKey, or a quantum computer that breaks P-256. See the plugin's [hybrid key storage](https://github.com/str4d/age-plugin-yubikey/blob/v0.6.0/README.md#hybrid-key-storage).
- **The prefix does not name the store.** `age-plugin-se` makes `age1tag1…` and `age1tagpq1…` keys too, so sopsy goes by the `store:` in `.sopsy.yml`, which `join` records. A key made elsewhere (`join -p`, `recipient add`) needs `--store enclave` or `--store yubikey` where the repository allows only one of the two, or neither: sopsy never fills in the store itself. Where it allows both, or has no restriction, the key is accepted and recorded without a store. Pass `--store` there too if you want `.sopsy.yml` to say where the key lives.
- **Decrypting needs a recent plugin:** see [which plugin version decrypts a tag key](#which-plugin-version-decrypts-a-tag-key).

### Several keys on one YubiKey

A YubiKey holds up to 20 age keys, one per PIV slot, each with its own PIN and touch policy. Which one decrypts a repository depends on which public key the repository lists, so switching keys means switching the recipient:

```bash
sopsy yubikey --list                              # every key on the YubiKey: slot, PIN and touch policy
sopsy recipient rotate -s yubikey -c cached       # pick an existing key or make a new one; re-keys the secrets
sopsy recipient rotate -s yubikey --yubikey-slot 3   # scripted: use the key in slot 3
```

`rotate` keeps your name, username and approval, swaps the public key in `.sopsy.yml` and `.sops.yaml`, and re-wraps every secret's data key for the new key. The old key is no longer a recipient; the handle it leaves in `keys.txt` is harmless (a plaintext key is not: see [Moving off the `file` store](#moving-off-the-file-store)). Switching keys is all this is for: see [`recipient rotate`](commands.md#recipient-rotate) when a key was lost or stolen.

### PIN, PUK and touch

| Term  | What it is                                                                                                   | Factory value |
| ----- | ------------------------------------------------------------------------------------------------------------ | ------------- |
| PIN   | Unlocks the key for use. 6–8 characters; 3 wrong tries lock it.                                              | `123456`      |
| PUK   | PIN Unblock Key: resets a locked PIN. 3 wrong tries lock it for good; only a PIV reset (which wipes the keys) recovers. | `12345678`    |
| Touch | Proof that a person is present. `cached` remembers a touch for 15 seconds; that window is fixed by the YubiKey. | -             |

On a YubiKey still at factory settings, `age-plugin-yubikey` makes you choose a new PIN and then sets the PUK to that same PIN. If you answer **Yes, set PUK separately**, sopsy runs `ykman piv access change-puk` and `change-pin` first, so the PUK stays a separate recovery secret. Keep the PUK in your password manager.

> [!WARNING]
>
> A YubiKey key is bound to that YubiKey: lose the key and you lose that identity, just like a laptop's Secure Enclave. Keep a [break-glass key](#break-glass-keys) or a second recipient.

## Keychain keys

With no Secure Enclave and no YubiKey, the next choice is the OS keyring: the macOS login Keychain (through `security`) or the Linux Secret Service, i.e. GNOME Keyring or KWallet (through `secret-tool`). sopsy generates a regular age key with `age-keygen` and files it under the service `sopsy`, with the public key as the account name.

- The secret goes in through stdin, so it never shows up in a process list, and it is never written to disk in plaintext. A list beside `keys.txt`, `sopsy-keychain.txt`, holds only the public keys.
- To decrypt, sopsy gives `sops` a command that prints the key from the keyring (`SOPS_AGE_KEY_CMD`), so neither sopsy nor your editor in `sopsy edit` gets it. With a sops older than 3.12.0, or a `SOPS_AGE_KEY_CMD` of your own, sopsy reads the key itself and passes it to `sops` in `SOPS_AGE_KEY`. The editor that `sops` starts then sees that variable too. A [damaged `keys.txt`](#backups-of-your-keys-file) puts its valid identities there too. The editor sees them only when all are Secure Enclave or YubiKey handles, which are useless without the hardware; otherwise `sopsy edit` refuses.
- No PIN or touch is asked: the keyring is unlocked with your login session.

```text
$ sopsy join "Alex Example" -s keychain        # illustrative output
⚠ Using the macOS Keychain: a software key, weaker than a Secure Enclave or YubiKey.
…
```

> [!WARNING]
>
> Any program running as you can read a keyring item. Use this store when no hardware store is available. `sopsy init` already records a hardware-only policy by default; pass `--allow-stores onchip,exthardware,software` (or `--allow-stores any`) only when the repository should accept software keys as well. `--allow-stores software` alone accepts only the keychain and [1Password](#1password-keys).

## 1Password keys

> [!IMPORTANT]
>
> Tried with a real 1Password account on one Mac, with the desktop app: `sopsy init` stored the key, and `sopsy decrypt` read it back. A service account and Linux have not been tried; there, only tests with a fake `op` cover this store.

If you use [1Password](https://1password.com), sopsy can keep your key there, through 1Password's own command-line tool, `op`. The key is a regular age key, encrypted by 1Password. sopsy picks this store only when you name it; `auto` never does.

```bash
sopsy deps                                    # installs `op` while the 1Password app is running
sopsy doctor                                  # shows what is ready and what is not
sopsy join "Alex Example" --store 1password
sopsy recipient rotate --store 1password      # already a member: move your key
```

Before it makes a key, sopsy checks three things, in this order:

1. `op` is 1Password's tool, and not another program of that name.
2. `op` is 2.44.0 or newer, and `sops` is 3.12.0 or newer.
3. The 1Password app is running. sopsy looks for it among **your own running programs**; it does not start it. Unlock it, and turn on *Settings → Developer → Integrate with 1Password CLI*.

**Where the key goes.** Into a new item, `sopsy age key: <you> (<repository>)`, tagged `sopsy`, in your own built-in vault (1Password calls it Personal, Private or Employee). sopsy finds the item by ID, so you may rename it; deleting it or moving it to another vault breaks decryption. Every key gets its own item, so several repositories do not clash. sopsy never deletes an item: after a rotation, delete the old one yourself.

**How decryption works.** sopsy never holds the key. It gives `sops` a command to run (`SOPS_AGE_KEY_CMD`), and 1Password's answer goes straight to `sops`:

```mermaid
sequenceDiagram
    participant S as sopsy
    participant O as sops
    participant V as sopsy vault-key
    participant P as op read
    S->>O: decrypt, SOPS_AGE_KEY_CMD = sopsy vault-key
    loop each recipient of the file, until one decrypts
        O->>V: SOPS_AGE_RECIPIENT = age1…
        alt your key
            V->>P: starts `op read op://…`
            P-->>O: the secret key
        else someone else's
            V-->>O: nothing, and 1Password is not asked
        end
    end
```

- sopsy asks `op` for the key once per decrypted file, but you should not have to approve each one: according to 1Password, an approval lasts until [10 minutes of inactivity in that terminal](https://www.1password.dev/cli/app-integration-security/), and 12 hours at most. When we tried it on one Mac, three files in a row needed only the first approval.
- When the app is locked, 1Password asks you to unlock it. On that Mac, one Touch ID did, and the decryption went on.
- When 1Password does not answer within 2 minutes, sopsy gives up. `SOPSY_VAULT_TIMEOUT` sets another number of seconds. After a few seconds without an answer it tells you what it is waiting for. It stops only the `op` it started: if that `op` has started a program that still runs, `sopsy decrypt` can wait longer. Press Ctrl-C to end them all.
- `~/.config/sopsy/vaults.txt` lists your 1Password keys: public keys and item IDs, no secret. If you set `SOPSY_KEYS_FILE`, only the `vaults.txt` beside that file counts.
- If you have set `SOPS_AGE_KEY_CMD` yourself, sopsy leaves it alone and says that your 1Password key is not used.
- A hardware key and a 1Password key can be used side by side. When 1Password is locked, the other key still decrypts.
- With several 1Password accounts, set `OP_ACCOUNT` when you make the key. sopsy records it with the key.
- **Every member needs sopsy 2.4.0 or newer** once `.sopsy.yml` records a `1password` key: older ones cannot read the file.

> [!WARNING]
>
> **Never keep your key in a shared vault.** Everyone who can open that vault can decrypt as you, and a removed member who can still open it keeps your access. sopsy refuses any vault that 1Password does not report as personal. `--op-vault <VAULT>` picks another vault, and `--allow-shared-vault` accepts a shared one, with a warning.

It is still a software key: it leaves 1Password on each use, and once you approve a terminal, any program in it can read the key. A Secure Enclave or YubiKey key is stronger.

### 1Password on a headless machine

A server has no 1Password app. There, `op` works with a [service account](https://www.1password.dev/service-accounts/), whose token is in `OP_SERVICE_ACCOUNT_TOKEN`. This has not been tried on a real account yet:

```bash
sopsy join "Alex Example" --store 1password --op-vault sopsy-server --allow-shared-vault
```

- A service account cannot open your built-in vault, so make a vault for it alone. sopsy cannot tell who else can open that vault, which is why it asks for `--allow-shared-vault`.
- **The token is a secret too:** whoever has it can read your key. Do not put it in the repository, and do not leave it in a plaintext file.

## Machines with no key store

A headless Linux server or a container has no Secure Enclave, usually no YubiKey, and no keyring to unlock. No store that `auto` picks works for a **member** key there, so sopsy stops before making one:

```text
$ sopsy join "Alex Example"        # illustrative output, in a repository that allows any store
✗ validation failed: no usable key store on this machine (enclave: no Secure Enclave on this platform;
  yubikey: no YubiKey with PIV (CCID) is plugged in; keychain: no D-Bus session for the Secret Service).
  No key was made: plug in a YubiKey, or log in to a desktop session that runs a keyring (GNOME Keyring
  or KWallet), or pass --store 1password, then run this again
```

- **You work on that machine:** plug in a YubiKey, use [1Password with a service account](#1password-on-a-headless-machine), or keep your key on another machine and decrypt there.
- **A pipeline or a service decrypts there:** it is not a member. Give it a portable key with [`sopsy recipient ci`](commands.md#recipient-ci) and pass that in `SOPS_AGE_KEY`.

## Moving off the `file` store

sopsy 2.3.0 and older had a fourth store, `file`: the private key in plaintext in your `keys.txt`, where every program running as you, and every backup, can read it. sopsy makes no such key any more. The only private key it ever writes to a file is the portable [break-glass](#break-glass-keys) one, and only until you have stored it.

A key you already have there **keeps decrypting**. `sopsy doctor` says when there is one, by file and line, and never prints it:

```text
⚠ plaintext private key in /home/alex/.config/sops/age/keys.txt (line 3): anyone who can read the file can decrypt with it
```

To replace it, on the machine that has it:

```bash
git switch -c sopsy/rotate/alex
sopsy recipient rotate                # the best store this machine has; or -s keychain, 1password, enclave, yubikey
git add -A && git commit -m "Rotate sopsy key for Alex" && git push   # then merge the pull request
```

If the repository allows only `file`, an owner first replaces it in `key_policy.allowed` in `.sopsy.yml` with the stores members may use, and runs `sopsy doctor` to accept the edit. Do not just take `file` out: an empty list allows every store, and `sopsy doctor` warns about one.

`rotate` leaves the old key in `keys.txt` and tells you which line it is on. Remove that line yourself once **all** of these are true:

1. The rotation is merged, and every branch and clone you use has it. Until then, their files open only with the old key.
2. `sopsy decrypt` works without the old key. Put a `#` in front of its line, or, when it is the only key in the file, move `keys.txt` aside: sops older than 3.11 refuses a keys file with no key in it. Then put the line or the file back until all three are true.
3. No other repository lists the old public key. `keys.txt` serves every repository on your machine: rotate in each one first.

Then delete the line, or the whole file when only comments are left in it. If you moved a copy of the file aside, delete that too: `sopsy doctor` looks only at `keys.txt`, so a forgotten copy stays in plaintext unnoticed. sopsy's own [backups](#backups-of-your-keys-file) never hold the old key.

> [!WARNING]
>
> The old key still opens every version in git history, and backups may hold a copy of it. If others could have read it, run `sopsy recipient rotate --new-data-key` and change the secret values: see [`recipient rotate`](commands.md#recipient-rotate).

## Break-glass keys

A **break-glass key** is a separate emergency `age` key pair stored *offline* (for example in 1Password) and shared with only a few admins. It is your disaster-recovery path: if every developer's hardware key (a Mac's Secure Enclave or a YubiKey) is lost, the break-glass key can still decrypt and re-key the repository. It is a **portable** age key (bound to no hardware), precisely so it can survive the loss of any device. `sopsy recipient break-glass` runs the whole ceremony - generate, hand off, delete, register - in one command:

```bash
sopsy recipient break-glass -o break-glass
#  1. generates a portable age key pair
#  2. writes break-glass.private and break-glass.public
#  3. prompts you to copy them into 1Password, then WAITS until you type `stored`
#  4. checks that the files still hold that key, deletes both and registers the key, re-keying every secret
```

> [!CAUTION]
>
> If you lose your Mac or YubiKey **and** have no break-glass key, every secret in the repository becomes permanently undecryptable. Set up break-glass on day one. `sopsy doctor` and `sopsy check` both nag you until you do, and sopsy refuses to remove the *sole* break-glass recipient.

[`sopsy recipient ci`](commands.md#recipient-ci) makes a portable key for your CI pipeline instead of an offline vault. That one is never written to disk: it goes to a command's standard input, or is shown once. The two keys must never be shared: break-glass is offline/few-hands, CI is online/every-run - opposite threat models.

### More than one way in

Two keys are not always two ways in: a Secure Enclave key and a keychain key of the same Mac are lost together. `sopsy doctor` therefore asks whether anyone could still open your projects without this machine.

| Key | Another way in? |
| --- | --- |
| Secure Enclave, keychain or plaintext key of this machine | No, also when an Enclave key is marked break-glass |
| YubiKey, also when you use it on this machine | Yes |
| Key in 1Password | Yes, as long as the item is still there: sopsy does not check |
| Break-glass key | Yes |
| Key of a teammate: `.sopsy.yml` has another `username` and, unless it is a hardware key, a `store` | Yes |
| Key in a cloud KMS or Vault | Yes |
| CI key: CI does not show a secret again | Cannot tell |
| Your own key that is not on this machine: it may be on your other Mac, or lost | Cannot tell |
| PGP key, or any key sopsy knows nothing about | Cannot tell |

`.sopsy.yml` is what members say about their keys, not proof. sopsy believes it only when it can see every key on this machine. Each of these turns those answers into "cannot tell":

- a keys file with a passphrase, or an entry without its public key;
- a plaintext private key that `age-keygen` cannot read: age is missing or too old, or the line is damaged;
- `SOPS_AGE_KEY` or `SOPS_AGE_KEY_CMD` in the environment.

"Cannot tell" may be fine: a teammate who was added with `recipient add` has no `username`, for example. A break-glass key settles it.

To add one, run `sopsy recipient break-glass`. Or add a YubiKey: `sopsy recipient keygen --store yubikey`, then `sopsy recipient add` with the public key it prints.

## Post-quantum keys need sops 3.12.0

Since age 1.4.0, `age-keygen` makes **post-quantum hybrid** keys (ML-KEM-768 + X25519) by default: an `age1pq1…` public key and an `AGE-SECRET-KEY-PQ-1…` private key. sops reads them from **3.12.0** on; an older sops fails to encrypt, edit or re-key a file with such a recipient.

sopsy checks the installed sops before every command except `doctor` and `deps`, which report it, `keys` and `completion`, which do not use it (one `sops --version`, about 10 ms, no network):

- **Homebrew installed sops:** sopsy offers to upgrade it with `brew upgrade` (see [Outdated tools](#outdated-tools)). It asks at a terminal, and upgrades without asking only under `-y`/`--yes` (or `SOPSY_ASSUME_YES=1`). Without a terminal and without `-y` (a pipe, direnv, a git hook) it never upgrades. The upgrade's output goes to stderr, so the output of `sopsy decrypt` stays clean for whatever reads it.
- **sops came from elsewhere, you decline, or there is no terminal and no `-y`:** sopsy warns on stderr and carries on. New `keychain`, break-glass and CI keys are then **classic X25519** (`age-keygen -pq=false`), which every sops reads. If the repository's `.sops.yaml` already lists a post-quantum recipient, the warning says what will fail.

Every command that generates a `keychain`, break-glass or CI key takes `--pq` / `--no-pq` ([Secure Enclave](#which-secure-enclave-key-types-sopsy-makes) and [YubiKey](#which-yubikey-key-types-sopsy-makes) keys too, with their own rules):

| Flags | Key |
| --- | --- |
| neither | Post-quantum when sops reads it (3.12.0+) and age makes it (1.3.0+); classic X25519 otherwise, with a warning naming the tool to upgrade. |
| `--pq` | Post-quantum, or an error naming what to upgrade. |
| `--no-pq` | Classic X25519, which every sops reads: for a team whose members cannot upgrade sops yet. |

**Existing repositories keep working.** Classic and post-quantum recipients mix freely in one `.sops.yaml`: sops wraps the data key for each, so a classic key still decrypts after a post-quantum member is approved. Nothing is migrated; rotate a key to post-quantum with `sopsy recipient rotate` when you choose to.

`sopsy doctor` reports whether your sops reads post-quantum keys, and `sopsy deps` offers to upgrade it. `sopsy deps --check` fails on an old sops only in a repository whose `.sops.yaml` already lists a post-quantum recipient; elsewhere it warns, because an old sops still reads classic keys. `--pq` together with `--store enclave` or `--store yubikey` fails when the plugin, or the Mac, is too old for a post-quantum key. When sopsy picks that store itself, `--pq` is only a note for it and still applies to the portable keys (`init`'s break-glass key).

## Outdated tools

sopsy keeps working with older tools. It checks a version only when the key at hand needs it, and offers to upgrade a tool that is too old:

| Tool | Needed for | Minimum | Without it |
| --- | --- | --- | --- |
| `sops` | `age1pq1…` keys | 3.12.0 | new keys are classic X25519 |
| `age` | making `age1pq1…` keys | 1.3.0 | new keys are classic X25519 |
| `age-plugin-tag`, `age-plugin-tagpq` | encrypting to `age1tag1…` and `age1tagpq1…` keys | on `PATH`; age 1.4.0 ships both | `init`, `approve`, `recipient add` and other re-keying commands stop before using a YubiKey slot or changing a file; `join` and `recipient keygen` only warn |
| `age-plugin-yubikey` | making and using `age1tag1…` and `age1tagpq1…` keys | 0.6.0 | 0.5.x makes an `age1yubikey1…` key |
| `age-plugin-se` | making and using `age1tag1…` and `age1tagpq1…` keys (Apple Silicon, macOS 26) | 0.3.0 | new Secure Enclave keys are `age1se1…` keys |

Without `age-plugin-tagpq`, a new Secure Enclave key is an `age1se1…` one too, since the Enclave has that choice.

- **It upgrades the copy on `PATH` the way it was installed:** `brew upgrade` for Homebrew's, `cargo install --locked` for an `age-plugin-yubikey` that Cargo built, which compiles from source and can take minutes. For any other copy it names the path and the version you need.
- **It asks first.** `-y`/`--yes` or `SOPSY_ASSUME_YES=1` upgrades without asking; the variable counts whatever its value, so `SOPSY_ASSUME_YES=0` is a yes too. In a pipe, direnv or CI without them, sopsy only warns.
- **No and Ctrl-C differ.** A no carries on with the older tool where that is possible. Ctrl-C or Esc stops the command before it makes a key or changes a file.
- **One copy can hide another.** `~/.cargo/bin` often comes before Homebrew on `PATH`. `sopsy deps` and `sopsy doctor` warn when the first copy is older, and name both paths. Upgrade the first one, or remove it (`cargo uninstall …`) to use Homebrew's.

### Which plugin version decrypts a tag key

age 1.4.0 changed what its helpers write for `age1tag1…` and `age1tagpq1…` keys, and an older plugin cannot decrypt the new form. So a member with an old plugin can lose access to a file when **someone else** re-keys it with a newer age. Upgrading the plugin brings the access back; no data is lost.

| Plugin of the key's owner | Encrypted with age 1.3.2's helper | Encrypted with age 1.4.0's helper |
| --- | --- | --- |
| `age-plugin-se` 0.2.x | decrypts | **does not decrypt** |
| `age-plugin-se` 0.3.0 | decrypts | decrypts |
| `age-plugin-yubikey` 0.5.x | does not decrypt | does not decrypt |
| `age-plugin-yubikey` 0.6.0 | decrypts | decrypts |

The answer is the same for `age1tag1…` and `age1tagpq1…`. This table was read from the tools' source code, not tried on hardware.

- **Every owner of a tag key needs `age-plugin-se` 0.3.0 or `age-plugin-yubikey` 0.6.0.** Only the owner's own machine can check that: `sopsy doctor`, `sopsy deps --check` and every command that decrypts there flag an older plugin, and sopsy offers to upgrade it. The machine that re-keys cannot tell, so make sure the team has upgraded first.
- `age1se1…` and `age1yubikey1…` keys are not affected. Their own plugins encrypt to them, in a form that has not changed.
