---
created: 2026-10-30
starts: research
depth: deep
implementation_suggestions:
  - "Build the service as a second, small executable in this crate. Its name is `unlockd`. `sopsy agent …` stays the command people type; it talks to the service over a per-user Unix socket such as `$XDG_RUNTIME_DIR/unlockd/agent.sock` or `~/Library/Caches/unlockd/agent.sock`"
  - "Cache the unwrapped sops data key, not the decrypted file: key the cache by SHA-256 of the file's encrypted age stanza (`sops.age[].enc`). Every worktree of a repo holds the same `.env.encrypted`, so one touch covers all of them"
  - "Speak the sops keyservice gRPC protocol, so sops itself asks the agent to unwrap the data key and sopsy reimplements no sops decryption. sopsy starts sops with `--enable-local-keyservice=false --keyservice unix://…`, because sops otherwise tries its own key service first"
  - "On a cache miss, the agent runs `age -d` on the wrapped data key with the user's identities, and age starts `age-plugin-se` or `age-plugin-yubikey` as it does today. The plugins stay separate, unmodified executables"
  - "Hold the daily session key only in agent memory (mlock where available, zeroize on drop); persist nothing by default"
  - "Derive the key that protects any persisted state from the user's agent password with Argon2id; generate the session key itself from the OS CSPRNG"
  - "Use YAML for every config layer, with the same schema at every layer"
  - "Nice to have: a basic status page showing the session, its expiry and the cached entries, with actions to clear one entry, clear all, restart the agent, or shut it down. Access follows 'Opening the status page' below"
  - "Optional extra factor to evaluate: `sopsy agent register [USERNAME] --public-key ~/.ssh/id_ed25519.pub` stores an SSH public key in the Keychain / Secret Service, and `sopsy agent web` must also prove possession of the private key before a grant is issued: either decrypt a token the agent encrypted to it (age accepts `ssh-ed25519` recipients) or sign a nonce with `ssh-keygen -Y sign -n sopsy-agent` (which also works with keys in ssh-agent, 1Password or Secretive)"
  - "The bootstrap page is a minimal bundled HTML+JS page with no third-party assets; it reads the ticket from the fragment, strips it with `history.replaceState`, POSTs it to `/session`, and keeps the returned credential in JavaScript memory only"
  - "Ship `sopsy agent install` / `uninstall`, which write and load a launchd user agent (`~/Library/LaunchAgents/…plist`) on macOS and a systemd user unit (`~/.config/systemd/user/sopsy-agent.service`, socket-activated if practical) on Linux"
implementation_requirements:
  - "The agent is opt-in. With no agent running, or with `SOPSY_AGENT=off`, every command behaves exactly as it does today"
  - "No plaintext secret, sops data key, private key or session key is ever written to disk unencrypted, logged, placed in argv, or put in an environment variable of any process other than the one the user asked to run"
  - "The agent socket is reachable only by the user who started the agent: socket mode 0600 in a 0700 directory, and every connection is checked with the peer credentials (getpeereid / SO_PEERCRED); other UIDs are refused"
  - "Every cache entry has a TTL, chosen by the storage type of the key that unlocked it: enclave, yubikey, keychain and 1password each have their own"
  - "A project's TTL overrides the storage type's, whether it is longer or shorter, and a TTL for one member of a project overrides the project's. The most specific setting wins"
  - "`sopsy init` asks about caching as part of its questions and writes the project's answers to `.sopsy.yml`. `sopsy init` and `sopsy join` ask each person whether to run the service on their machine and write that answer to the user's own file. Every question has a flag"
  - "Using the service is each member's choice. A project can offer it but not require it; a member can opt out of one project or of the service altogether at any time, with one command, and everything else in sopsy keeps working"
  - "Before asking, sopsy explains in plain words what the service helps with and what it gives up, and the default answer is no"
  - "The service is never installed or started without a yes from the person whose machine it is, or an explicit flag. A project's `.sopsy.yml`, `-y` and `SOPSY_ASSUME_YES` do not count as that yes"
  - "No setting exceeds the user's own `max_ttl` or the 24-hour session, so a committed `.sopsy.yml` cannot keep a member's keys unlocked for longer than that member accepts"
  - "The session expires after at most 24 hours; after expiry the next decrypt requires the user to log in again"
  - "The service is started only by the OS service manager, never as a stray background process: a launchd user agent through `launchctl` on macOS, a systemd user service through `systemctl --user` on Linux. Other platforms report that the agent is unsupported"
  - "Nothing that identifies the running service contains `sopsy` or resembles it: the executable and process name, its arguments, the launchd label and plist file name, the systemd unit name and description, the socket, config and log paths, log identifiers, and any Keychain or Secret Service item. Every name comes from one constant. The name must not imitate an Apple, system or other vendor's service"
  - "The agent answers only for the user's own recipients. For any other recipient it returns an error at once, without starting a plugin or prompting, so sops moves on to the next one"
  - "If the status page is built, browser access is granted only through `sopsy agent web`, which asks the agent over the peer-checked Unix socket. The caller's identity comes from the OS peer credentials; a username in the request is never treated as authentication"
  - "If the status page is built, each grant records the authenticated OS user, the permitted operations, an absolute deadline of creation + 15 minutes, the hash of a one-time ticket, and the listener it belongs to. Every web request is checked against the grant's permissions on the server, not by hiding controls in the page"
  - "If the status page is built, the agent opens the grant's listener on `127.0.0.1` with an OS-assigned ephemeral port (never a wildcard address, no SO_REUSEPORT) before returning the URL, which has the form `http://127.0.0.1:<port>/bootstrap#ticket=<32 random bytes, base64url>`"
  - "If the status page is built, the ticket is consumed atomically (two concurrent exchanges cannot both succeed), expires at the grant deadline, and is never reused as the session credential. The session credential is sent as `Authorization: Bearer …`, is accepted only on its own listener, and is never stored in a cookie or in persistent browser storage (cookies are not isolated by port, RFC 6265)"
  - "If the status page is built, every request checks the exact Host including the port; the ticket exchange and every write require the exact expected Origin (missing or `null` is rejected) and a JSON body; no GET request mutates state; there is no CORS access; responses carry a restrictive Content-Security-Policy with `frame-ancestors 'none'`, `Referrer-Policy: no-referrer` and `Cache-Control: no-store`; tickets and credentials never appear in logs"
  - "If the status page is built, the deadline is checked on every request against a monotonic clock and is not extended by the ticket exchange. At the deadline, or on `sopsy agent lock`, the grant is invalidated first, then the listener and every open connection (including streams or WebSockets) are closed"
  - "`sopsy agent lock` (or equivalent) wipes the session key and every cache entry immediately"
  - "TTLs are configurable for the whole machine, for the user, for a project and for a device, and every file uses the same format and the same keys"
  - "Login supports at least these password sources: typed at a prompt, the macOS Keychain, the Linux Secret Service, a YubiKey, and 1Password via the `op` CLI"
  - "Every external tool the agent uses (`op`, `security`, `secret-tool`, `ykman`, `age-plugin-yubikey`) is probed the way `sopsy doctor` probes tools today, and honours a `SOPSY_*_BIN` override so tests can inject fakes"
task-completed-when:
  - "A new user who answers the questions of `sopsy init`, or a new member who runs `sopsy join`, has working caching without typing any `sopsy agent` command"
  - "After `sopsy agent login` once, `sopsy decrypt .env.encrypted` run in five different worktrees of one repository asks for a YubiKey touch or Touch ID at most once"
  - "After the TTL passes, or after `sopsy agent lock`, the next decrypt asks for the hardware again"
  - "A process running as another UID cannot obtain anything from the agent socket"
  - "`sopsy agent status` shows whether a session exists, when it expires, how many entries are cached, and the effective TTL with the layer each value came from"
  - "`sopsy agent install` on macOS leaves a loaded launchd job, and on Linux an enabled systemd user unit, that survives logout and login; `sopsy agent uninstall` removes it and its socket"
  - "While the service runs, `ps`, `launchctl list`, `systemctl --user list-units`, its open files and its logs show no name containing `sopsy`"
  - "`sopsy doctor` reports the agent's state and the config files it read"
  - "The guides in `docs/` describe the agent, its threat model, the config layers and the direnv recipe"
---
# Sopsy Caching Agent

## What we are trying to achieve

This is the headline feature of **sopsy 3.0**.

A per-user `sopsy agent` that lets a developer authenticate once at the start of the day and then decrypt without re-authenticating, in any worktree. Today every decrypt costs a hardware gesture: Touch ID for the Secure Enclave, or a PIN and touch for a YubiKey.

The user's model:

1. **Register** (`sopsy agent register`): choose an agent password, enter it twice, and choose where it lives. The choices are a prompt every time, the macOS Keychain, the Linux Secret Service, a YubiKey, or 1Password (fetched with `op read`).
2. **Log in** each morning (`sopsy agent login`): the agent verifies the password and opens a session. The session holds a fresh random session key, valid for at most one day.
3. **Use**: sopsy commands talk to the agent. The first decrypt of a given file still needs the hardware. After that, the agent serves that file's unwrapped data key from its cache, encrypted under the session key, until the entry's TTL expires.
4. **Inspect** (nice to have): a basic status page shows the session, its expiry and the cached entries. It can clear one or all entries, restart the agent, or shut it down.
5. **Lock / expire**: an explicit `sopsy agent lock`, the session's 24-hour limit, or (to be decided) screen lock or sleep wipes everything.

The thing to cache is the result of the hardware authorization, not the decrypted file. Hardware private keys never leave the chip, so the agent cannot cache the key itself. It can cache what the chip produced: the file's sops data key. With the data key in hand, sops decrypts the file body without touching the hardware.

### How one touch serves many decrypts

An encrypted file has two locks. Its values are encrypted with a random 32-byte data key, and that data key is encrypted once for each recipient, as a small age file stored in the `sops.age[].enc` metadata. The hardware only ever opens the second lock.

```mermaid
sequenceDiagram
  participant S as sopsy
  participant O as sops
  participant A as agent
  participant P as age + plugin
  S->>O: decrypt, using the agent's socket as key service
  O->>A: unwrap this data key
  alt not in the cache
    A->>P: age -d
    P->>P: Touch ID, or YubiKey PIN and touch
    P-->>A: data key
    A->>A: keep it in memory until the TTL ends
  end
  A-->>O: data key
  O-->>S: decrypted values
```

- The plugin still starts, decrypts once and exits. The agent is the part that keeps running, and it calls the plugin only on a cache miss.
- No plugin has to change. `age-plugin-se` has no cache and starts fresh each time. macOS's Touch ID reuse window (`touchIDAuthenticationAllowableReuseDuration`, five minutes at most) covers a recent unlock of the Mac, not a touch given to another process, so it does not replace the agent.
- Each encrypted file has its own data key, so each needs its own first touch. Worktrees that hold the same encrypted file share one entry.
- `sopsy rotate-data-key` changes the wrapped key, so the next decrypt asks again.
- Reading the agent's memory yields the data keys of recently opened files, never a hardware key.

### The service has a neutral name

The agent runs as an OS service: a launchd user agent on macOS and a systemd user unit on Linux, installed by `sopsy agent install` and controlled through `launchctl` and `systemctl --user`. It never runs as a detached process that sopsy forks.

Nothing visible about the running service names sopsy: not the process, the service label, the socket or the logs. It is therefore its own executable, because a subcommand of `sopsy` would show `sopsy` in every process listing. Its name is `unlockd`, with the launchd label `re.kig.unlockd` and the unit `unlockd.service`.

This only makes the service less obvious to someone looking through a process list. sopsy is open source, so anyone can look the name up. The protection comes from the socket permissions, the peer check, the TTL and `sopsy agent lock`, and the documentation must not present the name as a security measure. `sopsy agent status` and `sopsy doctor` tell the user which service belongs to sopsy, so that they can always recognise and remove it.

### Delivered in stages

Each stage is usable by itself and ships as its own pull requests. The next one starts when the one before it works.

1. **Prototype.** A throwaway key service that proves the chain with real sops, age and an Enclave key: two decrypts, one touch. If sops cannot be made to work this way, the plan stops here and returns to research.
2. **Core.** The service, `sopsy agent install`, `uninstall`, `status` and `lock`, memory only, with a TTL for each storage type and the project and member overrides, and the questions in `sopsy init` and `sopsy join`. The first touch opens the session, with no agent password.
3. **Login and settings.** `register` and `login` with an agent password and its sources, the 24-hour session, the machine-wide and device settings, and the lock triggers.
4. **Status page.** Nice to have, as described below.

### Opening the status page

Nobody without a terminal session as the user can reach the page. The guarantee: a sopsy command authenticated as a local OS user delegates limited access to whoever holds its one-time link, until a fixed deadline. A browser cannot independently prove it belongs to the user who ran the command.

```text
$ sopsy agent web
    sopsy → agent (Unix socket)   request a grant; agent reads the peer UID from the OS
    agent                         creates grant {user, operations, deadline = now + 15m, hash(ticket), listener}
                                  opens 127.0.0.1:<ephemeral port> for this grant
    agent → sopsy                 the URL

The caching agent is ready for you at
http://127.0.0.1:52817/bootstrap#ticket=<random>

browser  GET  /bootstrap                     the fragment never leaves the browser
         JS   history.replaceState           ticket removed from the address bar
         POST /session {ticket}              Origin and Host checked; ticket consumed atomically
         ←    session credential             kept in JS memory only
         API  Authorization: Bearer <cred>   checked against the grant on every request
at the deadline: grant invalidated → listener and open connections closed
```

Reloading the page needs a new link from `sopsy agent web`; that is accepted for a temporary admin page.

The threat model for the page covers remote websites and other unprivileged local users. A compromised browser, malware running as the same user, and the machine's administrator are out of scope.

An SSH-key proof of possession (decrypt a challenge, or sign a nonce) is an optional extra on top of the socket check, for users whose SSH key has a passphrase or lives in hardware. Research decides whether to include it.

### How long a file stays unlocked

Each storage type has its own period, because each protects differently and costs a different gesture. The type is that of the key that unlocked the file, so one project can be cached for different times on two members' machines.

The user's file, `~/.config/unlockd/config.yml`. The periods are examples; research proposes the defaults:

```yaml
agent:
  enabled: true             # run the service on this machine
  max_ttl: 12h              # nothing below or in a repository goes past this
  cache_ttl:                # by storage type
    default: 1h
    enclave: 4h
    yubikey: 8h
    keychain: 1h
    1password: 1h
  projects:                 # this user's own exceptions
    ~/code/web-app: { cache_ttl: 30m }
    ~/code/payments: { enabled: false }
```

A project's committed `.sopsy.yml`, optional:

```yaml
agent:
  enabled: true             # false: never cache this project, whoever asks
  cache_ttl: 2h             # replaces the storage type's period in this project
  members:
    "Grace Hopper": { cache_ttl: 30m }
```

The most specific setting wins:

1. the user's own entry for the project, which may shorten the project's period but not extend it;
2. the member's entry in `.sopsy.yml`;
3. the project's `cache_ttl` in `.sopsy.yml`;
4. the user's period for the device, keyed by YubiKey serial or machine identifier, such as a laptop that leaves the house;
5. the user's period for the storage type;
6. the machine-wide period for the storage type, in `/etc/unlockd/config.yml`;
7. the built-in default.

The result is then cut to the user's `max_ttl` and to what is left of the session. A period of `0` means never cache.

With the files above, Grace's Enclave key keeps this project unlocked for 30 minutes, and any other member's for 2 hours. Other projects stay unlocked for 4 hours with an Enclave key and 8 with a YubiKey.

`sopsy agent status` shows, for each cached file, the storage type, the time left and the setting that decided it.

### Opting in, and out again

Caching is off until someone turns it on. It can be set up for the whole machine in the user's own file, and for a project in its `.sopsy.yml`. These are two separate decisions, because the first belongs to the project and the second to a person and their machine:

```text
$ sopsy init
  …
  ? Let members keep this project unlocked for a while after a touch?   (Yes / No)
  ? For how long?   (each member's own setting / 30m / 2h / 8h / other)

  ? Run unlockd on this Mac, so that you are asked for a touch less often?   (Yes / No)
    It starts when you log in. Until the time is up, any program running as
    you can decrypt without a touch. Stop it any time: sopsy agent uninstall
```

- **The project's answers** go to the `agent:` section of the committed `.sopsy.yml`, as `enabled` and `cache_ttl`, and apply to every member. "Each member's own setting" writes no `cache_ttl`.
- **The personal answer** goes to `~/.config/unlockd/config.yml`, as `enabled`, and a yes runs `sopsy agent install`.
- **`sopsy join` asks too**, when the project's `.sopsy.yml` sets up caching, because most members never run `init`. It explains what the service does before asking, and the default answer is no:

  ```text
  $ sopsy join "Grace Hopper"
    …
    This project supports unlockd, a small service that remembers a file you
    have unlocked, so that you are not asked for Touch ID or a YubiKey touch
    in every shell and worktree.
      • Here, a file stays unlocked for 2 hours, in memory only.
      • Until then, any program running as you can decrypt it without a touch.
      • Your private key never leaves the Secure Enclave or YubiKey.
      • Everything else in sopsy works the same without it.
    ? Use unlockd on this Mac?   (yes / No)
  ```

- **Someone who already runs the service** is not asked to install it again. `join` says how long this project stays unlocked and asks whether to use it here.
- **Someone who said no** is not asked again in the same project. Joining another project that sets up caching asks once there, and the answer "never on this machine" ends the questions for good.
- With `enabled: false` in the project, nothing in it is cached, even for someone who runs the service for other projects. With no `agent:` section, as in every project made before 3.0, each member's own settings apply.
- **Flags:** `--cache-ttl 2h` or `--no-cache` for the project, `--with-agent` or `--without-agent` for the machine. An unattended run without them changes nothing on the machine and writes no `agent:` section.
- **Opting out is always possible, and never blocks work.** A project can offer caching but not require it, and no command fails or nags because a member does not use it.

  | To stop | Command | Effect |
  | --- | --- | --- |
  | in one project | `sopsy agent disable` | adds `enabled: false` for this project to the user's own file, and forgets its files at once |
  | for now | `sopsy agent lock` | forgets every file; the service keeps running |
  | on this machine | `sopsy agent uninstall` | stops the service through `launchctl` or `systemctl`, and removes it, its socket and its data |

  `sopsy agent enable` undoes the first. None of these changes a committed file.
- `sopsy doctor` says whether the project allows caching, whether the service runs, and which command changes each.

### Lazy loading for direnv

The user's `.envrc`:

- loads `.env` when it exists and is newer than `.env.encrypted`;
- otherwise evals `sopsy decrypt` output on every directory entry.

So every worktree without a `.env` triggers a hardware prompt on every `cd`. Two complementary fixes are in scope:

- The agent makes repeated decrypts free while the session lasts. All worktrees share the same ciphertext, so they share one cache entry.
- `sopsy run -- <cmd>` already exists: it decrypts only when a command that needs secrets runs, and the variables go into that child's environment alone. What is missing is a documented `.envrc` recipe that uses it, for example wrapping `bin/rails`, `just` or `npm run`.

## Why it matters

- **The constant re-authentication undermines the hardware keys.** A developer with ten worktrees open is asked for a thumb or a touch dozens of times an hour. People respond by keeping a plaintext `.env` around, which defeats the point of keeping the key in hardware.
- **Explicit periods keep the security story honest.** Each storage type gets a period that suits it, a project can set its own, and members can always choose a shorter one.

## What already exists

- **How sopsy runs sops today.** `src/sops/mod.rs` shells out to `sops`. `src/keystore.rs` sets `SOPS_AGE_KEY_FILE` (hardware identity handles) and `SOPS_AGE_KEY` (Keychain-held secrets, via the environment) on the child.
  - For enclave and YubiKey identities, `sops` launches `age-plugin-se` or `age-plugin-yubikey` once per run, which is why every run asks again.
  - The YubiKey touch cache is fixed at 15 s in firmware. A cached PIN lasts one PC/SC session, and every sops run is a new session.
  - Touch ID is asked per decrypt.
- **Key stores.** Enclave, YubiKey and keychain, with `key_policy.allowed` in `.sopsy.yml`. Version 2.4.0 removes the plaintext `file` store (#109) and adds 1Password (#108), which hands sops a command through `SOPS_AGE_KEY_CMD`. The agent has to work with all of them.
- **The secrets commands.** `sopsy decrypt` and `sopsy dotenv decrypt` write to stdout for direnv and other wrappers; `sopsy run` and `sopsy dotenv run` start a command with the values. `docs/guide-member.md` shows the direnv recipe users copy today, and scenario 5 in `docs/team-scenarios.md` describes the prompts this plan removes.
- **The sops key service**, read in the sops 3.13.3 source and not yet tried end to end:
  - `keyservice.proto` has an `AgeKey` with a `recipient`, and `Decrypt` carries the wrapped data key as `ciphertext`. The server side unwraps it with age.
  - `--keyservice` accepts `unix://` addresses. The local key service is asked first unless `--enable-local-keyservice=false` is passed.
  - A wrapped data key is an ordinary armored age file. `age -d` with a matching identity returned the 32-byte data key.
- **Config.** `.sopsy.yml` is committed, protected by the `.sopsy.sha` sidecar, and loaded through `Config::load` in `src/config.rs`. A new `agent:` section must survive older sopsy versions; today an older version that saves the file drops unknown fields, which would silently remove a project's `enabled: false`.
- **Tests.** Tests inject fake tools through `SOPSY_*_BIN` variables. Integration tests in `tests/` need `GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=commit.gpgsign GIT_CONFIG_VALUE_0=false` on machines that sign commits.

## What research needs to settle

1. **Whether the key service works end to end.** It is the chosen way in (see "What already exists"), and the prototype has to confirm it.
   - Do `sops decrypt`, `edit`, `set`, `updatekeys` and `rotate` all go through it? Encryption needs no hardware, so should the agent serve `Encrypt` too, or should sops do that locally?
   - Which sops versions work, and what is the oldest one sopsy can support here?
   - What does sops do, and how long does it wait, when the socket is there but the agent does not answer? A command must never hang.
   - Can a service started by launchd show the Touch ID and YubiKey PIN prompts? They need the user's graphical session, and creating an Enclave key is known to fail over SSH (`OSStatus -25308`).
   - launchd and systemd start services with a minimal `PATH`. How does the agent find `age` and the plugins, and what happens when Homebrew upgrades or moves them?
2. **What the cache key is.** Is the SHA-256 of the encrypted age stanza stable across worktrees and across `sops updatekeys`? Is it per-file or per-data-key? What happens when the file is re-keyed?
3. **The session-key derivation the user proposed.** The proposal derives the key from the login, the time and a hash of `ps -ef`. Evaluate it against a CSPRNG session key.
   - Every one of those inputs is observable or guessable by any local process, so they add no secrecy.
   - Confirm or refute that the password's job is to authenticate the login and protect persisted state (Argon2id), while the session key must come from the CSPRNG.
4. **Whether anything survives a restart of the agent or the machine.** Memory-only is simplest and safest. If a persisted encrypted cache is wanted, decide what wraps it.
5. **Threat model, written down.** Compare it with `ssh-agent`, `gpg-agent`, and 1Password's SSH agent.
   - Same-UID malware can talk to the agent. That is true of `ssh-agent` too. What, if anything, mitigates it: per-request confirmation, binding to a process tree, a code-signing check on macOS?
   - What it means for a repository whose policy allows only hardware keys (`key_policy.allowed`). Should such repositories be able to forbid the agent, or cap it at a TTL?
6. **Lock triggers.** Screen lock, sleep, YubiKey removal, logout. What can be detected on macOS and on Linux, and how?
7. **The YubiKey as a password store.**
   - PIV slot, HMAC challenge-response (OTP slot 2), or FIDO2 hmac-secret? Which needs no extra tools beyond `ykman`?
   - How does it relate to the YubiKey that already holds the age key?
8. **The 1Password password source.** Check how `op read op://…` behaves, and review 1Password's CLI terms for automated use (R5).
9. **Config details.** The order of precedence is decided, under "How long a file stays unlocked".
   - Propose a default period for each storage type, with reasons. A keychain key needs no gesture, and 1Password keeps its own approval for 10 idle minutes: does caching either of them gain anything?
   - The agent reads the project's settings through sopsy, which any process of the same user could imitate. What stops a caller from claiming a longer period than `.sopsy.yml` gives?
   - When does a changed setting reach files that are already cached? A shorter one should apply at once.
   - How are the device keys spelled (`yubikey:<serial>`, `machine:<id>`), and which machine identifier is used: macOS `IOPlatformUUID`, Linux `/etc/machine-id`, or the hostname?
10. **Service integration.**
    - launchd: `KeepAlive` versus on-demand `Sockets` activation, and where the socket lives.
    - systemd: a `.socket` unit for activation versus a plain user service; `loginctl enable-linger` or not.
    - How "restart" and "shut down" from the status page map onto `launchctl kickstart` / `bootout` and `systemctl --user restart` / `stop`. Without that mapping the service manager just respawns the agent.
    - How the first command in a non-interactive context (direnv) avoids blocking on a login prompt when no session exists.
11. **The lazy-loading design.**
    - Whether direnv can export a stub that resolves on first use.
    - What the recommended `.envrc` looks like with and without the agent.
12. **The status page.**
    - Whether the optional SSH-key proof of possession is worth having, given the socket's peer-UID check already identifies the user. If it stays, choose between decrypting a challenge and signing a nonce (only signing works for keys in ssh-agent, 1Password or Secretive).
    - How SSH-key registration relates to the agent password from the main flow: a second factor, a replacement, or for the web page only.
    - Whether a single long-lived listener with per-grant credentials is simpler and still safe, compared with one listener per grant.
    - The HTTP server crate, and how the bootstrap page and assets get bundled into the binary.
13. **The service's name.**
    - `unlockd` is the chosen name, and no Homebrew formula or crate uses it (checked 2026-12-23). Does any well-known service or Linux package?
    - How do the Homebrew formula, `cargo install` and the release archives install a second executable? Its path must not contain `sopsy` either, yet Homebrew keeps it under `Cellar/sopsy/`. Does `ps` or macOS's list of background items show that path, and does the service need its own formula or a copy in a neutral place?
    - What does macOS show in *Login Items & Extensions* for a program without an Apple developer signature, and can the user tell what it is?

## How to tell it's working?

- just warnings && just test
- An integration test in `tests/` drives login, decrypt from two temporary worktrees, and lock, with a fake `age-plugin-yubikey` that counts its invocations; the count is 1 before lock and 2 after
- The prototype decrypts one file twice with a real Enclave key, and the owner confirms a single Touch ID prompt
- An integration test installs the service with a fake `launchctl` or `systemctl`, and finds no `sopsy` in the generated plist, unit, socket path or process name
- An integration test connects to the socket as a different peer (or with a forged peer check) and is refused
- An integration test asserts that no file under `$HOME` or the repository contains the data key or the session key after a full login → decrypt → lock cycle
