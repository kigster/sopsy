---
created: 2026-10-30
starts: research
depth: deep
implementation_suggestions:
  - "Build the service as a second, small executable in this crate. Its name is `sopsy-agent`. `sopsy agent …` stays the command people type; it talks to the service over a per-user Unix socket such as `$XDG_RUNTIME_DIR/sopsy/agent.sock` or `~/Library/Caches/sopsy/agent.sock`"
  - "Cache the unwrapped sops data key, not the decrypted file: find it by a hash of the file's wrapped data key (`sops.age[].enc`), as described under 'Encrypted in memory too'. Every worktree of a repo holds the same `.env.encrypted`, so one touch covers all of them"
  - "sopsy itself serves the sops keyservice gRPC protocol to the one sops process it starts, on a private socket, so sops asks sopsy to unwrap the data key and no sops decryption is reimplemented. sops reads the key service settings only from the current subcommand's flags, so pass `SOPS_ENABLE_LOCAL_KEYSERVICE=false` and `SOPS_KEYSERVICE=unix://…` in its environment, which work for every subcommand"
  - "On a cache miss, sopsy runs `age -d` on the wrapped data key in the user's own terminal, and age starts the plugin as it does today, so PIN questions and touch reminders appear where the user is. The plugins stay separate, unmodified executables. sopsy-agent never starts a plugin and never sees an identity"
  - "Encrypt each cached data key with XChaCha20-Poly1305 under its own key: HKDF-SHA-256 over a random 32-byte session key and the file's wrapped data key. Find entries by a second HKDF output over the same two inputs with a different label, so the lookup value never helps to decrypt and says nothing without the session key. Use a maintained crate, not our own cryptography"
  - "Hold the session key only in sopsy-agent's memory, locked against swapping where the system allows it and wiped on drop; persist nothing"
  - "Derive the key that protects any persisted state from the user's agent password with Argon2id; generate the session key itself from the OS CSPRNG"
  - "Use YAML for every config file"
  - "Nice to have: a basic status page showing the session, its expiry and the cached entries, with actions to clear one entry, clear all, restart the agent, or shut it down. Access follows 'Opening the status page' below"
  - "Optional extra factor to evaluate: `sopsy agent register [USERNAME] --public-key ~/.ssh/id_ed25519.pub` stores an SSH public key in the Keychain / Secret Service, and `sopsy agent web` must also prove possession of the private key before a grant is issued: either decrypt a token the agent encrypted to it (age accepts `ssh-ed25519` recipients) or sign a nonce with `ssh-keygen -Y sign -n sopsy-agent` (which also works with keys in ssh-agent, 1Password or Secretive)"
  - "The bootstrap page is a minimal bundled HTML+JS page with no third-party assets; it reads the ticket from the fragment, strips it with `history.replaceState`, POSTs it to `/session`, and keeps the returned credential in JavaScript memory only"
  - "Ship `sopsy agent install` / `uninstall`, which write and load a launchd user agent (`~/Library/LaunchAgents/re.kig.sopsy-agent.plist`) on macOS and a systemd user unit (`~/.config/systemd/user/sopsy-agent.service`, socket-activated if practical) on Linux"
implementation_requirements:
  - "The agent is opt-in. With no agent running, or with `SOPSY_AGENT=off`, every command behaves exactly as it does today"
  - "sopsy-agent is only a cache: it stores, returns and forgets data keys. It never receives a private key, an identity, a PIN or a decrypted value, and it starts no other program"
  - "sopsy 3.0 is not released until the macOS builds of sopsy-agent are signed with a Developer ID certificate and notarized by Apple. A local or development build may be unsigned"
  - "3.0 puts new meaning in new settings of `.sopsy.yml`, never in new values of `store:` or `state:`. sopsy 2.4.0 cannot parse a file with an unknown value there, so `join`, `recipient list` and the CI gate `check` would fail for every teammate who has not upgraded"
  - "An entry in `agent.members` whose name matches no current member is ignored, named by `sopsy doctor`, and removed the next time 3.0 rewrites the file. sopsy 2.4.0 keeps the whole `agent:` section without understanding it, so removing a member there leaves the entry behind"
  - "sopsy-agent keeps every cached data key encrypted in its memory, with software encryption that has nothing to do with the Secure Enclave, the YubiKey or age. A copy of its memory alone must not be enough to recover a data key: decrypting an entry also needs the wrapped data key, which the caller sends with each request and sopsy-agent never stores"
  - "A data key exists unencrypted in sopsy-agent only while it answers a request, and is wiped right after, together with the wrapped data key, the derived key and the request buffers. Core dumps are disabled and other processes may not attach to it, as far as the system allows"
  - "The per-run socket between sops and sopsy has the same protection as sopsy-agent's: mode 0600 in a 0700 directory, a peer check, and removal on exit. It answers only for the wrapped data keys of the file being opened, because during `sopsy edit` the editor and any shell inside it inherit its address"
  - "sopsy leaves the agent out, and runs sops as today, when the user has set SOPS_AGE_KEY, SOPS_AGE_KEY_FILE, SOPS_AGE_KEY_CMD, SOPSY_KEYS_FILE, SOPS_KEYSERVICE, SOPS_ENABLE_LOCAL_KEYSERVICE or a SOPS_AGE_SSH_* variable, when the file has a recipient that is not a native age or age plugin key, when no local key matches, or when sops is older than 3.11.0 or age older than 1.3.0. A break-glass recovery must never depend on the agent"
  - "A command never hangs on the agent: sopsy contacts it with a short timeout and carries on without it when it does not answer. sops itself sets no deadline for a key service"
  - "No plaintext secret, sops data key, private key or session key is ever written to disk unencrypted, logged, placed in argv, or put in an environment variable of any process other than the one the user asked to run"
  - "The agent socket is reachable only by the user who started the agent: socket mode 0600 in a 0700 directory, and every connection is checked with the peer credentials (getpeereid / SO_PEERCRED); other UIDs are refused"
  - "Every cache entry has a TTL, chosen by the storage type of the key that unlocked it: enclave, yubikey, keychain and 1password each have their own"
  - "A project's TTL overrides the storage type's, whether it is longer or shorter, and a TTL for one member of a project overrides the project's. The member's own project entry, device period and `max_ttl` can only shorten the result. A 'never' from the project or from the member always wins"
  - "A project is recognised in all of its worktrees, so a shorter period or an opt-out holds in every one of them. Using a cached entry never extends its life"
  - "`sopsy init` asks about caching as part of its questions and writes the project's answers to `.sopsy.yml`. `sopsy init` and `sopsy join` ask each person whether to run the service on their machine and write that answer to the user's own file. Every question has a flag"
  - "Using the service is each member's choice. A project can offer it but not require it; a member can opt out of one project or of the service altogether at any time, with one command, and everything else in sopsy keeps working"
  - "Before asking, sopsy explains in plain words what the service helps with and what it gives up, and the default answer is no"
  - "The service is never installed or started without a yes from the person whose machine it is, or an explicit flag. A project's `.sopsy.yml`, `-y` and `SOPSY_ASSUME_YES` do not count as that yes, and no config file ever installs or starts it, whatever it contains"
  - "No setting exceeds the user's own `max_ttl`, 12 hours unless they change it, or 24 hours, so a committed `.sopsy.yml` cannot keep a member's keys unlocked for longer than that member accepts"
  - "No entry outlives 24 hours, from the first release on. All deadlines use a clock that keeps running while the machine sleeps (`mach_continuous_time` on macOS, `CLOCK_BOOTTIME` on Linux)"
  - "The service is started only by the OS service manager, never as a stray background process: a launchd user agent through `launchctl` on macOS, a systemd user service through `systemctl --user` on Linux. Other platforms report that the agent is unsupported"
  - "The service says openly that it belongs to sopsy: its executable and process name, the launchd label, the systemd unit and its description, the socket, config and log paths, and any Keychain or Secret Service item it creates contain `sopsy`. Every name comes from one constant. Started by hand without arguments, it says what it is, which command controls it and how to remove it"
  - "sopsy's key service answers `Decrypt` only for the user's own recipients, in any of the forms one hardware key can have. For any other recipient it returns an error at once, without a prompt, so sops moves on. It answers `Encrypt` for every age recipient, because `updatekeys` and `rotate` wrap the data key for all members through the same service"
  - "Only one unwrap runs at a time for one data key: commands that miss the cache together wait for the first one's touch instead of each asking. The claim is a lock file per data key beside sopsy-agent's socket, which the system frees when its process ends, so that after a Ctrl-C, a crash or an error the next one takes over. Waiting has its own time limit and says what it waits for"
  - "Every unwrap remembers which lock it began under, and sopsy-agent refuses a result that arrives after a later `sopsy agent lock`"
  - "If the status page is built, browser access is granted only through `sopsy agent web`, which asks the agent over the peer-checked Unix socket. The caller's identity comes from the OS peer credentials; a username in the request is never treated as authentication"
  - "If the status page is built, each grant records the authenticated OS user, the permitted operations, an absolute deadline of creation + 15 minutes, the hash of a one-time ticket, and the listener it belongs to. Every web request is checked against the grant's permissions on the server, not by hiding controls in the page"
  - "If the status page is built, the agent opens the grant's listener on `127.0.0.1` with an OS-assigned ephemeral port (never a wildcard address, no SO_REUSEPORT) before returning the URL, which has the form `http://127.0.0.1:<port>/bootstrap#ticket=<32 random bytes, base64url>`"
  - "If the status page is built, the ticket is consumed atomically (two concurrent exchanges cannot both succeed), expires at the grant deadline, and is never reused as the session credential. The session credential is sent as `Authorization: Bearer …`, is accepted only on its own listener, and is never stored in a cookie or in persistent browser storage (cookies are not isolated by port, RFC 6265)"
  - "If the status page is built, every request checks the exact Host including the port; the ticket exchange and every write require the exact expected Origin (missing or `null` is rejected) and a JSON body; no GET request mutates state; there is no CORS access; responses carry a restrictive Content-Security-Policy with `frame-ancestors 'none'`, `Referrer-Policy: no-referrer` and `Cache-Control: no-store`; tickets and credentials never appear in logs"
  - "If the status page is built, the deadline is checked on every request against a monotonic clock and is not extended by the ticket exchange. At the deadline, or on `sopsy agent lock`, the grant is invalidated first, then the listener and every open connection (including streams or WebSockets) are closed"
  - "`sopsy agent lock` (or equivalent) wipes the session key and every cache entry immediately"
  - "TTLs are configurable for the whole machine, for the user, for a project and for a device, all in YAML. Each file accepts only the keys documented for it and rejects the rest. An invalid period means never cache, with a warning"
  - "An agent password is optional. Where one is registered, login supports at least these sources: typed at a prompt, the macOS Keychain, the Linux Secret Service, a YubiKey, and 1Password via the `op` CLI"
  - "Every external tool this feature uses (`age`, `launchctl`, `systemctl`, and for logging in `op`, `security`, `secret-tool` and `ykman`) is probed the way `sopsy doctor` probes tools today, and honours a `SOPSY_*_BIN` override so tests can inject fakes"
task-completed-when:
  - "Someone who answers yes in `sopsy init`, or in `sopsy join` once they are approved, has working caching without typing any `sopsy agent` command"
  - "`sopsy decrypt .env.encrypted`, started at the same moment in five worktrees of one repository with an empty cache, asks for a YubiKey touch or Touch ID once"
  - "After the TTL passes, or after `sopsy agent lock`, the next decrypt asks for the hardware again. Where an agent password is registered, it asks for the login first after a lock"
  - "With the agent running, `approve`, `recipient add`, `remove` and `rotate` and `rotate-data-key` work for members with every kind of key, and a file opens with a break-glass key in SOPS_AGE_KEY"
  - "A process running as another UID cannot obtain anything from the agent socket"
  - "`sopsy agent status` shows whether a session exists, when it expires, how many entries are cached, and the effective TTL with the layer each value came from"
  - "`sopsy agent install` on macOS leaves a loaded launchd job, and on Linux an enabled systemd user unit, that starts again at the next login; the cache does not survive a logout. `sopsy agent uninstall` removes it and its socket"
  - "`codesign --verify --strict` accepts the released macOS sopsy-agent and shows the expected team, and Apple's notary service has accepted that build"
  - "While the service runs, `ps` and `launchctl list` or `systemctl --user list-units` show it under a name containing `sopsy`, and `sopsy-agent` started by hand explains itself"
  - "`sopsy doctor` reports the agent's state and the config files it read"
  - "The guides in `docs/` describe the agent, its threat model, the config layers and the direnv recipe"
---
# Sopsy Caching Agent

## What we are trying to achieve

This is the headline feature of **sopsy 3.0**.

A per-user `sopsy agent` that lets a developer authenticate once at the start of the day and then decrypt without re-authenticating, in any worktree. Today every decrypt costs a hardware gesture: Touch ID for the Secure Enclave, or a PIN and touch for a YubiKey.

The user's model:

1. **Say yes once**, in `sopsy init` or `sopsy join`, or with `sopsy agent install`.
2. **Use sopsy as before.** The first decrypt of a file needs the hardware. After that, the file's unwrapped data key comes from the cache until its period ends.
3. **Lock** with `sopsy agent lock`, or let the time run out. Whether a screen lock or sleep also locks is to be decided.
4. **Optionally, add an agent password** (stage 3). `sopsy agent register` sets it and chooses where it lives: a prompt every time, the macOS Keychain, the Linux Secret Service, a YubiKey, or 1Password (fetched with `op read`). `sopsy agent login` then opens a session of at most one day, and nothing is cached without one.
5. **Inspect** (nice to have, stage 4). A basic status page shows the cached entries and when they expire. It can clear one or all of them, restart the agent, or shut it down.

The thing to cache is the result of the hardware authorization, not the decrypted file. Hardware private keys never leave the chip, so the agent cannot cache the key itself. It can cache what the chip produced: the file's sops data key. With the data key in hand, sops decrypts the file body without touching the hardware.

### How one touch serves many decrypts

An encrypted file has two locks. Its values are encrypted with a random 32-byte data key, and that data key is encrypted once for each recipient, as a small age file stored in the `sops.age[].enc` metadata. The hardware only ever opens the second lock.

```mermaid
sequenceDiagram
  participant O as sops
  participant S as sopsy
  participant U as sopsy-agent
  participant P as age + plugin
  S->>O: decrypt, using sopsy as key service
  O->>S: unwrap this data key
  S->>U: do you have it?
  alt sopsy-agent has it
    U-->>S: data key
  else not in the cache
    S->>P: age -d, in the user's terminal
    P->>P: Touch ID, or YubiKey PIN and touch
    P-->>S: data key
    S->>U: keep it for this long
  end
  S-->>O: data key
  O-->>S: decrypted values
```

**sopsy does the unlocking, and sopsy-agent only remembers.** sops hands a key service nothing but the recipient and the wrapped data key, so a service on its own could not tell which project a request belongs to. It would also have no terminal, which the YubiKey plugin needs for its PIN, and no access to keys supplied through the user's environment. sopsy has all three. sopsy-agent stays small: store, return, forget, lock and status.

- The plugin still starts, decrypts once and exits, and no plugin has to change. `age-plugin-se` has no cache and starts fresh each time. macOS's Touch ID reuse window (`touchIDAuthenticationAllowableReuseDuration`, five minutes at most) covers a recent unlock of the Mac, not a touch given to another process, so it does not replace the agent.
- Each encrypted file has its own data key, so each needs its own first touch. Worktrees that hold the same encrypted file share one entry.
- Editing a file or changing a value keeps its entry. `updatekeys` (a member joins or leaves) and `rotate-data-key` wrap the key again for everyone, so the next decrypt would ask again. sopsy serves that `Encrypt` too, so it can store the new entry at once and save the touch. The new entry keeps the unlock time and storage type of the old one, so re-keying never extends a period. After `init` or `encrypt`, where nobody touched anything, sopsy stores nothing.
- sopsy-agent holds data keys of recently opened files, encrypted, and never a private key. That holds for keychain and 1Password keys too: sopsy uses the private key for the one unwrap, passes it only through stdin, and does not store it.

| State | What the next decrypt does |
| --- | --- |
| No agent, or it does not answer in time | as today: asks for the hardware |
| Not in the cache, or its time is up | asks for the hardware once, then stores the data key |
| In the cache | no question, even with the YubiKey unplugged: the check that asks for it moves to after a cache miss |
| After `sopsy agent lock`, no agent password | asks for the hardware once, then stores the data key |
| After `sopsy agent lock` or 24 hours, with an agent password (stage 3) | asks for the login, then the hardware |
| The same, without a terminal | never waits for a login: asks for the hardware, and stores nothing |

### Encrypted in memory too

sopsy-agent never keeps a data key in the clear. Each entry is encrypted with a key made from two halves:

| Half | Where it is |
| --- | --- |
| a random session key, made when sopsy-agent starts and replaced by `sopsy agent lock` | only in sopsy-agent's memory |
| the wrapped data key from the encrypted file | only in the file; sopsy sends it with each request, and sopsy-agent uses it and forgets it |

- None of this involves the Secure Enclave or a YubiKey, so using a cached entry never asks for a gesture.
- Encrypting under the session key alone would add little, because the key would sit in the same memory as the entries. With the second half, a memory dump, a swapped page or a crash report does not reveal a data key by itself. The other half is not secret, though: the encrypted file is in every clone and in Git history, so this protects against stray copies of memory, not against someone who has both.
- The file, project and times of each entry stay readable in memory, because `status` and `disable` need them.
- `sopsy agent lock` wipes the session key first. Every entry is unreadable from that moment, even one that was not yet erased.
- It does not stop a program that runs as the user: that program can read the encrypted file and ask sopsy-agent like sopsy does. It also does not stop someone who has both a memory dump and the repository. The threat model says so.

### The service says who it belongs to

The agent runs as an OS service: a launchd user agent on macOS and a systemd user unit on Linux, installed by `sopsy agent install` and controlled through `launchctl` and `systemctl --user`. It never runs as a detached process that sopsy forks.

It is called `sopsy-agent`, with the launchd label `re.kig.sopsy-agent` and the unit `sopsy-agent.service`. That matches the command, `sopsy agent …`, and the programs developers already know for this job, `ssh-agent` and `gpg-agent`. It is its own small executable, so that the long-running process holds as little code as possible.

A background program that keeps keys and hides whose it is looks like malware, to people and to security software. Hiding the name would not protect anything either: sopsy is open source, so malware can look the name up. The protection comes from the socket permissions, the peer check, the encryption in memory, the TTL and `sopsy agent lock`. On macOS the Developer ID signature also lets the system name the developer. `sopsy agent status` and `sopsy doctor` report the service, so that people can always recognise and remove it.

### Delivered in stages

Stage 1 is thrown away. Each later stage is usable by itself and ships as its own pull requests. The next one starts when the one before it works.

1. **Prototype.** Proves the riskiest parts with real sops, age and hardware, with sopsy-agent started through `launchctl`: two decrypts and one gesture, for an Enclave key and for a YubiKey with a PIN; `approve` for a second member; and a command that carries on when sopsy-agent is stopped or frozen. If sops cannot be made to work this way, the plan stops here and returns to research.
2. **Core.** The service, `sopsy agent install`, `uninstall`, `status`, `lock`, `enable` and `disable`, memory only, with a TTL for each storage type, `max_ttl`, the project and member overrides, the user's own project entries, the 24-hour limit, and the questions in `sopsy init` and `sopsy join`. No agent password: the first touch is the login. Includes the `sopsy doctor` report, the guides with the threat model, and the `.envrc` recipe. The release build signs and notarizes the macOS service.
3. **Login and settings.** `register` and `login` with an optional agent password and its sources, the machine-wide and device settings, and the lock triggers.
4. **Status page.** Nice to have, as described below.

Before 3.0, a 2.x release must keep settings it does not know when it saves `.sopsy.yml`. Released versions drop them without a word, which would remove a project's `allow_caching: false`. Versions already released cannot be fixed, so the guides tell a project that forbids caching to have its members upgrade first.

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

Each storage type has its own period, because each protects differently and costs a different gesture. The type is that of the local key that did the unlocking, not what `.sopsy.yml` claims, so one project can be cached for different times on two members' machines. If the type is unknown, the shortest period applies.

The user's file is `agent.yml` in sopsy's own per-user directory: `~/.config/sopsy/`, unless `XDG_CONFIG_HOME` or `SOPSY_CONFIG_DIR` moves it. A service started by launchd or systemd does not see what a shell exports, so `sopsy agent install` writes the resolved path into the plist or unit. Otherwise the service could read another file and miss a stricter `max_ttl`. `sopsy doctor` reports when the two differ. The periods are examples; research proposes the defaults:

```yaml
agent:
  run_service: true         # a record of the answer; it never starts anything by itself
  max_ttl: 12h              # nothing below or in a repository goes past this
  cache_ttl:                # by storage type
    default: 1h
    enclave: 4h
    yubikey: 8h
    keychain: 1h
    1password: 1h
  projects:                 # this user's own limits
    ~/code/web-app: { cache_ttl: 30m }
    ~/code/payments: { allow_caching: false }
```

A project's committed `.sopsy.yml`, optional:

```yaml
agent:
  allow_caching: true       # false: never cache this project, whoever asks
  cache_ttl: 2h             # replaces the storage type's period in this project
  members:                  # listed by name; the key that unlocked the file says which member applies
    "Grace Hopper": { cache_ttl: 45m }
```

The period is worked out in two steps:

```text
base = the first one that is set, of:
         the member's entry in .sopsy.yml
         the project's cache_ttl in .sopsy.yml
         the user's period for the storage type
         the machine-wide period for the storage type (/etc/sopsy/agent.yml)
         the built-in default

period = the shortest of:
         base, the user's own entry for the project, the user's device period,
         max_ttl, 24 hours

never cache, if the project or the user says allow_caching: false for it,
or if the project's cache_ttl, or any of the user's own periods that apply, is 0
```

- So a project can be longer than a member's storage setting, but never past a limit the member set. The device period, keyed by YubiKey serial or machine identifier, is such a limit: a laptop that leaves the house stays strict everywhere.
- A project is identified by its Git common directory, so an entry for `~/code/web-app` also holds in every worktree of it, wherever that is.
- Worktrees on different branches can carry different settings for one shared entry. sopsy-agent therefore stores when the file was unlocked, and each request is answered only if that is within the period worked out for it. Using an entry never extends it.

With the files above on Ada's Mac, `web-app` stays unlocked for 30 minutes, by her own entry; another project with that same `.sopsy.yml` for 2 hours, by the project's setting; and a project without an `agent:` section for 4 hours with her Enclave key. On Grace's Mac, without entries of her own, `web-app` stays unlocked for 45 minutes. These cases belong in a table-driven test.

sopsy works out the period, because it knows the project, and sends it with the data key and the time. sopsy-agent reads `max_ttl` itself and cuts every period to it, and to 24 hours. It stores nothing for a request that names no project. A shorter setting applies to cached files at once.

These periods guard against mistakes, not against malware. A program running as the user can present its own `.sopsy.yml`, change the user's file, or fetch a data key once and keep it. The threat model says so plainly.

`sopsy agent status` shows, for each cached file, the storage type, the time left and the setting that decided it.

### Opting in, and out again

Caching is off until a person says yes to the service on their machine. From then on it applies to every project that does not forbid it, including older ones with no `agent:` section, and the question says so. It can be set up for the whole machine in the user's own file, and for a project in its `.sopsy.yml`. `sopsy init` asks about both, as two separate decisions: the first belongs to the project, the second to a person and their machine.

```text
$ sopsy init
  …
  ? Let members keep this project unlocked for a while after a touch?   (yes / No)
  ? For how long?   (each member's own setting / 30m / 2h / 8h / other)

  ? Run sopsy-agent on this Mac, so that you are asked for a touch less often?   (yes / No)
    It starts when you log in, and works in every project that does not
    forbid it, for the times in your own settings. Until the time is up, any
    program running as you can decrypt without a touch.
    Stop it any time: sopsy agent uninstall
```

- **The project's answers** go to the `agent:` section of the committed `.sopsy.yml`, as `allow_caching` and `cache_ttl`, and apply to every member. "Each member's own setting" writes no `cache_ttl`.
- **The personal answer** goes to `~/.config/sopsy/agent.yml`, as `run_service`, and a yes runs `sopsy agent install`. `init` asks it only when the project allows caching. The service is installed as the last step, and a failure there is a warning, not a failed `init` or `join`.
- **`sopsy join` asks too**, when the project's `.sopsy.yml` sets up caching, because most members never run `init`. It explains what the service does before asking, and the default answer is no:

  ```text
  $ sopsy join "Grace Hopper"
    …
    This project supports sopsy-agent, a small service that remembers a file you
    have unlocked, so that you are not asked for Touch ID or a YubiKey touch
    in every shell and worktree.
      • Here, a file stays unlocked for 2 hours, in memory only.
      • Until then, any program running as you can decrypt it without a touch.
      • Your private key never leaves the Secure Enclave or YubiKey.
      • It also works in your other projects, unless they forbid it, for the
        times in your own settings.
      • Everything else in sopsy works the same without it.
    ? Use sopsy-agent on this Mac?   (yes / No)
  ```

- **Someone who already runs the service** is not asked to install it again. `join` says how long this project stays unlocked and asks whether to use it here.
- **Someone who said no** is not asked again in the same project. Joining another project that sets up caching asks once there, and the answer "never on this machine" ends the questions for good.
- With `allow_caching: false` in the project, nothing in it is cached, even for someone who runs the service for other projects. With no `agent:` section, as in every project made before 3.0, each member's own settings apply.
- **What the question says is worked out for that person:** the period from their own key store and limits, and, for a keychain or 1Password key, that the private key is used once by sopsy and not stored, instead of the line about the Secure Enclave.
- **Running `init` again** keeps the existing `agent:` section and offers its values as the defaults, so a project's `allow_caching: false` never disappears.
- **Flags:** `--allow-cache`, `--cache-ttl 2h` or `--no-cache` for the project; `--with-agent`, `--without-agent` or `--never-agent` for the machine; `--agent-here` or `--no-agent-here` for this project on this machine. An unattended run without them changes nothing on the machine and writes no `agent:` section.
- **Opting out is always possible, and never blocks work.** A project can offer caching but not require it, and no command fails or nags because a member does not use it.

  | To stop | Command | Effect |
  | --- | --- | --- |
  | in one project | `sopsy agent disable` | adds `allow_caching: false` for this project to the user's own file, and forgets its files at once |
  | for now | `sopsy agent lock` | forgets every file; the service keeps running |
  | on this machine | `sopsy agent uninstall` | stops the service through `launchctl` or `systemctl`, and removes it, its socket and everything it cached. The user's answers and limits stay in their config file |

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
  - The YubiKey touch cache is fixed at 15 s in firmware. A PIN with the `once` policy stays cached across runs until the key is unplugged or another applet is used, except on the YubiKey 4.
  - Touch ID is asked per decrypt.
- **Key stores.** Enclave, YubiKey and keychain, with `key_policy.allowed` in `.sopsy.yml`. Version 2.4.0 is planned to remove the plaintext `file` store (#109) and to add 1Password (#108), which hands sops a command through `SOPS_AGE_KEY_CMD`. The agent has to work with all of them.
- **The secrets commands.** `sopsy decrypt` and `sopsy dotenv decrypt` write to stdout for direnv and other wrappers; `sopsy run` and `sopsy dotenv run` start a command with the values. `docs/commands.md` has the direnv recipe users copy today, and scenario 5 in `docs/team-scenarios.md` describes the prompts this plan removes.
- **The sops key service**, read in the sops 3.13.3 source and not yet tried end to end:
  - `keyservice.proto` has an `AgeKey` with a `recipient`, and `Decrypt` carries the wrapped data key as `ciphertext`. The server side unwraps it with age. The request names no file, path or project.
  - `--keyservice` accepts `unix://` addresses. The local key service is asked first unless `--enable-local-keyservice=false` is passed. One list of services serves both `Encrypt` and `Decrypt`, and sops sets no deadline on a call.
  - A wrapped data key is an ordinary armored age file. `age -d` with a matching identity returned the 32-byte data key.
- **Config.** `.sopsy.yml` is committed, protected by the `.sopsy.sha` sidecar, and loaded through `Config::load` in `src/config.rs`. An older version that saves the file drops fields it does not know, such as a new `agent:` section, and refreshes the checksum.
- **Tests.** Tests inject fake tools through `SOPSY_*_BIN` variables. Integration tests in `tests/` need `GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=commit.gpgsign GIT_CONFIG_VALUE_0=false` on machines that sign commits.

## What research needs to settle

1. **Whether the key service works end to end.** It is the chosen way in (see "What already exists"), and the prototype has to confirm it.
   - sops reads the two environment variables from 3.11.0 on, and `age` knows `age1pq1…` keys from 1.3.0 on. Confirm both as the minimum versions.
   - How does sopsy serve the protocol while sops owns the terminal, as in `sopsy edit`, and does a PIN question still reach the user then?
   - What does the gRPC server add to sopsy's size and start-up time? `sopsy decrypt` runs on every directory change under direnv.
2. **What the cache key is.** The wrapped data key, and so its lookup hash, is the same across worktrees and after `set` and `edit`, and changes with `updatekeys` and `rotate`. Confirm it in the prototype, and settle how one hardware key with several recipient forms is matched.
3. **The session-key derivation the user proposed.** The proposal derives the key from the login, the time and a hash of `ps -ef`. Evaluate it against a CSPRNG session key.
   - Every one of those inputs is observable or guessable by any local process, so they add no secrecy.
   - Confirm or refute that the password's job is to authenticate the login and protect persisted state (Argon2id), while the session key must come from the CSPRNG.
4. **Whether anything survives a restart of the agent or the machine.** Memory-only is simplest and safest. A password typed at a prompt still needs a stored verifier (Argon2id): where, and with which mode? If a persisted encrypted cache is wanted, decide what wraps it.
5. **Threat model, written down.** Compare it with `ssh-agent`, `gpg-agent`, and 1Password's SSH agent.
   - Same-UID malware can talk to the agent. That is true of `ssh-agent` too. What, if anything, mitigates it: per-request confirmation, binding to a process tree, a code-signing check on macOS?
   - Any process of the user can also start sopsy and raise a Touch ID or PIN question. Can the question name the file and project it is for?
   - What it means for a repository whose policy allows only hardware keys (`key_policy.allowed`). `allow_caching: false` already lets a project forbid the agent: should `init` suggest it for such a policy?
6. **Lock triggers.** Screen lock, sleep, YubiKey removal, logout. What can be detected on macOS and on Linux, and how?
7. **The YubiKey as a password store.**
   - PIV slot, HMAC challenge-response (OTP slot 2), or FIDO2 hmac-secret? Which needs no extra tools beyond `ykman`?
   - How does it relate to the YubiKey that already holds the age key?
8. **The 1Password password source.** Check how `op read op://…` behaves, and review 1Password's CLI terms for automated use (R5).
9. **Config details.** The order of precedence is decided, under "How long a file stays unlocked".
   - Propose a default period for each storage type, with reasons. A keychain key needs no gesture, and 1Password keeps its own approval for 10 idle minutes: does caching either of them gain anything?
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
13. **Installing and showing the service.**
    - `sopsy-agent` is the chosen name. Check that no Homebrew formula, crate or Linux package uses it.
    - How do the Homebrew formula, `cargo install` and the release archives install a second executable, and which path does the launchd plist or systemd unit use, so that it survives `brew upgrade`?
    - What does macOS show in *Login Items & Extensions* for a program without an Apple developer signature, and can the user tell what it is?

## How to tell it's working?

- just warnings && just test
- An integration test in `tests/` decrypts from two temporary worktrees at once, locks, and decrypts again, with a fake `age-plugin-yubikey` first on `PATH` that counts its invocations; the count is 1 before the lock and 2 after
- With sopsy-agent started by launchd, the owner decrypts one file twice with a real Enclave key and with a real YubiKey, and confirms a single gesture each time
- A table-driven test covers the period formula, including an opt-out made in one worktree and checked in another
- A test shows that a fake `launchctl` or `systemctl` is never called on ENTER, `-y`, `SOPSY_ASSUME_YES`, without a terminal, or because of anything in a config file
- An integration test installs the service with a fake `launchctl` or `systemctl`, and finds `sopsy-agent` in the generated plist or unit and the process name, and `sopsy` in the socket path
- An integration test connects to the socket as a different peer (or with a forged peer check) and is refused
- A test takes everything sopsy-agent holds for a cached file, the session key included, and shows that the data key can be recovered only together with the wrapped data key
- An integration test asserts that no file under `$HOME` or the repository contains the data key or the session key after a full decrypt → lock cycle
