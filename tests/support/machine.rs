//! A whole fake machine for tests of tool upgrades: Homebrew, Cargo and every
//! tool they install, in one temp directory. The fake package managers only
//! write files there.

use std::path::{Path, PathBuf};

use assert_cmd::Command;
use assert_fs::TempDir;

use super::write_executable;

/// A machine with current tools, all Homebrew's, that a test makes older.
pub struct Machine {
    dir: TempDir,
}

impl Machine {
    pub fn new() -> Self {
        let machine = Self {
            dir: TempDir::new().unwrap(),
        };
        for directory in ["bin", "cargo/bin", "homebrew/bin", "repo"] {
            std::fs::create_dir_all(machine.path(directory)).unwrap();
        }
        machine.write_package_managers();
        super::fake_keyring::install(machine.dir.path());
        machine.homebrew("sops", "sops", "3.13.3");
        machine.homebrew("age", "age-keygen", "1.4.0");
        machine.homebrew("age", "age", "1.4.0");
        machine.homebrew("age-plugin-yubikey", "age-plugin-yubikey", "0.6.0");
        machine.age_ships_helpers();
        for tool in ["age-plugin-se", "ykman"] {
            write_executable(
                machine.path("bin").join(tool),
                "#!/bin/sh\necho 'tool 9.9.9'\n",
            );
        }
        write_executable(
            machine.path("usb"),
            "#!/bin/sh\necho 'YubiKey OTP+FIDO+CCID'\n",
        );
        let git = std::process::Command::new("git")
            .args(["init", "-q"])
            .current_dir(machine.path("repo"))
            .status()
            .unwrap();
        assert!(git.success());
        machine
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    pub fn log(&self, name: &str) -> String {
        std::fs::read_to_string(self.path(&format!("{name}.log"))).unwrap_or_default()
    }

    /// What each package manager was told to change.
    pub fn upgrades(&self) -> Vec<String> {
        [("brew", "upgrade "), ("cargo", "install --locked ")]
            .iter()
            .flat_map(|(manager, command)| {
                self.log(manager)
                    .lines()
                    .filter(|line| line.starts_with(command))
                    .map(|line| format!("{manager} {line}"))
                    .collect::<Vec<_>>()
            })
            .collect()
    }

    pub fn write_package_managers(&self) {
        let root = self.dir.path().display().to_string();
        // `brew upgrade` changes nothing and fails with `brew.broken`, and
        // succeeds with `brew.current`. With `brew.unlinked` it upgrades, then
        // fails to link. An upgraded age comes with its helpers.
        write_executable(
            self.path("brew"),
            format!(
                "#!/bin/sh\necho \"$*\" >> '{root}/brew.log'\ncase \"$1\" in\n\
                 list) [ -f \"{root}/homebrew/$3.version\" ] || exit 1\n\
                   echo \"$3 $(cat \"{root}/homebrew/$3.version\")\";;\n\
                 --prefix) [ -n \"$2\" ] && echo \"{root}/homebrew/opt/$2\" || echo '{root}/homebrew';;\n\
                 install|upgrade) tty=no; [ -t 0 ] && tty=yes\n\
                   echo \"$1 terminal=$tty no-ask=$HOMEBREW_NO_ASK\" >> '{root}/brew.questions.log';;\nesac\n\
                 case \"$1\" in\n\
                 install) shift; for f in \"$@\"; do\n\
                   [ -f '{root}/brew.broken' ] || [ -f \"{root}/brew.broken.$f\" ] && exit 1\n\
                   [ -f \"{root}/homebrew/bin/$f\" ] && continue\n\
                   printf '#!/bin/sh\\necho 9.0.0\\n' > \"{root}/homebrew/bin/$f\"\n\
                   chmod 755 \"{root}/homebrew/bin/$f\"\n\
                   [ \"$f\" = age ] && cp '{root}/helper' '{root}/bin/age-plugin-tag' \
                     && cp '{root}/helper' '{root}/bin/age-plugin-tagpq'; done; exit 0;;\n\
                 upgrade) echo 'brew output'\n\
                   [ -f '{root}/brew.broken' ] && exit 1\n\
                   [ -f '{root}/brew.current' ] && exit 0\n\
                   [ \"$(cat \"{root}/homebrew/$2.version\")\" = 9.0.0 ] && exit 0\n\
                   echo 9.0.0 > \"{root}/homebrew/$2.version\"\n\
                   [ -f '{root}/brew.unlinked' ] && rm \"{root}/homebrew/bin/$2\" && exit 1\n\
                   [ \"$2\" = age ] && cp '{root}/helper' '{root}/bin/age-plugin-tag' \
                     && cp '{root}/helper' '{root}/bin/age-plugin-tagpq'\n\
                   exit 0;;\nesac\n"
            ),
        );
        write_executable(self.path("helper"), "#!/bin/sh\nexit 0\n");
        write_executable(
            self.path("cargo-fake"),
            format!(
                "#!/bin/sh\necho \"$*\" >> '{root}/cargo.log'\n\
                 if [ \"$2\" = --list ]; then\n\
                 printf 'yubikey-crate v0.5.1:\\n    age-plugin-yubikey\\nykman-cli v6.0.0-beta.0:\\n    ykman\\n'; exit 0\nfi\n\
                 echo 'cargo output'\n\
                 [ -f '{root}/cargo.broken' ] && exit 101\n\
                 echo 0.6.0 > '{root}/cargo/age-plugin-yubikey.version'\n\
                 [ -f '{root}/cargo.fails-late' ] && exit 101\n\
                 if [ ! -f \"{root}/cargo/bin/$3\" ] && [ \"$3\" != yubikey-crate ]; then\n\
                 printf '#!/bin/sh\\necho 0.6.0\\n' > \"{root}/cargo/bin/$3\"\n\
                 chmod 755 \"{root}/cargo/bin/$3\"; fi\n"
            ),
        );
    }

    /// The script of a fake tool that reads its version from `version_file`.
    pub fn tool(&self, executable: &str, version_file: &Path) -> String {
        let root = self.dir.path().display();
        let version = version_file.display();
        let body = match executable {
            "sops" => {
                "case \"$*\" in *filestatus*) echo '{\"encrypted\":true}';; \
                 *decrypt*) echo 'A=1';; esac"
            }
            "age-keygen" => {
                "if [ \"$1\" = -pq ]; then\n\
                 echo '# public key: age1pq1hybrid'; echo AGE-SECRET-KEY-PQ-1X\nelse\n\
                 echo '# public key: age1classic'; echo AGE-SECRET-KEY-1X\nfi"
            }
            "age-plugin-yubikey" => {
                "case \"$*\" in\n\
                 *--list*) cat \"$ROOT/slots\" 2>/dev/null;;\n\
                 *--identity*) cat \"$ROOT/slots\"; echo AGE-PLUGIN-YUBIKEY-1FAXYGMVPLQK;;\n\
                 *--generate*) [ -f \"$ROOT/plugin-fails\" ] && exit 1\n\
                   echo '#       Serial: 1, Slot: 2'\n\
                   case \"$VERSION\" in\n\
                   0.5.*) echo '#    Recipient: age1yubikey1qnew';;\n\
                   *) echo '#    Recipient: age1tagpq1qnew';; esac\n\
                   echo AGE-PLUGIN-YUBIKEY-1FEZ4WS6VRE6;;\nesac"
            }
            // `keygen` as 0.3.0 prints it: a post-quantum key has two names.
            // https://github.com/remko/age-plugin-se/blob/v0.3.0/Sources/Plugin.swift
            "age-plugin-se" => {
                "case \"$*\" in\n\
                 *--recipient-type=tag*) name=age1tag1qnew;;\n\
                 *) name=age1se1qnew;;\nesac\n\
                 echo '# created: 2026-12-23T09:00:00Z'\n\
                 echo '# access control: any biometry or passcode'\n\
                 echo \"# public key: $name\"\n\
                 case \"$*\" in *--pq*) echo '# public key (post-quantum): age1tagpq1qnew';; esac\n\
                 echo AGE-PLUGIN-SE-1VESKKEGWFK8LM"
            }
            _ => "",
        };
        format!(
            "#!/bin/sh\nROOT='{root}'\nVERSION=$(cat '{version}')\n\
             echo \"$*\" >> \"$ROOT/{executable}.log\"\n\
             [ \"$1\" = --version ] && echo \"{executable} $VERSION\" && exit 0\n{body}\nexit 0\n"
        )
    }

    /// Install `executable` from Homebrew's `formula` at `version`.
    pub fn homebrew(&self, formula: &str, executable: &str, version: &str) {
        let version_file = self.path(&format!("homebrew/{formula}.version"));
        std::fs::write(&version_file, format!("{version}\n")).unwrap();
        let prefix = self.path(&format!("homebrew/opt/{formula}/bin"));
        std::fs::create_dir_all(&prefix).unwrap();
        write_executable(
            prefix.join(executable),
            self.tool(executable, &version_file),
        );
        let link = self.path("homebrew/bin").join(executable);
        let _ = std::fs::remove_file(&link);
        std::os::unix::fs::symlink(prefix.join(executable), link).unwrap();
    }

    /// Uninstall `executable`, whoever installed it.
    pub fn remove(&self, executable: &str) {
        let keg = format!("homebrew/opt/{executable}/bin");
        for directory in ["bin", "cargo/bin", "homebrew/bin", &keg] {
            let _ = std::fs::remove_file(self.path(directory).join(executable));
        }
    }

    /// Install the plugin at 0.5.1 with Cargo, ahead of Homebrew's on `PATH`.
    pub fn cargo_plugin(&self) -> PathBuf {
        let version_file = self.path("cargo/age-plugin-yubikey.version");
        std::fs::write(&version_file, "0.5.1\n").unwrap();
        let binary = self.path("cargo/bin/age-plugin-yubikey");
        write_executable(&binary, self.tool("age-plugin-yubikey", &version_file));
        binary
    }

    /// Give the machine a Secure Enclave, with Homebrew's plugin at `version`.
    pub fn enclave(&self, version: &str) {
        self.homebrew("age-plugin-se", "age-plugin-se", version);
        std::fs::write(self.path("has-enclave"), "").unwrap();
    }

    /// Install `executable` at `version` by hand, ahead of Homebrew's.
    pub fn by_hand(&self, executable: &str, version: &str) -> PathBuf {
        let version_file = self.path(&format!("{executable}.version"));
        std::fs::write(&version_file, format!("{version}\n")).unwrap();
        let binary = self.path("cargo/bin").join(executable);
        write_executable(&binary, self.tool(executable, &version_file));
        binary
    }

    pub fn age_ships_helpers(&self) {
        for helper in ["age-plugin-tag", "age-plugin-tagpq"] {
            write_executable(self.path("bin").join(helper), "#!/bin/sh\nexit 0\n");
        }
    }

    pub fn without_helpers(&self) {
        for helper in ["age-plugin-tag", "age-plugin-tagpq"] {
            std::fs::remove_file(self.path("bin").join(helper)).unwrap();
        }
    }

    /// List `recipient` in the repository, and add an encrypted file.
    pub fn repository_lists(&self, recipient: &str) {
        std::fs::write(
            self.path("repo/.sops.yaml"),
            format!("creation_rules:\n  - path_regex: \\.encrypted$\n    age: {recipient}\n"),
        )
        .unwrap();
        std::fs::write(self.path("repo/.env.encrypted"), "A=ENC[x]\nsops_mac=x\n").unwrap();
        std::fs::write(self.path("repo/.env"), "A=1\n").unwrap();
    }

    /// Put an identity in the user's keys file, unless there is one: without,
    /// sopsy decrypts nothing.
    pub fn owns_a_key(&self) {
        if !self.path("keys.txt").exists() {
            std::fs::write(self.path("keys.txt"), "AGE-PLUGIN-SE-1VESKKEGWFK8LM\n").unwrap();
        }
    }

    /// Put a YubiKey identity for `recipient` in the user's keys file.
    pub fn owns_yubikey_key(&self, recipient: &str) {
        std::fs::write(
            self.path("keys.txt"),
            format!("# sopsy: me\n# public key: {recipient}\nAGE-PLUGIN-YUBIKEY-1F4Y5U3GMLTK7Q\n"),
        )
        .unwrap();
    }

    /// Put a Secure Enclave handle for `recipient` in the user's keys file.
    pub fn owns_enclave_key(&self, recipient: &str) {
        std::fs::write(
            self.path("keys.txt"),
            format!("# sopsy: me\n# public key: {recipient}\nAGE-PLUGIN-SE-1VESKKEGWFK8LM\n"),
        )
        .unwrap();
    }

    /// Put an existing age key with sopsy's default policies in slot 1.
    pub fn yubikey_holds(&self, recipient: &str) {
        self.yubikey_holds_with_touch(recipient, "Cached");
    }

    pub fn yubikey_holds_with_touch(&self, recipient: &str, touch_policy: &str) {
        std::fs::write(
            self.path("slots"),
            format!(
                "#       Serial: 1, Slot: 1\n#   PIN policy: Once   (x)\n\
                 # Touch policy: {touch_policy} (x)\n#    Recipient: {recipient}\n"
            ),
        )
        .unwrap();
    }

    /// sopsy in the repository, as in a pipe: no terminal and no `--yes`.
    pub fn piped(&self, arguments: &[&str]) -> assert_cmd::assert::Assert {
        self.command(arguments).assert()
    }

    pub fn command(&self, arguments: &[&str]) -> Command {
        Command::from_std(self.at_a_terminal(arguments))
    }

    /// sopsy in the repository, for a test that gives it a terminal.
    pub fn at_a_terminal(&self, arguments: &[&str]) -> std::process::Command {
        let mut command = std::process::Command::new(super::private_home::binary());
        let root = self.dir.path().display();
        command
            .envs(super::private_home::variables())
            .current_dir(self.path("repo"))
            .env(
                "PATH",
                format!("{root}/cargo/bin:{root}/homebrew/bin:{root}/bin:/usr/bin:/bin"),
            )
            .env("HOME", self.dir.path())
            .env("XDG_CONFIG_HOME", self.path("config"))
            .env("CARGO_HOME", self.path("cargo"))
            .env("NO_COLOR", "1");
        for name in super::private_home::KEY_VARIABLES.into_iter().chain([
            "CARGO_INSTALL_ROOT",
            "SOPSY_AGE_KEYGEN_BIN",
            "SOPSY_AGE_PLUGIN_SE_BIN",
            "SOPSY_AGE_PLUGIN_YUBIKEY_BIN",
            "SOPSY_ASSUME_YES",
            "SOPSY_PRIVATE_KEY_STORE_PRIORITY",
            "SOPSY_SOPS_BIN",
        ]) {
            command.env_remove(name);
        }
        command
            .env("SOPSY_BREW_BIN", self.path("brew"))
            .env("SOPSY_CARGO_BIN", self.path("cargo-fake"))
            .env("SOPSY_KEYS_FILE", self.path("keys.txt"))
            .env("SOPSY_USB_LIST_BIN", self.path("usb"))
            .env("SOPSY_KEYCHAIN_BIN", self.path("fake-keyring"))
            .args(arguments);
        // The override stands for a Mac that makes post-quantum keys, so the
        // tests run on Linux too.
        if self.path("has-enclave").exists() {
            command.env(
                "SOPSY_AGE_PLUGIN_SE_BIN",
                self.path("homebrew/bin/age-plugin-se"),
            );
        }
        command
    }

    /// Everything in the repository but git's own files, with its contents.
    pub fn repository_files(&self) -> Vec<(PathBuf, Vec<u8>)> {
        let mut files: Vec<_> = std::fs::read_dir(self.path("repo"))
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| path.is_file())
            .map(|path| (path.clone(), std::fs::read(path).unwrap()))
            .collect();
        files.sort();
        files
    }

    /// As [`Self::with_yes`], confirming the vouch and the portable-key prompts.
    pub fn with_consent(&self, arguments: &[&str]) -> assert_cmd::assert::Assert {
        self.command(arguments)
            .env("SOPSY_ASSUME_YES", "1")
            .assert()
    }

    pub fn with_yes(&self, arguments: &[&str]) -> assert_cmd::assert::Assert {
        self.piped(&[arguments, &["--yes"]].concat())
    }
}
