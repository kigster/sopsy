//! A YubiKey that has no PIV cannot hold an age key, and its USB name may look
//! like one that can. The USB listing, `ykman` and the plugin are fakes; what
//! they print is what a YubiKey C Bio - FIDO Edition and the sources of
//! `ykman` 5.9.2 and 6.0.0-beta.0 say.

#![cfg(unix)]

mod support;

use assert_cmd::Command;
use predicates::prelude::*;
use predicates::str::contains;
use support::machine::Machine;
use support::terminal::Terminal;

/// `ioreg -p IOUSB -w0`, the line of one device.
const BIO_ON_MACOS: &str = "  +-o YubiKey FIDO+CCID@01100000  <class IOUSBHostDevice, id 0x10003a2b1, \
     registered, matched, active, busy 0 (3 ms), retain 30>";
const FULL_ON_MACOS: &str = "  +-o YubiKey OTP+FIDO+CCID@01200000  <class IOUSBHostDevice, id 0x10003a2c4, \
     registered, matched, active, busy 0 (3 ms), retain 30>";
/// The same two in sysfs, which has the bare name.
const BIO_ON_LINUX: &str = "YubiKey FIDO+CCID";
const FULL_ON_LINUX: &str = "YubiKey OTP+FIDO+CCID";

const BIO_LISTED: &str = "YubiKey C Bio - FIDO Edition (5.8.0) [FIDO+CCID] Serial: 11111111";
const FIVE_LISTED: &str = "YubiKey 5C NFC (5.7.4) [FIDO+CCID] Serial: 22222222";
const FULL_LISTED: &str = "YubiKey 5 NFC (5.7.4) [OTP+FIDO+CCID] Serial: 33333333";

const NO_PIV: &str = "this YubiKey has no PIV, which sopsy needs (YubiKey C Bio - FIDO Edition)";

/// A machine where `auto` tries the YubiKey, then the keychain: no Enclave.
struct Fixture {
    machine: Machine,
}

impl Fixture {
    fn new(usb: &[&str], listed: &[&str]) -> Self {
        let machine = Machine::new();
        std::fs::write(machine.path("usb.txt"), usb.join("\n") + "\n").unwrap();
        std::fs::write(machine.path("ykman-list.txt"), listed.join("\n") + "\n").unwrap();
        support::write_executable(machine.path("usb"), "#!/bin/sh\ncat \"$HOME/usb.txt\"\n");
        support::write_executable(
            machine.path("bin/ykman"),
            "#!/bin/sh\necho \"$*\" >> \"$HOME/ykman.log\"\n\
             [ -f \"$HOME/ykman-hangs\" ] && { mkfifo \"$HOME/never\"; read -r _ < \"$HOME/never\"; }\n\
             case \"$*\" in\n\
             --version) echo 'ykman 5.9.2';;\n\
             'list --serials') sed -n 's/.*Serial: //p' \"$HOME/ykman-list.txt\";;\n\
             list) cat \"$HOME/ykman-list.txt\";;\n\
             '--device '*' info') cat \"$HOME/info-$2.txt\";;\n\
             *) exit 2;;\nesac\n",
        );
        Self { machine }
    }

    /// What `ykman --device <serial> info` says about PIV over USB.
    fn piv(self, serial: &str, status: &str) -> Self {
        let info = format!(
            "Device type: YubiKey 5C NFC\nSerial number: {serial}\nFirmware version: 5.7.4\n\
             Form factor: Keychain (USB-C)\nEnabled USB interfaces: FIDO, CCID\n\
             NFC transport is enabled\n\n\
             Applications\tUSB          \tNFC\nYubico OTP  \tDisabled     \tEnabled\n\
             PIV         \t{status}\tEnabled\n"
        );
        let file = self.machine.path(&format!("info-{serial}.txt"));
        std::fs::write(file, info).unwrap();
        self
    }

    fn without_ykman(self) -> Self {
        self.machine.remove("ykman");
        self
    }

    fn sopsy(&self, arguments: &[&str]) -> Command {
        let mut command = self.machine.command(arguments);
        command.env("SOPSY_PRIVATE_KEY_STORE_PRIORITY", "yubikey,keychain");
        command
    }

    fn ykman_calls(&self) -> Vec<String> {
        let log = self.machine.log("ykman");
        let calls = log.lines().filter(|call| *call != "--version");
        calls.map(String::from).collect()
    }

    fn made_a_yubikey_key(&self) -> bool {
        self.machine
            .log("age-plugin-yubikey")
            .contains("--generate")
    }
}

const NEW_KEY: [&str; 2] = ["recipient", "keygen"];
const NEW_YUBIKEY_KEY: [&str; 4] = ["recipient", "keygen", "--store", "yubikey"];

#[test]
fn a_fido_only_yubikey_is_not_available_and_auto_goes_on() {
    for usb in [BIO_ON_MACOS, BIO_ON_LINUX] {
        let fixture = Fixture::new(&[usb], &[BIO_LISTED]);
        fixture
            .sopsy(&["doctor"])
            .assert()
            .success()
            .stdout(contains(NO_PIV))
            .stdout(contains("yubikey (YubiKey, hardware): available").not());
        fixture
            .sopsy(&NEW_KEY)
            .assert()
            .success()
            .stdout(contains("age1pq1hybrid"));
        fixture
            .sopsy(&NEW_YUBIKEY_KEY)
            .assert()
            .failure()
            .stderr(contains(NO_PIV));
        assert!(!fixture.made_a_yubikey_key());
        // The name `ykman` gives is enough: no question to the device itself.
        assert!(fixture.ykman_calls().iter().all(|call| call == "list"));
    }
}

/// With OTP switched off, a YubiKey 5 has the same USB name.
#[test]
fn a_yubikey_with_otp_off_is_used_when_ykman_sees_piv() {
    let fixture = Fixture::new(&[BIO_ON_MACOS], &[FIVE_LISTED]).piv("22222222", "Enabled      ");
    fixture
        .sopsy(&["doctor"])
        .assert()
        .success()
        .stdout(contains("yubikey (YubiKey, hardware): available"));
    fixture.sopsy(&NEW_KEY).assert().success();
    assert!(fixture.made_a_yubikey_key());
}

#[test]
fn piv_that_is_switched_off_is_named_with_the_way_to_switch_it_on() {
    let fixture = Fixture::new(&[BIO_ON_LINUX], &[FIVE_LISTED]).piv("22222222", "Disabled     ");
    fixture
        .sopsy(&NEW_YUBIKEY_KEY)
        .assert()
        .failure()
        .stderr(contains("PIV, which sopsy needs, is switched off"))
        .stderr(contains("`ykman config usb --enable PIV`"));
    assert!(!fixture.made_a_yubikey_key());
}

#[test]
fn only_yubikeys_with_piv_are_counted() {
    for usb in [[BIO_ON_MACOS, FULL_ON_MACOS], [FULL_ON_LINUX, BIO_ON_LINUX]] {
        let fixture = Fixture::new(&usb, &[BIO_LISTED, FULL_LISTED]);
        fixture.sopsy(&NEW_YUBIKEY_KEY).assert().success();
        assert!(fixture.made_a_yubikey_key());
    }
    // Two that have it are still two.
    let fixture = Fixture::new(&[BIO_ON_MACOS, FULL_ON_MACOS], &[FIVE_LISTED, FULL_LISTED])
        .piv("22222222", "Enabled      ");
    fixture
        .sopsy(&NEW_YUBIKEY_KEY)
        .assert()
        .failure()
        .stderr(contains("2 YubiKeys are plugged in"));
}

/// Nobody can tell: `ykman` is missing, silent, or says something else. The
/// YubiKey may well have PIV, so it is used, but not called available.
#[test]
fn without_a_clear_answer_the_yubikey_is_tried_with_a_warning() {
    let silent = Fixture::new(&[BIO_ON_LINUX], &[]);
    std::fs::write(silent.machine.path("ykman-hangs"), "").unwrap();
    for fixture in [
        Fixture::new(&[BIO_ON_LINUX], &[]).without_ykman(),
        Fixture::new(&[BIO_ON_LINUX], &["YubiKey [FIDO+CCID] <access denied>"]),
        Fixture::new(&[BIO_ON_LINUX], &[FIVE_LISTED]).piv("22222222", "Perhaps      "),
        silent,
    ] {
        let doubt = "cannot tell whether this YubiKey has PIV, which sopsy needs";
        fixture
            .sopsy(&["doctor"])
            .env("SOPSY_TOOL_ANSWER_SECONDS", "1")
            .assert()
            .success()
            .stdout(contains(doubt))
            .stdout(contains("yubikey (YubiKey, hardware): available").not());
        for arguments in [&NEW_KEY[..], &NEW_YUBIKEY_KEY] {
            fixture
                .sopsy(arguments)
                .env("SOPSY_TOOL_ANSWER_SECONDS", "1")
                .assert()
                .success()
                .stdout(contains(doubt));
        }
        assert!(fixture.made_a_yubikey_key());
    }
}

#[test]
fn a_name_with_otp_needs_no_question() {
    for usb in [FULL_ON_MACOS, FULL_ON_LINUX] {
        let fixture = Fixture::new(&[usb], &[FULL_LISTED]);
        fixture.sopsy(&["doctor"]).assert().success();
        fixture.sopsy(&NEW_KEY).assert().success();
        assert!(fixture.made_a_yubikey_key());
        assert_eq!(fixture.ykman_calls(), [] as [String; 0]);
    }
}

#[test]
fn two_yubikeys_of_one_model_give_the_reason_once() {
    let second = BIO_ON_MACOS.replace("01100000", "01300000");
    let other = BIO_LISTED.replace("11111111", "44444444");
    let fixture = Fixture::new(&[BIO_ON_MACOS, &second], &[BIO_LISTED, &other]);
    let output = fixture.sopsy(&NEW_YUBIKEY_KEY).assert().failure();
    let error = String::from_utf8_lossy(&output.get_output().stderr).into_owned();
    assert_eq!(error.matches(NO_PIV).count(), 1, "{error}");
}

/// With more than one plugged in, `ykman` must be told which.
#[test]
fn the_way_to_switch_piv_on_names_the_device_when_there_are_several() {
    let advice = "`ykman --device SERIAL config usb --enable PIV`";
    let second = BIO_ON_MACOS.replace("01100000", "01300000");
    let two = Fixture::new(&[BIO_ON_MACOS, &second], &[FIVE_LISTED, BIO_LISTED])
        .piv("22222222", "Disabled     ");
    two.sopsy(&["doctor"])
        .assert()
        .success()
        .stdout(contains(advice))
        .stdout(contains("22222222").not());
}

#[test]
fn ykman_is_asked_once_in_a_run() {
    let fixture = Fixture::new(&[BIO_ON_MACOS], &[FIVE_LISTED]).piv("22222222", "Enabled      ");
    fixture.sopsy(&["doctor"]).assert().success();
    assert_eq!(fixture.ykman_calls(), ["list", "--device 22222222 info"]);
}

/// `ykman` would make the YubiKey forget its PIN, so a command that decrypts
/// goes by the USB name. It asks for the key only at a terminal.
#[test]
fn decrypting_goes_by_the_usb_name_and_does_not_start_ykman() {
    let fixture = Fixture::new(&[BIO_ON_LINUX], &[FIVE_LISTED]);
    fixture.machine.repository_lists("age1yubikey1qmine");
    fixture.machine.owns_yubikey_key("age1yubikey1qmine");
    std::fs::write(
        fixture.machine.path("repo/.sopsy.yml"),
        "recipients:\n  - name: ada\n    public_key: age1yubikey1qmine\n    username: ada\n    \
         store: yubikey\n",
    )
    .unwrap();
    let decrypt = || {
        let mut command = fixture
            .machine
            .at_a_terminal(&["decrypt", ".env.encrypted"]);
        command.env("USER", "ada");
        Terminal::start(command)
    };

    let mut plugged_in = decrypt();
    plugged_in.expect("A=1");
    assert!(plugged_in.finish().success(), "{}", plugged_in.output);
    assert_eq!(fixture.machine.log("ykman"), "");

    // It is the same question that asks for a YubiKey that is not there.
    std::fs::write(fixture.machine.path("usb.txt"), "").unwrap();
    decrypt().expect("No YubiKey detected. Insert it");
    assert_eq!(fixture.machine.log("ykman"), "");
}
