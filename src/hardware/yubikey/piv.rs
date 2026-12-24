//! Which plugged-in YubiKeys have PIV, where an age key lives.
//!
//! The USB name lists a YubiKey's interfaces, and PIV needs CCID. Two kinds of
//! YubiKey are called `YubiKey FIDO+CCID`, though: one with PIV whose OTP is
//! switched off, and a FIDO-only one from firmware 5.8 on, which offers FIDO2
//! over CCID and has no PIV. No FIDO-only model has OTP, so a name with OTP and
//! CCID needs no question. For the others sopsy asks `ykman`:
//!
//! - `ykman list` names each device. "FIDO Edition" means no PIV: `ykman` gives
//!   that name to a Bio without any other application. No Security Key has PIV.
//! - `ykman --device <serial> info` has a table with the state of PIV over USB.
//!   Version 5 always lists it; version 6 leaves out what the device lacks.
//!   <https://github.com/Yubico/yubikey-manager/blob/5.9.2/ykman/_cli/info.py>
//!   <https://github.com/Yubico/yubikey-manager/blob/6.0.0-beta.0/crates/ykman-cli/src/info.rs>

use std::io::IsTerminal;
use std::path::Path;
use std::process::Command;
use std::sync::Mutex;
use std::time::Duration;

use crate::time_limit::{self, Slow};
use crate::ui::stderr;

/// How long `ykman` may take for one answer. It takes well under a second.
const ANSWER_LIMIT: Duration = Duration::from_secs(10);

/// The user is told what sopsy waits for after this long.
const PATIENCE: Duration = Duration::from_secs(2);

/// Whether a YubiKey has PIV.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Piv {
    Present,
    /// It cannot hold an age key as it is. Why, for the user.
    Missing(String),
    /// Nobody could tell. Why, for the user.
    Unknown(String),
}

/// A plugged-in YubiKey with a CCID interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Device {
    pub(super) piv: Piv,
    /// Known only when `ykman` was asked.
    pub(super) serial: Option<u32>,
}

/// The YubiKeys with CCID that are plugged in.
pub(super) fn connected() -> Vec<Device> {
    /// The devices of the last listing: one command asks several times, and
    /// `ykman` is slow. Another device, or the same one plugged in again, has
    /// another line in the listing.
    static KNOWN: Mutex<Option<(String, Vec<Device>)>> = Mutex::new(None);

    let listing = super::usb_listing().unwrap_or_default();
    let names: Vec<&str> = listing.lines().filter(|line| has_ccid(line)).collect();
    let unclear = names.iter().filter(|name| !has_otp(name)).count();
    let mut devices = vec![
        Device {
            piv: Piv::Present,
            serial: None,
        };
        names.len() - unclear
    ];
    if unclear == 0 {
        return devices;
    }
    let mut key: Vec<&str> = names.iter().map(|name| without_counters(name)).collect();
    let ykman = super::ykman_bin();
    let ykman_name = ykman.to_string_lossy();
    key.push(&ykman_name);
    let key = key.join("\n");
    let mut known = KNOWN.lock().unwrap_or_else(|err| err.into_inner());
    match &*known {
        Some((asked, answer)) if *asked == key => devices.extend(answer.iter().cloned()),
        _ => {
            let answer = ask_ykman(unclear);
            devices.extend(answer.iter().cloned());
            *known = Some((key, answer));
        }
    }
    devices
}

/// Whether a YubiKey that may have PIV is plugged in, by its USB name alone.
pub(super) fn may_be_connected() -> bool {
    super::usb_listing().is_some_and(|listing| listing.lines().any(has_ccid))
}

fn has_ccid(usb_name: &str) -> bool {
    let name = usb_name.to_ascii_lowercase();
    name.contains("yubikey") && name.contains("ccid")
}

fn has_otp(usb_name: &str) -> bool {
    usb_name.to_ascii_lowercase().contains("otp")
}

/// A line of `ioreg` without the counters at its end, which change while the
/// device stays plugged in. Its `id` stays.
fn without_counters(line: &str) -> &str {
    line.split(", registered").next().unwrap_or(line)
}

/// What `ykman` says about the `count` YubiKeys whose name is not clear.
fn ask_ykman(count: usize) -> Vec<Device> {
    let unknown = |why: &str| Device {
        piv: Piv::Unknown(why.to_string()),
        serial: None,
    };
    if !super::ykman_available() {
        let why = "`ykman` is not installed (`sopsy deps` installs it)";
        return vec![unknown(why); count];
    }
    let no_answer = "`ykman` gave no clear answer";
    let Some(list) = answer(&["list"]) else {
        return vec![unknown(no_answer); count];
    };
    let plugged_in: Vec<Listed> = list.lines().filter_map(Listed::parse).collect();
    let several = plugged_in.len() > 1;
    let mut devices: Vec<Device> = plugged_in
        .into_iter()
        .filter(|listed| listed.interfaces.contains("CCID") && !listed.interfaces.contains("OTP"))
        .map(|listed| Device {
            piv: listed
                .piv(several)
                .unwrap_or_else(|| Piv::Unknown(no_answer.to_string())),
            serial: listed.serial.and_then(|serial| serial.parse().ok()),
        })
        .collect();
    while devices.len() < count {
        devices.push(unknown(no_answer));
    }
    devices
}

/// One line of `ykman list`:
/// `YubiKey C Bio - FIDO Edition (5.8.0) [FIDO+CCID] Serial: 11111111`.
#[derive(Debug, PartialEq, Eq)]
struct Listed<'a> {
    name: &'a str,
    interfaces: &'a str,
    serial: Option<&'a str>,
}

impl<'a> Listed<'a> {
    fn parse(line: &'a str) -> Option<Self> {
        let (device, rest) = line.rsplit_once('[')?;
        let (interfaces, rest) = rest.split_once(']')?;
        let device = device.trim();
        Some(Self {
            // Without the firmware version. A name may have parentheses too.
            name: device.rsplit_once(" (").map_or(device, |(name, _)| name),
            interfaces,
            serial: rest.trim().strip_prefix("Serial: "),
        })
    }

    /// `several` YubiKeys are plugged in, so a command must say which.
    fn piv(&self, several: bool) -> Option<Piv> {
        let none = || {
            Piv::Missing(format!(
                "this YubiKey has no PIV, which sopsy needs ({})",
                self.name
            ))
        };
        if self.name.ends_with("FIDO Edition") || self.name.contains("Security Key") {
            return Some(none());
        }
        let serial = self.serial?;
        match piv_over_usb(&answer(&["--device", serial, "info"])?)? {
            State::Enabled => Some(Piv::Present),
            State::Disabled => {
                // A placeholder: a serial number identifies its owner's key.
                let (device, hint) = if several {
                    ("--device SERIAL ", " (`ykman list` shows each serial)")
                } else {
                    ("", "")
                };
                Some(Piv::Missing(format!(
                    "PIV, which sopsy needs, is switched off on this YubiKey ({}); \
                     `ykman {device}config usb --enable PIV` switches it on{hint}",
                    self.name
                )))
            }
            State::Absent => Some(none()),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Enabled,
    Disabled,
    Absent,
}

/// The state of PIV over USB in the output of `ykman info`. `None` when it has
/// no table of applications that sopsy can read.
fn piv_over_usb(info: &str) -> Option<State> {
    const STATES: [(&str, State); 3] = [
        ("Enabled", State::Enabled),
        ("Disabled", State::Disabled),
        ("Not available", State::Absent),
    ];
    let mut rows = info
        .lines()
        .skip_while(|line| !line.to_ascii_lowercase().contains("applications"))
        .skip(1)
        // Version 6 has another table with a PIV row below.
        .take_while(|line| !line.trim().is_empty())
        .peekable();
    rows.peek()?;
    for row in rows {
        if let Some(rest) = row.strip_prefix("PIV") {
            let rest = rest.trim_start();
            return STATES
                .into_iter()
                .find(|(text, _)| rest.starts_with(text))
                .map(|(_, state)| state);
        }
    }
    Some(State::Absent)
}

/// What `ykman <arguments>` prints; `None` when it fails or takes too long.
fn answer(arguments: &[&str]) -> Option<String> {
    let mut command = Command::new(super::ykman_bin());
    command.args(arguments).env("NO_COLOR", "1");
    let tell = || {
        if std::io::stderr().is_terminal() {
            stderr::info("waiting for `ykman` to tell whether the YubiKey has PIV…");
        }
    };
    let slow = Slow {
        after: PATIENCE,
        tell: &tell,
    };
    let limit = time_limit::unless_a_test_shortens(ANSWER_LIMIT);
    let output = time_limit::answer(&mut command, None, limit, Some(slow)).ok()?;
    output
        .status
        .success()
        .then(|| String::from_utf8_lossy(&output.stdout).into_owned())
}

/// The product name of each USB device below `root`, which is
/// `/sys/bus/usb/devices` on Linux. The number tells a device from one with the
/// same name that was plugged in before.
pub(super) fn sysfs_listing(root: &Path) -> Option<String> {
    let entries = std::fs::read_dir(root).ok()?;
    let mut lines: Vec<String> = entries
        .flatten()
        .filter_map(|entry| {
            let read = |file: &str| std::fs::read_to_string(entry.path().join(file)).ok();
            let product = read("product")?;
            let number = read("devnum").unwrap_or_default();
            Some(format!("{}@{}", product.trim(), number.trim()))
        })
        .collect();
    lines.sort_unstable();
    Some(lines.join("\n"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_name_with_ccid_and_no_otp_is_unclear() {
        for (name, ccid, otp) in [
            (
                "  +-o YubiKey OTP+FIDO+CCID@20130000  <class X>",
                true,
                true,
            ),
            ("Yubikey NEO OTP+U2F+CCID", true, true),
            ("YubiKey FIDO+CCID", true, false),
            ("YubiKey CCID", true, false),
            ("YubiKey OTP+FIDO", false, true),
            ("Security Key by Yubico", false, false),
        ] {
            assert_eq!((has_ccid(name), has_otp(name)), (ccid, otp), "{name}");
        }
    }

    #[test]
    fn the_counters_of_ioreg_do_not_matter() {
        let line = |busy| format!("YubiKey FIDO+CCID@01  <id 0x1, registered, busy {busy}>");
        assert_eq!(without_counters(&line(1)), without_counters(&line(2)));
        assert!(without_counters(&line(1)).contains("id 0x1"));
    }

    #[test]
    fn devices_are_read_from_the_list_of_ykman() {
        assert_eq!(
            Listed::parse("YubiKey C Bio - FIDO Edition (5.8.0) [FIDO+CCID] Serial: 11111111"),
            Some(Listed {
                name: "YubiKey C Bio - FIDO Edition",
                interfaces: "FIDO+CCID",
                serial: Some("11111111"),
            })
        );
        assert_eq!(
            Listed::parse("YubiKey FIPS (4 Series) (4.4.5) [CCID]").map(|listed| listed.name),
            Some("YubiKey FIPS (4 Series)")
        );
        for name in ["YubiKey Bio - FIDO Edition", "Security Key NFC"] {
            let line = format!("{name} (5.8.0) [FIDO+CCID]");
            let piv = Listed::parse(&line).unwrap().piv(false);
            assert!(
                matches!(&piv, Some(Piv::Missing(why)) if why.ends_with(&format!("({name})"))),
                "{piv:?}"
            );
        }
        let denied = Listed::parse("YubiKey [FIDO+CCID] <access denied>").unwrap();
        assert_eq!(denied.serial, None);
        assert_eq!(denied.piv(false), None);
        assert_eq!(Listed::parse("No YubiKeys detected."), None);
    }

    #[test]
    fn piv_is_read_from_both_versions_of_ykman() {
        // 5.9.2: every application, cells padded and split by tabs.
        let five = |state: &str| {
            format!(
                "Device type: YubiKey 5C\nEnabled USB interfaces: FIDO, CCID\n\n\
                 Applications\nYubico OTP  \tDisabled\nFIDO U2F    \tEnabled\n\
                 PIV         \t{state}\n\nFIPS approved applications\n  PIV: yes\n"
            )
        };
        // 6.0.0-beta.0: what the device has, then the storage of newer ones.
        let six = |row: &str| {
            format!(
                "Device type             YubiKey C Bio\nEnabled USB interfaces  FIDO, CCID\n\n\
                 APPLICATIONS            USB\nFIDO U2F                Enabled\n\
                 FIDO2                   Enabled\n{row}\
                 FIDO over USB CCID      Enabled\n\nUsed  1.0 KiB\n  PIV  512 B (2 objects)\n"
            )
        };
        for (info, state) in [
            (five("Enabled"), Some(State::Enabled)),
            (five("Disabled"), Some(State::Disabled)),
            (five("Not available"), Some(State::Absent)),
            (five("Perhaps"), None),
            (
                six("PIV                     Enabled\n"),
                Some(State::Enabled),
            ),
            (
                six("PIV                     Disabled\n"),
                Some(State::Disabled),
            ),
            (six(""), Some(State::Absent)),
            ("Device type: YubiKey\n".to_string(), None),
            ("APPLICATIONS  USB\n\n".to_string(), None),
        ] {
            assert_eq!(piv_over_usb(&info), state, "{info}");
        }
    }

    #[test]
    fn sysfs_names_are_listed_with_their_device_number() {
        let root = tempfile::tempdir().unwrap();
        for (port, product, number) in [
            ("1-1", Some("YubiKey FIDO+CCID\n"), "7\n"),
            ("1-2", Some("YubiKey OTP+FIDO+CCID\n"), "8\n"),
            ("usb1", None, "1\n"),
        ] {
            let device = root.path().join(port);
            std::fs::create_dir(&device).unwrap();
            std::fs::write(device.join("devnum"), number).unwrap();
            if let Some(product) = product {
                std::fs::write(device.join("product"), product).unwrap();
            }
        }
        assert_eq!(
            sysfs_listing(root.path()).unwrap(),
            "YubiKey FIDO+CCID@7\nYubiKey OTP+FIDO+CCID@8"
        );
        assert_eq!(sysfs_listing(&root.path().join("none")), None);
    }
}
