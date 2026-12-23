//! The `--store` value and its parser.

use clap::builder::{EnumValueParser, PossibleValue, TypedValueParser};
use clap::error::ErrorKind;

use crate::hardware::vaults::VaultKind;
use crate::hardware::{Store, retired};

/// `--store` values: a store, or `auto` to pick the most secure one available.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum StoreChoice {
    /// The most secure store this machine supports (and the repo allows).
    #[default]
    Auto,
    /// Apple Secure Enclave (`age-plugin-se`).
    Enclave,
    /// YubiKey PIV slot (`age-plugin-yubikey`).
    Yubikey,
    /// A software vault.
    Vault(VaultKind),
}

/// Written by hand so that a new [`VaultKind`] is a `--store` value at once.
impl clap::ValueEnum for StoreChoice {
    fn value_variants<'a>() -> &'a [Self] {
        const VARIANTS: [StoreChoice; 3 + VaultKind::ALL.len()] = {
            let mut variants = [StoreChoice::Auto; 3 + VaultKind::ALL.len()];
            variants[1] = StoreChoice::Enclave;
            variants[2] = StoreChoice::Yubikey;
            let mut vault = 0;
            while vault < VaultKind::ALL.len() {
                variants[3 + vault] = StoreChoice::Vault(VaultKind::ALL[vault]);
                vault += 1;
            }
            variants
        };
        &VARIANTS
    }

    fn to_possible_value(&self) -> Option<PossibleValue> {
        let (name, help) = match self {
            StoreChoice::Auto => (
                "auto",
                "The most secure store this machine supports (and the repo allows)",
            ),
            StoreChoice::Enclave => ("enclave", "Apple Secure Enclave (`age-plugin-se`)"),
            StoreChoice::Yubikey => ("yubikey", "YubiKey PIV slot (`age-plugin-yubikey`)"),
            StoreChoice::Vault(vault) => (vault.id(), vault.summary()),
        };
        Some(PossibleValue::new(name).help(help))
    }
}

impl StoreChoice {
    /// The explicit store, or `None` for `auto`.
    pub fn store(self) -> Option<Store> {
        match self {
            StoreChoice::Auto => None,
            StoreChoice::Enclave => Some(Store::Enclave),
            StoreChoice::Yubikey => Some(Store::YubiKey),
            StoreChoice::Vault(vault) => Some(Store::Vault(vault)),
        }
    }
}

/// Parses a [`StoreChoice`], and says what became of `file` rather than calling
/// it an unknown value.
#[derive(Debug, Clone)]
pub struct StoreChoiceParser;

impl TypedValueParser for StoreChoiceParser {
    type Value = StoreChoice;

    fn parse_ref(
        &self,
        cmd: &clap::Command,
        arg: Option<&clap::Arg>,
        value: &std::ffi::OsStr,
    ) -> Result<StoreChoice, clap::Error> {
        if value.to_str().is_some_and(retired::is_file) {
            let message = format!("{}\n", retired::removed_message());
            return Err(clap::Error::raw(ErrorKind::InvalidValue, message).with_cmd(cmd));
        }
        EnumValueParser::<StoreChoice>::new().parse_ref(cmd, arg, value)
    }

    fn possible_values(&self) -> Option<Box<dyn Iterator<Item = PossibleValue> + '_>> {
        // `EnumValueParser` lists them too, but borrows itself to do so.
        use clap::ValueEnum;
        Some(Box::new(
            StoreChoice::value_variants()
                .iter()
                .filter_map(ValueEnum::to_possible_value),
        ))
    }
}
