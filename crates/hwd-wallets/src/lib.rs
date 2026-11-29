use std::fmt;
use std::str::FromStr;

use hwd_core::crypto::{keyring, mnemonic, passworder};
use hwd_core::storage::Storage;
use hwd_core::storage::StorageKind;
use hwd_core::vault::{Description, SealedVault, UnlockError};
use zeroize::Zeroizing;

mod binance;
mod coinbase;
mod metamask;
mod okx;
mod phantom;
mod trust;

#[cfg(test)]
mod testsupport;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Wallet {
    Binance,
    Coinbase,
    Metamask,
    Okx,
    Phantom,
    Trust,
}

impl Wallet {
    pub const ALL: [Self; 6] = [
        Self::Binance,
        Self::Coinbase,
        Self::Metamask,
        Self::Okx,
        Self::Phantom,
        Self::Trust,
    ];

    pub const fn as_str(self) -> &'static str {
        self.spec().name
    }

    pub const fn extension_id(self) -> &'static str {
        self.spec().extension_id
    }

    pub const fn storage_kind(self) -> StorageKind {
        self.spec().storage_kind
    }

    pub const fn format(self) -> &'static str {
        self.spec().format
    }

    const fn spec(self) -> WalletSpec {
        match self {
            Self::Binance => binance::SPEC,
            Self::Coinbase => coinbase::SPEC,
            Self::Metamask => metamask::SPEC,
            Self::Okx => okx::SPEC,
            Self::Phantom => phantom::SPEC,
            Self::Trust => trust::SPEC,
        }
    }

    pub const fn binds_to_device(self) -> bool {
        self.spec().binds_to_device
    }

    pub fn extract(self, storage: &Storage<'_>) -> Result<Extracted, Error> {
        (self.spec().extract)(storage)
    }

    /// Decodes a vault with the parser for its recorded `format`, refusing a
    /// format this build cannot read rather than guessing.
    pub fn decode_vault(
        self,
        format: &str,
        raw_vault: &serde_json::Value,
    ) -> Result<Box<dyn SealedVault>, Error> {
        let spec = self.spec();
        if !spec.read_formats.contains(&format) {
            return Err(Error::unsupported_format(&spec, format));
        }
        (spec.decode_vault)(raw_vault)
    }
}

/// Static facts and entry points for a wallet, defined once in each wallet's own module.
#[derive(Clone, Copy)]
pub(crate) struct WalletSpec {
    pub name: &'static str,
    pub extension_id: &'static str,
    pub storage_kind: StorageKind,
    /// The format archive records on the vaults it writes.
    pub format: &'static str,
    /// Every format this build decodes; it includes `format`.
    pub read_formats: &'static [&'static str],
    pub binds_to_device: bool,
    pub extract: fn(&Storage<'_>) -> Result<Extracted, Error>,
    pub decode_vault: DecodeVault,
}

type DecodeVault = fn(&serde_json::Value) -> Result<Box<dyn SealedVault>, Error>;

fn boxed<T: SealedVault + 'static>(vault: T) -> Box<dyn SealedVault> {
    Box::new(vault)
}

impl fmt::Display for Wallet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Wallet {
    type Err = UnknownWallet;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|wallet| wallet.as_str() == name)
            .ok_or_else(|| UnknownWallet(name.to_owned()))
    }
}

#[derive(Debug, thiserror::Error)]
#[error("unknown wallet {0:?}")]
pub struct UnknownWallet(String);

#[derive(Debug)]
pub struct Extracted {
    pub vaults: Vec<serde_json::Value>,
    pub skipped: Vec<Error>,
}

#[derive(Debug)]
pub struct Error(ErrorKind);

#[derive(Debug, thiserror::Error)]
enum ErrorKind {
    #[error("no vault in extension storage: {0}")]
    NotFound(String),
    #[error("read {key}")]
    Read {
        key: String,
        #[source]
        source: hwd_core::storage::Error,
    },
    #[error("{context}")]
    Parse {
        context: String,
        #[source]
        source: serde_json::Error,
    },
    #[error("{context}")]
    Decode {
        context: String,
        #[source]
        source: base64::DecodeError,
    },
    #[error("{context}")]
    Context {
        context: String,
        #[source]
        source: Box<Error>,
    },
    #[error(transparent)]
    Vault(#[from] hwd_core::crypto::passworder::Error),
    #[error("unsupported KDF algorithm {0:?}")]
    UnsupportedKdf(String),
    #[error("PBKDF2 iteration count is missing")]
    MissingIterations,
    #[error("{0}")]
    Malformed(String),
    #[error(
        "{wallet} vault format {format:?} is not supported by this build (it reads {supported})"
    )]
    UnsupportedFormat {
        wallet: &'static str,
        format: String,
        supported: String,
    },
}

impl Error {
    pub fn is_not_found(&self) -> bool {
        match &self.0 {
            ErrorKind::NotFound(_) => true,
            ErrorKind::Context { source, .. } => source.is_not_found(),
            _ => false,
        }
    }

    pub(crate) fn not_found(detail: impl Into<String>) -> Self {
        Self(ErrorKind::NotFound(detail.into()))
    }

    pub(crate) fn read(key: impl Into<String>, source: hwd_core::storage::Error) -> Self {
        Self(ErrorKind::Read {
            key: key.into(),
            source,
        })
    }

    pub(crate) fn vault(source: hwd_core::crypto::passworder::Error) -> Self {
        Self(ErrorKind::Vault(source))
    }

    pub(crate) fn parse(context: impl Into<String>, source: serde_json::Error) -> Self {
        Self(ErrorKind::Parse {
            context: context.into(),
            source,
        })
    }

    pub(crate) fn decode(context: impl Into<String>, source: base64::DecodeError) -> Self {
        Self(ErrorKind::Decode {
            context: context.into(),
            source,
        })
    }

    /// Keeps this error as the source, so its cause still prints under `context`.
    pub(crate) fn context(self, context: impl Into<String>) -> Self {
        Self(ErrorKind::Context {
            context: context.into(),
            source: Box::new(self),
        })
    }

    pub(crate) fn unsupported_kdf(algorithm: impl Into<String>) -> Self {
        Self(ErrorKind::UnsupportedKdf(algorithm.into()))
    }

    pub(crate) fn missing_iterations() -> Self {
        Self(ErrorKind::MissingIterations)
    }

    pub(crate) fn malformed(detail: impl Into<String>) -> Self {
        Self(ErrorKind::Malformed(detail.into()))
    }

    fn unsupported_format(spec: &WalletSpec, format: &str) -> Self {
        Self(ErrorKind::UnsupportedFormat {
            wallet: spec.name,
            format: format.to_owned(),
            supported: spec.read_formats.join(", "),
        })
    }
}

pub(crate) fn unquote(value: serde_json::Value) -> Result<serde_json::Value, serde_json::Error> {
    match value {
        serde_json::Value::String(inner) => serde_json::from_str(&inner),
        other => Ok(other),
    }
}

pub(crate) fn fail(message: impl Into<String>) -> UnlockError {
    UnlockError::failed(Error::malformed(message))
}

pub(crate) fn require_pbkdf2(ciphertext: &passworder::Ciphertext) -> Result<(), Error> {
    match ciphertext.algorithm() {
        Some(algorithm) if algorithm.eq_ignore_ascii_case("PBKDF2") => {}
        other => return Err(Error::unsupported_kdf(other.unwrap_or_default())),
    }
    if ciphertext.iterations() == 0 {
        return Err(Error::missing_iterations());
    }
    Ok(())
}

pub(crate) fn prefixed_key(key: &[u8], prefix: &str) -> Option<String> {
    let key = std::str::from_utf8(key).ok()?;
    key.starts_with(prefix).then(|| key.to_owned())
}

/// A password-encrypted keyring vault whose plaintext is a list of keyrings.
///
/// MetaMask and Binance share this; they differ only in the keyring filter.
#[derive(Debug)]
pub(crate) struct KeyringVault {
    ciphertext: passworder::Ciphertext,
    description: Description,
    keyring_filter: Option<&'static str>,
}

impl KeyringVault {
    pub(crate) fn new(
        ciphertext: passworder::Ciphertext,
        description: Description,
        keyring_filter: Option<&'static str>,
    ) -> Self {
        Self {
            ciphertext,
            description,
            keyring_filter,
        }
    }
}

impl SealedVault for KeyringVault {
    fn description(&self) -> &Description {
        &self.description
    }

    fn unlock(&self, password: &str) -> Result<Vec<Zeroizing<String>>, UnlockError> {
        let plaintext = self.ciphertext.open(password)?;
        let phrases =
            keyring::mnemonics(&plaintext, self.keyring_filter).map_err(UnlockError::failed)?;
        mnemonic::valid_phrases(phrases).map_err(UnlockError::failed)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.0.source()
    }
}

#[cfg(test)]
mod tests {
    use super::Wallet;

    #[test]
    fn wallet_names_round_trip_in_registry_order() {
        let names: Vec<_> = Wallet::ALL.into_iter().map(Wallet::as_str).collect();
        assert_eq!(
            names,
            ["binance", "coinbase", "metamask", "okx", "phantom", "trust"]
        );
        for wallet in Wallet::ALL {
            assert_eq!(wallet.as_str().parse::<Wallet>().unwrap(), wallet);
        }
        assert!("MetaMask".parse::<Wallet>().is_err());
    }

    #[test]
    fn every_wallet_reads_the_format_it_writes() {
        for wallet in Wallet::ALL {
            assert!(
                wallet.spec().read_formats.contains(&wallet.format()),
                "{wallet}"
            );
        }
    }

    #[test]
    fn open_vault_refuses_a_format_it_cannot_read() {
        let vault = serde_json::json!({ "data": "x" });
        let Err(error) =
            Wallet::Metamask.decode_vault("metamask-keyring-controller-vault-v99", &vault)
        else {
            panic!("decoded a vault of a format it cannot read");
        };
        assert_eq!(
            error.to_string(),
            r#"metamask vault format "metamask-keyring-controller-vault-v99" is not supported by this build (it reads metamask-keyring-controller-vault-v1)"#
        );
    }
}
