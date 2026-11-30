mod archive;
pub mod candidates;
pub mod export;
mod inspect;
mod restore;

use std::fmt;
use std::io;
use std::path::PathBuf;

use hwd_core::Canceled;
use hwd_core::bundle::Record;
use hwd_core::vault::SealedVault;
use hwd_wallets::Wallet;

pub use archive::{
    ArchiveOptions, ArchiveReport, ArchiveSummary, DirFailure, Extraction, ExtractionError,
    ExtractionState, archive,
};
pub use inspect::{InspectedVault, Inspection, inspect};
pub use restore::{
    RestoreOptions, RestoreReport, RestoreSummary, RestoredVault, discover_bundles, restore,
};

pub const DEFAULT_OUTPUT_DIR: &str = "results";

/// A failure that stops a whole command.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("profile path")]
    ProfilePath(#[source] io::Error),
    #[error("profile path {}: not a directory", .0.display())]
    ProfilePathNotDir(PathBuf),
    #[error("output dir")]
    OutputDir(#[source] io::Error),
    #[error("output dir {}: not a directory", .0.display())]
    OutputDirNotDir(PathBuf),
    #[error(transparent)]
    Output(#[from] hwd_core::fs::Error),
    #[error("no wallet extension storage found")]
    NoStorage,
    #[error("no supported wallet vault was extracted")]
    NothingExtracted,
    #[error("no vault record could be parsed")]
    NothingParsed,
    #[error("scan for .hwd bundles in {}", dir.display())]
    BundleScan {
        dir: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("no .hwd bundles found in {}", .0.display())]
    NoBundles(PathBuf),
    #[error("bundle holds no vault for the selected wallets (have: {0})")]
    NoSelectedVault(String),
    #[error("no mnemonic was recovered")]
    NothingRecovered,
    #[error("password is required; use --password or --password-file when stdin is not a terminal")]
    PasswordRequired,
    #[error("password cannot be empty")]
    EmptyPassword,
    #[error("read password")]
    PasswordPrompt(#[source] io::Error),
    #[error("stopped")]
    Stopped(#[from] Canceled),
    #[error(transparent)]
    Candidates(#[from] candidates::Error),
    #[error(transparent)]
    Bundle(#[from] hwd_core::bundle::Error),
    #[error(transparent)]
    Export(#[from] export::Error),
}

/// Walks an error's `source` chain into `message: cause: cause` on one line.
pub struct ErrorChain<'a>(pub &'a dyn std::error::Error);

impl fmt::Display for ErrorChain<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)?;
        let mut source = self.0.source();
        while let Some(inner) = source {
            write!(f, ": {inner}")?;
            source = inner.source();
        }
        Ok(())
    }
}

/// A failure confined to one vault, leaving the rest of the command to proceed.
#[derive(Debug, thiserror::Error)]
pub enum VaultError {
    #[error("wallet {0:?} is not supported by this build")]
    UnsupportedWallet(String),
    #[error("no candidate matched")]
    NoCandidateMatched,
    #[error(transparent)]
    Wallet(#[from] hwd_wallets::Error),
    #[error(transparent)]
    Recovery(#[from] hwd_core::recovery::Error),
}

impl VaultError {
    /// The text to show for this failure: the whole cause chain, except once a
    /// password has opened the vault, where only the outermost message is safe,
    /// since a parse error further down can quote the decrypted plaintext.
    pub fn detail(&self) -> String {
        match self {
            Self::Recovery(hwd_core::recovery::Error::Vault(error)) => error.to_string(),
            other => ErrorChain(other).to_string(),
        }
    }
}

/// A bundle record whose wallet is resolved once, when the bundle is loaded,
/// so every later rule reads the same answer instead of parsing the name again.
#[derive(Debug)]
pub(crate) struct LoadedRecord {
    pub(crate) record: Record,
    pub(crate) wallet: Option<Wallet>,
}

impl LoadedRecord {
    pub(crate) fn new(record: Record) -> Self {
        let wallet = record.wallet().parse().ok();
        Self { record, wallet }
    }

    /// Decodes the vault with the parser for the record's wallet and format.
    pub(crate) fn decode(&self) -> Result<Box<dyn SealedVault>, VaultError> {
        let wallet = self
            .wallet
            .ok_or_else(|| VaultError::UnsupportedWallet(self.record.wallet().to_owned()))?;
        Ok(wallet.decode_vault(self.record.format(), self.record.raw_vault())?)
    }
}

#[cfg(test)]
mod tests {
    use hwd_core::recovery;
    use hwd_core::vault::UnlockError;

    use super::{LoadedRecord, VaultError};
    use crate::testsupport::record;

    #[test]
    fn detail_names_why_an_encrypted_record_cannot_be_read() {
        let record = record(
            "trust",
            "trust-wallet-extension-v2",
            serde_json::json!({ "passkey_active": false }),
        );
        let Err(error) = LoadedRecord::new(record).decode() else {
            panic!("opened a Trust envelope without entries");
        };
        assert_eq!(
            error.detail(),
            "parse vault envelope: missing field `entries`"
        );
    }

    #[test]
    fn detail_stops_at_the_outermost_message_after_decryption() {
        #[derive(Debug, thiserror::Error)]
        #[error("parse decrypted keyrings")]
        struct Outer(#[source] Inner);
        #[derive(Debug, thiserror::Error)]
        #[error("invalid type: string \"abandon abandon about\"")]
        struct Inner;

        let error = VaultError::Recovery(recovery::Error::Vault(UnlockError::failed(Outer(Inner))));
        assert_eq!(error.detail(), "parse decrypted keyrings");
    }
}
