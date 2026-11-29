use std::num::NonZeroUsize;
use std::path::PathBuf;

use crate::app::export::{self, Format, RecoveredMnemonic};
use hwd_core::CancelToken;
use hwd_core::bundle::{Bundle, Record};
use hwd_core::recovery;
use hwd_core::{Password, Phrase};
use hwd_wallets::Wallet;

use crate::app::{Error, LoadedRecord, VaultError};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestoreOptions {
    pub bundle_path: PathBuf,
    pub wallets: Vec<Wallet>,
    pub format: Format,
    pub output_dir: PathBuf,
    pub workers: Option<NonZeroUsize>,
}

impl RestoreOptions {
    pub fn validate(&self) -> Result<(), Error> {
        Ok(hwd_core::fs::check_new(&export::mnemonic_path(
            &self.output_dir,
            self.format,
        ))?)
    }
}

#[derive(Debug, Default)]
pub struct RestoreSummary {
    pub vaults: Vec<RestoredVault>,
}

impl RestoreSummary {
    pub fn recovered(&self) -> usize {
        self.vaults
            .iter()
            .filter(|vault| vault.phrases.is_ok())
            .count()
    }

    pub fn mnemonics(&self) -> usize {
        self.vaults
            .iter()
            .filter_map(|vault| vault.phrases.as_ref().ok())
            .map(Vec::len)
            .sum()
    }
}

#[derive(Debug)]
pub struct RestoredVault {
    pub record: Record,
    pub wallet: Option<Wallet>,
    pub phrases: Result<Vec<Phrase>, VaultError>,
}

#[derive(Debug)]
pub struct RestoreReport {
    pub summary: RestoreSummary,
    pub result: Result<(), Error>,
}

pub fn restore(
    cancel: &CancelToken,
    options: &RestoreOptions,
    candidates: &[Password],
) -> RestoreReport {
    let mut summary = RestoreSummary::default();
    let result = restore_into(cancel, options, candidates, &mut summary);
    RestoreReport { summary, result }
}

fn restore_into(
    cancel: &CancelToken,
    options: &RestoreOptions,
    candidates: &[Password],
    summary: &mut RestoreSummary,
) -> Result<(), Error> {
    let bundle = Bundle::read(&options.bundle_path)?;
    let present = wallet_names(bundle.vaults());
    let records = select_records(bundle.into_vaults(), &options.wallets);
    if records.is_empty() {
        return Err(Error::NoSelectedVault(present));
    }
    for loaded in records {
        let phrases = restore_vault(cancel, &loaded, candidates, options.workers);
        cancel.check()?;
        summary.vaults.push(RestoredVault {
            record: loaded.record,
            wallet: loaded.wallet,
            phrases,
        });
    }
    let rows = mnemonic_rows(&summary.vaults);
    if rows.is_empty() {
        return Err(Error::NothingRecovered);
    }
    export::write_mnemonics(&options.output_dir, options.format, &rows)?;
    Ok(())
}

fn restore_vault(
    cancel: &CancelToken,
    loaded: &LoadedRecord,
    candidates: &[Password],
    workers: Option<NonZeroUsize>,
) -> Result<Vec<Phrase>, VaultError> {
    let sealed = loaded.decode()?;
    match recovery::unlock(cancel, &*sealed, candidates, workers)? {
        Some(recovered) => Ok(recovered.phrases),
        None => Err(VaultError::NoCandidateMatched),
    }
}

fn select_records(records: Vec<Record>, wallets: &[Wallet]) -> Vec<LoadedRecord> {
    records
        .into_iter()
        .map(LoadedRecord::new)
        .filter(|loaded| {
            loaded
                .wallet
                .is_some_and(|wallet| wallets.contains(&wallet))
        })
        .collect()
}

fn wallet_names(records: &[Record]) -> String {
    let mut names: Vec<&str> = Vec::new();
    for record in records {
        if !names.contains(&record.wallet()) {
            names.push(record.wallet());
        }
    }
    names.join(", ")
}

fn mnemonic_rows(vaults: &[RestoredVault]) -> Vec<RecoveredMnemonic> {
    let mut rows = Vec::new();
    for vault in vaults {
        let Ok(phrases) = &vault.phrases else {
            continue;
        };
        for phrase in phrases {
            rows.push(RecoveredMnemonic {
                vault_id: vault.record.id(),
                wallet: vault.record.wallet().to_owned(),
                browser: vault.record.browser().to_owned(),
                profile: vault.record.profile().to_owned(),
                phrase: phrase.clone(),
            });
        }
    }
    rows
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use crate::app::export::{self, Format};
    use hwd_core::bundle::Bundle;
    use hwd_core::{CancelToken, Password};
    use hwd_wallets::Wallet;

    use super::{RestoreOptions, restore};
    use crate::app::Error;
    use crate::testsupport::{
        METAMASK_FORMAT, TEST_PASSWORD, TEST_PHRASE, UNLOCKABLE_VAULT, record,
    };

    fn write_bundle(dir: &Path) -> PathBuf {
        let path = dir.join("case.hwd");
        let vault = record(
            "metamask",
            METAMASK_FORMAT,
            serde_json::from_str(UNLOCKABLE_VAULT).unwrap(),
        );
        Bundle::new("test".to_owned(), vec![vault], Vec::new())
            .write(&path)
            .unwrap();
        path
    }

    fn options(
        bundle: PathBuf,
        out: PathBuf,
        wallets: Vec<Wallet>,
        format: Format,
    ) -> RestoreOptions {
        RestoreOptions {
            bundle_path: bundle,
            wallets,
            format,
            output_dir: out,
            workers: None,
        }
    }

    fn candidate(password: &str) -> [Password; 1] {
        [Password::new(password.to_owned())]
    }

    #[test]
    fn restore_rejects_a_wallet_not_in_the_bundle() {
        let temp = tempfile::tempdir().unwrap();
        let bundle = write_bundle(temp.path());
        let out = temp.path().join("out");
        let report = restore(
            &CancelToken::default(),
            &options(bundle, out, vec![Wallet::Phantom], Format::Json),
            &candidate(TEST_PASSWORD),
        );
        assert!(
            matches!(report.result, Err(Error::NoSelectedVault(_))),
            "{:?}",
            report.result
        );
    }

    #[test]
    fn restore_reports_nothing_recovered_on_a_wrong_password() {
        let temp = tempfile::tempdir().unwrap();
        let bundle = write_bundle(temp.path());
        let out = temp.path().join("out");
        let report = restore(
            &CancelToken::default(),
            &options(bundle, out, vec![Wallet::Metamask], Format::Json),
            &candidate("wrong"),
        );
        assert!(
            matches!(report.result, Err(Error::NothingRecovered)),
            "{:?}",
            report.result
        );
        assert_eq!(
            report.summary.vaults.len(),
            1,
            "the selected vault was tried"
        );
        assert_eq!(report.summary.recovered(), 0);
    }

    #[test]
    fn restore_writes_the_recovered_mnemonic_as_json() {
        let temp = tempfile::tempdir().unwrap();
        let bundle = write_bundle(temp.path());
        let out = temp.path().join("out");
        let report = restore(
            &CancelToken::default(),
            &options(bundle, out.clone(), vec![Wallet::Metamask], Format::Json),
            &candidate(TEST_PASSWORD),
        );
        assert!(report.result.is_ok(), "{:?}", report.result);
        assert_eq!(report.summary.recovered(), 1);
        assert_eq!(report.summary.mnemonics(), 1);

        let text = std::fs::read_to_string(export::mnemonic_path(&out, Format::Json)).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(parsed[0]["wallet"], "metamask");
        assert_eq!(parsed[0]["browser"], "chrome");
        assert_eq!(parsed[0]["profile"], "Default");
        assert_eq!(parsed[0]["mnemonic"], TEST_PHRASE);
    }

    #[test]
    fn restore_writes_the_recovered_mnemonic_as_csv() {
        let temp = tempfile::tempdir().unwrap();
        let bundle = write_bundle(temp.path());
        let out = temp.path().join("out");
        let report = restore(
            &CancelToken::default(),
            &options(bundle, out.clone(), vec![Wallet::Metamask], Format::Csv),
            &candidate(TEST_PASSWORD),
        );
        assert!(report.result.is_ok(), "{:?}", report.result);

        let text = std::fs::read_to_string(export::mnemonic_path(&out, Format::Csv)).unwrap();
        assert!(
            text.lines().next().unwrap().contains("mnemonic"),
            "header: {text}"
        );
        assert!(text.contains(TEST_PHRASE), "csv: {text}");
        assert!(text.contains("metamask"), "csv: {text}");
    }
}
