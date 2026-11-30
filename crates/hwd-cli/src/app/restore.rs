use std::fs;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};

use crate::app::export::{self, Format, RecoveredMnemonic};
use hwd_core::CancelToken;
use hwd_core::Password;
use hwd_core::bundle::{Bundle, Record};
use hwd_core::recovery::{self, Recovered};
use hwd_wallets::Wallet;

use crate::app::{Error, LoadedRecord, VaultError};

pub fn discover_bundles(dir: &Path) -> Result<Vec<PathBuf>, Error> {
    let scan_error = |source| Error::BundleScan {
        dir: dir.to_owned(),
        source,
    };
    let mut bundles = Vec::new();
    for entry in fs::read_dir(dir).map_err(scan_error)? {
        let entry = entry.map_err(scan_error)?;
        let path = entry.path();
        if path.extension().is_some_and(|ext| ext == "hwd")
            && entry.file_type().map_err(scan_error)?.is_file()
        {
            bundles.push(path);
        }
    }
    if bundles.is_empty() {
        return Err(Error::NoBundles(dir.to_owned()));
    }
    bundles.sort_unstable();
    Ok(bundles)
}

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
            .filter(|vault| vault.recovery.is_ok())
            .count()
    }

    pub fn mnemonics(&self) -> usize {
        self.vaults
            .iter()
            .filter_map(|vault| vault.recovery.as_ref().ok())
            .map(|recovered| recovered.phrases.len())
            .sum()
    }
}

#[derive(Debug)]
pub struct RestoredVault {
    pub record: Record,
    pub wallet: Option<Wallet>,
    pub recovery: Result<Recovered, VaultError>,
}

#[derive(Debug)]
pub struct RestoreReport {
    pub summary: RestoreSummary,
    pub result: Result<(), Error>,
}

/// Reports each successful recovery before trying the next vault or writing the export.
pub fn restore(
    cancel: &CancelToken,
    options: &RestoreOptions,
    candidates: &[Password],
    on_recovered: impl FnMut(&Record, &Recovered),
) -> RestoreReport {
    let mut summary = RestoreSummary::default();
    let result = restore_into(cancel, options, candidates, &mut summary, on_recovered);
    RestoreReport { summary, result }
}

fn restore_into(
    cancel: &CancelToken,
    options: &RestoreOptions,
    candidates: &[Password],
    summary: &mut RestoreSummary,
    mut on_recovered: impl FnMut(&Record, &Recovered),
) -> Result<(), Error> {
    let bundle = Bundle::read(&options.bundle_path)?;
    let present = wallet_names(bundle.vaults());
    let records = select_records(bundle.into_vaults(), &options.wallets);
    if records.is_empty() {
        return Err(Error::NoSelectedVault(present));
    }
    for loaded in records {
        let recovery = restore_vault(cancel, &loaded, candidates, options.workers);
        cancel.check()?;
        if let Ok(recovered) = &recovery {
            on_recovered(&loaded.record, recovered);
        }
        summary.vaults.push(RestoredVault {
            record: loaded.record,
            wallet: loaded.wallet,
            recovery,
        });
    }
    cancel.check()?;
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
) -> Result<Recovered, VaultError> {
    let sealed = loaded.decode()?;
    recovery::unlock(cancel, &*sealed, candidates, workers)?.ok_or(VaultError::NoCandidateMatched)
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

fn mnemonic_rows(vaults: &[RestoredVault]) -> Vec<RecoveredMnemonic<'_>> {
    let mut rows = Vec::new();
    for vault in vaults {
        let Ok(recovered) = &vault.recovery else {
            continue;
        };
        for phrase in &recovered.phrases {
            rows.push(RecoveredMnemonic {
                record: &vault.record,
                password: &recovered.password,
                phrase,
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
            |_, _| panic!("no vault was selected"),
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
            |_, _| panic!("no candidate matched"),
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
    fn restore_reports_the_match_before_writing_json() {
        let temp = tempfile::tempdir().unwrap();
        let bundle = write_bundle(temp.path());
        let out = temp.path().join("out");
        let json_path = export::mnemonic_path(&out, Format::Json);
        let mut notified = 0;
        let report = restore(
            &CancelToken::default(),
            &options(bundle, out, vec![Wallet::Metamask], Format::Json),
            &candidate(TEST_PASSWORD),
            |record, recovered| {
                assert_eq!(record.wallet(), "metamask");
                assert_eq!(recovered.password.as_str(), TEST_PASSWORD);
                assert_eq!(recovered.phrases[0].as_str(), TEST_PHRASE);
                assert!(!json_path.exists(), "notification must precede export");
                notified += 1;
            },
        );
        assert!(report.result.is_ok(), "{:?}", report.result);
        assert_eq!(notified, 1);
        assert_eq!(report.summary.recovered(), 1);
        assert_eq!(report.summary.mnemonics(), 1);

        let text = std::fs::read_to_string(json_path).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(parsed[0]["wallet"], "metamask");
        assert_eq!(parsed[0]["browser"], "chrome");
        assert_eq!(parsed[0]["profile"], "Default");
        assert_eq!(parsed[0]["mnemonic"], TEST_PHRASE);
        assert_eq!(parsed[0]["password"], TEST_PASSWORD);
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
            |_, _| {},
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
