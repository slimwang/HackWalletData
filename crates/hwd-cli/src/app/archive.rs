use std::cmp::Reverse;
use std::collections::HashMap;
use std::path::{MAIN_SEPARATOR, Path, PathBuf};
use std::sync::Arc;

use hwd_core::CancelToken;
use hwd_core::browser::chromium;
use hwd_core::browser::{Browser, Profile, UserDataDir};
use hwd_core::bundle::{Bundle, Origin, Outcome, Record, SummaryRow};
use hwd_core::storage::snapshot::{CopyError, Snapshot};
use hwd_core::storage::{self, Storage, snapshot};
use hwd_wallets::Wallet;

use crate::app::{Error, ErrorChain};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArchiveOptions {
    pub browsers: Vec<Browser>,
    pub wallets: Vec<Wallet>,
    pub profile_path: Option<PathBuf>,
    pub bundle_path: PathBuf,
    pub tool_version: String,
}

impl ArchiveOptions {
    pub fn validate(&self) -> Result<(), Error> {
        if let Some(profile) = &self.profile_path {
            let metadata = profile.metadata().map_err(Error::ProfilePath)?;
            if !metadata.is_dir() {
                return Err(Error::ProfilePathNotDir(profile.clone()));
            }
        }
        hwd_core::fs::check_new(&self.bundle_path)?;
        let parent = hwd_core::fs::parent_dir(&self.bundle_path);
        if !parent.metadata().map_err(Error::OutputDir)?.is_dir() {
            return Err(Error::OutputDirNotDir(parent.to_owned()));
        }
        Ok(())
    }
}

#[derive(Debug, Default)]
pub struct ArchiveSummary {
    pub dir_failures: Vec<DirFailure>,
    pub extractions: Vec<Extraction>,
}

impl ArchiveSummary {
    pub fn vaults(&self) -> usize {
        self.extractions
            .iter()
            .map(|extraction| extraction.state.vaults())
            .sum()
    }

    pub fn failures(&self) -> usize {
        self.dir_failures.len()
            + self
                .extractions
                .iter()
                .filter(|extraction| {
                    matches!(
                        extraction.state,
                        ExtractionState::Partial { .. } | ExtractionState::Failed(_)
                    )
                })
                .count()
    }

    pub fn rows(&self) -> Vec<SummaryRow> {
        let mut rows = Vec::with_capacity(self.dir_failures.len() + self.extractions.len());
        for failure in &self.dir_failures {
            let detail = PathScrubber::new(None).chain(&failure.error);
            rows.push(SummaryRow::dir_failure(failure.browser, detail));
        }
        rows.extend(self.extractions.iter().map(Extraction::row));
        rows
    }
}

#[derive(Debug)]
pub struct DirFailure {
    pub browser: Browser,
    pub error: chromium::Error,
}

/// One wallet's extraction from one profile.
#[derive(Debug)]
pub struct Extraction {
    pub browser: Browser,
    pub profile: String,
    pub wallet: Wallet,
    pub state: ExtractionState,
    user_data_dir: PathBuf,
}

/// What an extraction produced; each variant holds only what it can mean.
#[derive(Debug)]
pub enum ExtractionState {
    Ok {
        vaults: usize,
    },
    Partial {
        vaults: usize,
        skipped: Vec<hwd_wallets::Error>,
    },
    /// No storage for the wallet, or storage without a vault.
    Absent {
        reason: Option<hwd_wallets::Error>,
    },
    Failed(ExtractionError),
}

#[derive(Debug, thiserror::Error)]
pub enum ExtractionError {
    #[error(transparent)]
    Locate(chromium::Error),
    #[error(transparent)]
    Snapshot(Arc<snapshot::Error>),
    #[error("copy storage")]
    Copy(#[source] CopyError),
    #[error("storage was not captured")]
    NotCaptured,
    #[error("open storage copy")]
    OpenCopy(#[source] storage::Error),
    #[error(transparent)]
    Extract(hwd_wallets::Error),
    /// Every entry was skipped, so nothing was collected.
    #[error("every entry was skipped")]
    Unreadable(Vec<hwd_wallets::Error>),
}

impl ExtractionState {
    pub fn outcome(&self) -> Outcome {
        match self {
            Self::Ok { .. } => Outcome::Ok,
            Self::Partial { .. } => Outcome::Partial,
            Self::Absent { .. } => Outcome::Absent,
            Self::Failed(_) => Outcome::Error,
        }
    }

    fn vaults(&self) -> usize {
        match self {
            Self::Ok { vaults } | Self::Partial { vaults, .. } => *vaults,
            Self::Absent { .. } | Self::Failed(_) => 0,
        }
    }
}

impl Extraction {
    fn new(dir: &UserDataDir, profile: &Profile, wallet: Wallet, state: ExtractionState) -> Self {
        Self {
            browser: dir.browser,
            profile: profile.name.clone(),
            wallet,
            state,
            user_data_dir: dir.path.clone(),
        }
    }

    /// The summary row: the only place an extraction's errors become text, and so
    /// the only place the collecting machine's paths are removed.
    fn row(&self) -> SummaryRow {
        let scrub = PathScrubber::new(Some(&self.user_data_dir));
        let (detail, skipped) = match &self.state {
            ExtractionState::Ok { .. } => (String::new(), Vec::new()),
            ExtractionState::Partial { skipped, .. } => (String::new(), scrub.chains(skipped)),
            ExtractionState::Absent { reason } => (
                reason
                    .as_ref()
                    .map(|reason| scrub.chain(reason))
                    .unwrap_or_default(),
                Vec::new(),
            ),
            ExtractionState::Failed(ExtractionError::Unreadable(skipped)) => (
                skipped
                    .first()
                    .map(|first| scrub.chain(first))
                    .unwrap_or_default(),
                scrub.chains(skipped),
            ),
            ExtractionState::Failed(error) => (scrub.chain(error), Vec::new()),
        };
        SummaryRow {
            browser: self.browser,
            profile: self.profile.clone(),
            wallet: self.wallet.as_str().to_owned(),
            outcome: self.state.outcome(),
            vaults: self.state.vaults(),
            detail,
            skipped,
        }
    }
}

struct ExtractionPlan {
    profile: Profile,
    wallet: Wallet,
    storage_path: PathBuf,
}

/// A user-data dir, kept for its browser and path, and its profiles that hold some wallet's storage.
struct LocatedDir {
    dir: UserDataDir,
    profiles: Vec<LocatedProfile>,
}

/// Where each wallet's storage is in one profile, located once for both the profile filter and
/// the extraction plan.
struct LocatedProfile {
    profile: Profile,
    storage: HashMap<Wallet, Result<Option<PathBuf>, chromium::Error>>,
}

impl LocatedProfile {
    fn new(dir: &UserDataDir, profile: &Profile) -> Self {
        let storage = Wallet::ALL
            .into_iter()
            .map(|wallet| {
                let located = chromium::locate_storage(
                    dir,
                    profile,
                    wallet.extension_id(),
                    wallet.storage_kind(),
                );
                (wallet, located)
            })
            .collect();
        Self {
            profile: profile.clone(),
            storage,
        }
    }

    fn holds_wallet_storage(&self) -> bool {
        self.storage
            .values()
            .any(|located| !matches!(located, Ok(None)))
    }
}

fn locate(dir: UserDataDir) -> Option<LocatedDir> {
    let profiles: Vec<LocatedProfile> = dir
        .profiles
        .iter()
        .map(|profile| LocatedProfile::new(&dir, profile))
        .filter(LocatedProfile::holds_wallet_storage)
        .collect();
    if profiles.is_empty() {
        None
    } else {
        Some(LocatedDir { dir, profiles })
    }
}

#[derive(Debug)]
pub struct ArchiveReport {
    pub summary: ArchiveSummary,
    pub result: Result<(), Error>,
}

pub fn archive(cancel: &CancelToken, options: &ArchiveOptions) -> ArchiveReport {
    let mut archiver = Archiver {
        cancel,
        options,
        summary: ArchiveSummary::default(),
    };
    let result = archiver.collect();
    ArchiveReport {
        summary: archiver.summary,
        result,
    }
}

struct Archiver<'a> {
    cancel: &'a CancelToken,
    options: &'a ArchiveOptions,
    summary: ArchiveSummary,
}

impl Archiver<'_> {
    fn collect(&mut self) -> Result<(), Error> {
        let dirs = self.discover();
        if dirs.is_empty() {
            return Err(Error::NoStorage);
        }
        let mut records = Vec::new();
        for LocatedDir { dir, profiles } in dirs {
            self.cancel.check()?;
            records.extend(self.run_extractions(&dir, profiles)?);
        }
        if records.is_empty() {
            return Err(Error::NothingExtracted);
        }
        let bundle = Bundle::new(
            self.options.tool_version.clone(),
            records,
            self.summary.rows(),
        );
        bundle.write(&self.options.bundle_path)?;
        Ok(())
    }

    fn discover(&mut self) -> Vec<LocatedDir> {
        let mut dirs = Vec::new();
        for &browser in &self.options.browsers {
            match chromium::discover(browser, self.options.profile_path.as_deref()) {
                Ok(found) => dirs.extend(found.into_iter().filter_map(locate)),
                Err(error) => self
                    .summary
                    .dir_failures
                    .push(DirFailure { browser, error }),
            }
        }
        dirs
    }

    fn run_extractions(
        &mut self,
        dir: &UserDataDir,
        profiles: Vec<LocatedProfile>,
    ) -> Result<Vec<Record>, Error> {
        let planned = self.plan_extractions(dir, profiles);
        if planned.is_empty() {
            return Ok(Vec::new());
        }
        let relative_paths: Vec<PathBuf> = planned
            .iter()
            .map(|plan| plan.storage_path.clone())
            .collect();
        let mut snapshot = match Snapshot::capture(self.cancel, &dir.path, &relative_paths) {
            Ok(snapshot) => snapshot,
            Err(snapshot::Error::Stopped(canceled)) => return Err(canceled.into()),
            Err(error) => {
                self.cancel.check()?;
                let error = Arc::new(error);
                for plan in &planned {
                    let state =
                        ExtractionState::Failed(ExtractionError::Snapshot(Arc::clone(&error)));
                    self.summary.extractions.push(Extraction::new(
                        dir,
                        &plan.profile,
                        plan.wallet,
                        state,
                    ));
                }
                return Ok(Vec::new());
            }
        };
        let mut failures = snapshot.take_failures();
        let mut records = Vec::new();
        for plan in planned {
            self.cancel.check()?;
            let (state, extracted) = match failures.remove(&plan.storage_path) {
                Some(error) if error.is_absent() => {
                    (ExtractionState::Absent { reason: None }, Vec::new())
                }
                Some(error) => (
                    ExtractionState::Failed(ExtractionError::Copy(error)),
                    Vec::new(),
                ),
                None => run_extraction(dir, &snapshot, &plan),
            };
            self.summary
                .extractions
                .push(Extraction::new(dir, &plan.profile, plan.wallet, state));
            records.extend(extracted);
        }
        Ok(records)
    }

    fn plan_extractions(
        &mut self,
        dir: &UserDataDir,
        profiles: Vec<LocatedProfile>,
    ) -> Vec<ExtractionPlan> {
        let mut planned = Vec::new();
        for LocatedProfile {
            profile,
            mut storage,
        } in profiles
        {
            for &wallet in &self.options.wallets {
                let Some(located) = storage.remove(&wallet) else {
                    continue;
                };
                let state = match located {
                    Ok(Some(storage_path)) => {
                        planned.push(ExtractionPlan {
                            profile: profile.clone(),
                            wallet,
                            storage_path,
                        });
                        continue;
                    }
                    Ok(None) => ExtractionState::Absent { reason: None },
                    Err(error) => ExtractionState::Failed(ExtractionError::Locate(error)),
                };
                self.summary
                    .extractions
                    .push(Extraction::new(dir, &profile, wallet, state));
            }
        }
        planned
    }
}

fn run_extraction(
    dir: &UserDataDir,
    snapshot: &Snapshot,
    plan: &ExtractionPlan,
) -> (ExtractionState, Vec<Record>) {
    let Some(copy_path) = snapshot.path(&plan.storage_path) else {
        return (
            ExtractionState::Failed(ExtractionError::NotCaptured),
            Vec::new(),
        );
    };
    let storage = match Storage::open(copy_path, plan.wallet.storage_kind()) {
        Ok(storage) => storage,
        Err(error) => {
            return (
                ExtractionState::Failed(ExtractionError::OpenCopy(error)),
                Vec::new(),
            );
        }
    };
    match plan.wallet.extract(&storage) {
        Ok(extracted) => {
            let records = build_records(dir, plan, extracted.vaults);
            let vaults = records.len();
            let skipped = extracted.skipped;
            let state = if skipped.is_empty() {
                ExtractionState::Ok { vaults }
            } else if vaults == 0 {
                ExtractionState::Failed(ExtractionError::Unreadable(skipped))
            } else {
                ExtractionState::Partial { vaults, skipped }
            };
            (state, records)
        }
        Err(error) if error.is_not_found() => (
            ExtractionState::Absent {
                reason: Some(error),
            },
            Vec::new(),
        ),
        Err(error) => (
            ExtractionState::Failed(ExtractionError::Extract(error)),
            Vec::new(),
        ),
    }
}

fn build_records(
    dir: &UserDataDir,
    plan: &ExtractionPlan,
    vaults: Vec<serde_json::Value>,
) -> Vec<Record> {
    let mut records: Vec<Record> = Vec::new();
    for raw in vaults {
        let record = Record::new(
            Origin {
                wallet: plan.wallet.as_str().to_owned(),
                browser: dir.browser.as_str().to_owned(),
                profile: plan.profile.name.clone(),
                format: plan.wallet.format().to_owned(),
            },
            raw,
        );
        if records.iter().any(|kept| kept.id() == record.id()) {
            continue;
        }
        records.push(record);
    }
    records
}

/// Removes the collecting machine's directories from error text: the user data
/// dir and the temp dir that holds snapshots, each as given and in canonical form
/// (macOS `/private/var`, Windows `\\?\`), longest first so a nested or
/// canonical path is not cut by its shorter prefix.
struct PathScrubber {
    prefixes: Vec<String>,
}

impl PathScrubber {
    fn new(user_data_dir: Option<&Path>) -> Self {
        let temp_dir = std::env::temp_dir();
        let mut prefixes: Vec<String> = user_data_dir
            .into_iter()
            .chain([temp_dir.as_path()])
            .flat_map(|dir| [Some(dir.to_path_buf()), dir.canonicalize().ok()])
            .flatten()
            .filter(|dir| !dir.as_os_str().is_empty())
            .map(|dir| format!("{}{MAIN_SEPARATOR}", dir.display()))
            .collect();
        prefixes.sort_by_key(|prefix| (Reverse(prefix.len()), prefix.clone()));
        prefixes.dedup();
        Self { prefixes }
    }

    fn scrub(&self, text: String) -> String {
        self.prefixes
            .iter()
            .fold(text, |text, prefix| text.replace(prefix, ""))
    }

    fn chain(&self, error: &dyn std::error::Error) -> String {
        self.scrub(ErrorChain(error).to_string())
    }

    fn chains(&self, errors: &[hwd_wallets::Error]) -> Vec<String> {
        errors.iter().map(|error| self.chain(error)).collect()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::Path;

    use hwd_core::CancelToken;
    use hwd_core::browser::Browser;
    use hwd_core::bundle::Bundle;
    use hwd_wallets::Wallet;

    use super::{ArchiveOptions, ArchiveSummary, Outcome, archive};
    use crate::testsupport::{METAMASK_VAULT, write_leveldb};

    fn options(user_data_dir: &Path, bundle_path: &Path) -> ArchiveOptions {
        ArchiveOptions {
            browsers: vec![Browser::Chrome],
            wallets: Wallet::ALL.to_vec(),
            profile_path: Some(user_data_dir.to_owned()),
            bundle_path: bundle_path.to_owned(),
            tool_version: "test".to_owned(),
        }
    }

    fn outcomes(summary: &ArchiveSummary) -> BTreeMap<&str, Outcome> {
        summary
            .extractions
            .iter()
            .map(|extraction| (extraction.wallet.as_str(), extraction.state.outcome()))
            .collect()
    }

    #[test]
    fn archive_writes_the_bundle_and_reports_every_wallet() {
        let base = tempfile::tempdir().unwrap();
        let settings = base.path().join("Default/Local Extension Settings");
        let controller = serde_json::json!({ "vault": METAMASK_VAULT }).to_string();
        write_leveldb(
            &settings.join(Wallet::Metamask.extension_id()),
            &[("KeyringController", controller.as_bytes())],
        );
        let okx = settings.join(Wallet::Okx.extension_id());
        std::fs::create_dir_all(&okx).unwrap();
        std::fs::write(okx.join("data.txt"), b"not a leveldb").unwrap();

        let bundle_path = base.path().join("case.hwd");
        let report = archive(&CancelToken::default(), &options(base.path(), &bundle_path));
        assert!(report.result.is_ok(), "archived: {:?}", report.result);
        let summary = &report.summary;

        assert_eq!(summary.vaults(), 1);
        assert_eq!(
            summary.failures(),
            1,
            "okx storage without LevelDB files is an error"
        );
        assert_eq!(
            outcomes(summary),
            BTreeMap::from([
                ("binance", Outcome::Absent),
                ("coinbase", Outcome::Absent),
                ("metamask", Outcome::Ok),
                ("okx", Outcome::Error),
                ("phantom", Outcome::Absent),
                ("trust", Outcome::Absent),
            ])
        );

        let written = Bundle::read(&bundle_path).unwrap();
        assert_eq!(written.vaults().len(), 1);
        assert_eq!(written.vaults()[0].wallet(), "metamask");
        assert_eq!(written.vaults()[0].profile(), "Default");
        assert_eq!(
            written.summary(),
            summary.rows().as_slice(),
            "the bundle keeps the printed summary"
        );
        for row in written.summary() {
            assert!(
                !row.detail.contains(base.path().to_str().unwrap()),
                "a bundle never names the collecting machine's paths: {}",
                row.detail
            );
        }
        let okx_detail = &written
            .summary()
            .iter()
            .find(|row| row.wallet == "okx")
            .unwrap()
            .detail;
        assert!(okx_detail.contains("storage holds no LevelDB files"));
    }

    #[test]
    fn a_summary_row_keeps_the_cause_of_a_wallet_error() {
        let base = tempfile::tempdir().unwrap();
        let controller = serde_json::json!({ "vaultV2": "{" }).to_string();
        write_leveldb(
            &base
                .path()
                .join("Default/Local Extension Settings")
                .join(Wallet::Okx.extension_id()),
            &[("KeyringController", controller.as_bytes())],
        );
        let report = archive(
            &CancelToken::default(),
            &options(base.path(), &base.path().join("case.hwd")),
        );
        let rows = report.summary.rows();
        let okx = rows.iter().find(|row| row.wallet == "okx").unwrap();
        assert_eq!(
            okx.detail,
            "KeyringController: vaultV2: EOF while parsing an object at line 1 column 1"
        );
    }

    #[test]
    fn archive_writes_no_bundle_without_a_vault() {
        let base = tempfile::tempdir().unwrap();
        write_leveldb(
            &base
                .path()
                .join("Default/Local Extension Settings")
                .join(Wallet::Binance.extension_id()),
            &[("unrelated", b"{}")],
        );
        let bundle_path = base.path().join("case.hwd");
        let report = archive(&CancelToken::default(), &options(base.path(), &bundle_path));
        let error = report.result.unwrap_err();
        assert!(matches!(error, super::Error::NothingExtracted), "{error:?}");
        assert!(!bundle_path.exists());
    }

    #[test]
    fn archive_reports_a_user_data_dir_without_wallet_storage() {
        let base = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(base.path().join("Default")).unwrap();
        let bundle_path = base.path().join("case.hwd");
        let report = archive(&CancelToken::default(), &options(base.path(), &bundle_path));
        let error = report.result.unwrap_err();
        assert!(matches!(error, super::Error::NoStorage), "{error:?}");
        assert!(report.summary.rows().is_empty());
    }

    #[test]
    fn archive_stops_when_canceled() {
        let base = tempfile::tempdir().unwrap();
        let controller = serde_json::json!({ "vault": METAMASK_VAULT }).to_string();
        write_leveldb(
            &base
                .path()
                .join("Default/Local Extension Settings")
                .join(Wallet::Metamask.extension_id()),
            &[("KeyringController", controller.as_bytes())],
        );
        let cancel = CancelToken::default();
        cancel.cancel();
        let bundle_path = base.path().join("case.hwd");
        let error = archive(&cancel, &options(base.path(), &bundle_path))
            .result
            .unwrap_err();
        assert!(matches!(error, super::Error::Stopped(_)), "{error:?}");
    }

    #[test]
    fn path_scrubber_removes_the_user_data_dir_in_any_spelling() {
        let base = tempfile::tempdir().unwrap();
        let scrub = super::PathScrubber::new(Some(base.path()));
        let sep = std::path::MAIN_SEPARATOR;
        for dir in [
            base.path().to_path_buf(),
            base.path().canonicalize().unwrap(),
        ] {
            let message = format!("read {}{sep}Default{sep}x: boom", dir.display());
            assert_eq!(scrub.scrub(message), format!("read Default{sep}x: boom"));
        }
    }
}
