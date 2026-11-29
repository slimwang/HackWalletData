mod jcs;
mod record;

use std::collections::HashSet;
use std::fmt;
use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::browser::Browser;

pub use record::{Origin, ParseVaultIdError, Record, VaultId};

pub const SCHEMA_VERSION: u32 = 1;

const MAX_BYTES: u64 = 64 << 20;

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Bundle {
    schema_version: u32,
    tool_version: String,
    created_at: jiff::Timestamp,
    vaults: Vec<Record>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    summary: Vec<SummaryRow>,
}

impl Bundle {
    pub fn new(tool_version: String, vaults: Vec<Record>, summary: Vec<SummaryRow>) -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            tool_version,
            created_at: jiff::Timestamp::now(),
            vaults,
            summary,
        }
    }

    pub fn read(path: &Path) -> Result<Self, Error> {
        let data = read_at_most(path)?;
        let raw: RawBundle = serde_json::from_slice(&data).map_err(Error::Decode)?;
        let mut vaults = Vec::with_capacity(raw.vaults.len());
        for record in raw.vaults {
            vaults.push(record.into_record()?);
        }
        let bundle = Self {
            schema_version: raw.schema_version,
            tool_version: raw.tool_version,
            created_at: raw.created_at,
            vaults,
            summary: raw.summary,
        };
        bundle.validate()?;
        Ok(bundle)
    }

    pub fn write(&self, path: &Path) -> Result<(), Error> {
        self.validate()?;
        let mut data = serde_json::to_vec_pretty(self).map_err(Error::Encode)?;
        data.push(b'\n');
        crate::fs::write_new(path, &data)?;
        Ok(())
    }

    pub fn schema_version(&self) -> u32 {
        self.schema_version
    }

    pub fn tool_version(&self) -> &str {
        &self.tool_version
    }

    pub fn vaults(&self) -> &[Record] {
        &self.vaults
    }

    pub fn summary(&self) -> &[SummaryRow] {
        &self.summary
    }

    pub fn into_vaults(self) -> Vec<Record> {
        self.vaults
    }

    fn validate(&self) -> Result<(), Error> {
        if self.schema_version != SCHEMA_VERSION {
            return Err(Error::UnsupportedSchema(self.schema_version));
        }
        if self.vaults.is_empty() {
            return Err(Error::NoVaults);
        }
        let mut seen = HashSet::with_capacity(self.vaults.len());
        for record in &self.vaults {
            if !seen.insert(record.id()) {
                return Err(Error::DuplicateId(record.id().to_string()));
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Outcome {
    Ok,
    Partial,
    Absent,
    Error,
}

impl fmt::Display for Outcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Ok => "ok",
            Self::Partial => "partial",
            Self::Absent => "absent",
            Self::Error => "error",
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SummaryRow {
    pub browser: Browser,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub profile: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub wallet: String,
    pub outcome: Outcome,
    pub vaults: usize,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detail: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skipped: Vec<String>,
}

impl SummaryRow {
    pub fn dir_failure(browser: Browser, detail: String) -> Self {
        Self {
            browser,
            profile: String::new(),
            wallet: String::new(),
            outcome: Outcome::Error,
            vaults: 0,
            detail,
            skipped: Vec::new(),
        }
    }
}

#[derive(Deserialize)]
struct RawBundle {
    #[serde(default)]
    schema_version: u32,
    #[serde(default)]
    tool_version: String,
    created_at: jiff::Timestamp,
    #[serde(default)]
    vaults: Vec<RawRecord>,
    #[serde(default)]
    summary: Vec<SummaryRow>,
}

#[derive(Deserialize)]
struct RawRecord {
    id: VaultId,
    #[serde(default)]
    wallet: String,
    #[serde(default)]
    browser: String,
    #[serde(default)]
    profile: String,
    #[serde(default)]
    format: String,
    #[serde(default)]
    raw_vault: serde_json::Value,
}

impl RawRecord {
    fn into_record(self) -> Result<Record, Error> {
        if self.wallet.is_empty() || self.format.is_empty() {
            return Err(Error::MissingIdentity);
        }
        let record = Record::new(
            Origin {
                wallet: self.wallet,
                browser: self.browser,
                profile: self.profile,
                format: self.format,
            },
            self.raw_vault,
        );
        if record.id() != self.id {
            return Err(Error::IdMismatch(self.id.to_string()));
        }
        Ok(record)
    }
}

fn read_at_most(path: &Path) -> Result<Vec<u8>, Error> {
    let file = File::open(path).map_err(|source| Error::Open {
        path: path.to_owned(),
        source,
    })?;
    let mut data = Vec::new();
    file.take(MAX_BYTES + 1)
        .read_to_end(&mut data)
        .map_err(|source| Error::Read {
            path: path.to_owned(),
            source,
        })?;
    if data.len() as u64 > MAX_BYTES {
        return Err(Error::TooLarge {
            path: path.to_owned(),
        });
    }
    Ok(data)
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("open {}", path.display())]
    Open {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("read {}", path.display())]
    Read {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("{}: larger than {} bytes, which no .hwd bundle is", path.display(), MAX_BYTES)]
    TooLarge { path: PathBuf },
    #[error("invalid .hwd JSON")]
    Decode(#[source] serde_json::Error),
    #[error("encode .hwd JSON")]
    Encode(#[source] serde_json::Error),
    #[error("unsupported .hwd schema version {0}")]
    UnsupportedSchema(u32),
    #[error(".hwd contains no vault records")]
    NoVaults,
    #[error("duplicate vault ID {0}")]
    DuplicateId(String),
    #[error("vault record is missing identity fields")]
    MissingIdentity,
    #[error("vault {0} does not match its contents")]
    IdMismatch(String),
    #[error(transparent)]
    Write(#[from] crate::fs::Error),
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::{Browser, Bundle, Error, Origin, Outcome, Record, SummaryRow};

    #[test]
    fn summary_row_serializes_browser_and_outcome_as_lowercase() {
        let row = SummaryRow {
            browser: Browser::Chrome,
            profile: "Default".to_owned(),
            wallet: "metamask".to_owned(),
            outcome: Outcome::Ok,
            vaults: 1,
            detail: String::new(),
            skipped: Vec::new(),
        };
        assert_eq!(
            serde_json::to_string(&row).unwrap(),
            r#"{"browser":"chrome","profile":"Default","wallet":"metamask","outcome":"ok","vaults":1}"#
        );
    }

    const RAW_VAULT: &str = r#"{"data":"AAEC+/9=","iv":"q83v","salt":"3q2+7w==","keyMetadata":{"algorithm":"PBKDF2","params":{"iterations":600000}}}"#;
    const VALID_ID: &str = "vault-0cec53ea43294b3d";

    fn bundle_json(id: &str, wallet: &str) -> String {
        format!(
            r#"{{"schema_version":1,"tool_version":"test","created_at":"2026-01-01T00:00:00Z","vaults":[{{"id":"{id}","wallet":"{wallet}","browser":"chrome","profile":"Default","format":"metamask-keyring-controller-vault-v1","raw_vault":{RAW_VAULT}}}]}}"#
        )
    }

    fn read(json: &str) -> Result<Bundle, Error> {
        let mut file = tempfile::NamedTempFile::new().unwrap();
        file.write_all(json.as_bytes()).unwrap();
        Bundle::read(file.path())
    }

    #[test]
    fn reads_a_valid_bundle() {
        let bundle = read(&bundle_json(VALID_ID, "metamask")).unwrap();
        assert_eq!(bundle.vaults().len(), 1);
        assert_eq!(bundle.vaults()[0].wallet(), "metamask");
        assert_eq!(bundle.vaults()[0].id().to_string(), VALID_ID);
    }

    #[test]
    fn rejects_a_mismatched_id() {
        let error = read(&bundle_json("vault-0000000000000000", "metamask")).unwrap_err();
        assert!(matches!(error, Error::IdMismatch(_)), "{error:?}");
    }

    #[test]
    fn rejects_missing_identity() {
        let error = read(&bundle_json(VALID_ID, "")).unwrap_err();
        assert!(matches!(error, Error::MissingIdentity), "{error:?}");
    }

    #[test]
    fn rejects_an_unsupported_schema() {
        let json = bundle_json(VALID_ID, "metamask")
            .replace("\"schema_version\":1", "\"schema_version\":2");
        let error = read(&json).unwrap_err();
        assert!(matches!(error, Error::UnsupportedSchema(2)), "{error:?}");
    }

    #[test]
    fn rejects_an_empty_bundle() {
        let json = r#"{"schema_version":1,"tool_version":"t","created_at":"2026-01-01T00:00:00Z","vaults":[]}"#;
        let error = read(json).unwrap_err();
        assert!(matches!(error, Error::NoVaults), "{error:?}");
    }

    #[test]
    fn write_round_trips_and_refuses_to_overwrite() {
        let record = Record::new(
            Origin {
                wallet: "metamask".to_owned(),
                browser: "chrome".to_owned(),
                profile: "Default".to_owned(),
                format: "metamask-keyring-controller-vault-v1".to_owned(),
            },
            serde_json::from_str(RAW_VAULT).unwrap(),
        );
        let bundle = Bundle::new("test".to_owned(), vec![record], Vec::new());
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("out.hwd");
        bundle.write(&path).unwrap();
        let read_back = Bundle::read(&path).unwrap();
        assert_eq!(read_back.vaults().len(), 1);
        assert_eq!(read_back.vaults()[0].id().to_string(), VALID_ID);
        let error = bundle.write(&path).unwrap_err();
        assert!(matches!(error, Error::Write(_)), "{error:?}");
    }
}
