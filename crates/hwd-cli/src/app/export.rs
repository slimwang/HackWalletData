use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

use serde::Serialize;
use zeroize::Zeroizing;

use hwd_core::Phrase;
use hwd_core::bundle::VaultId;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Format {
    Json,
    Csv,
}

impl Format {
    pub const ALL: [Self; 2] = [Self::Json, Self::Csv];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Csv => "csv",
        }
    }
}

impl fmt::Display for Format {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug)]
pub struct RecoveredMnemonic {
    pub vault_id: VaultId,
    pub wallet: String,
    pub browser: String,
    pub profile: String,
    pub phrase: Phrase,
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("mkdir {}", path.display())]
    CreateDir {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error(transparent)]
    Write(#[from] hwd_core::fs::Error),
    #[error("encode mnemonics")]
    Encode(#[source] serde_json::Error),
    #[error("write CSV")]
    Csv(#[source] csv::Error),
    #[error(transparent)]
    Io(#[from] io::Error),
}

pub fn mnemonic_path(dir: &Path, format: Format) -> PathBuf {
    dir.join(format!("mnemonic.{format}"))
}

#[derive(Serialize)]
struct Row<'a> {
    vault_id: VaultId,
    wallet: &'a str,
    browser: &'a str,
    profile: &'a str,
    mnemonic: &'a str,
}

pub fn write_mnemonics(
    dir: &Path,
    format: Format,
    rows: &[RecoveredMnemonic],
) -> Result<(), Error> {
    let views: Vec<Row<'_>> = rows
        .iter()
        .map(|row| Row {
            vault_id: row.vault_id,
            wallet: &row.wallet,
            browser: &row.browser,
            profile: &row.profile,
            mnemonic: row.phrase.as_str(),
        })
        .collect();
    let data = Zeroizing::new(match format {
        Format::Json => {
            let mut bytes = serde_json::to_vec_pretty(&views).map_err(Error::Encode)?;
            bytes.push(b'\n');
            bytes
        }
        Format::Csv => encode_csv(&views)?,
    });
    std::fs::create_dir_all(dir).map_err(|source| Error::CreateDir {
        path: dir.to_owned(),
        source,
    })?;
    hwd_core::fs::write_new(&mnemonic_path(dir, format), &data)?;
    Ok(())
}

fn encode_csv(rows: &[Row<'_>]) -> Result<Vec<u8>, Error> {
    let mut writer = csv::Writer::from_writer(Vec::new());
    for row in rows {
        writer.serialize(row).map_err(Error::Csv)?;
    }
    writer
        .into_inner()
        .map_err(|error| Error::Io(error.into_error()))
}

#[cfg(test)]
mod tests {
    use zeroize::Zeroizing;

    use super::{Error, Format, RecoveredMnemonic, mnemonic_path, write_mnemonics};
    use crate::testsupport::{METAMASK_FORMAT, record};
    use hwd_core::Phrase;

    fn row(mnemonic: &str) -> RecoveredMnemonic {
        let record = record(
            "metamask",
            METAMASK_FORMAT,
            serde_json::json!({"data": "x"}),
        );
        RecoveredMnemonic {
            vault_id: record.id(),
            wallet: record.wallet().to_owned(),
            browser: record.browser().to_owned(),
            profile: record.profile().to_owned(),
            phrase: Phrase::new(Zeroizing::new(mnemonic.to_owned())),
        }
    }

    #[test]
    fn writes_mnemonics_as_json_and_refuses_to_overwrite() {
        let dir = tempfile::tempdir().unwrap();
        let rows = [row("alpha beta gamma")];
        write_mnemonics(dir.path(), Format::Json, &rows).unwrap();
        let text = std::fs::read_to_string(mnemonic_path(dir.path(), Format::Json)).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(parsed[0]["wallet"], "metamask");
        assert_eq!(parsed[0]["mnemonic"], "alpha beta gamma");
        let error = write_mnemonics(dir.path(), Format::Json, &rows).unwrap_err();
        assert!(matches!(error, Error::Write(_)), "{error:?}");
    }

    #[test]
    fn writes_mnemonics_as_csv() {
        let dir = tempfile::tempdir().unwrap();
        write_mnemonics(dir.path(), Format::Csv, &[row("alpha beta gamma")]).unwrap();
        let text = std::fs::read_to_string(mnemonic_path(dir.path(), Format::Csv)).unwrap();
        let mut lines = text.lines();
        assert_eq!(
            lines.next().unwrap(),
            "vault_id,wallet,browser,profile,mnemonic"
        );
        assert!(
            lines
                .next()
                .unwrap()
                .ends_with(",metamask,chrome,Default,alpha beta gamma")
        );
    }
}
