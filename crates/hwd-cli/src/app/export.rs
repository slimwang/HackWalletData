use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

use serde::Serialize;
use zeroize::Zeroizing;

use hwd_core::bundle::{Record, VaultId};
use hwd_core::{Password, Phrase};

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
pub struct RecoveredMnemonic<'a> {
    pub record: &'a Record,
    pub password: &'a Password,
    pub phrase: &'a Phrase,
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

#[derive(Serialize)]
struct JsonRow<'a> {
    #[serde(flatten)]
    row: Row<'a>,
    password: &'a str,
}

impl<'a> RecoveredMnemonic<'a> {
    fn view(&self) -> Row<'a> {
        Row {
            vault_id: self.record.id(),
            wallet: self.record.wallet(),
            browser: self.record.browser(),
            profile: self.record.profile(),
            mnemonic: self.phrase.as_str(),
        }
    }
}

pub fn write_mnemonics(
    dir: &Path,
    format: Format,
    rows: &[RecoveredMnemonic<'_>],
) -> Result<(), Error> {
    let data = match format {
        Format::Json => {
            let views: Vec<_> = rows
                .iter()
                .map(|row| JsonRow {
                    row: row.view(),
                    password: row.password.as_str(),
                })
                .collect();
            let mut bytes = Zeroizing::new(Vec::new());
            serde_json::to_writer_pretty(&mut *bytes, &views).map_err(Error::Encode)?;
            bytes.push(b'\n');
            bytes
        }
        Format::Csv => Zeroizing::new(encode_csv(rows)?),
    };
    std::fs::create_dir_all(dir).map_err(|source| Error::CreateDir {
        path: dir.to_owned(),
        source,
    })?;
    hwd_core::fs::write_new(&mnemonic_path(dir, format), &data)?;
    Ok(())
}

fn encode_csv(rows: &[RecoveredMnemonic<'_>]) -> Result<Vec<u8>, Error> {
    let mut writer = csv::Writer::from_writer(Vec::new());
    for row in rows {
        writer.serialize(row.view()).map_err(Error::Csv)?;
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
    use hwd_core::bundle::Record;
    use hwd_core::{Password, Phrase};

    const PASSWORD: &str = " alpha\"beta\\gamma\t ";

    struct Fixture {
        record: Record,
        password: Password,
        phrase: Phrase,
    }

    impl Fixture {
        fn new() -> Self {
            Self {
                record: record(
                    "metamask",
                    METAMASK_FORMAT,
                    serde_json::json!({"data": "x"}),
                ),
                password: Password::new(PASSWORD.to_owned()),
                phrase: Phrase::new(Zeroizing::new("alpha beta gamma".to_owned())),
            }
        }

        fn row(&self) -> RecoveredMnemonic<'_> {
            RecoveredMnemonic {
                record: &self.record,
                password: &self.password,
                phrase: &self.phrase,
            }
        }
    }

    #[test]
    fn writes_mnemonics_with_passwords_as_json_and_refuses_to_overwrite() {
        let dir = tempfile::tempdir().unwrap();
        let fixture = Fixture::new();
        let rows = [fixture.row()];
        write_mnemonics(dir.path(), Format::Json, &rows).unwrap();
        let path = mnemonic_path(dir.path(), Format::Json);
        let text = std::fs::read_to_string(&path).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(parsed[0]["wallet"], "metamask");
        assert_eq!(parsed[0]["mnemonic"], "alpha beta gamma");
        assert_eq!(parsed[0]["password"], PASSWORD);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;

            assert_eq!(path.metadata().unwrap().permissions().mode() & 0o077, 0);
        }
        let error = write_mnemonics(dir.path(), Format::Json, &rows).unwrap_err();
        assert!(matches!(error, Error::Write(_)), "{error:?}");
    }

    #[test]
    fn writes_mnemonics_without_passwords_as_csv() {
        let dir = tempfile::tempdir().unwrap();
        write_mnemonics(dir.path(), Format::Csv, &[Fixture::new().row()]).unwrap();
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
