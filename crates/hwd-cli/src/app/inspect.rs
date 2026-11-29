use std::path::Path;

use hwd_core::bundle::{Bundle, Record, SummaryRow};
use hwd_core::vault::Description;

use crate::app::{Error, LoadedRecord, VaultError};

#[derive(Debug)]
pub struct Inspection {
    pub schema_version: u32,
    pub tool_version: String,
    pub vaults: Vec<InspectedVault>,
    pub summary: Vec<SummaryRow>,
}

impl Inspection {
    pub fn unparsed(&self) -> usize {
        self.vaults
            .iter()
            .filter(|vault| vault.description.is_err())
            .count()
    }
}

#[derive(Debug)]
pub struct InspectedVault {
    pub record: Record,
    pub description: Result<Description, VaultError>,
}

pub fn inspect(bundle_path: &Path) -> Result<Inspection, Error> {
    let bundle = Bundle::read(bundle_path)?;
    let inspection = Inspection {
        schema_version: bundle.schema_version(),
        tool_version: bundle.tool_version().to_owned(),
        summary: bundle.summary().to_vec(),
        vaults: bundle
            .into_vaults()
            .into_iter()
            .map(LoadedRecord::new)
            .map(describe)
            .collect(),
    };
    if !inspection.vaults.is_empty() && inspection.unparsed() == inspection.vaults.len() {
        return Err(Error::NothingParsed);
    }
    Ok(inspection)
}

fn describe(loaded: LoadedRecord) -> InspectedVault {
    let description = loaded.decode().map(|sealed| sealed.description().clone());
    InspectedVault {
        record: loaded.record,
        description,
    }
}

#[cfg(test)]
mod tests {
    use hwd_core::bundle::Bundle;

    use super::inspect;
    use crate::testsupport::{METAMASK_FORMAT, METAMASK_VAULT, UNLOCKABLE_VAULT, record};

    #[test]
    fn inspect_refuses_a_vault_format_this_build_cannot_read() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("case.hwd");
        let vaults = vec![
            record(
                "metamask",
                METAMASK_FORMAT,
                serde_json::from_str(UNLOCKABLE_VAULT).unwrap(),
            ),
            record(
                "metamask",
                "metamask-keyring-controller-vault-v2",
                serde_json::from_str(METAMASK_VAULT).unwrap(),
            ),
        ];
        Bundle::new("test".to_owned(), vaults, Vec::new())
            .write(&path)
            .unwrap();

        let inspection = inspect(&path).unwrap();
        assert!(inspection.vaults[0].description.is_ok());
        let Err(error) = &inspection.vaults[1].description else {
            panic!("decoded a vault of a format this build cannot read");
        };
        assert!(
            error.to_string().contains(
                r#"format "metamask-keyring-controller-vault-v2" is not supported by this build"#
            ),
            "{error}"
        );
    }
}
