//! Fixtures shared by the pipeline tests and, through `testsupport`, the unit tests.
#![cfg(test)]

use std::path::Path;

use hwd_core::bundle::{Origin, Record};

/// The public BIP-39 test vector, sealed in [`UNLOCKABLE_VAULT`] under [`TEST_PASSWORD`].
pub(crate) const TEST_PHRASE: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
pub(crate) const TEST_PASSWORD: &str = "correct horse battery staple";
pub(crate) const METAMASK_FORMAT: &str = "metamask-keyring-controller-vault-v1";
/// A MetaMask vault with one PBKDF2 iteration, so unlocking it costs nothing.
pub(crate) const UNLOCKABLE_VAULT: &str = r#"{"data":"D146A7Cv4oT19x0eknxRiYR+0LbIHiPohbIOeMhwe7s+yKzy9RVo70bCAaGgIDeFxtPl/Sye7oggFiUJ7YgtKk9+tJ5+8yeRtK1qEN+204umsiPom3iH1ITi+kMtnvy/LntHiHYznJkKhhxO7JoQn/iRws5WrDUYGBR6VNn9AYoVmTglSaFrOI+2CvkD5foC0GhvZ3tQ3VrwjciN","iv":"MDEyMzQ1Njc4OWFiY2RlZg==","salt":"MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=","keyMetadata":{"algorithm":"PBKDF2","params":{"iterations":1}}}"#;

pub(crate) fn write_leveldb(dir: &Path, entries: &[(&str, &[u8])]) {
    std::fs::create_dir_all(dir).unwrap();
    let options = rusty_leveldb::Options {
        create_if_missing: true,
        ..Default::default()
    };
    let mut db = rusty_leveldb::DB::open(dir, options).unwrap();
    for (key, value) in entries {
        db.put(key.as_bytes(), value).unwrap();
    }
    db.close().unwrap();
}

/// A record of `wallet`'s vault in `format`, collected from Chrome's `Default` profile.
pub(crate) fn record(wallet: &str, format: &str, raw: serde_json::Value) -> Record {
    Record::new(
        Origin {
            wallet: wallet.to_owned(),
            browser: "chrome".to_owned(),
            profile: "Default".to_owned(),
            format: format.to_owned(),
        },
        raw,
    )
}
