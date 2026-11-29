use hwd_core::crypto::passworder;
use hwd_core::storage::Storage;
use hwd_core::storage::StorageKind;
use hwd_core::vault::{AuthenticationMethod, Description, ParamSource};
use serde_json::Value;

use crate::{Error, Extracted, KeyringVault, WalletSpec, require_pbkdf2, unquote};

const STORAGE_KEY: &str = "keyring-vault";
const HD_KEYRING: &str = "hd";

const FORMAT: &str = "binance-keyring-vault-v1";

pub(crate) const SPEC: WalletSpec = WalletSpec {
    name: "binance",
    extension_id: "cadiboklkpojfamcoggejbbdjcoiljjk",
    storage_kind: StorageKind::LocalExtensionSettings,
    format: FORMAT,
    read_formats: &[FORMAT],
    binds_to_device: false,
    extract,
    decode_vault: |raw| parse(raw).map(crate::boxed),
};

pub(crate) type Vault = KeyringVault;

pub(crate) fn parse(raw: &Value) -> Result<Vault, Error> {
    let ciphertext = passworder::Ciphertext::parse(raw).map_err(Error::vault)?;
    require_pbkdf2(&ciphertext)?;
    let description = Description {
        authentication: AuthenticationMethod::Password,
        layers: vec![ciphertext.layer("vault", ParamSource::Recorded)],
        details: None,
    };
    Ok(KeyringVault::new(ciphertext, description, Some(HD_KEYRING)))
}

pub(crate) fn extract(storage: &Storage<'_>) -> Result<Extracted, Error> {
    let Some(value) = storage
        .get(STORAGE_KEY.as_bytes())
        .map_err(|source| Error::read(STORAGE_KEY, source))?
    else {
        return Err(Error::not_found("no keyring-vault entry"));
    };
    let stored: Value =
        serde_json::from_slice(&value).map_err(|source| Error::parse(STORAGE_KEY, source))?;
    let raw = unquote(stored).map_err(|source| Error::parse(STORAGE_KEY, source))?;
    parse(&raw)?;
    Ok(Extracted {
        vaults: vec![raw],
        skipped: Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use hwd_core::crypto::mnemonic::NoValidMnemonic;
    use hwd_core::vault::{
        AuthenticationMethod, Cipher, CipherAlgorithm, Description, Kdf, KdfParams, Layer,
        ParamSource, SealedVault, UnlockError,
    };
    use serde_json::{Value, json};

    use super::parse;
    use crate::Wallet;
    use crate::testsupport::{
        IV, MNEMONIC, SALT, keyring_json, open_settings, pbkdf2_vault, write_db,
    };

    fn vault(password: &str, iterations: u32) -> Value {
        pbkdf2_vault(password, &keyring_json("hd", &json!(MNEMONIC)), iterations)
    }

    #[test]
    fn unlock_and_describe() {
        let parsed = parse(&vault("correct password", 600_000)).unwrap();
        assert_eq!(
            parsed.unlock("correct password").unwrap()[0].as_str(),
            MNEMONIC
        );
        assert_eq!(
            parsed.description(),
            &Description {
                authentication: AuthenticationMethod::Password,
                layers: vec![Layer {
                    name: "vault".to_owned(),
                    kdf: Kdf {
                        params: KdfParams::Pbkdf2Sha256 {
                            iterations: 600_000
                        },
                        salt_bytes: SALT.len(),
                        key_bytes: 32,
                        params_source: ParamSource::Recorded,
                    },
                    cipher: Some(Cipher {
                        algorithm: CipherAlgorithm::Aes256Gcm,
                        nonce_bytes: IV.len(),
                        data_bytes: keyring_json("hd", &json!(MNEMONIC)).len() + 16,
                    }),
                }],
                details: None,
            }
        );
    }

    #[test]
    fn unlock_rejects_a_wrong_password() {
        let error = parse(&vault("correct", 1000))
            .unwrap()
            .unlock("wrong")
            .unwrap_err();
        assert!(matches!(error, UnlockError::Rejected), "{error:?}");
    }

    #[test]
    fn unlock_reads_only_hd_keyrings() {
        let plaintext = serde_json::to_vec(&json!([
            { "type": "privateKey", "data": { "mnemonic": "legal winner thank year wave sausage worth useful legal winner thank yellow" } },
            { "type": "hd", "data": { "mnemonic": MNEMONIC.bytes().map(u64::from).collect::<Vec<_>>() } },
        ]))
        .unwrap();
        let phrases = parse(&pbkdf2_vault("pw", &plaintext, 1000))
            .unwrap()
            .unlock("pw")
            .unwrap();
        assert_eq!(phrases.len(), 1);
        assert_eq!(phrases[0].as_str(), MNEMONIC);
    }

    #[test]
    fn unlock_rejects_an_invalid_mnemonic() {
        let plaintext = keyring_json(
            "hd",
            &json!(
                "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon"
            ),
        );
        let error = parse(&pbkdf2_vault("pw", &plaintext, 1000))
            .unwrap()
            .unlock("pw")
            .unwrap_err();
        let UnlockError::Failed(source) = error else {
            panic!("expected Failed, got {error:?}");
        };
        assert!(source.downcast_ref::<NoValidMnemonic>().is_some());
    }

    #[test]
    fn parse_requires_pbkdf2_metadata() {
        let mut vault = vault("pw", 1000);
        for metadata in [
            Value::Null,
            json!({ "algorithm": "scrypt", "params": { "iterations": 1000 } }),
            json!({ "algorithm": "PBKDF2", "params": {} }),
        ] {
            vault
                .as_object_mut()
                .unwrap()
                .insert("keyMetadata".to_owned(), metadata.clone());
            assert!(parse(&vault).is_err(), "accepted keyMetadata {metadata:?}");
        }
    }

    #[test]
    fn extract_reads_a_quoted_vault() {
        let quoted = serde_json::to_vec(&Value::String(vault("pw", 600_000).to_string())).unwrap();
        let dir = write_db(&[("keyring-vault", &quoted)]);
        let extracted = Wallet::Binance.extract(&open_settings(&dir)).unwrap();
        assert_eq!(extracted.vaults.len(), 1);
        let phrases = Wallet::Binance
            .decode_vault(Wallet::Binance.format(), &extracted.vaults[0])
            .unwrap()
            .unlock("pw")
            .unwrap();
        assert_eq!(phrases[0].as_str(), MNEMONIC);
    }

    #[test]
    fn extract_reports_not_found_without_the_key() {
        let dir = write_db(&[("other-key", b"{}")]);
        let error = Wallet::Binance.extract(&open_settings(&dir)).unwrap_err();
        assert!(error.is_not_found());
    }
}
