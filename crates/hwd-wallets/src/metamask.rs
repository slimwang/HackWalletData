use hwd_core::crypto::passworder;
use hwd_core::storage::Storage;
use hwd_core::storage::StorageKind;
use hwd_core::vault::{AuthenticationMethod, Description, ParamSource};
use serde_json::Value;

use crate::{Error, Extracted, KeyringVault, WalletSpec, unquote};

const LEGACY_ITERATIONS: u32 = 10_000;
const STORAGE_KEYS: [&str; 2] = ["KeyringController", "data"];

const FORMAT: &str = "metamask-keyring-controller-vault-v1";

pub(crate) const SPEC: WalletSpec = WalletSpec {
    name: "metamask",
    extension_id: "nkbihfbeogaeaoehlefnkodbefgpgknn",
    storage_kind: StorageKind::LocalExtensionSettings,
    format: FORMAT,
    read_formats: &[FORMAT],
    binds_to_device: false,
    extract,
    decode_vault: |raw| parse(raw).map(crate::boxed),
};

pub(crate) type Vault = KeyringVault;

pub(crate) fn parse(raw: &Value) -> Result<Vault, Error> {
    let mut ciphertext = passworder::Ciphertext::parse(raw).map_err(Error::vault)?;
    if let Some(algorithm) = ciphertext.algorithm()
        && !algorithm.eq_ignore_ascii_case("PBKDF2")
    {
        return Err(Error::unsupported_kdf(algorithm));
    }
    let params_source = if ciphertext.iterations() == 0 {
        ciphertext.set_iterations(LEGACY_ITERATIONS);
        ParamSource::Default
    } else {
        ParamSource::Recorded
    };
    let description = Description {
        authentication: AuthenticationMethod::Password,
        layers: vec![ciphertext.layer("vault", params_source)],
        details: None,
    };
    Ok(KeyringVault::new(ciphertext, description, None))
}

pub(crate) fn extract(storage: &Storage<'_>) -> Result<Extracted, Error> {
    let mut vaults = Vec::new();
    let mut skipped = Vec::new();
    for key in STORAGE_KEYS {
        let Some(value) = storage
            .get(key.as_bytes())
            .map_err(|source| Error::read(key, source))?
        else {
            continue;
        };
        match vault_from_value(key, &value) {
            Ok(Some(raw)) => vaults.push(raw),
            Ok(None) => {}
            Err(error) => skipped.push(error.context(key)),
        }
    }
    if vaults.is_empty() && skipped.is_empty() {
        return Err(Error::not_found("no KeyringController entry holds a vault"));
    }
    Ok(Extracted { vaults, skipped })
}

fn vault_from_value(key: &str, value: &[u8]) -> Result<Option<Value>, Error> {
    let stored: Value =
        serde_json::from_slice(value).map_err(|source| Error::parse("not valid JSON", source))?;
    let controller = if key == "data" {
        match stored.get("KeyringController") {
            Some(controller) if !controller.is_null() => controller.clone(),
            _ => return Ok(None),
        }
    } else {
        stored
    };
    let vault = match controller.get("vault") {
        Some(vault) if !vault.is_null() => vault,
        _ => return Ok(None),
    };
    let raw = unquote(vault.clone())
        .map_err(|source| Error::parse("stored vault is not valid JSON", source))?;
    parse(&raw)?;
    Ok(Some(raw))
}

#[cfg(test)]
mod tests {
    use hwd_core::crypto::mnemonic::NoValidMnemonic;
    use hwd_core::vault::{
        AuthenticationMethod, Cipher, CipherAlgorithm, Description, Kdf, KdfParams, Layer,
        ParamSource, SealedVault, UnlockError,
    };
    use serde_json::json;

    use super::parse;
    use crate::Wallet;
    use crate::testsupport::{
        IV, MNEMONIC, SALT, chain, keyring_json, open_settings, pbkdf2_vault, write_db,
    };

    fn keyring(mnemonic: &serde_json::Value) -> Vec<u8> {
        keyring_json("HD Key Tree", mnemonic)
    }

    #[test]
    fn unlock_recovers_the_mnemonic_from_text() {
        let vault = pbkdf2_vault("correct horse", &keyring(&json!(MNEMONIC)), 1000);
        let phrases = parse(&vault).unwrap().unlock("correct horse").unwrap();
        assert_eq!(phrases[0].as_str(), MNEMONIC);
    }

    #[test]
    fn unlock_recovers_the_mnemonic_from_byte_array() {
        let bytes: Vec<u64> = MNEMONIC.bytes().map(u64::from).collect();
        let vault = pbkdf2_vault("correct horse", &keyring(&json!(bytes)), 1000);
        let phrases = parse(&vault).unwrap().unlock("correct horse").unwrap();
        assert_eq!(phrases[0].as_str(), MNEMONIC);
    }

    #[test]
    fn unlock_rejects_a_wrong_password() {
        let vault = pbkdf2_vault("correct", &keyring(&json!(MNEMONIC)), 1000);
        let error = parse(&vault).unwrap().unlock("wrong").unwrap_err();
        assert!(matches!(error, UnlockError::Rejected), "{error:?}");
    }

    #[test]
    fn unlock_rejects_an_invalid_mnemonic() {
        let vault = pbkdf2_vault("password", &keyring(&json!("not a valid mnemonic")), 1000);
        let error = parse(&vault).unwrap().unlock("password").unwrap_err();
        let UnlockError::Failed(source) = error else {
            panic!("expected Failed, got {error:?}");
        };
        assert!(source.downcast_ref::<NoValidMnemonic>().is_some());
    }

    #[test]
    fn describe_reports_the_vault_layer() {
        let plaintext = keyring(&json!(MNEMONIC));
        let vault = pbkdf2_vault("password", &plaintext, 600_000);
        let expected = Description {
            authentication: AuthenticationMethod::Password,
            layers: vec![Layer {
                name: "vault".to_owned(),
                kdf: Kdf {
                    params: KdfParams::Pbkdf2Sha256 {
                        iterations: 600_000,
                    },
                    salt_bytes: SALT.len(),
                    key_bytes: 32,
                    params_source: ParamSource::Recorded,
                },
                cipher: Some(Cipher {
                    algorithm: CipherAlgorithm::Aes256Gcm,
                    nonce_bytes: IV.len(),
                    data_bytes: plaintext.len() + 16,
                }),
            }],
            details: None,
        };
        assert_eq!(parse(&vault).unwrap().description(), &expected);
    }

    #[test]
    fn describe_defaults_the_iterations_when_absent() {
        let mut vault = pbkdf2_vault("password", &keyring(&json!(MNEMONIC)), 10_000);
        vault.as_object_mut().unwrap().remove("keyMetadata");
        let described = parse(&vault).unwrap();
        let layer = &described.description().layers[0];
        assert_eq!(
            layer.kdf.params,
            KdfParams::Pbkdf2Sha256 { iterations: 10_000 }
        );
        assert_eq!(layer.kdf.params_source, ParamSource::Default);
    }

    #[test]
    fn extract_reads_the_keyring_controller_vault() {
        let vault = pbkdf2_vault("password", &keyring(&json!(MNEMONIC)), 600_000);
        let controller = serde_json::to_vec(&json!({ "vault": vault.to_string() })).unwrap();
        let dir = write_db(&[("KeyringController", &controller)]);
        let extracted = Wallet::Metamask.extract(&open_settings(&dir)).unwrap();
        assert_eq!(extracted.vaults.len(), 1);
        let phrases = Wallet::Metamask
            .decode_vault(Wallet::Metamask.format(), &extracted.vaults[0])
            .unwrap()
            .unlock("password")
            .unwrap();
        assert_eq!(phrases[0].as_str(), MNEMONIC);
    }

    #[test]
    fn extract_reads_the_vault_from_the_data_state() {
        let vault = pbkdf2_vault("password", &keyring(&json!(MNEMONIC)), 600_000);
        let state = json!({ "KeyringController": { "vault": vault.to_string() } }).to_string();
        let dir = write_db(&[("data", state.as_bytes())]);
        let extracted = Wallet::Metamask.extract(&open_settings(&dir)).unwrap();
        assert_eq!(extracted.vaults.len(), 1);
    }

    #[test]
    fn extract_reports_not_found_without_a_vault() {
        let dir = write_db(&[("KeyringController", b"{}")]);
        let error = Wallet::Metamask.extract(&open_settings(&dir)).unwrap_err();
        assert!(error.is_not_found());
    }

    #[test]
    fn extract_reports_an_unreadable_key_beside_the_vault_it_found() {
        let vault = pbkdf2_vault("password", &keyring(&json!(MNEMONIC)), 600_000);
        let state = json!({ "KeyringController": { "vault": vault.to_string() } }).to_string();
        let dir = write_db(&[("KeyringController", b"{"), ("data", state.as_bytes())]);
        let extracted = Wallet::Metamask.extract(&open_settings(&dir)).unwrap();
        assert_eq!(extracted.vaults.len(), 1);
        assert_eq!(
            chain(&extracted.skipped[0]),
            "KeyringController: not valid JSON: EOF while parsing an object at line 1 column 1"
        );
    }

    #[test]
    fn extract_skips_an_unparsable_vault_instead_of_failing() {
        let mut vault = pbkdf2_vault("password", &keyring(&json!(MNEMONIC)), 600_000);
        vault.as_object_mut().unwrap().remove("salt");
        let controller = serde_json::to_vec(&json!({ "vault": vault.to_string() })).unwrap();
        let dir = write_db(&[("KeyringController", &controller)]);
        let extracted = Wallet::Metamask.extract(&open_settings(&dir)).unwrap();
        assert!(extracted.vaults.is_empty());
        assert!(
            chain(&extracted.skipped[0]).starts_with("KeyringController: parse vault JSON: "),
            "{:?}",
            extracted.skipped
        );
    }
}
