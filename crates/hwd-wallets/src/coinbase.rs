use aes_gcm::aead::Aead;
use aes_gcm::aes::Aes256;
use aes_gcm::aes::cipher::consts::U12;
use aes_gcm::{AesGcm, KeyInit, Nonce};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use hwd_core::crypto::mnemonic;
use hwd_core::storage::indexeddb;
use hwd_core::storage::{Entry, Storage, StorageKind};
use hwd_core::vault::{
    AuthenticationMethod, Cipher, CipherAlgorithm, Description, Kdf, KdfParams, Layer, ParamSource,
    SealedVault, UnlockError,
};
use pbkdf2::pbkdf2_hmac_array;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::{Error, Extracted, WalletSpec};

const SECRETS_KEY_NAME: &str = "secrets-id";
const MNEMONIC_ACCOUNT_PREFIX: &str = "mnemonic/";
const VALUE_MARKER: &[u8] = b"\"\x05value\"";
const ITERATIONS: u32 = 300_000;
const SALT_BYTES: usize = 32;
const IV_BYTES: usize = 12;
const KEY_BYTES: usize = 32;

const FORMAT: &str = "coinbase-indexeddb-secrets-v1";

pub(crate) const SPEC: WalletSpec = WalletSpec {
    name: "coinbase",
    extension_id: "hnfanknocfeofbddgcijnmhnfnkdnaad",
    storage_kind: StorageKind::IndexedDb,
    format: FORMAT,
    read_formats: &[FORMAT],
    binds_to_device: false,
    extract,
    decode_vault: |raw| parse(raw).map(crate::boxed),
};

#[derive(Serialize, Deserialize)]
struct Envelope {
    entry_key_base64: String,
    entry_value_base64: String,
}

pub(crate) fn extract(storage: &Storage<'_>) -> Result<Extracted, Error> {
    let entries = storage
        .entries()
        .map_err(|source| Error::read("IndexedDB", source))?;
    collect(&entries)
}

fn collect(entries: &[Entry]) -> Result<Extracted, Error> {
    let mut vaults = Vec::new();
    let mut skipped = Vec::new();
    for entry in entries {
        if !is_secrets_entry_key(&entry.key) || find_subslice(&entry.value, VALUE_MARKER).is_none()
        {
            continue;
        }
        let raw = serde_json::to_value(Envelope {
            entry_key_base64: STANDARD.encode(&entry.key),
            entry_value_base64: STANDARD.encode(&entry.value),
        })
        .map_err(|source| Error::parse("encode coinbase vault", source))?;
        match parse(&raw) {
            Ok(_) => vaults.push(raw),
            Err(error) => skipped.push(error),
        }
    }
    if vaults.is_empty() && skipped.is_empty() {
        return Err(Error::not_found("no secrets-id entry"));
    }
    Ok(Extracted { vaults, skipped })
}

#[derive(Debug)]
pub(crate) struct Vault {
    secrets: Vec<Secret>,
    description: Description,
}

#[derive(Debug)]
struct Secret {
    account_id: String,
    data: Vec<u8>,
    salt: Vec<u8>,
    iv: Vec<u8>,
}

impl SealedVault for Vault {
    fn description(&self) -> &Description {
        &self.description
    }

    fn unlock(&self, password: &str) -> Result<Vec<Zeroizing<String>>, UnlockError> {
        let mut accounts = 0;
        let mut phrases = Vec::new();
        for secret in &self.secrets {
            if !secret.holds_mnemonic() {
                continue;
            }
            accounts += 1;
            if let Some(plaintext) = secret.open(password) {
                phrases.push(Zeroizing::new(
                    String::from_utf8_lossy(&plaintext).into_owned(),
                ));
            }
        }
        if accounts == 0 {
            return Err(UnlockError::failed(NoMnemonicAccount));
        }
        if phrases.is_empty() {
            return Err(UnlockError::Rejected);
        }
        mnemonic::valid_phrases(phrases).map_err(UnlockError::failed)
    }
}

impl Secret {
    fn holds_mnemonic(&self) -> bool {
        is_mnemonic_account(&self.account_id)
    }

    fn open(&self, password: &str) -> Option<Vec<u8>> {
        let key = Zeroizing::new(pbkdf2_hmac_array::<Sha256, KEY_BYTES>(
            password.as_bytes(),
            &self.salt,
            ITERATIONS,
        ));
        let cipher = <AesGcm<Aes256, U12>>::new_from_slice(&key[..]).ok()?;
        let nonce = Nonce::<U12>::try_from(self.iv.as_slice()).ok()?;
        cipher.decrypt(&nonce, self.data.as_slice()).ok()
    }
}

fn is_mnemonic_account(account_id: &str) -> bool {
    account_id.starts_with(MNEMONIC_ACCOUNT_PREFIX)
}

pub(crate) fn parse(raw: &Value) -> Result<Vault, Error> {
    let envelope: Envelope = serde_json::from_value(raw.clone())
        .map_err(|source| Error::parse("parse vault envelope", source))?;
    let key = STANDARD
        .decode(&envelope.entry_key_base64)
        .map_err(|source| Error::decode("decode IndexedDB key", source))?;
    if !is_secrets_entry_key(&key) {
        return Err(Error::malformed("IndexedDB entry is not secrets-id"));
    }
    let value = STANDARD
        .decode(&envelope.entry_value_base64)
        .map_err(|source| Error::decode("decode IndexedDB value", source))?;
    let encoded = secrets_json(&value)?;
    let accounts: serde_json::Map<String, Value> =
        serde_json::from_slice(&encoded).map_err(|source| Error::parse("parse secrets", source))?;
    if accounts.is_empty() {
        return Err(Error::malformed("secrets entry is empty"));
    }
    let mut ids: Vec<&String> = accounts.keys().collect();
    ids.sort();
    let mut secrets = Vec::new();
    for id in ids {
        match parse_secret(id, &accounts[id]) {
            Ok(secret) => secrets.push(secret),
            Err(error) if is_mnemonic_account(id) => return Err(error),
            Err(_) => {}
        }
    }
    let description = describe(accounts.len(), &secrets);
    Ok(Vault {
        secrets,
        description,
    })
}

#[derive(Deserialize)]
struct SecretJson {
    #[serde(default)]
    mnemonic: String,
    #[serde(default)]
    secret: String,
    salt: Value,
    #[serde(rename = "passwordIv")]
    password_iv: Value,
}

fn parse_secret(account_id: &str, raw: &Value) -> Result<Secret, Error> {
    let encoded: SecretJson = serde_json::from_value(raw.clone())
        .map_err(|source| Error::parse("parse secret", source))?;
    let ciphertext = if encoded.mnemonic.is_empty() {
        &encoded.secret
    } else {
        &encoded.mnemonic
    };
    let data = STANDARD
        .decode(ciphertext)
        .ok()
        .filter(|data| data.len() >= 16);
    let data = data
        .ok_or_else(|| Error::malformed(format!("invalid encrypted secret for {account_id:?}")))?;
    let salt = decode_bytes(&encoded.salt)
        .filter(|salt| salt.len() == SALT_BYTES)
        .ok_or_else(|| Error::malformed(format!("invalid salt for {account_id:?}")))?;
    let iv = decode_bytes(&encoded.password_iv)
        .filter(|iv| iv.len() == IV_BYTES)
        .ok_or_else(|| Error::malformed(format!("invalid passwordIv for {account_id:?}")))?;
    Ok(Secret {
        account_id: account_id.to_owned(),
        data,
        salt,
        iv,
    })
}

fn decode_bytes(value: &Value) -> Option<Vec<u8>> {
    match value {
        Value::String(encoded) => STANDARD.decode(encoded).ok(),
        Value::Array(_) => serde_json::from_value(value.clone()).ok(),
        _ => None,
    }
}

fn describe(accounts: usize, secrets: &[Secret]) -> Description {
    let counts = SecretCounts {
        encrypted_secrets: accounts,
        mnemonic_secrets: secrets
            .iter()
            .filter(|secret| secret.holds_mnemonic())
            .count(),
    };
    Description {
        authentication: AuthenticationMethod::Password,
        layers: vec![Layer {
            name: "secret".to_owned(),
            kdf: Kdf {
                params: KdfParams::Pbkdf2Sha256 {
                    iterations: ITERATIONS,
                },
                salt_bytes: SALT_BYTES,
                key_bytes: KEY_BYTES,
                params_source: ParamSource::Assumed,
            },
            cipher: Some(Cipher {
                algorithm: CipherAlgorithm::Aes256Gcm,
                nonce_bytes: IV_BYTES,
                data_bytes: 0,
            }),
        }],
        details: Some(serde_json::to_value(counts).expect("secret counts always serialize")),
    }
}

#[derive(Serialize)]
struct SecretCounts {
    encrypted_secrets: usize,
    mnemonic_secrets: usize,
}

fn secrets_idb_key() -> Vec<u8> {
    let name = indexeddb::string_key(SECRETS_KEY_NAME);
    indexeddb::array_key(&[name.as_slice()])
}

fn is_secrets_entry_key(key: &[u8]) -> bool {
    let Some((prefix, encoded)) = indexeddb::KeyPrefix::decode(key) else {
        return false;
    };
    prefix.database_id != 0
        && prefix.object_store_id != 0
        && prefix.index_id == indexeddb::OBJECT_STORE_DATA_INDEX_ID
        && encoded == secrets_idb_key()
}

fn secrets_json(value: &[u8]) -> Result<Vec<u8>, Error> {
    let mut search_at = 0;
    while search_at < value.len() {
        let Some(index) = find_subslice(&value[search_at..], VALUE_MARKER) else {
            break;
        };
        let length_at = search_at + index + VALUE_MARKER.len();
        let after_marker = &value[length_at..];
        if let Some((length, rest)) = indexeddb::take_uvarint(after_marker) {
            let start = length_at + (after_marker.len() - rest.len());
            if let Ok(length) = usize::try_from(length)
                && let Some(end) = start.checked_add(length)
                && let Some(candidate) = value.get(start..end)
                && let Ok(object) =
                    serde_json::from_slice::<serde_json::Map<String, Value>>(candidate)
                && !object.is_empty()
            {
                return Ok(candidate.to_vec());
            }
        }
        search_at = length_at;
    }
    Err(Error::malformed(
        "IndexedDB entry holds no supported secrets value",
    ))
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

#[derive(Debug, thiserror::Error)]
#[error("vault holds no mnemonic account")]
struct NoMnemonicAccount;

#[cfg(test)]
mod tests {
    use aes_gcm::aead::Aead;
    use aes_gcm::aes::Aes256;
    use aes_gcm::aes::cipher::consts::U12;
    use aes_gcm::{AesGcm, KeyInit, Nonce};
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD;
    use hwd_core::crypto::mnemonic::NoValidMnemonic;
    use hwd_core::storage::indexeddb;
    use hwd_core::vault::{CipherAlgorithm, KdfParams, ParamSource, SealedVault, UnlockError};
    use pbkdf2::pbkdf2_hmac_array;
    use serde_json::{Map, Value, json};
    use sha2::Sha256;

    use hwd_core::storage::Entry;

    use super::{ITERATIONS, VALUE_MARKER, collect, parse, secrets_idb_key};
    use crate::testsupport::{MNEMONIC, chain};

    fn secrets_key() -> Vec<u8> {
        secrets_key_in(2)
    }

    fn secrets_key_in(database_id: u8) -> Vec<u8> {
        let mut key = vec![
            0,
            database_id,
            12,
            u8::try_from(indexeddb::OBJECT_STORE_DATA_INDEX_ID).unwrap(),
        ];
        key.extend(secrets_idb_key());
        key
    }

    fn seal(password: &str, salt: &[u8], iv: &[u8], plaintext: &[u8]) -> Vec<u8> {
        let key = pbkdf2_hmac_array::<Sha256, 32>(password.as_bytes(), salt, ITERATIONS);
        let cipher = <AesGcm<Aes256, U12>>::new_from_slice(&key).unwrap();
        let nonce = Nonce::<U12>::try_from(iv).unwrap();
        cipher.encrypt(&nonce, plaintext).unwrap()
    }

    fn byte_array(bytes: &[u8]) -> Value {
        Value::Array(bytes.iter().map(|&byte| Value::from(byte)).collect())
    }

    fn accounts(password: &str, plaintexts: &[(&str, &str)]) -> Vec<u8> {
        let mut map = Map::new();
        for (index, (account_id, plaintext)) in plaintexts.iter().enumerate() {
            let index = u8::try_from(index).unwrap();
            let salt: Vec<u8> = (0..32)
                .map(|i| index.wrapping_add(i).wrapping_add(1))
                .collect();
            let iv: Vec<u8> = (0..12)
                .map(|i| index.wrapping_add(i).wrapping_add(41))
                .collect();
            let ciphertext = seal(password, &salt, &iv, plaintext.as_bytes());
            map.insert(
                (*account_id).to_owned(),
                json!({
                    "mnemonic": STANDARD.encode(ciphertext),
                    "salt": byte_array(&salt),
                    "passwordIv": byte_array(&iv),
                }),
            );
        }
        serde_json::to_vec(&Value::Object(map)).unwrap()
    }

    fn value(secrets: &[u8]) -> Vec<u8> {
        let mut value = vec![0xff, 0x15, 0x6f];
        value.extend_from_slice(VALUE_MARKER);
        let mut length = secrets.len() as u64;
        loop {
            let mut byte = (length & 0x7f) as u8;
            length >>= 7;
            if length != 0 {
                byte |= 0x80;
            }
            value.push(byte);
            if length == 0 {
                break;
            }
        }
        value.extend_from_slice(secrets);
        value.extend_from_slice(&[0x7b, 0x01]);
        value
    }

    fn envelope(password: &str, plaintexts: &[(&str, &str)]) -> Value {
        json!({
            "entry_key_base64": STANDARD.encode(secrets_key()),
            "entry_value_base64": STANDARD.encode(value(&accounts(password, plaintexts))),
        })
    }

    #[test]
    fn unlock_and_describe() {
        let parsed = parse(&envelope(
            "correct password",
            &[
                ("mnemonic/ETH/0x1234", MNEMONIC),
                ("mnemonic/SOL/0x5678", MNEMONIC),
                ("privateKey/0x9abc", "not a phrase"),
            ],
        ))
        .unwrap();

        assert_eq!(
            parsed.unlock("correct password").unwrap()[0].as_str(),
            MNEMONIC
        );

        let layer = &parsed.description().layers[0];
        assert_eq!(layer.name, "secret");
        assert_eq!(
            layer.kdf.params,
            KdfParams::Pbkdf2Sha256 {
                iterations: ITERATIONS
            }
        );
        assert_eq!(layer.kdf.params_source, ParamSource::Assumed);
        assert_eq!(layer.cipher.unwrap().algorithm, CipherAlgorithm::Aes256Gcm);
        assert_eq!(layer.cipher.unwrap().nonce_bytes, 12);
        assert_eq!(
            parsed.description().details,
            Some(json!({ "encrypted_secrets": 3, "mnemonic_secrets": 2 }))
        );
    }

    #[test]
    fn unlock_rejects_a_wrong_password() {
        let parsed = parse(&envelope("correct", &[("mnemonic/ETH/0x1234", MNEMONIC)])).unwrap();
        let error = parsed.unlock("wrong").unwrap_err();
        assert!(matches!(error, UnlockError::Rejected), "{error:?}");
    }

    #[test]
    fn unlock_rejects_an_invalid_mnemonic() {
        let bad = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon";
        let parsed = parse(&envelope("pw", &[("mnemonic/ETH/0x1234", bad)])).unwrap();
        let UnlockError::Failed(source) = parsed.unlock("pw").unwrap_err() else {
            panic!("expected Failed");
        };
        assert!(source.downcast_ref::<NoValidMnemonic>().is_some());
    }

    #[test]
    fn unlock_needs_a_mnemonic_account() {
        let parsed = parse(&envelope("pw", &[("privateKey/0x9abc", "key")])).unwrap();
        let error = parsed.unlock("pw").unwrap_err();
        assert!(!matches!(error, UnlockError::Rejected));
        assert!(matches!(error, UnlockError::Failed(_)), "{error:?}");
    }

    #[test]
    fn secrets_json_rejects_an_overflowing_length_without_panicking() {
        let mut value = Vec::from(VALUE_MARKER);
        value.extend_from_slice(&[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01]);
        assert!(super::secrets_json(&value).is_err());
    }

    #[test]
    fn parse_rejects_a_non_secrets_key() {
        let mut env = envelope("pw", &[("mnemonic/ETH/0x1234", MNEMONIC)]);
        env.as_object_mut().unwrap().insert(
            "entry_key_base64".to_owned(),
            Value::from(STANDARD.encode(b"not the secrets key")),
        );
        assert!(parse(&env).is_err());
    }

    #[test]
    fn collect_skips_a_secrets_record_it_cannot_parse_beside_one_it_can() {
        let entries = [
            Entry {
                key: secrets_key_in(2).into(),
                value: value(&accounts("pw", &[("mnemonic/ETH/0x1234", MNEMONIC)])).into(),
            },
            Entry {
                key: secrets_key_in(3).into(),
                value: value(b"not json").into(),
            },
        ];
        let extracted = collect(&entries).unwrap();
        assert_eq!(extracted.vaults.len(), 1);
        assert_eq!(
            chain(&extracted.skipped[0]),
            "IndexedDB entry holds no supported secrets value"
        );
    }
}
