use aes_gcm::aead::Aead;
use aes_gcm::aes::Aes256;
use aes_gcm::aes::cipher::consts::U16;
use aes_gcm::{AesGcm, KeyInit, Nonce};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use hwd_core::storage::Storage;
use hwd_core::storage::StorageKind;
use pbkdf2::pbkdf2_hmac_array;
use serde_json::{Value, json};
use sha2::{Sha256, Sha512};

pub(crate) const MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
pub(crate) const SALT: &[u8] = b"0123456789abcdef0123456789abcdef";
pub(crate) const IV: &[u8] = b"0123456789abcdef";

pub(crate) fn keyring_json(keyring_type: &str, mnemonic: &Value) -> Vec<u8> {
    serde_json::to_vec(&json!([{ "type": keyring_type, "data": { "mnemonic": mnemonic } }]))
        .unwrap()
}

pub(crate) fn pbkdf2_vault(password: &str, plaintext: &[u8], iterations: u32) -> Value {
    let key = pbkdf2_hmac_array::<Sha256, 32>(password.as_bytes(), SALT, iterations);
    sealed_vault(&key, plaintext, &json!({ "iterations": iterations }))
}

/// `pbkdf2_vault` under a PBKDF2-SHA512 key, which the key metadata names.
pub(crate) fn pbkdf2_sha512_vault(password: &str, plaintext: &[u8], iterations: u32) -> Value {
    let key = pbkdf2_hmac_array::<Sha512, 32>(password.as_bytes(), SALT, iterations);
    sealed_vault(
        &key,
        plaintext,
        &json!({ "hash": "SHA-512", "iterations": iterations }),
    )
}

fn sealed_vault(key: &[u8; 32], plaintext: &[u8], params: &Value) -> Value {
    let cipher = <AesGcm<Aes256, U16>>::new_from_slice(key).unwrap();
    let nonce = Nonce::<U16>::try_from(IV).unwrap();
    let ciphertext = cipher.encrypt(&nonce, plaintext).unwrap();
    json!({
        "data": STANDARD.encode(ciphertext),
        "iv": STANDARD.encode(IV),
        "salt": STANDARD.encode(SALT),
        "keyMetadata": { "algorithm": "PBKDF2", "params": params },
    })
}

pub(crate) fn write_db(entries: &[(&str, &[u8])]) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let options = rusty_leveldb::Options {
        create_if_missing: true,
        ..Default::default()
    };
    let mut db = rusty_leveldb::DB::open(dir.path(), options).unwrap();
    for (key, value) in entries {
        db.put(key.as_bytes(), value).unwrap();
    }
    db.close().unwrap();
    dir
}

pub(crate) fn open_settings(dir: &tempfile::TempDir) -> Storage<'_> {
    Storage::open(dir.path(), StorageKind::LocalExtensionSettings).unwrap()
}

/// The error and each of its sources, joined as the archive summary prints them.
pub(crate) fn chain(error: &dyn std::error::Error) -> String {
    std::iter::successors(Some(error), |error| error.source())
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(": ")
}
