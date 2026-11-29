use std::collections::BTreeMap;

use aes::Aes128;
use ctr::Ctr128BE;
use ctr::cipher::{KeyIvInit, StreamCipher};
use hwd_core::crypto::{mnemonic, passworder};
use hwd_core::storage::Storage;
use hwd_core::storage::StorageKind;
use hwd_core::vault::{
    AuthenticationMethod, Cipher, CipherAlgorithm, Description, Kdf, KdfParams, Layer, ParamSource,
    SealedVault, UnlockError,
};
use pbkdf2::pbkdf2_hmac;
use scrypt::{Params, scrypt};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::Sha512;
use sha3::{Digest, Keccak256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::{Error, Extracted, WalletSpec, fail, prefixed_key, unquote};

const PASSWORD_KDF_KEY: &str = "trust:pbkdf2";
const VAULT_KEY: &str = "trust:vault";
const WALLET_LIST_PREFIX: &str = "trust:wallets:";
const STORE_KEY: &str = "trust:store";
const PASSKEY_VAULT_KEY: &str = "passkey:vault";
const PASSKEY_KDF_KEY: &str = "trust:passkeys:pbkdf2";
const STORED_KEY_FIELDS: [&str; 3] = ["id", "type", "crypto"];
const DEFAULT_PASSWORD_ITERATIONS: u32 = 20_000;
const PASSWORD_KEY_BYTES: usize = 512;
const VAULT_ITERATIONS: u32 = 10_000;
const STORED_KEY_TYPE_MNEMONIC: &str = "mnemonic";
const STORED_KEY_TYPE_PRIVATE_KEY: &str = "private-key";

const FORMAT: &str = "trust-wallet-extension-v2";

pub(crate) const SPEC: WalletSpec = WalletSpec {
    name: "trust",
    extension_id: "egjidjbpglichdcondbcbdnbeeppgdph",
    storage_kind: StorageKind::LocalExtensionSettings,
    format: FORMAT,
    read_formats: &[FORMAT],
    binds_to_device: false,
    extract,
    decode_vault: |raw| parse(raw).map(crate::boxed),
};

#[derive(Debug)]
pub(crate) struct Vault {
    password_salt: Vec<u8>,
    password_iterations: u32,
    ciphertext: passworder::Ciphertext,
    wallet_lists: BTreeMap<String, Vec<String>>,
    stored_keys: BTreeMap<String, StoredKey>,
    description: Description,
}

#[derive(Debug)]
struct StoredKey {
    id: String,
    key_type: String,
    ciphertext: Vec<u8>,
    iv: Vec<u8>,
    salt: Vec<u8>,
    mac: Vec<u8>,
    n: u32,
    r: u32,
    p: u32,
    dk_len: usize,
}

#[derive(Serialize, Deserialize)]
struct Envelope {
    entries: Map<String, Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    passkey_active: Option<bool>,
}

impl SealedVault for Vault {
    fn description(&self) -> &Description {
        &self.description
    }

    fn unlock(&self, password: &str) -> Result<Vec<Zeroizing<String>>, UnlockError> {
        if self.description.authentication == AuthenticationMethod::WebAuthnPlatform {
            return Err(UnlockError::Unsupported(
                AuthenticationMethod::WebAuthnPlatform,
            ));
        }
        let unlock_secret =
            derive_unlock_secret(password, &self.password_salt, self.password_iterations);
        let wallet_ids = self.wallet_ids(&unlock_secret)?;
        let phrases = self.stored_key_phrases(password, &unlock_secret, &wallet_ids)?;
        mnemonic::valid_phrases(phrases).map_err(UnlockError::failed)
    }
}

impl Vault {
    fn wallet_ids(&self, unlock_secret: &str) -> Result<Vec<String>, UnlockError> {
        #[derive(Deserialize)]
        struct State {
            #[serde(rename = "vaultId")]
            vault_id: String,
            #[serde(rename = "walletIdsKey")]
            wallet_ids_key: String,
        }
        let plaintext = self.ciphertext.open(unlock_secret)?;
        let state: State = serde_json::from_slice(&plaintext).map_err(UnlockError::failed)?;
        if state.vault_id.is_empty()
            || state.wallet_ids_key != format!("{WALLET_LIST_PREFIX}{}", state.vault_id)
        {
            return Err(fail("decrypted vault identity is invalid"));
        }
        if let Some(ids) = self.wallet_lists.get(&state.wallet_ids_key) {
            return Ok(ids.clone());
        }
        let ids = every_wallet_id(&self.wallet_lists);
        if ids.is_empty() {
            return Err(fail(format!(
                "decrypted vault names missing wallet list {:?}",
                state.wallet_ids_key
            )));
        }
        Ok(ids)
    }

    fn stored_key_phrases(
        &self,
        password: &str,
        unlock_secret: &str,
        wallet_ids: &[String],
    ) -> Result<Vec<Zeroizing<String>>, UnlockError> {
        let mut secret = Zeroizing::new(unlock_secret.to_owned());
        let mut legacy: Option<Zeroizing<String>> = None;
        let mut phrases = Vec::new();
        for id in wallet_ids {
            let key = self
                .stored_keys
                .get(id)
                .ok_or_else(|| fail(format!("wallet list names missing StoredKey {id:?}")))?;
            if !key.holds_mnemonic() {
                continue;
            }
            let plaintext = match key.decrypt(&secret) {
                Ok(plaintext) => plaintext,
                Err(StoredKeyError::Mac(_))
                    if self.password_iterations != DEFAULT_PASSWORD_ITERATIONS =>
                {
                    let legacy_secret = legacy
                        .get_or_insert_with(|| {
                            derive_unlock_secret(
                                password,
                                &self.password_salt,
                                DEFAULT_PASSWORD_ITERATIONS,
                            )
                        })
                        .clone();
                    let plaintext = key.decrypt(&legacy_secret).map_err(UnlockError::failed)?;
                    secret = legacy_secret;
                    plaintext
                }
                Err(error) => return Err(UnlockError::failed(error)),
            };
            phrases.push(Zeroizing::new(
                String::from_utf8_lossy(&plaintext).into_owned(),
            ));
        }
        Ok(phrases)
    }
}

fn derive_unlock_secret(password: &str, salt: &[u8], iterations: u32) -> Zeroizing<String> {
    let mut derived = Zeroizing::new(vec![0u8; PASSWORD_KEY_BYTES]);
    pbkdf2_hmac::<Sha512>(password.as_bytes(), salt, iterations, &mut derived);
    Zeroizing::new(format!("0x{}", hex::encode(&derived[..])))
}

impl StoredKey {
    fn holds_mnemonic(&self) -> bool {
        self.key_type == STORED_KEY_TYPE_MNEMONIC
    }

    fn decrypt(&self, password: &str) -> Result<Zeroizing<Vec<u8>>, StoredKeyError> {
        let params = u8::try_from(self.n.trailing_zeros())
            .ok()
            .and_then(|log_n| Params::new(log_n, self.r, self.p).ok())
            .expect("validated scrypt params");
        let mut derived = Zeroizing::new(vec![0u8; self.dk_len]);
        scrypt(password.as_bytes(), &self.salt, &params, &mut derived)
            .expect("validated scrypt output length");
        let mut mac = Keccak256::new();
        mac.update(&derived[16..32]);
        mac.update(&self.ciphertext);
        if !bool::from(mac.finalize().as_slice().ct_eq(&self.mac)) {
            return Err(StoredKeyError::Mac(self.id.clone()));
        }
        let mut plaintext = Zeroizing::new(self.ciphertext.clone());
        let mut cipher = Ctr128BE::<Aes128>::new_from_slices(&derived[..16], &self.iv)
            .expect("validated key and iv lengths");
        cipher.apply_keystream(&mut plaintext);
        Ok(plaintext)
    }

    fn layer(&self) -> Layer {
        Layer {
            name: format!("stored_key:{}", self.id),
            kdf: Kdf {
                params: KdfParams::Scrypt {
                    n: self.n,
                    r: self.r,
                    p: self.p,
                },
                salt_bytes: self.salt.len(),
                key_bytes: self.dk_len,
                params_source: ParamSource::Recorded,
            },
            cipher: Some(Cipher {
                algorithm: CipherAlgorithm::Aes128Ctr,
                nonce_bytes: self.iv.len(),
                data_bytes: self.ciphertext.len(),
            }),
        }
    }
}

#[derive(Debug, thiserror::Error)]
enum StoredKeyError {
    #[error("StoredKey {0:?} MAC verification failed")]
    Mac(String),
}

pub(crate) fn extract(storage: &Storage<'_>) -> Result<Extracted, Error> {
    let mut collector = Collector {
        storage,
        entries: Map::new(),
        skipped: Vec::new(),
    };
    collector.read_fixed_entries()?;
    if !collector.read_wallet_lists()? && !collector.skipped.is_empty() {
        return Ok(Extracted {
            vaults: Vec::new(),
            skipped: collector.skipped,
        });
    }
    let passkey_active = read_passkey_active(storage)?;
    let raw = serde_json::to_value(Envelope {
        entries: collector.entries,
        passkey_active,
    })
    .map_err(|source| Error::parse("encode trust vault", source))?;
    parse(&raw)?;
    Ok(Extracted {
        vaults: vec![raw],
        skipped: collector.skipped,
    })
}

struct Collector<'a> {
    storage: &'a Storage<'a>,
    entries: Map<String, Value>,
    skipped: Vec<Error>,
}

impl Collector<'_> {
    fn read_fixed_entries(&mut self) -> Result<(), Error> {
        for key in [PASSWORD_KDF_KEY, VAULT_KEY] {
            if !self.read_entry(key)? {
                return Err(Error::not_found(format!("no {key} entry")));
            }
        }
        for key in [PASSKEY_VAULT_KEY, PASSKEY_KDF_KEY] {
            self.read_entry(key)?;
        }
        Ok(())
    }

    fn read_entry(&mut self, key: &str) -> Result<bool, Error> {
        let Some(bytes) = self
            .storage
            .get(key.as_bytes())
            .map_err(|source| Error::read(key, source))?
        else {
            return Ok(false);
        };
        let value: Value = serde_json::from_slice(&bytes)
            .map_err(|source| Error::parse(format!("{key} is not valid JSON"), source))?;
        self.entries.insert(key.to_owned(), value);
        Ok(true)
    }

    /// Whether any wallet list was valid; an invalid one goes to `skipped`.
    fn read_wallet_lists(&mut self) -> Result<bool, Error> {
        let mut found = false;
        for entry in self
            .storage
            .entries()
            .map_err(|source| Error::read("wallet lists", source))?
        {
            let Some(key) = prefixed_key(&entry.key, WALLET_LIST_PREFIX) else {
                continue;
            };
            let listed = serde_json::from_slice::<Value>(&entry.value)
                .map_err(|source| {
                    Error::parse(format!("wallet list {key:?} is not valid JSON"), source)
                })
                .and_then(|value| wallet_list(&key, &value).map(|ids| (value, ids)));
            match listed {
                Ok((value, ids)) => {
                    found = true;
                    self.entries.insert(key.clone(), value);
                    self.read_stored_keys(&ids, &key)?;
                }
                Err(error) => self.skipped.push(error),
            }
        }
        Ok(found)
    }

    fn read_stored_keys(&mut self, wallet_ids: &[String], list_key: &str) -> Result<(), Error> {
        for id in wallet_ids {
            let stored = self
                .storage
                .get(id.as_bytes())
                .map_err(|source| Error::read(format!("StoredKey {id:?}"), source))?
                .ok_or_else(|| {
                    Error::malformed(format!("StoredKey {id:?} named by {list_key:?} is missing"))
                })?;
            let minimal = minimal_stored_key(&stored)
                .map_err(|error| error.context(format!("StoredKey {id:?}")))?;
            self.entries.insert(id.clone(), minimal);
        }
        Ok(())
    }
}

fn wallet_list(key: &str, value: &Value) -> Result<Vec<String>, Error> {
    let ids: Vec<String> = unquote(value.clone())
        .and_then(serde_json::from_value)
        .map_err(|source| {
            Error::parse(format!("wallet list {key:?} is not a list of IDs"), source)
        })?;
    if ids.is_empty() || ids.iter().any(String::is_empty) {
        return Err(Error::malformed(format!(
            "wallet list {key:?} is empty or holds an empty ID"
        )));
    }
    Ok(ids)
}

fn minimal_stored_key(bytes: &[u8]) -> Result<Value, Error> {
    let value: Value =
        serde_json::from_slice(bytes).map_err(|source| Error::parse("not valid JSON", source))?;
    let decoded =
        unquote(value).map_err(|source| Error::parse("quoted value is not valid JSON", source))?;
    let object = decoded
        .as_object()
        .ok_or_else(|| Error::malformed("not a JSON object"))?;
    let mut kept = Map::new();
    for field in STORED_KEY_FIELDS {
        if let Some(value) = object.get(field) {
            kept.insert(field.to_owned(), value.clone());
        }
    }
    Ok(Value::Object(kept))
}

fn read_passkey_active(storage: &Storage<'_>) -> Result<Option<bool>, Error> {
    let Some(bytes) = storage
        .get(STORE_KEY.as_bytes())
        .map_err(|source| Error::read(STORE_KEY, source))?
    else {
        return Ok(None);
    };
    Ok(store_names_passkey(&bytes))
}

fn store_names_passkey(bytes: &[u8]) -> Option<bool> {
    #[derive(Deserialize)]
    struct State {
        #[serde(default)]
        settings: Settings,
    }
    #[derive(Default, Deserialize)]
    struct Settings {
        #[serde(default, rename = "passkeyId")]
        passkey_id: Value,
    }
    let value: Value = serde_json::from_slice(bytes).ok()?;
    let decoded = unquote(value).ok()?;
    let persisted: Vec<Value> = serde_json::from_value(decoded).ok()?;
    let state: State = serde_json::from_value(persisted.get(2)?.clone()).ok()?;
    Some(match state.settings.passkey_id {
        Value::Null => false,
        Value::String(id) => !id.is_empty(),
        _ => true,
    })
}

pub(crate) fn parse(raw: &Value) -> Result<Vault, Error> {
    let envelope: Envelope = serde_json::from_value(raw.clone())
        .map_err(|source| Error::parse("parse vault envelope", source))?;
    if envelope.entries.is_empty() {
        return Err(Error::malformed("vault envelope holds no entries"));
    }
    let entries = &envelope.entries;
    let authentication = parse_authentication(entries, envelope.passkey_active)?;
    let password = parse_password_kdf(entries)?;
    let (ciphertext, vault_source) = parse_browser_vault(entries)?;
    let wallet_lists = parse_wallet_lists(entries)?;
    let stored_keys = parse_stored_keys(entries, &wallet_lists)?;
    let description = describe(
        authentication,
        &password,
        &ciphertext,
        vault_source,
        &wallet_lists,
        &stored_keys,
    );
    Ok(Vault {
        password_salt: password.salt,
        password_iterations: password.iterations,
        ciphertext,
        wallet_lists,
        stored_keys,
        description,
    })
}

fn parse_authentication(
    entries: &Map<String, Value>,
    passkey_active: Option<bool>,
) -> Result<AuthenticationMethod, Error> {
    let has_passkey_vault = entries.contains_key(PASSKEY_VAULT_KEY);
    let has_passkey_kdf = entries.contains_key(PASSKEY_KDF_KEY);
    if has_passkey_vault != has_passkey_kdf {
        return Err(Error::malformed("vault holds an incomplete passkey bridge"));
    }
    let known = passkey_active.is_some();
    let active = passkey_active.unwrap_or(false);
    if active && !has_passkey_vault {
        return Err(Error::malformed(
            "vault is missing the active passkey bridge",
        ));
    }
    if active || (!known && has_passkey_vault) {
        Ok(AuthenticationMethod::WebAuthnPlatform)
    } else {
        Ok(AuthenticationMethod::Password)
    }
}

struct PasswordKdf {
    salt: Vec<u8>,
    iterations: u32,
    params_source: ParamSource,
}

fn parse_password_kdf(entries: &Map<String, Value>) -> Result<PasswordKdf, Error> {
    #[derive(Deserialize)]
    struct PasswordKdfJson {
        salt: String,
        #[serde(default)]
        iterations: i64,
    }
    let value = required_entry(entries, PASSWORD_KDF_KEY)?;
    let kdf: PasswordKdfJson =
        serde_json::from_value(value).map_err(|source| Error::parse(PASSWORD_KDF_KEY, source))?;
    let salt = decode_hex(&kdf.salt)
        .filter(|salt| !salt.is_empty())
        .ok_or_else(|| Error::malformed("invalid password salt"))?;
    if kdf.iterations < 0 {
        return Err(Error::malformed(format!(
            "password iteration count {} is negative",
            kdf.iterations
        )));
    }
    let (iterations, params_source) = if kdf.iterations == 0 {
        (DEFAULT_PASSWORD_ITERATIONS, ParamSource::Default)
    } else {
        let iterations = u32::try_from(kdf.iterations).map_err(|_| {
            Error::malformed(format!(
                "password iteration count {} is out of range",
                kdf.iterations
            ))
        })?;
        (iterations, ParamSource::Recorded)
    };
    Ok(PasswordKdf {
        salt,
        iterations,
        params_source,
    })
}

fn parse_browser_vault(
    entries: &Map<String, Value>,
) -> Result<(passworder::Ciphertext, ParamSource), Error> {
    let value = required_entry(entries, VAULT_KEY)?;
    let mut ciphertext = passworder::Ciphertext::parse(&value).map_err(Error::vault)?;
    if ciphertext.iterations() != 0 {
        Ok((ciphertext, ParamSource::Recorded))
    } else {
        ciphertext.set_iterations(VAULT_ITERATIONS);
        Ok((ciphertext, ParamSource::Assumed))
    }
}

fn parse_wallet_lists(
    entries: &Map<String, Value>,
) -> Result<BTreeMap<String, Vec<String>>, Error> {
    let mut lists = BTreeMap::new();
    for (key, value) in entries {
        if key.starts_with(WALLET_LIST_PREFIX) {
            lists.insert(key.clone(), wallet_list(key, value)?);
        }
    }
    if lists.is_empty() {
        return Err(Error::malformed(format!("no {WALLET_LIST_PREFIX} entry")));
    }
    Ok(lists)
}

fn parse_stored_keys(
    entries: &Map<String, Value>,
    wallet_lists: &BTreeMap<String, Vec<String>>,
) -> Result<BTreeMap<String, StoredKey>, Error> {
    let mut stored_keys = BTreeMap::new();
    let mut has_mnemonic = false;
    for id in every_wallet_id(wallet_lists) {
        let value = entries
            .get(&id)
            .ok_or_else(|| Error::malformed(format!("wallet {id:?} has no StoredKey entry")))?;
        let decoded = unquote(value.clone()).map_err(|source| Error::parse(&id, source))?;
        let key = parse_stored_key(&id, &decoded)?;
        has_mnemonic = has_mnemonic || key.holds_mnemonic();
        stored_keys.insert(id, key);
    }
    if !has_mnemonic {
        return Err(Error::malformed("vault holds no mnemonic StoredKey"));
    }
    Ok(stored_keys)
}

fn parse_stored_key(storage_id: &str, raw: &Value) -> Result<StoredKey, Error> {
    #[derive(Deserialize)]
    struct StoredKeyJson {
        #[serde(default)]
        id: String,
        #[serde(rename = "type")]
        key_type: String,
        crypto: Crypto,
    }
    #[derive(Deserialize)]
    struct Crypto {
        cipher: String,
        ciphertext: String,
        cipherparams: CipherParams,
        kdf: String,
        kdfparams: ScryptParamsJson,
        mac: String,
    }
    #[derive(Deserialize)]
    struct CipherParams {
        iv: String,
    }
    #[derive(Deserialize)]
    struct ScryptParamsJson {
        dklen: i64,
        n: i64,
        p: i64,
        r: i64,
        salt: String,
    }

    let stored: StoredKeyJson = serde_json::from_value(raw.clone())
        .map_err(|source| Error::parse(format!("parse StoredKey {storage_id:?}"), source))?;
    if !stored.id.is_empty() && stored.id != storage_id {
        return Err(Error::malformed(format!(
            "StoredKey ID {:?} does not match its storage key {storage_id:?}",
            stored.id
        )));
    }
    if stored.key_type != STORED_KEY_TYPE_MNEMONIC && stored.key_type != STORED_KEY_TYPE_PRIVATE_KEY
    {
        return Err(Error::malformed(format!(
            "unsupported StoredKey type {:?}",
            stored.key_type
        )));
    }
    if stored.crypto.kdf != "scrypt" || stored.crypto.cipher != "aes-128-ctr" {
        return Err(Error::malformed(format!(
            "unsupported StoredKey KDF/cipher {:?}/{:?}",
            stored.crypto.kdf, stored.crypto.cipher
        )));
    }
    let kdf = stored.crypto.kdfparams;
    let (Ok(n), Ok(r), Ok(p)) = (
        u32::try_from(kdf.n),
        u32::try_from(kdf.r),
        u32::try_from(kdf.p),
    ) else {
        return Err(Error::malformed(format!(
            "unsupported scrypt parameters for StoredKey {storage_id:?}"
        )));
    };
    if !(kdf.dklen == 32 && n >= 2 && (n & (n - 1)) == 0 && r > 0 && p > 0) {
        return Err(Error::malformed(format!(
            "unsupported scrypt parameters for StoredKey {storage_id:?}"
        )));
    }
    let ciphertext = decode_hex(&stored.crypto.ciphertext)
        .filter(|ciphertext| !ciphertext.is_empty())
        .ok_or_else(|| {
            Error::malformed(format!("invalid ciphertext for StoredKey {storage_id:?}"))
        })?;
    let iv = decode_hex(&stored.crypto.cipherparams.iv)
        .filter(|iv| iv.len() == 16)
        .ok_or_else(|| Error::malformed(format!("invalid IV for StoredKey {storage_id:?}")))?;
    let salt = decode_hex(&kdf.salt)
        .ok_or_else(|| Error::malformed(format!("invalid salt for StoredKey {storage_id:?}")))?;
    let mac = decode_hex(&stored.crypto.mac)
        .filter(|mac| mac.len() == 32)
        .ok_or_else(|| Error::malformed(format!("invalid MAC for StoredKey {storage_id:?}")))?;
    Ok(StoredKey {
        id: storage_id.to_owned(),
        key_type: stored.key_type,
        ciphertext,
        iv,
        salt,
        mac,
        n,
        r,
        p,
        dk_len: 32,
    })
}

fn every_wallet_id(wallet_lists: &BTreeMap<String, Vec<String>>) -> Vec<String> {
    let mut ids = Vec::new();
    for list in wallet_lists.values() {
        for id in list {
            if !ids.contains(id) {
                ids.push(id.clone());
            }
        }
    }
    ids
}

fn required_entry(entries: &Map<String, Value>, key: &str) -> Result<Value, Error> {
    let value = entries
        .get(key)
        .ok_or_else(|| Error::malformed(format!("vault is missing {key}")))?;
    unquote(value.clone()).map_err(|source| Error::parse(key, source))
}

fn decode_hex(value: &str) -> Option<Vec<u8>> {
    hex::decode(value.strip_prefix("0x").unwrap_or(value)).ok()
}

fn describe(
    authentication: AuthenticationMethod,
    password: &PasswordKdf,
    ciphertext: &passworder::Ciphertext,
    vault_source: ParamSource,
    wallet_lists: &BTreeMap<String, Vec<String>>,
    stored_keys: &BTreeMap<String, StoredKey>,
) -> Description {
    let mut layers = vec![
        Layer {
            name: "unlock_secret".to_owned(),
            kdf: Kdf {
                params: KdfParams::Pbkdf2Sha512 {
                    iterations: password.iterations,
                },
                salt_bytes: password.salt.len(),
                key_bytes: PASSWORD_KEY_BYTES,
                params_source: password.params_source,
            },
            cipher: None,
        },
        ciphertext.layer("vault", vault_source),
    ];
    let mut infos = Vec::new();
    for (id, key) in stored_keys {
        layers.push(key.layer());
        infos.push(StoredKeyInfo {
            id: id.clone(),
            key_type: key.key_type.clone(),
        });
    }
    let details = WalletDetails {
        wallet_lists: wallet_lists.len(),
        stored_keys: infos,
    };
    Description {
        authentication,
        layers,
        details: Some(serde_json::to_value(details).expect("wallet details always serialize")),
    }
}

#[derive(Serialize)]
struct WalletDetails {
    wallet_lists: usize,
    stored_keys: Vec<StoredKeyInfo>,
}

#[derive(Serialize)]
struct StoredKeyInfo {
    id: String,
    #[serde(rename = "type")]
    key_type: String,
}

#[cfg(test)]
mod tests {
    use aes::Aes128;
    use ctr::Ctr128BE;
    use ctr::cipher::{KeyIvInit, StreamCipher};
    use hwd_core::vault::{
        AuthenticationMethod, CipherAlgorithm, KdfParams, SealedVault, UnlockError,
    };
    use pbkdf2::pbkdf2_hmac;
    use scrypt::{Params, scrypt};
    use serde_json::{Value, json};
    use sha2::Sha512;
    use sha3::{Digest, Keccak256};

    use super::{PASSWORD_KEY_BYTES, parse};
    use crate::Wallet;
    use crate::testsupport::{MNEMONIC, chain, open_settings, pbkdf2_vault, write_db};

    const SALT: &[u8] = b"trustsalt0123456";
    const SK_SALT: &[u8] = b"0123456789abcdef0123456789abcdef";
    const SK_IV: &[u8] = b"0123456789abcdef";
    const SCRYPT_N: u32 = 1024;

    fn unlock_secret(password: &str, iterations: u32) -> String {
        let mut derived = vec![0u8; PASSWORD_KEY_BYTES];
        pbkdf2_hmac::<Sha512>(password.as_bytes(), SALT, iterations, &mut derived);
        format!("0x{}", hex::encode(&derived))
    }

    fn stored_key(secret: &str, mnemonic: &str) -> Value {
        let params = Params::new(u8::try_from(SCRYPT_N.trailing_zeros()).unwrap(), 8, 1).unwrap();
        let mut derived = [0u8; 32];
        scrypt(secret.as_bytes(), SK_SALT, &params, &mut derived).unwrap();
        let mut ciphertext = mnemonic.as_bytes().to_vec();
        Ctr128BE::<Aes128>::new_from_slices(&derived[..16], SK_IV)
            .unwrap()
            .apply_keystream(&mut ciphertext);
        let mut mac = Keccak256::new();
        mac.update(&derived[16..32]);
        mac.update(&ciphertext);
        json!({
            "id": "wallet-a",
            "type": "mnemonic",
            "crypto": {
                "cipher": "aes-128-ctr",
                "ciphertext": hex::encode(&ciphertext),
                "cipherparams": { "iv": hex::encode(SK_IV) },
                "kdf": "scrypt",
                "kdfparams": { "dklen": 32, "n": SCRYPT_N, "p": 1, "r": 8, "salt": hex::encode(SK_SALT) },
                "mac": hex::encode(mac.finalize()),
            },
        })
    }

    fn vault(password: &str, iterations: u32, stored_key_secret: &str) -> Value {
        let secret = unlock_secret(password, iterations);
        let state = serde_json::to_vec(&json!({
            "vaultId": "v1",
            "walletIdsKey": "trust:wallets:v1",
        }))
        .unwrap();
        json!({
            "entries": {
                "trust:pbkdf2": { "salt": hex::encode(SALT), "iterations": iterations },
                "trust:vault": pbkdf2_vault(&secret, &state, 5000),
                "trust:wallets:v1": ["wallet-a"],
                "wallet-a": stored_key(stored_key_secret, MNEMONIC),
            },
            "passkey_active": Value::Null,
        })
    }

    #[test]
    fn unlock_and_describe() {
        let parsed = parse(&vault(
            "correct horse",
            2_000,
            &unlock_secret("correct horse", 2_000),
        ))
        .unwrap();
        assert_eq!(
            parsed.unlock("correct horse").unwrap()[0].as_str(),
            MNEMONIC
        );

        let description = parsed.description();
        assert_eq!(description.authentication, AuthenticationMethod::Password);
        assert_eq!(description.layers[0].name, "unlock_secret");
        assert_eq!(
            description.layers[0].kdf.params,
            KdfParams::Pbkdf2Sha512 { iterations: 2_000 }
        );
        assert_eq!(description.layers[0].kdf.key_bytes, 512);
        assert_eq!(description.layers[1].name, "vault");
        assert_eq!(description.layers[2].name, "stored_key:wallet-a");
        let algorithm = description.layers[2].kdf.params;
        assert!(
            matches!(algorithm, KdfParams::Scrypt { .. }),
            "{algorithm:?}"
        );
        assert_eq!(
            description.layers[2].cipher.unwrap().algorithm,
            CipherAlgorithm::Aes128Ctr
        );
        let details = description.details.as_ref().unwrap();
        assert_eq!(details["wallet_lists"], json!(1));
        assert_eq!(details["stored_keys"][0]["id"], json!("wallet-a"));
        assert_eq!(details["stored_keys"][0]["type"], json!("mnemonic"));
    }

    #[test]
    fn unlock_rejects_a_wrong_password() {
        let parsed = parse(&vault("correct", 2_000, &unlock_secret("correct", 2_000))).unwrap();
        let error = parsed.unlock("wrong").unwrap_err();
        assert!(matches!(error, UnlockError::Rejected), "{error:?}");
    }

    #[test]
    fn extract_reassembles_the_vault_from_storage() {
        let env = vault(
            "correct horse",
            2_000,
            &unlock_secret("correct horse", 2_000),
        );
        let records: Vec<(String, Vec<u8>)> = env["entries"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(key, value)| (key.clone(), serde_json::to_vec(value).unwrap()))
            .collect();
        let entries: Vec<(&str, &[u8])> = records
            .iter()
            .map(|(key, value)| (key.as_str(), value.as_slice()))
            .collect();
        let dir = write_db(&entries);
        let extracted = Wallet::Trust.extract(&open_settings(&dir)).unwrap();
        assert_eq!(extracted.vaults.len(), 1);
        let phrases = Wallet::Trust
            .decode_vault(Wallet::Trust.format(), &extracted.vaults[0])
            .unwrap()
            .unlock("correct horse")
            .unwrap();
        assert_eq!(phrases[0].as_str(), MNEMONIC);
    }

    #[test]
    fn unlock_retries_the_stored_key_with_the_legacy_secret() {
        let parsed = parse(&vault(
            "correct horse",
            2_000,
            &unlock_secret("correct horse", 20_000),
        ))
        .unwrap();
        assert_eq!(
            parsed.unlock("correct horse").unwrap()[0].as_str(),
            MNEMONIC
        );
    }

    #[test]
    fn webauthn_only_vault_is_unsupported() {
        let mut env = vault("pw", 2_000, &unlock_secret("pw", 2_000));
        let entries = env["entries"].as_object_mut().unwrap();
        entries.insert("passkey:vault".to_owned(), json!({ "data": "x" }));
        entries.insert("trust:passkeys:pbkdf2".to_owned(), json!({ "salt": "00" }));
        env["passkey_active"] = json!(true);
        let error = parse(&env).unwrap().unlock("pw").unwrap_err();
        assert!(
            matches!(
                error,
                UnlockError::Unsupported(AuthenticationMethod::WebAuthnPlatform)
            ),
            "{error:?}"
        );
    }

    #[test]
    fn a_stored_key_without_its_scrypt_salt_fails_to_parse() {
        let mut key = stored_key("secret", MNEMONIC);
        key["crypto"]["kdfparams"]
            .as_object_mut()
            .unwrap()
            .remove("salt");
        let Err(error) = super::parse_stored_key("wallet-a", &key) else {
            panic!("parsed a StoredKey without a scrypt salt");
        };
        let source = std::error::Error::source(&error)
            .map(ToString::to_string)
            .unwrap_or_default();
        assert!(source.contains("missing field `salt`"), "{error}: {source}");
    }

    fn write_storage(env: &Value, replaced: &[(&str, &[u8])]) -> tempfile::TempDir {
        let mut records: Vec<(String, Vec<u8>)> = env["entries"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(key, value)| (key.clone(), serde_json::to_vec(value).unwrap()))
            .collect();
        for (key, bytes) in replaced {
            let record = records.iter_mut().find(|(name, _)| name == key).unwrap();
            record.1 = bytes.to_vec();
        }
        let entries: Vec<(&str, &[u8])> = records
            .iter()
            .map(|(key, value)| (key.as_str(), value.as_slice()))
            .collect();
        write_db(&entries)
    }

    #[test]
    fn extract_fails_with_the_cause_of_an_unreadable_stored_key() {
        let env = vault("pw", 2_000, &unlock_secret("pw", 2_000));
        let dir = write_storage(&env, &[("wallet-a", b"{")]);
        let error = Wallet::Trust.extract(&open_settings(&dir)).unwrap_err();
        assert_eq!(
            chain(&error),
            r#"StoredKey "wallet-a": not valid JSON: EOF while parsing an object at line 1 column 1"#
        );
    }

    #[test]
    fn extract_skips_every_invalid_wallet_list_so_the_row_is_an_error_with_reasons() {
        let env = vault("pw", 2_000, &unlock_secret("pw", 2_000));
        let dir = write_storage(&env, &[("trust:wallets:v1", b"[]")]);
        let extracted = Wallet::Trust.extract(&open_settings(&dir)).unwrap();
        assert!(extracted.vaults.is_empty());
        let reasons: Vec<String> = extracted.skipped.iter().map(|error| chain(error)).collect();
        assert_eq!(
            reasons,
            [r#"wallet list "trust:wallets:v1" is empty or holds an empty ID"#]
        );
    }
}
