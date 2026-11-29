use bip39::Mnemonic;
use hwd_core::crypto::mnemonic;
use hwd_core::storage::Storage;
use hwd_core::storage::StorageKind;
use hwd_core::vault::{
    AuthenticationMethod, Cipher, CipherAlgorithm, Description, Kdf, KdfParams, Layer, ParamSource,
    SealedVault, UnlockError,
};
use poly1305::Poly1305;
use poly1305::universal_hash::KeyInit;
use salsa20::XSalsa20;
use salsa20::cipher::{KeyIvInit, StreamCipher};
use scrypt::{Params, scrypt};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::{Error, Extracted, WalletSpec, fail, prefixed_key};

const ENCRYPTION_KEY_NAME: &str = ".phantom-labs.encryption.encryptionKey";
const SEED_KEY_PREFIX: &str = ".phantom-labs.vault.seed.";
const BASE58_ALPHABET: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const SCRYPT_LOG_N: u8 = 12;
const SCRYPT_N: u32 = 1 << SCRYPT_LOG_N;
const SCRYPT_R: u32 = 8;
const SCRYPT_P: u32 = 1;
const DERIVED_KEY_BYTES: usize = 32;
const NONCE_BYTES: usize = 24;
const SALT_BYTES: usize = 16;
const SECRETBOX_OVERHEAD: usize = 16;

const FORMAT: &str = "phantom-encrypted-storage-v1";

pub(crate) const SPEC: WalletSpec = WalletSpec {
    name: "phantom",
    extension_id: "bfnaelmomeimhlpmgjnjophhpkkoljpa",
    storage_kind: StorageKind::LocalExtensionSettings,
    format: FORMAT,
    read_formats: &[FORMAT],
    binds_to_device: false,
    extract,
    decode_vault: |raw| parse(raw).map(crate::boxed),
};

#[derive(Debug)]
pub(crate) struct Vault {
    seed_identifier: String,
    master_key: SecretBox,
    seed: SecretBox,
    description: Description,
}

#[derive(Debug)]
struct SecretBox {
    ciphertext: Vec<u8>,
    nonce: [u8; NONCE_BYTES],
    salt: Vec<u8>,
    iterations: i64,
    digest: String,
}

#[derive(Deserialize)]
struct EncryptedText {
    encrypted: String,
    nonce: String,
    kdf: String,
    salt: String,
    #[serde(default)]
    iterations: i64,
    #[serde(default)]
    digest: String,
}

#[derive(Serialize, Deserialize)]
struct Envelope {
    encryption_key_storage_key: String,
    encryption_key: Value,
    seed_storage_key: String,
    seed: Value,
}

#[derive(Deserialize)]
struct KeyEntry {
    version: i64,
    #[serde(rename = "encryptedKey")]
    encrypted_key: EncryptedText,
}

#[derive(Deserialize)]
struct SeedEntry {
    version: i64,
    content: EncryptedText,
}

impl SealedVault for Vault {
    fn description(&self) -> &Description {
        &self.description
    }

    fn unlock(&self, password: &str) -> Result<Vec<Zeroizing<String>>, UnlockError> {
        let master_key = self
            .master_key
            .open(password.as_bytes())
            .ok_or(UnlockError::Rejected)?;
        if master_key.len() != DERIVED_KEY_BYTES {
            return Err(fail(format!(
                "decrypted master key is {} bytes, want {DERIVED_KEY_BYTES}",
                master_key.len()
            )));
        }
        let plaintext = self
            .seed
            .open(&master_key)
            .ok_or_else(|| fail("seed entry failed XSalsa20-Poly1305 authentication"))?;
        self.recover_seed(&plaintext)
    }
}

impl Vault {
    fn recover_seed(&self, plaintext: &[u8]) -> Result<Vec<Zeroizing<String>>, UnlockError> {
        #[derive(Deserialize)]
        struct Seed {
            version: i64,
            identifier: String,
            entropy: Value,
        }
        let seed: Seed = serde_json::from_slice(plaintext).map_err(UnlockError::failed)?;
        if seed.version != 1 {
            return Err(fail(format!(
                "unsupported decrypted seed version {}",
                seed.version
            )));
        }
        if seed.identifier.is_empty() || seed.identifier != self.seed_identifier {
            return Err(fail(
                "decrypted seed identifier does not match its storage key",
            ));
        }
        let entropy = Zeroizing::new(decode_entropy(&seed.entropy).map_err(UnlockError::failed)?);
        let phrase = Mnemonic::from_entropy(&entropy)
            .map_err(UnlockError::failed)?
            .to_string();
        mnemonic::valid_phrases(vec![Zeroizing::new(phrase)]).map_err(UnlockError::failed)
    }
}

impl SecretBox {
    fn open(&self, password: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        let params = Params::new(SCRYPT_LOG_N, SCRYPT_R, SCRYPT_P).expect("valid scrypt params");
        let mut key = Zeroizing::new([0u8; DERIVED_KEY_BYTES]);
        scrypt(password, &self.salt, &params, &mut key[..]).ok()?;
        secretbox_open(&self.ciphertext, &self.nonce, &key).map(Zeroizing::new)
    }

    fn layer(&self, name: &str) -> Layer {
        Layer {
            name: name.to_owned(),
            kdf: Kdf {
                params: KdfParams::Scrypt {
                    n: SCRYPT_N,
                    r: SCRYPT_R,
                    p: SCRYPT_P,
                },
                salt_bytes: self.salt.len(),
                key_bytes: DERIVED_KEY_BYTES,
                params_source: ParamSource::Assumed,
            },
            cipher: Some(Cipher {
                algorithm: CipherAlgorithm::XSalsa20Poly1305,
                nonce_bytes: self.nonce.len(),
                data_bytes: self.ciphertext.len(),
            }),
        }
    }

    fn unused(&self, name: &str) -> UnusedMetadata {
        UnusedMetadata {
            layer: name.to_owned(),
            iterations: self.iterations,
            digest: self.digest.clone(),
        }
    }
}

pub(crate) fn extract(storage: &Storage<'_>) -> Result<Extracted, Error> {
    let Some(encryption_key_bytes) = storage
        .get(ENCRYPTION_KEY_NAME.as_bytes())
        .map_err(|source| Error::read(ENCRYPTION_KEY_NAME, source))?
    else {
        return Err(Error::not_found(format!("no {ENCRYPTION_KEY_NAME} entry")));
    };
    let encryption_key: Value =
        serde_json::from_slice(&encryption_key_bytes).map_err(|source| {
            Error::parse(format!("{ENCRYPTION_KEY_NAME} is not valid JSON"), source)
        })?;
    let mut vaults = Vec::new();
    let mut skipped = Vec::new();
    for entry in storage
        .entries()
        .map_err(|source| Error::read("seeds", source))?
    {
        let Some(seed_key) = prefixed_key(&entry.key, SEED_KEY_PREFIX) else {
            continue;
        };
        match seed_vault(&encryption_key, &seed_key, &entry.value) {
            Ok(raw) => vaults.push(raw),
            Err(error) => skipped.push(error.context(format!("seed {seed_key:?}"))),
        }
    }
    if vaults.is_empty() && skipped.is_empty() {
        return Err(Error::not_found("no supported seed entry"));
    }
    Ok(Extracted { vaults, skipped })
}

fn seed_vault(encryption_key: &Value, seed_key: &str, seed_bytes: &[u8]) -> Result<Value, Error> {
    let seed: Value = serde_json::from_slice(seed_bytes)
        .map_err(|source| Error::parse("not valid JSON", source))?;
    let raw = serde_json::to_value(Envelope {
        encryption_key_storage_key: ENCRYPTION_KEY_NAME.to_owned(),
        encryption_key: encryption_key.clone(),
        seed_storage_key: seed_key.to_owned(),
        seed,
    })
    .map_err(|source| Error::parse("encode phantom vault", source))?;
    parse(&raw).map_err(|error| error.context("unsupported"))?;
    Ok(raw)
}

pub(crate) fn parse(raw: &Value) -> Result<Vault, Error> {
    let envelope: Envelope = serde_json::from_value(raw.clone())
        .map_err(|source| Error::parse("parse vault envelope", source))?;
    if envelope.encryption_key_storage_key != ENCRYPTION_KEY_NAME {
        return Err(Error::malformed(format!(
            "unexpected encryption-key storage key {:?}",
            envelope.encryption_key_storage_key
        )));
    }
    let seed_identifier = envelope
        .seed_storage_key
        .strip_prefix(SEED_KEY_PREFIX)
        .filter(|identifier| !identifier.is_empty())
        .ok_or_else(|| {
            Error::malformed(format!(
                "unexpected seed storage key {:?}",
                envelope.seed_storage_key
            ))
        })?
        .to_owned();
    let key_entry: KeyEntry = serde_json::from_value(envelope.encryption_key)
        .map_err(|source| Error::parse("parse encryption-key entry", source))?;
    if key_entry.version != 1 {
        return Err(Error::malformed(format!(
            "unsupported encryption-key version {}",
            key_entry.version
        )));
    }
    let seed_entry: SeedEntry = serde_json::from_value(envelope.seed)
        .map_err(|source| Error::parse("parse seed entry", source))?;
    if seed_entry.version != 1 {
        return Err(Error::malformed(format!(
            "unsupported seed-entry version {}",
            seed_entry.version
        )));
    }
    let master_key = decode_box(&key_entry.encrypted_key)?;
    let seed = decode_box(&seed_entry.content)?;
    let description = describe(&seed_identifier, &master_key, &seed);
    Ok(Vault {
        seed_identifier,
        master_key,
        seed,
        description,
    })
}

fn decode_box(text: &EncryptedText) -> Result<SecretBox, Error> {
    if text.kdf != "scrypt" {
        return Err(Error::malformed(format!("unsupported KDF {:?}", text.kdf)));
    }
    if text.encrypted.is_empty() || text.nonce.is_empty() || text.salt.is_empty() {
        return Err(Error::malformed("missing encrypted, nonce, or salt"));
    }
    let nonce = decode_base58(&text.nonce)?;
    if nonce.len() != NONCE_BYTES {
        return Err(Error::malformed(format!(
            "nonce is {} bytes, want {NONCE_BYTES}",
            nonce.len()
        )));
    }
    let salt = decode_base58(&text.salt)?;
    if salt.len() != SALT_BYTES {
        return Err(Error::malformed(format!(
            "salt is {} bytes, want {SALT_BYTES}",
            salt.len()
        )));
    }
    let ciphertext = decode_base58(&text.encrypted)?;
    if ciphertext.len() <= SECRETBOX_OVERHEAD {
        return Err(Error::malformed(format!(
            "ciphertext is {} bytes, too short for a secretbox",
            ciphertext.len()
        )));
    }
    let mut nonce_array = [0u8; NONCE_BYTES];
    nonce_array.copy_from_slice(&nonce);
    Ok(SecretBox {
        ciphertext,
        nonce: nonce_array,
        salt,
        iterations: text.iterations,
        digest: text.digest.clone(),
    })
}

fn secretbox_open(
    sealed: &[u8],
    nonce: &[u8; NONCE_BYTES],
    key: &[u8; DERIVED_KEY_BYTES],
) -> Option<Vec<u8>> {
    if sealed.len() <= SECRETBOX_OVERHEAD {
        return None;
    }
    let (tag, ciphertext) = sealed.split_at(SECRETBOX_OVERHEAD);
    let mut stream = XSalsa20::new_from_slices(key, nonce).ok()?;
    let mut poly_key = Zeroizing::new([0u8; 32]);
    stream.apply_keystream(&mut poly_key[..]);
    let computed = Poly1305::new_from_slice(&poly_key[..])
        .ok()?
        .compute_unpadded(ciphertext);
    if !bool::from(computed.as_slice().ct_eq(tag)) {
        return None;
    }
    let mut plaintext = ciphertext.to_vec();
    stream.apply_keystream(&mut plaintext);
    Some(plaintext)
}

fn decode_base58(value: &str) -> Result<Vec<u8>, Error> {
    let mut bytes: Vec<u8> = Vec::new();
    for character in value.chars() {
        let digit = BASE58_ALPHABET
            .iter()
            .position(|&byte| byte as char == character)
            .ok_or_else(|| Error::malformed(format!("invalid base58 character {character:?}")))?;
        let mut carry = digit;
        for byte in bytes.iter_mut().rev() {
            carry += usize::from(*byte) * 58;
            *byte = carry.to_le_bytes()[0];
            carry >>= 8;
        }
        while carry > 0 {
            bytes.insert(0, carry.to_le_bytes()[0]);
            carry >>= 8;
        }
    }
    let leading_zeros = value
        .chars()
        .take_while(|&character| character == '1')
        .count();
    let mut result = vec![0u8; leading_zeros];
    result.extend(bytes);
    Ok(result)
}

fn decode_entropy(value: &Value) -> Result<Vec<u8>, Error> {
    let entropy = match value {
        Value::Object(map) => {
            let mut bytes = vec![0u8; map.len()];
            for (index, byte) in bytes.iter_mut().enumerate() {
                *byte = map
                    .get(&index.to_string())
                    .and_then(Value::as_u64)
                    .and_then(|number| u8::try_from(number).ok())
                    .ok_or_else(|| Error::malformed(format!("entropy is missing byte {index}")))?;
            }
            bytes
        }
        Value::Array(_) => serde_json::from_value(value.clone())
            .map_err(|source| Error::parse("parse entropy", source))?,
        _ => {
            return Err(Error::malformed(
                "seed has no supported entropy representation",
            ));
        }
    };
    match entropy.len() {
        16 | 20 | 24 | 28 | 32 => Ok(entropy),
        other => Err(Error::malformed(format!(
            "entropy is {other} bytes, which no BIP-39 mnemonic has"
        ))),
    }
}

fn describe(seed_identifier: &str, master_key: &SecretBox, seed: &SecretBox) -> Description {
    let details = SeedDetails {
        seed_identifier: seed_identifier.to_owned(),
        unused_kdf_metadata: vec![master_key.unused("master_key"), seed.unused("seed")],
    };
    Description {
        authentication: AuthenticationMethod::Password,
        layers: vec![master_key.layer("master_key"), seed.layer("seed")],
        details: Some(serde_json::to_value(details).expect("seed details always serialize")),
    }
}

#[derive(Serialize)]
struct SeedDetails {
    seed_identifier: String,
    unused_kdf_metadata: Vec<UnusedMetadata>,
}

#[derive(Serialize)]
struct UnusedMetadata {
    layer: String,
    iterations: i64,
    digest: String,
}

#[cfg(test)]
mod tests {
    use hwd_core::vault::{CipherAlgorithm, KdfParams, SealedVault};
    use poly1305::Poly1305;
    use poly1305::universal_hash::KeyInit;
    use salsa20::XSalsa20;
    use salsa20::cipher::{KeyIvInit, StreamCipher};
    use scrypt::{Params, scrypt};
    use serde_json::{Value, json};

    use super::{
        BASE58_ALPHABET, ENCRYPTION_KEY_NAME, SCRYPT_LOG_N, SCRYPT_P, SCRYPT_R, SEED_KEY_PREFIX,
        parse, secretbox_open,
    };
    use crate::Wallet;
    use crate::testsupport::{chain, open_settings, write_db};

    fn array<const N: usize>(hex: &str) -> [u8; N] {
        hex::decode(hex).unwrap().try_into().unwrap()
    }

    #[test]
    fn secretbox_open_matches_the_nacl_vector() {
        let key = array::<32>("1b27556473e985d462cd51197a9a46c76009549eac6474f206c4ee0844f68389");
        let nonce = array::<24>("69696ee955b62b73cd62bda875fc73d68219e0036b7a0b37");
        let sealed = hex::decode(concat!(
            "f3ffc7703f9400e52a7dfb4b3d3305d98e993b9f48681273c29650ba32fc76ce",
            "48332ea7164d96a4476fb8c531a1186ac0dfc17c98dce87b4da7f011ec48c972",
            "71d2c20f9b928fe2270d6fb863d51738b48eeee314a7cc8ab932164548e526ae",
            "90224368517acfeabd6bb3732bc0e9da99832b61ca01b6de56244a9e88d5f9b3",
            "7973f622a43d14a6599b1f654cb45a74e355a5"
        ))
        .unwrap();
        let plaintext = hex::decode(concat!(
            "be075fc53c81f2d5cf141316ebeb0c7b5228c52a4c62cbd44b66849b64244ffc",
            "e5ecbaaf33bd751a1ac728d45e6c61296cdc3c01233561f41db66cce314adb31",
            "0e3be8250c46f06dceea3a7fa1348057e2f6556ad6b1318a024a838f21af1fde",
            "048977eb48f59ffd4924ca1c60902e52f0a089bc76897040e082f937763848645e0705"
        ))
        .unwrap();
        assert_eq!(secretbox_open(&sealed, &nonce, &key).unwrap(), plaintext);
    }

    fn encode_base58(bytes: &[u8]) -> String {
        let mut digits: Vec<u8> = Vec::new();
        for &byte in bytes {
            let mut carry = usize::from(byte);
            for digit in &mut digits {
                carry += usize::from(*digit) << 8;
                *digit = u8::try_from(carry % 58).unwrap();
                carry /= 58;
            }
            while carry > 0 {
                digits.push(u8::try_from(carry % 58).unwrap());
                carry /= 58;
            }
        }
        let leading_zeros = bytes.iter().take_while(|&&byte| byte == 0).count();
        let mut result = "1".repeat(leading_zeros);
        for &digit in digits.iter().rev() {
            result.push(BASE58_ALPHABET[usize::from(digit)] as char);
        }
        result
    }

    fn secretbox_seal(plaintext: &[u8], nonce: &[u8; 24], key: &[u8; 32]) -> Vec<u8> {
        let mut stream = XSalsa20::new_from_slices(key, nonce).unwrap();
        let mut poly_key = [0u8; 32];
        stream.apply_keystream(&mut poly_key);
        let mut ciphertext = plaintext.to_vec();
        stream.apply_keystream(&mut ciphertext);
        let tag = Poly1305::new_from_slice(&poly_key)
            .unwrap()
            .compute_unpadded(&ciphertext);
        let mut sealed = tag.to_vec();
        sealed.extend(ciphertext);
        sealed
    }

    fn encrypted_text(
        password: &[u8],
        salt: &[u8; 16],
        nonce: &[u8; 24],
        plaintext: &[u8],
    ) -> Value {
        let params = Params::new(SCRYPT_LOG_N, SCRYPT_R, SCRYPT_P).unwrap();
        let mut key = [0u8; 32];
        scrypt(password, salt, &params, &mut key).unwrap();
        let sealed = secretbox_seal(plaintext, nonce, &key);
        json!({
            "encrypted": encode_base58(&sealed),
            "nonce": encode_base58(nonce),
            "kdf": "scrypt",
            "salt": encode_base58(salt),
            "iterations": 10000,
            "digest": "sha256",
        })
    }

    fn vault(password: &str, identifier: &str, entropy: &[u8]) -> Value {
        let master_key = [7u8; 32];
        let seed_json = serde_json::to_vec(&json!({
            "version": 1,
            "identifier": identifier,
            "entropy": entropy.iter().map(|&byte| Value::from(byte)).collect::<Vec<_>>(),
        }))
        .unwrap();
        let key_entry = json!({
            "version": 1,
            "encryptedKey": encrypted_text(password.as_bytes(), &[1u8; 16], &[2u8; 24], &master_key),
        });
        let seed_entry = json!({
            "version": 1,
            "content": encrypted_text(&master_key, &[3u8; 16], &[4u8; 24], &seed_json),
        });
        json!({
            "encryption_key_storage_key": ENCRYPTION_KEY_NAME,
            "encryption_key": key_entry,
            "seed_storage_key": format!("{SEED_KEY_PREFIX}{identifier}"),
            "seed": seed_entry,
        })
    }

    #[test]
    fn unlock_and_describe() {
        let entropy = [0x0fu8; 16];
        let expected = bip39::Mnemonic::from_entropy(&entropy).unwrap().to_string();
        let parsed = parse(&vault("correct horse", "seed-1", &entropy)).unwrap();

        assert_eq!(
            parsed.unlock("correct horse").unwrap()[0].as_str(),
            expected
        );

        let description = parsed.description();
        assert_eq!(description.layers.len(), 2);
        assert_eq!(description.layers[0].name, "master_key");
        assert_eq!(description.layers[1].name, "seed");
        assert_eq!(
            description.layers[0].kdf.params,
            KdfParams::Scrypt {
                n: 4096,
                r: 8,
                p: 1
            }
        );
        assert_eq!(
            description.layers[0].cipher.unwrap().algorithm,
            CipherAlgorithm::XSalsa20Poly1305
        );
        let details = description.details.as_ref().unwrap();
        assert_eq!(details["seed_identifier"], json!("seed-1"));
        assert_eq!(
            details["unused_kdf_metadata"][0]["layer"],
            json!("master_key")
        );
    }

    #[test]
    fn unlock_rejects_a_wrong_password() {
        let parsed = parse(&vault("correct", "seed-1", &[0x0fu8; 16])).unwrap();
        let error = parsed.unlock("wrong").unwrap_err();
        assert!(
            matches!(error, hwd_core::vault::UnlockError::Rejected),
            "{error:?}"
        );
    }

    #[test]
    fn extract_reads_the_seed_from_storage() {
        let entropy = [0x0fu8; 16];
        let expected = bip39::Mnemonic::from_entropy(&entropy).unwrap().to_string();
        let env = vault("password", "seed-1", &entropy);
        let encryption_key = serde_json::to_vec(&env["encryption_key"]).unwrap();
        let seed = serde_json::to_vec(&env["seed"]).unwrap();
        let seed_key = format!("{SEED_KEY_PREFIX}seed-1");
        let dir = write_db(&[
            (ENCRYPTION_KEY_NAME, encryption_key.as_slice()),
            (seed_key.as_str(), seed.as_slice()),
        ]);
        let extracted = Wallet::Phantom.extract(&open_settings(&dir)).unwrap();
        assert_eq!(extracted.vaults.len(), 1);
        let phrases = Wallet::Phantom
            .decode_vault(Wallet::Phantom.format(), &extracted.vaults[0])
            .unwrap()
            .unlock("password")
            .unwrap();
        assert_eq!(phrases[0].as_str(), expected);
    }

    #[test]
    fn extract_reports_not_found_without_the_encryption_key() {
        let dir = write_db(&[("other", b"{}")]);
        let error = Wallet::Phantom.extract(&open_settings(&dir)).unwrap_err();
        assert!(error.is_not_found());
    }

    #[test]
    fn extract_keeps_skipped_seeds_so_an_all_bad_profile_is_an_error_not_absent() {
        let env = vault("password", "seed-1", &[0x0fu8; 16]);
        let encryption_key = serde_json::to_vec(&env["encryption_key"]).unwrap();
        let seed_key = format!("{SEED_KEY_PREFIX}seed-1");
        let dir = write_db(&[
            (ENCRYPTION_KEY_NAME, encryption_key.as_slice()),
            (seed_key.as_str(), br#"{"version":2}"#.as_slice()),
        ]);
        let extracted = Wallet::Phantom.extract(&open_settings(&dir)).unwrap();
        assert!(extracted.vaults.is_empty());
        assert_eq!(extracted.skipped.len(), 1);
    }

    #[test]
    fn parse_rejects_a_non_scrypt_kdf() {
        let mut env = vault("pw", "seed-1", &[0x0fu8; 16]);
        env["encryption_key"]["encryptedKey"]["kdf"] = json!("pbkdf2");
        assert!(parse(&env).is_err());
    }

    #[test]
    fn a_skipped_seed_keeps_its_cause() {
        let env = vault("password", "seed-1", &[0x0fu8; 16]);
        let mut key_entry = env["encryption_key"].clone();
        key_entry.as_object_mut().unwrap().remove("version");
        let encryption_key = serde_json::to_vec(&key_entry).unwrap();
        let seed = serde_json::to_vec(&env["seed"]).unwrap();
        let seed_key = format!("{SEED_KEY_PREFIX}seed-1");
        let dir = write_db(&[
            (ENCRYPTION_KEY_NAME, encryption_key.as_slice()),
            (seed_key.as_str(), seed.as_slice()),
        ]);
        let extracted = Wallet::Phantom.extract(&open_settings(&dir)).unwrap();
        assert!(extracted.vaults.is_empty());
        assert_eq!(
            chain(&extracted.skipped[0]),
            r#"seed ".phantom-labs.vault.seed.seed-1": unsupported: parse encryption-key entry: missing field `version`"#
        );
    }
}
