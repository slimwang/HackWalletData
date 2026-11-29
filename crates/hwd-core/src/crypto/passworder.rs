use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use pbkdf2::pbkdf2_hmac_array;
use serde::Deserialize;
use sha2::{Sha256, Sha512};
use zeroize::Zeroizing;

use crate::vault::{self, CipherAlgorithm, Kdf, KdfParams, Layer, ParamSource};

const MIN_CIPHERTEXT: usize = 17;
const KEY_BYTES: usize = 32;

#[derive(Debug)]
pub struct Ciphertext {
    data: Vec<u8>,
    iv: Vec<u8>,
    salt: Vec<u8>,
    algorithm: Option<String>,
    prf: Prf,
    iterations: u32,
}

#[derive(Clone, Copy, Debug)]
enum Prf {
    Sha256,
    Sha512,
}

impl Prf {
    fn resolve(hash: &str) -> Result<Self, Error> {
        match hash {
            "" | "SHA-256" => Ok(Self::Sha256),
            "SHA-512" => Ok(Self::Sha512),
            other => Err(Error::UnsupportedHash(other.to_owned())),
        }
    }

    fn kdf_params(self, iterations: u32) -> KdfParams {
        match self {
            Self::Sha256 => KdfParams::Pbkdf2Sha256 { iterations },
            Self::Sha512 => KdfParams::Pbkdf2Sha512 { iterations },
        }
    }
}

#[derive(Deserialize)]
struct VaultJson {
    data: String,
    iv: String,
    salt: String,
    #[serde(default, rename = "keyMetadata")]
    key_metadata: KeyMetadata,
}

#[derive(Default, Deserialize)]
struct KeyMetadata {
    #[serde(default)]
    algorithm: String,
    #[serde(default)]
    params: KeyParams,
}

#[derive(Default, Deserialize)]
struct KeyParams {
    #[serde(default)]
    hash: String,
    #[serde(default)]
    iterations: i64,
}

impl Ciphertext {
    pub fn parse(raw: &serde_json::Value) -> Result<Self, Error> {
        let encoded: VaultJson = serde_json::from_value(raw.clone())?;
        if encoded.data.is_empty() || encoded.iv.is_empty() || encoded.salt.is_empty() {
            return Err(Error::MissingField);
        }
        let data = decode_base64("data", &encoded.data)?;
        if data.len() < MIN_CIPHERTEXT {
            return Err(Error::TooShort(data.len()));
        }
        let iv = decode_base64("iv", &encoded.iv)?;
        let salt = decode_base64("salt", &encoded.salt)?;
        let prf = Prf::resolve(&encoded.key_metadata.params.hash.to_uppercase())?;
        let algorithm = Some(encoded.key_metadata.algorithm).filter(|value| !value.is_empty());
        let recorded = encoded.key_metadata.params.iterations;
        let iterations = u32::try_from(recorded).map_err(|_| Error::InvalidIterations(recorded))?;
        Ok(Self {
            data,
            iv,
            salt,
            algorithm,
            prf,
            iterations,
        })
    }

    pub fn algorithm(&self) -> Option<&str> {
        self.algorithm.as_deref()
    }

    pub fn iterations(&self) -> u32 {
        self.iterations
    }

    pub fn set_iterations(&mut self, iterations: u32) {
        self.iterations = iterations;
    }

    pub fn open(&self, password: &str) -> Result<Zeroizing<Vec<u8>>, Error> {
        let key = self.derive_key(password);
        let plaintext = self.decrypt(&key[..])?;
        Ok(Zeroizing::new(plaintext))
    }

    pub fn layer(&self, name: &str, params_source: ParamSource) -> Layer {
        Layer {
            name: name.to_owned(),
            kdf: Kdf {
                params: self.prf.kdf_params(self.iterations),
                salt_bytes: self.salt.len(),
                key_bytes: KEY_BYTES,
                params_source,
            },
            cipher: Some(vault::Cipher {
                algorithm: CipherAlgorithm::Aes256Gcm,
                nonce_bytes: self.iv.len(),
                data_bytes: self.data.len(),
            }),
        }
    }

    fn derive_key(&self, password: &str) -> Zeroizing<[u8; KEY_BYTES]> {
        let key = match self.prf {
            Prf::Sha256 => pbkdf2_hmac_array::<Sha256, KEY_BYTES>(
                password.as_bytes(),
                &self.salt,
                self.iterations,
            ),
            Prf::Sha512 => pbkdf2_hmac_array::<Sha512, KEY_BYTES>(
                password.as_bytes(),
                &self.salt,
                self.iterations,
            ),
        };
        Zeroizing::new(key)
    }

    fn decrypt(&self, key: &[u8]) -> Result<Vec<u8>, Error> {
        use aes_gcm::aead::Aead;
        use aes_gcm::aes::Aes256;
        use aes_gcm::aes::cipher::consts::{U12, U16};
        use aes_gcm::{AesGcm, KeyInit, Nonce};

        match self.iv.len() {
            12 => {
                let cipher =
                    <AesGcm<Aes256, U12>>::new_from_slice(key).map_err(|_| Error::Rejected)?;
                let nonce =
                    Nonce::<U12>::try_from(self.iv.as_slice()).map_err(|_| Error::Rejected)?;
                cipher
                    .decrypt(&nonce, self.data.as_slice())
                    .map_err(|_| Error::Rejected)
            }
            16 => {
                let cipher =
                    <AesGcm<Aes256, U16>>::new_from_slice(key).map_err(|_| Error::Rejected)?;
                let nonce =
                    Nonce::<U16>::try_from(self.iv.as_slice()).map_err(|_| Error::Rejected)?;
                cipher
                    .decrypt(&nonce, self.data.as_slice())
                    .map_err(|_| Error::Rejected)
            }
            other => Err(Error::UnsupportedNonce(other)),
        }
    }
}

fn decode_base64(field: &'static str, value: &str) -> Result<Vec<u8>, Error> {
    STANDARD
        .decode(value)
        .or_else(|_| STANDARD_NO_PAD.decode(value))
        .map_err(|source| Error::Decode { field, source })
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("parse vault JSON")]
    Json(#[from] serde_json::Error),
    #[error("vault is missing data, iv, or salt")]
    MissingField,
    #[error("decode vault {field}")]
    Decode {
        field: &'static str,
        #[source]
        source: base64::DecodeError,
    },
    #[error("vault ciphertext is {0} bytes, too short for AES-GCM")]
    TooShort(usize),
    #[error("unsupported PBKDF2 hash {0:?}")]
    UnsupportedHash(String),
    #[error("vault records an invalid PBKDF2 iteration count {0}")]
    InvalidIterations(i64),
    #[error("vault nonce is {0} bytes, unsupported for AES-GCM")]
    UnsupportedNonce(usize),
    #[error("candidate rejected")]
    Rejected,
}

impl From<Error> for vault::UnlockError {
    fn from(error: Error) -> Self {
        match error {
            Error::Rejected => Self::Rejected,
            other => Self::failed(other),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Ciphertext, Error, Prf};

    #[test]
    fn a_hash_name_resolves_to_its_prf_and_an_absent_one_to_sha256() {
        for name in ["", "SHA-256"] {
            let prf = Prf::resolve(name);
            assert!(matches!(prf, Ok(Prf::Sha256)), "{name:?}: {prf:?}");
        }
        let prf = Prf::resolve("SHA-512");
        assert!(matches!(prf, Ok(Prf::Sha512)), "{prf:?}");
        let prf = Prf::resolve("SHA-1");
        assert!(
            matches!(&prf, Err(Error::UnsupportedHash(name)) if name == "SHA-1"),
            "{prf:?}"
        );
    }

    #[test]
    fn an_iteration_count_that_does_not_fit_is_refused_with_the_recorded_value() {
        for recorded in [-1, i64::from(u32::MAX) + 1] {
            let vault = serde_json::json!({
                "data": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                "iv": "AAAAAAAAAAAAAAAAAAAAAA==",
                "salt": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                "keyMetadata": { "algorithm": "PBKDF2", "params": { "iterations": recorded } },
            });
            let parsed = Ciphertext::parse(&vault);
            assert!(
                matches!(parsed, Err(Error::InvalidIterations(count)) if count == recorded),
                "{recorded}: {parsed:?}"
            );
        }
    }
}
