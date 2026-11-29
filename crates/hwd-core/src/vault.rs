//! Vault vocabulary, to keep the overloaded word "vault" straight:
//!
//! - **raw vault**: the stored JSON a wallet extracts (`Record::raw_vault`).
//! - **sealed vault**: the parsed, still-encrypted form a wallet decodes; it
//!   implements [`SealedVault`] and `Box<dyn SealedVault>` is what `decode_vault`
//!   returns.
//! - **decode**: raw vault to sealed vault, no password involved.
//! - **open**: decrypt a layer with a password or key; `SealedVault::unlock` opens
//!   every layer of a sealed vault and returns its mnemonics.
//! - **[`passworder::Ciphertext`](crate::crypto::passworder::Ciphertext)**: the shared
//!   password-encrypted AES-GCM layer several wallets wrap.
//! - **[`Description`]**: the password-free structural summary `inspect` prints.

use std::fmt;

use serde::Serialize;
use zeroize::Zeroizing;

pub trait SealedVault: Sync {
    fn description(&self) -> &Description;

    fn unlock(&self, password: &str) -> Result<Vec<Zeroizing<String>>, UnlockError>;
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Description {
    pub authentication: AuthenticationMethod,
    pub layers: Vec<Layer>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<serde_json::Value>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Layer {
    pub name: String,
    pub kdf: Kdf,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cipher: Option<Cipher>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "algorithm", rename_all = "kebab-case")]
pub enum KdfParams {
    Pbkdf2Sha256 { iterations: u32 },
    Pbkdf2Sha512 { iterations: u32 },
    Scrypt { n: u32, r: u32, p: u32 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Kdf {
    #[serde(flatten)]
    pub params: KdfParams,
    pub salt_bytes: usize,
    pub key_bytes: usize,
    #[serde(rename = "params")]
    pub params_source: ParamSource,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Cipher {
    pub algorithm: CipherAlgorithm,
    pub nonce_bytes: usize,
    #[serde(skip_serializing_if = "is_zero")]
    pub data_bytes: usize,
}

fn is_zero<T: Default + PartialEq>(value: &T) -> bool {
    *value == T::default()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ParamSource {
    Recorded,
    Default,
    Assumed,
}

impl fmt::Display for ParamSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Recorded => "recorded",
            Self::Default => "default",
            Self::Assumed => "assumed",
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CipherAlgorithm {
    Aes256Gcm,
    Aes128Ctr,
    XSalsa20Poly1305,
}

impl fmt::Display for CipherAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Aes256Gcm => "aes-256-gcm",
            Self::Aes128Ctr => "aes-128-ctr",
            Self::XSalsa20Poly1305 => "xsalsa20-poly1305",
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AuthenticationMethod {
    Password,
    WebAuthnPlatform,
}

impl fmt::Display for AuthenticationMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Password => "password",
            Self::WebAuthnPlatform => "webauthn-platform",
        })
    }
}

macro_rules! serialize_display {
    ($type:ty) => {
        impl Serialize for $type {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.collect_str(self)
            }
        }
    };
}

serialize_display!(ParamSource);
serialize_display!(CipherAlgorithm);
serialize_display!(AuthenticationMethod);

#[derive(Debug, thiserror::Error)]
pub enum UnlockError {
    #[error("candidate rejected")]
    Rejected,
    #[error("authentication method \"{0}\" is not supported")]
    Unsupported(AuthenticationMethod),
    #[error(transparent)]
    Failed(Box<dyn std::error::Error + Send + Sync>),
}

impl UnlockError {
    pub fn failed(error: impl std::error::Error + Send + Sync + 'static) -> Self {
        Self::Failed(Box::new(error))
    }
}

#[cfg(test)]
mod tests {
    use super::{Kdf, KdfParams, ParamSource};

    #[test]
    fn kdf_serializes_with_a_flat_algorithm_tag() {
        let pbkdf2 = Kdf {
            params: KdfParams::Pbkdf2Sha256 {
                iterations: 600_000,
            },
            salt_bytes: 16,
            key_bytes: 32,
            params_source: ParamSource::Recorded,
        };
        assert_eq!(
            serde_json::to_string(&pbkdf2).unwrap(),
            r#"{"algorithm":"pbkdf2-sha256","iterations":600000,"salt_bytes":16,"key_bytes":32,"params":"recorded"}"#
        );

        let scrypt = Kdf {
            params: KdfParams::Scrypt {
                n: 4096,
                r: 8,
                p: 1,
            },
            salt_bytes: 16,
            key_bytes: 32,
            params_source: ParamSource::Assumed,
        };
        assert_eq!(
            serde_json::to_string(&scrypt).unwrap(),
            r#"{"algorithm":"scrypt","n":4096,"r":8,"p":1,"salt_bytes":16,"key_bytes":32,"params":"assumed"}"#
        );

        assert_eq!(
            serde_json::to_string(&KdfParams::Pbkdf2Sha512 {
                iterations: 210_000
            })
            .unwrap(),
            r#"{"algorithm":"pbkdf2-sha512","iterations":210000}"#
        );
    }
}
