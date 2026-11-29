use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};

use crate::bundle::jcs;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct VaultId([u8; 8]);

impl VaultId {
    fn of(wallet: &str, browser: &str, profile: &str, raw_vault: &serde_json::Value) -> Self {
        let mut hasher = Sha256::new();
        for part in [wallet, browser, profile] {
            hasher.update(part.as_bytes());
            hasher.update([0]);
        }
        hasher.update(jcs::canonical(raw_vault));
        let digest = hasher.finalize();
        Self(*digest.first_chunk().expect("a SHA-256 digest is 32 bytes"))
    }
}

impl fmt::Display for VaultId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("vault-")?;
        self.0.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
    }
}

impl Serialize for VaultId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for VaultId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

impl FromStr for VaultId {
    type Err = ParseVaultIdError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let digits = value
            .strip_prefix("vault-")
            .filter(|digits| digits.len() == 16)
            .ok_or(ParseVaultIdError)?;
        let (pairs, _) = digits.as_bytes().as_chunks::<2>();
        let mut id = [0; 8];
        for (byte, &[high, low]) in id.iter_mut().zip(pairs) {
            *byte = hex_digit(high)
                .zip(hex_digit(low))
                .map(|(high, low)| high << 4 | low)
                .ok_or(ParseVaultIdError)?;
        }
        Ok(Self(id))
    }
}

fn hex_digit(digit: u8) -> Option<u8> {
    match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'a'..=b'f' => Some(digit - b'a' + 10),
        _ => None,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("a vault ID is \"vault-\" followed by 16 lowercase hex digits")]
pub struct ParseVaultIdError;

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Record {
    id: VaultId,
    wallet: String,
    browser: String,
    profile: String,
    format: String,
    raw_vault: serde_json::Value,
}

/// Where a record was collected from and in which format, grouped so the fields can't be swapped.
#[derive(Clone, Debug)]
pub struct Origin {
    pub wallet: String,
    pub browser: String,
    pub profile: String,
    pub format: String,
}

impl Record {
    pub fn new(origin: Origin, raw_vault: serde_json::Value) -> Self {
        let id = VaultId::of(&origin.wallet, &origin.browser, &origin.profile, &raw_vault);
        Self {
            id,
            wallet: origin.wallet,
            browser: origin.browser,
            profile: origin.profile,
            format: origin.format,
            raw_vault,
        }
    }

    pub fn id(&self) -> VaultId {
        self.id
    }

    pub fn wallet(&self) -> &str {
        &self.wallet
    }

    pub fn browser(&self) -> &str {
        &self.browser
    }

    pub fn profile(&self) -> &str {
        &self.profile
    }

    pub fn format(&self) -> &str {
        &self.format
    }

    pub fn raw_vault(&self) -> &serde_json::Value {
        &self.raw_vault
    }
}

#[cfg(test)]
mod tests {
    use super::{Origin, ParseVaultIdError, Record, VaultId};

    #[test]
    fn vault_id_round_trips_its_text_form() {
        let text = "vault-0123456789abcdef";
        let id: VaultId = text.parse().unwrap();
        assert_eq!(id.to_string(), text);
    }

    fn record(raw_vault: &str) -> Record {
        Record::new(
            Origin {
                wallet: "metamask".to_owned(),
                browser: "chrome".to_owned(),
                profile: "Default".to_owned(),
                format: "metamask-keyring-controller-vault-v1".to_owned(),
            },
            serde_json::from_str(raw_vault).unwrap(),
        )
    }

    #[test]
    fn vault_id_is_stable_across_releases() {
        let record = record(
            r#"{"data":"AAEC+/9=","iv":"q83v","salt":"3q2+7w==","keyMetadata":{"algorithm":"PBKDF2","params":{"iterations":600000}}}"#,
        );
        assert_eq!(record.id.to_string(), "vault-0cec53ea43294b3d");
    }

    #[test]
    fn the_id_ignores_member_order_and_whitespace() {
        let ordered = record(r#"{"a":1,"b":[1,2]}"#);
        let shuffled = record(r#"{ "b" : [1, 2], "a" : 1 }"#);
        assert_eq!(ordered.id, shuffled.id);
        assert_ne!(
            ordered.raw_vault.to_string(),
            shuffled.raw_vault.to_string()
        );
    }

    #[test]
    fn vault_id_rejects_anything_but_lowercase_hex() {
        for text in [
            "",
            "vault-",
            "vault-0123456789ABCDEF",
            "vault-0123456789abcde",
            "vault-0123456789abcdef0",
            "vault-0123456789abcdeg",
            "Vault-0123456789abcdef",
            "0123456789abcdef",
        ] {
            assert_eq!(text.parse::<VaultId>(), Err(ParseVaultIdError), "{text:?}");
        }
    }
}
