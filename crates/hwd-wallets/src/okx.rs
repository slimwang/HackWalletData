mod device;

use hwd_core::crypto::{keyring, mnemonic, passworder};
use hwd_core::storage::Storage;
use hwd_core::storage::StorageKind;
use hwd_core::vault::{AuthenticationMethod, Description, ParamSource, SealedVault, UnlockError};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{Error, Extracted, WalletSpec, require_pbkdf2, unquote};

const CONTROLLER_KEYS: [&str; 2] = ["KeyringController", "backupKeyring"];

const FORMAT: &str = "okx-keyring-controller-v2";

pub(crate) const SPEC: WalletSpec = WalletSpec {
    name: "okx",
    extension_id: "mcohilncbfahbmgdjkbpemcciiolgcge",
    storage_kind: StorageKind::LocalExtensionSettings,
    format: FORMAT,
    read_formats: &[FORMAT],
    binds_to_device: true,
    extract,
    decode_vault: |raw| parse(raw).map(crate::boxed),
};

#[derive(Debug)]
pub(crate) struct Vault {
    ciphertext: passworder::Ciphertext,
    device_bound: bool,
    factors: DeviceFactors,
    device: DeviceContext,
    description: Description,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
struct DeviceContext {
    platform_os: String,
    extension_id: String,
    // Chromium can report an empty model name on Linux.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cpu_model: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
struct DeviceFactors {
    #[serde(default)]
    version: i64,
    #[serde(default, rename = "successfulList")]
    successful: Vec<bool>,
}

#[derive(Serialize, Deserialize)]
struct Envelope {
    storage_key: String,
    keyring_controller: Value,
    device_context: DeviceContext,
}

#[derive(Deserialize)]
struct Controller {
    #[serde(default, rename = "enableRandom")]
    enable_random: bool,
    #[serde(rename = "vaultV2")]
    vault_v2: Value,
}

impl SealedVault for Vault {
    fn description(&self) -> &Description {
        &self.description
    }

    fn unlock(&self, password: &str) -> Result<Vec<Zeroizing<String>>, UnlockError> {
        let suffix = self.device_password().map_err(UnlockError::failed)?;
        let full = Zeroizing::new(format!("{password}{suffix}"));
        let plaintext = self.ciphertext.open(full.as_str())?;
        let phrases = keyring::mnemonics(&plaintext, None).map_err(UnlockError::failed)?;
        mnemonic::valid_phrases(phrases).map_err(UnlockError::failed)
    }
}

impl Vault {
    fn device_password(&self) -> Result<String, DeviceError> {
        if self.device_bound {
            device_password(&self.factors, &self.device)
        } else {
            Ok(String::new())
        }
    }
}

pub(crate) fn parse(raw: &Value) -> Result<Vault, Error> {
    let envelope: Envelope = serde_json::from_value(raw.clone())
        .map_err(|source| Error::parse("parse vault envelope", source))?;
    if envelope.keyring_controller.is_null() {
        return Err(Error::malformed(
            "vault envelope is missing keyring_controller",
        ));
    }
    let controller: Controller = serde_json::from_value(envelope.keyring_controller)
        .map_err(|source| Error::parse("parse KeyringController", source))?;
    let vault_v2 = vault_v2(controller.vault_v2)?;
    let ciphertext = passworder::Ciphertext::parse(&vault_v2).map_err(Error::vault)?;
    require_pbkdf2(&ciphertext)?;
    let factors = vault_v2
        .get("keyMetadata")
        .and_then(|metadata| metadata.get("params"))
        .and_then(|params| params.get("randomPasswordParams"))
        .map(|factors| serde_json::from_value::<DeviceFactors>(factors.clone()))
        .transpose()
        .map_err(|source| Error::parse("parse vaultV2 device factors", source))?
        .unwrap_or_default();
    let description = describe(&ciphertext, controller.enable_random, &factors);
    Ok(Vault {
        ciphertext,
        device_bound: controller.enable_random,
        factors,
        device: envelope.device_context,
        description,
    })
}

fn vault_v2(value: Value) -> Result<Value, Error> {
    if value.is_null() {
        return Err(Error::malformed("KeyringController is missing vaultV2"));
    }
    unquote(value).map_err(|source| Error::parse("vaultV2", source))
}

fn describe(
    ciphertext: &passworder::Ciphertext,
    device_bound: bool,
    factors: &DeviceFactors,
) -> Description {
    let (device_factor_version, device_factors) = if device_bound {
        let used = device_factors(factors.version)
            .unwrap_or(&[])
            .iter()
            .zip(factors.successful.iter().copied())
            .filter(|&(_, used)| used)
            .map(|(factor, _)| factor.name())
            .collect();
        (factors.version, used)
    } else {
        (0, Vec::new())
    };
    let binding = DeviceBinding {
        device_bound,
        device_factor_version,
        device_factors,
    };
    Description {
        authentication: AuthenticationMethod::Password,
        layers: vec![ciphertext.layer("vault", ParamSource::Recorded)],
        details: Some(serde_json::to_value(binding).expect("device binding always serializes")),
    }
}

#[derive(Serialize)]
struct DeviceBinding {
    device_bound: bool,
    #[serde(skip_serializing_if = "is_zero")]
    device_factor_version: i64,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    device_factors: Vec<&'static str>,
}

fn is_zero(value: &i64) -> bool {
    *value == 0
}

fn device_password(factors: &DeviceFactors, device: &DeviceContext) -> Result<String, DeviceError> {
    let schema = device_factors(factors.version)?;
    if factors.successful.len() > schema.len() {
        return Err(DeviceError::TooManyFactors(factors.version));
    }
    let mut selected = String::new();
    for (factor, &used) in schema.iter().zip(&factors.successful) {
        if !used {
            continue;
        }
        let value = factor
            .value(device)
            .ok_or(DeviceError::FactorUnavailable(factor.name()))?;
        selected.push_str(value);
    }
    if selected.is_empty() {
        return Ok(String::new());
    }
    Ok(hex::encode(Sha256::digest(selected.as_bytes())))
}

#[derive(Clone, Copy)]
enum DeviceFactor {
    LegacyEmpty,
    PlatformOs,
    ExtensionId,
    CpuModel,
}

impl DeviceFactor {
    fn name(self) -> &'static str {
        match self {
            Self::LegacyEmpty => "legacy_empty_value",
            Self::PlatformOs => "platform_os",
            Self::ExtensionId => "extension_id",
            Self::CpuModel => "cpu_model",
        }
    }

    fn value(self, device: &DeviceContext) -> Option<&str> {
        let value = match self {
            Self::LegacyEmpty => return Some(""),
            Self::PlatformOs => &device.platform_os,
            Self::ExtensionId => &device.extension_id,
            Self::CpuModel => return device.cpu_model.as_deref(),
        };
        (!value.is_empty()).then_some(value.as_str())
    }
}

fn device_factors(version: i64) -> Result<&'static [DeviceFactor], DeviceError> {
    match version {
        0 => Ok(&[DeviceFactor::LegacyEmpty]),
        1 => Ok(&[
            DeviceFactor::PlatformOs,
            DeviceFactor::ExtensionId,
            DeviceFactor::CpuModel,
        ]),
        other => Err(DeviceError::UnsupportedVersion(other)),
    }
}

#[derive(Debug, thiserror::Error)]
enum DeviceError {
    #[error("unsupported device factor version {0}")]
    UnsupportedVersion(i64),
    #[error("device factor list is longer than version {0} supports")]
    TooManyFactors(i64),
    #[error("device factor {0} is unavailable")]
    FactorUnavailable(&'static str),
}

pub(crate) fn extract(storage: &Storage<'_>) -> Result<Extracted, Error> {
    extract_with_probe(storage, device::probe)
}

fn extract_with_probe(
    storage: &Storage<'_>,
    probe: impl FnOnce() -> device::Probe,
) -> Result<Extracted, Error> {
    let (storage_key, keyring_controller) = read_controller(storage)?;
    let device::Probe { device, missing } = probe();
    let raw = serde_json::to_value(Envelope {
        storage_key: storage_key.to_owned(),
        keyring_controller,
        device_context: device,
    })
    .map_err(|source| Error::parse("encode okx vault", source))?;
    let parsed = parse(&raw)?;
    if let Err(error) = parsed.device_password() {
        return Err(Error::malformed(match missing {
            Some(missing) => format!("{error}: {missing}"),
            None => error.to_string(),
        }));
    }
    Ok(Extracted {
        vaults: vec![raw],
        skipped: Vec::new(),
    })
}

fn read_controller(storage: &Storage<'_>) -> Result<(&'static str, Value), Error> {
    let mut last_error: Option<Error> = None;
    for key in CONTROLLER_KEYS {
        let Some(value) = storage
            .get(key.as_bytes())
            .map_err(|source| Error::read(key, source))?
        else {
            continue;
        };
        let controller: Value = match serde_json::from_slice(&value) {
            Ok(controller) => controller,
            Err(source) => {
                last_error = Some(Error::parse(format!("parse {key}"), source));
                continue;
            }
        };
        match validate_vault_v2(&controller) {
            Ok(()) => return Ok((key, controller)),
            Err(error) => last_error = Some(error.context(key)),
        }
    }
    Err(last_error
        .unwrap_or_else(|| Error::not_found("no KeyringController or backupKeyring entry")))
}

fn validate_vault_v2(controller: &Value) -> Result<(), Error> {
    vault_v2(controller.get("vaultV2").cloned().unwrap_or_default()).map(drop)
}

#[cfg(test)]
mod tests {
    use hwd_core::vault::{KdfParams, SealedVault, UnlockError};
    use serde_json::{Value, json};
    use sha2::{Digest, Sha256};

    use super::{DeviceContext, DeviceFactors, device, device_password, extract_with_probe, parse};
    use crate::Wallet;
    use crate::testsupport::{
        MNEMONIC, chain, keyring_json, open_settings, pbkdf2_sha512_vault, pbkdf2_vault, write_db,
    };

    const ITERATIONS: u32 = 1200;

    fn test_device() -> DeviceContext {
        DeviceContext {
            platform_os: "mac".to_owned(),
            extension_id: Wallet::Okx.extension_id().to_owned(),
            cpu_model: Some("Test CPU".to_owned()),
        }
    }

    fn controller(
        password: &str,
        vault: fn(&str, &[u8], u32) -> Value,
        used: Option<Vec<bool>>,
    ) -> Value {
        let full = if let Some(successful) = &used {
            let factors = DeviceFactors {
                version: 1,
                successful: successful.clone(),
            };
            format!(
                "{password}{}",
                device_password(&factors, &test_device()).unwrap()
            )
        } else {
            password.to_owned()
        };
        seal_controller(&full, vault, used)
    }

    fn seal_controller(
        full_password: &str,
        vault: fn(&str, &[u8], u32) -> Value,
        used: Option<Vec<bool>>,
    ) -> Value {
        let device_bound = used.is_some();
        let successful = used.unwrap_or_default();
        let mut vault_v2 = vault(
            full_password,
            &keyring_json("HD Key Tree", &json!(MNEMONIC)),
            ITERATIONS,
        );
        vault_v2["keyMetadata"]["params"]["randomPasswordParams"] =
            json!({ "version": 1, "successfulList": successful });
        json!({ "enableRandom": device_bound, "vaultV2": vault_v2.to_string() })
    }

    fn envelope(controller: &Value, device: &DeviceContext) -> Value {
        json!({
            "storage_key": "KeyringController",
            "keyring_controller": controller,
            "device_context": device,
        })
    }

    #[test]
    fn unlock_a_device_bound_vault() {
        let vault = envelope(
            &controller("correct horse", pbkdf2_vault, Some(vec![true, true, true])),
            &test_device(),
        );
        let parsed = parse(&vault).unwrap();
        assert_eq!(
            parsed.unlock("correct horse").unwrap()[0].as_str(),
            MNEMONIC
        );

        let description = parsed.description();
        let algorithm = description.layers[0].kdf.params;
        assert!(
            matches!(algorithm, KdfParams::Pbkdf2Sha256 { .. }),
            "{algorithm:?}"
        );
        assert_eq!(
            description.details,
            Some(json!({
                "device_bound": true,
                "device_factor_version": 1,
                "device_factors": ["platform_os", "extension_id", "cpu_model"],
            }))
        );
    }

    #[test]
    fn unlock_a_sha512_vault_without_binding() {
        let vault = envelope(
            &controller("password", pbkdf2_sha512_vault, None),
            &DeviceContext::default(),
        );
        let parsed = parse(&vault).unwrap();
        assert_eq!(parsed.unlock("password").unwrap()[0].as_str(), MNEMONIC);
        let algorithm = parsed.description().layers[0].kdf.params;
        assert!(
            matches!(algorithm, KdfParams::Pbkdf2Sha512 { .. }),
            "{algorithm:?}"
        );
        assert_eq!(
            parsed.description().details,
            Some(json!({ "device_bound": false }))
        );
    }

    #[test]
    fn unlock_rejects_a_wrong_password() {
        let vault = envelope(
            &controller("correct", pbkdf2_vault, Some(vec![true, true, true])),
            &test_device(),
        );
        let error = parse(&vault).unwrap().unlock("wrong").unwrap_err();
        assert!(matches!(error, UnlockError::Rejected), "{error:?}");
    }

    #[test]
    fn unlock_fails_without_a_required_device_factor() {
        let mut device = test_device();
        device.cpu_model = None;
        let vault = envelope(
            &controller("password", pbkdf2_vault, Some(vec![true, true, true])),
            &device,
        );
        let error = parse(&vault).unwrap().unlock("password").unwrap_err();
        assert!(!matches!(error, UnlockError::Rejected));
        let UnlockError::Failed(source) = error else {
            panic!("expected Failed");
        };
        assert!(source.to_string().contains("cpu_model is unavailable"));
    }

    #[test]
    fn extract_and_unlock_with_an_empty_linux_cpu_model() {
        let extension_id = Wallet::Okx.extension_id();
        let suffix = hex::encode(Sha256::digest(format!("linux{extension_id}")));
        let value = serde_json::to_vec(&seal_controller(
            &format!("password{suffix}"),
            pbkdf2_vault,
            Some(vec![true, true, true]),
        ))
        .unwrap();
        let dir = write_db(&[("KeyringController", &value)]);
        let extracted = extract_with_probe(&open_settings(&dir), || device::Probe {
            device: DeviceContext {
                platform_os: "linux".to_owned(),
                extension_id: extension_id.to_owned(),
                cpu_model: Some(String::new()),
            },
            missing: None,
        })
        .unwrap();
        let vault = &extracted.vaults[0];
        assert_eq!(vault["device_context"]["cpu_model"], "");
        assert_eq!(
            parse(vault).unwrap().unlock("password").unwrap()[0].as_str(),
            MNEMONIC
        );
    }

    #[test]
    fn extract_reads_the_backup_keyring_when_present() {
        let value = serde_json::to_vec(&controller("password", pbkdf2_vault, None)).unwrap();
        let dir = write_db(&[("backupKeyring", &value)]);
        let extracted = Wallet::Okx.extract(&open_settings(&dir)).unwrap();
        assert_eq!(extracted.vaults.len(), 1);
        let phrases = Wallet::Okx
            .decode_vault(Wallet::Okx.format(), &extracted.vaults[0])
            .unwrap()
            .unlock("password")
            .unwrap();
        assert_eq!(phrases[0].as_str(), MNEMONIC);
    }

    #[test]
    fn extract_reports_not_found_without_a_controller() {
        let dir = write_db(&[("other", b"{}")]);
        let error = Wallet::Okx.extract(&open_settings(&dir)).unwrap_err();
        assert!(error.is_not_found());
    }

    #[test]
    fn device_password_is_empty_without_a_factor_in_use() {
        for factors in [
            DeviceFactors {
                version: 0,
                successful: vec![true],
            },
            DeviceFactors {
                version: 1,
                successful: vec![false, false, false],
            },
        ] {
            assert!(
                device_password(&factors, &test_device())
                    .unwrap()
                    .is_empty()
            );
        }
    }

    #[test]
    fn an_envelope_without_device_context_fails_to_parse() {
        let mut vault = envelope(
            &controller("password", pbkdf2_vault, None),
            &DeviceContext::default(),
        );
        vault.as_object_mut().unwrap().remove("device_context");
        let Err(error) = parse(&vault) else {
            panic!("parsed an envelope without device_context");
        };
        let source = std::error::Error::source(&error)
            .map(ToString::to_string)
            .unwrap_or_default();
        assert!(
            source.contains("missing field `device_context`"),
            "{error}: {source}"
        );
    }

    #[test]
    fn extract_keeps_the_cause_of_an_unreadable_controller() {
        let controller = serde_json::to_vec(&json!({ "vaultV2": "{" })).unwrap();
        let dir = write_db(&[("KeyringController", &controller)]);
        let error = Wallet::Okx.extract(&open_settings(&dir)).unwrap_err();
        assert_eq!(
            chain(&error),
            "KeyringController: vaultV2: EOF while parsing an object at line 1 column 1"
        );
    }
}
