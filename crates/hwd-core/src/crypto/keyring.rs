use serde::Deserialize;
use zeroize::Zeroizing;

#[derive(Deserialize)]
struct Keyring {
    #[serde(default, rename = "type")]
    keyring_type: String,
    data: serde_json::Value,
}

pub fn mnemonics(
    plaintext: &[u8],
    keyring_type: Option<&str>,
) -> Result<Vec<Zeroizing<String>>, Error> {
    let keyrings: Vec<Keyring> = serde_json::from_slice(plaintext)?;
    let mut phrases = Vec::new();
    for entry in keyrings {
        if keyring_type.is_some_and(|wanted| entry.keyring_type != wanted) {
            continue;
        }
        if let Some(phrase) = entry.data.get("mnemonic").and_then(decode_mnemonic) {
            phrases.push(Zeroizing::new(phrase));
        }
    }
    Ok(phrases)
}

fn decode_mnemonic(raw: &serde_json::Value) -> Option<String> {
    if let Some(text) = raw.as_str() {
        return Some(text.to_owned());
    }
    serde_json::from_value::<Vec<u8>>(raw.clone())
        .ok()
        .and_then(|bytes| String::from_utf8(bytes).ok())
}

#[derive(Debug, thiserror::Error)]
#[error("parse decrypted keyrings")]
pub struct Error(#[from] serde_json::Error);
