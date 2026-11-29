use bip39::{Language, Mnemonic};
use zeroize::Zeroizing;

pub fn valid_phrases(
    candidates: Vec<Zeroizing<String>>,
) -> Result<Vec<Zeroizing<String>>, NoValidMnemonic> {
    let mut phrases: Vec<Zeroizing<String>> = Vec::new();
    for candidate in candidates {
        let phrase = candidate.split_whitespace().collect::<Vec<_>>().join(" ");
        if phrase.is_empty()
            || Mnemonic::parse_in_normalized(Language::English, &phrase).is_err()
            || phrases.iter().any(|seen| seen.as_str() == phrase)
        {
            continue;
        }
        phrases.push(Zeroizing::new(phrase));
    }
    if phrases.is_empty() {
        Err(NoValidMnemonic)
    } else {
        Ok(phrases)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("decrypted vault holds no checksum-valid mnemonic")]
pub struct NoValidMnemonic;
