//! Newtypes that keep candidate passwords and recovered phrases distinct in
//! signatures, and redact both from `Debug` so secrets never reach a log.

use std::fmt;

use zeroize::Zeroizing;

/// A candidate password tried against a vault.
#[derive(Clone, PartialEq, Eq)]
pub struct Password(Zeroizing<String>);

/// A recovered mnemonic phrase.
#[derive(Clone)]
pub struct Phrase(Zeroizing<String>);

impl Password {
    pub fn new(value: String) -> Self {
        Self(Zeroizing::new(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Phrase {
    pub fn new(value: Zeroizing<String>) -> Self {
        Self(value)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Password {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Password(redacted)")
    }
}

impl fmt::Debug for Phrase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Phrase(redacted)")
    }
}
