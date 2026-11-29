use std::num::NonZeroUsize;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use zeroize::Zeroizing;

use crate::secret::{Password, Phrase};
use crate::vault::{Description, Kdf, KdfParams, UnlockError};
use crate::{CancelToken, Canceled};

#[derive(Debug)]
pub struct Recovered {
    pub phrases: Vec<Phrase>,
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("key derivation cost out of bounds: {layer}")]
    CostExceeded {
        layer: String,
        #[source]
        source: CostError,
    },
    #[error(transparent)]
    Vault(#[from] UnlockError),
    #[error("recovery stopped")]
    Stopped(#[from] Canceled),
}

#[derive(Debug, thiserror::Error)]
pub enum CostError {
    #[error("{0}-byte key")]
    KeyBytes(usize),
    #[error("{iterations} PBKDF2 iterations for a {key_bytes}-byte key")]
    Pbkdf2 { iterations: u32, key_bytes: usize },
    #[error("scrypt N={n}, r={r}, p={p}")]
    Scrypt { n: u32, r: u32, p: u32 },
}

const MAX_PBKDF2_BLOCKS: u64 = 10_000_000;
const MAX_SCRYPT_MEMORY: u64 = 1 << 30;
const MAX_SCRYPT_BLOCKS: u64 = 1 << 24;
const MAX_KEY_BYTES: usize = 1024;

pub fn unlock<V: crate::vault::SealedVault + ?Sized>(
    cancel: &CancelToken,
    sealed: &V,
    candidates: &[Password],
    workers: Option<NonZeroUsize>,
) -> Result<Option<Recovered>, Error> {
    check_cost(sealed.description())?;
    if candidates.is_empty() {
        return Ok(None);
    }
    let worker_count = workers
        .map_or_else(default_workers, NonZeroUsize::get)
        .min(candidates.len());
    let next = AtomicUsize::new(0);
    let found: OnceLock<Result<Vec<Zeroizing<String>>, UnlockError>> = OnceLock::new();

    thread::scope(|scope| {
        for _ in 0..worker_count {
            let next = &next;
            let found = &found;
            scope.spawn(move || {
                while found.get().is_none() && !cancel.is_canceled() {
                    let index = next.fetch_add(1, Ordering::Relaxed);
                    let Some(candidate) = candidates.get(index) else {
                        return;
                    };
                    match sealed.unlock(candidate.as_str()) {
                        Err(UnlockError::Rejected) => {}
                        outcome => {
                            let _ = found.set(outcome);
                            return;
                        }
                    }
                }
            });
        }
    });

    cancel.check()?;
    match found.into_inner() {
        Some(Ok(phrases)) => Ok(Some(Recovered {
            phrases: phrases.into_iter().map(Phrase::new).collect(),
        })),
        Some(Err(error)) => Err(Error::Vault(error)),
        None => Ok(None),
    }
}

fn default_workers() -> usize {
    thread::available_parallelism().map_or(1, NonZeroUsize::get)
}

fn check_cost(description: &Description) -> Result<(), Error> {
    for layer in &description.layers {
        check_kdf(&layer.kdf).map_err(|source| Error::CostExceeded {
            layer: layer.name.clone(),
            source,
        })?;
    }
    Ok(())
}

fn check_kdf(kdf: &Kdf) -> Result<(), CostError> {
    if kdf.key_bytes < 1 || kdf.key_bytes > MAX_KEY_BYTES {
        return Err(CostError::KeyBytes(kdf.key_bytes));
    }
    match kdf.params {
        KdfParams::Pbkdf2Sha256 { iterations } => check_pbkdf2(iterations, kdf.key_bytes, 32),
        KdfParams::Pbkdf2Sha512 { iterations } => check_pbkdf2(iterations, kdf.key_bytes, 64),
        KdfParams::Scrypt { n, r, p } => check_scrypt(n, r, p),
    }
}

fn check_pbkdf2(iterations: u32, key_bytes: usize, hash_bytes: usize) -> Result<(), CostError> {
    let blocks = key_bytes.div_ceil(hash_bytes) as u64;
    if iterations < 1 || u64::from(iterations) > MAX_PBKDF2_BLOCKS / blocks {
        return Err(CostError::Pbkdf2 {
            iterations,
            key_bytes,
        });
    }
    Ok(())
}

fn check_scrypt(n: u32, r: u32, p: u32) -> Result<(), CostError> {
    let (n64, r64, p64) = (u64::from(n), u64::from(r), u64::from(p));
    let ok = n >= 2
        && r >= 1
        && p >= 1
        && n64 <= MAX_SCRYPT_BLOCKS / r64
        && 128 * n64 * r64 <= MAX_SCRYPT_MEMORY
        && n64 * r64 <= MAX_SCRYPT_BLOCKS / p64;
    if ok {
        Ok(())
    } else {
        Err(CostError::Scrypt { n, r, p })
    }
}

#[cfg(test)]
mod tests {
    use super::{Error, Password, Recovered, check_cost, unlock};
    use crate::CancelToken;
    use crate::vault::{
        AuthenticationMethod, Description, Kdf, KdfParams, Layer, ParamSource, SealedVault,
        UnlockError,
    };
    use zeroize::Zeroizing;

    struct Fake {
        description: Description,
        secret: Option<&'static str>,
    }

    fn pbkdf2_description(iterations: u32) -> Description {
        Description {
            authentication: AuthenticationMethod::Password,
            layers: vec![Layer {
                name: "vault".to_owned(),
                kdf: Kdf {
                    params: KdfParams::Pbkdf2Sha256 { iterations },
                    salt_bytes: 16,
                    key_bytes: 32,
                    params_source: ParamSource::Recorded,
                },
                cipher: None,
            }],
            details: None,
        }
    }

    impl SealedVault for Fake {
        fn description(&self) -> &Description {
            &self.description
        }

        fn unlock(&self, password: &str) -> Result<Vec<Zeroizing<String>>, UnlockError> {
            match self.secret {
                Some(secret) if secret == password => Ok(vec![Zeroizing::new("phrase".to_owned())]),
                Some(_) => Err(UnlockError::Rejected),
                None => Err(UnlockError::Failed("boom".into())),
            }
        }
    }

    fn candidates(words: &[&str]) -> Vec<Password> {
        words
            .iter()
            .map(|w| Password::new((*w).to_owned()))
            .collect()
    }

    #[test]
    fn finds_the_matching_candidate_among_many() {
        let fake = Fake {
            description: pbkdf2_description(1000),
            secret: Some("open"),
        };
        let found = unlock(
            &CancelToken::default(),
            &fake,
            &candidates(&["a", "b", "open", "c", "d"]),
            None,
        )
        .unwrap();
        assert!(
            matches!(found, Some(Recovered { ref phrases }) if phrases[0].as_str() == "phrase"),
            "{found:?}"
        );
    }

    #[test]
    fn reports_no_match_when_every_candidate_is_rejected() {
        let fake = Fake {
            description: pbkdf2_description(1000),
            secret: Some("open"),
        };
        let found = unlock(
            &CancelToken::default(),
            &fake,
            &candidates(&["a", "b", "c"]),
            None,
        )
        .unwrap();
        assert!(found.is_none());
    }

    #[test]
    fn propagates_a_hard_unlock_error() {
        let fake = Fake {
            description: pbkdf2_description(1000),
            secret: None,
        };
        let error = unlock(&CancelToken::default(), &fake, &candidates(&["a"]), None).unwrap_err();
        assert!(
            matches!(error, Error::Vault(UnlockError::Failed(_))),
            "{error:?}"
        );
    }

    #[test]
    fn rejects_out_of_bounds_cost_before_trying_candidates() {
        assert!(check_cost(&pbkdf2_description(1000)).is_ok());
        let error = check_cost(&pbkdf2_description(50_000_000)).unwrap_err();
        assert!(matches!(error, Error::CostExceeded { .. }), "{error:?}");
    }

    #[test]
    fn unlock_stops_when_canceled() {
        let cancel = CancelToken::default();
        cancel.cancel();
        let fake = Fake {
            description: pbkdf2_description(1000),
            secret: Some("open"),
        };
        let error = unlock(&cancel, &fake, &candidates(&["open"]), None).unwrap_err();
        assert!(matches!(error, Error::Stopped(_)), "{error:?}");
    }
}
