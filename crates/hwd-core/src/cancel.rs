use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Clone, Debug, Default)]
pub struct CancelToken(Arc<AtomicBool>);

impl CancelToken {
    pub fn cancel(&self) {
        self.0.store(true, Ordering::Relaxed);
    }

    pub fn is_canceled(&self) -> bool {
        self.0.load(Ordering::Relaxed)
    }

    pub fn check(&self) -> Result<(), Canceled> {
        if self.is_canceled() {
            Err(Canceled)
        } else {
            Ok(())
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("canceled")]
pub struct Canceled;

#[cfg(test)]
mod tests {
    use super::{CancelToken, Canceled};

    #[test]
    fn a_clone_shares_the_flag() {
        let cancel = CancelToken::default();
        let worker = cancel.clone();
        assert!(!worker.is_canceled());
        assert!(worker.check().is_ok());
        cancel.cancel();
        assert!(worker.is_canceled());
        assert_eq!(worker.check(), Err(Canceled));
    }
}
