pub mod app;

mod cmd;
mod logger;
mod version;

#[cfg(test)]
mod testsupport;

use std::process::ExitCode;

pub use cmd::run;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Success,
    Failure,
    Partial,
    Interrupted,
}

impl From<Status> for ExitCode {
    fn from(status: Status) -> Self {
        Self::from(match status {
            Status::Success => 0,
            Status::Failure => 1,
            Status::Partial => 3,
            Status::Interrupted => 130,
        })
    }
}
