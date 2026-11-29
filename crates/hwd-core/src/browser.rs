pub mod chromium;

use std::fmt;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Browser {
    Chrome,
}

impl Browser {
    pub const ALL: [Self; 1] = [Self::Chrome];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Chrome => "chrome",
        }
    }

    pub fn default_user_data_dir(self) -> Result<PathBuf, Error> {
        Ok(user_data_root()?.join(self.user_data_dir_relative()))
    }

    fn user_data_dir_relative(self) -> PathBuf {
        match self {
            Self::Chrome => {
                #[cfg(target_os = "macos")]
                {
                    ["Google", "Chrome"].iter().collect()
                }
                #[cfg(target_os = "linux")]
                {
                    PathBuf::from("google-chrome")
                }
                #[cfg(target_os = "windows")]
                {
                    ["Google", "Chrome", "User Data"].iter().collect()
                }
            }
        }
    }
}

#[cfg(target_os = "macos")]
fn user_data_root() -> Result<PathBuf, Error> {
    Ok(home()?.join("Library").join("Application Support"))
}

#[cfg(target_os = "linux")]
fn user_data_root() -> Result<PathBuf, Error> {
    if let Some(config) = std::env::var_os("XDG_CONFIG_HOME").filter(|value| !value.is_empty()) {
        return Ok(PathBuf::from(config));
    }
    Ok(home()?.join(".config"))
}

#[cfg(target_os = "windows")]
fn user_data_root() -> Result<PathBuf, Error> {
    std::env::var_os("LOCALAPPDATA")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .ok_or(Error::NoLocalAppData)
}

#[cfg(not(target_os = "windows"))]
fn home() -> Result<PathBuf, Error> {
    std::env::var_os("HOME")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .ok_or(Error::NoHome)
}

impl fmt::Display for Browser {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserDataDir {
    pub browser: Browser,
    pub path: PathBuf,
    pub profiles: Vec<Profile>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Profile {
    pub name: String,
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("$HOME is not defined")]
    NoHome,
    #[error("LOCALAPPDATA is not set")]
    NoLocalAppData,
}
