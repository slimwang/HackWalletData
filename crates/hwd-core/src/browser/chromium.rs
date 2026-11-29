use std::io;
use std::path::{Path, PathBuf};

use crate::browser::{self, Browser, Profile, UserDataDir};
use crate::storage::StorageKind;

const LOCAL_EXTENSION_SETTINGS_DIR: &str = "Local Extension Settings";
const INDEXED_DB_DIR: &str = "IndexedDB";
const LOCAL_STATE_FILE: &str = "Local State";
const PREFERENCES_FILE: &str = "Preferences";

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Browser(#[from] browser::Error),
    #[error("read user data dir")]
    ReadUserDataDir(#[source] io::Error),
    #[error("extension ID is empty")]
    EmptyExtensionId,
    #[error("{}: storage holds no LevelDB files", path.display())]
    NotLevelDb { path: PathBuf },
    #[error("read {}", path.display())]
    ReadStorage {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
}

pub fn discover(browser: Browser, profile_path: Option<&Path>) -> Result<Vec<UserDataDir>, Error> {
    if let Some(profile_path) = profile_path {
        if let Some(dir) = dir_from_profile_path(browser, profile_path) {
            return Ok(vec![dir]);
        }
        return Ok(vec![read_user_data_dir(browser, profile_path)?]);
    }
    let default_path = browser.default_user_data_dir()?;
    match read_user_data_dir(browser, &default_path) {
        Ok(dir) => Ok(vec![dir]),
        Err(Error::ReadUserDataDir(source)) if source.kind() == io::ErrorKind::NotFound => {
            Ok(Vec::new())
        }
        Err(error) => Err(error),
    }
}

fn dir_from_profile_path(browser: Browser, profile_path: &Path) -> Option<UserDataDir> {
    if !is_regular_file(&profile_path.join(PREFERENCES_FILE))
        || is_regular_file(&profile_path.join(LOCAL_STATE_FILE))
    {
        return None;
    }
    let name = profile_path.file_name()?.to_string_lossy().into_owned();
    let path = profile_path.parent()?.to_owned();
    Some(UserDataDir {
        browser,
        path,
        profiles: vec![Profile { name }],
    })
}

fn is_regular_file(path: &Path) -> bool {
    std::fs::metadata(path).is_ok_and(|meta| meta.is_file())
}

fn read_user_data_dir(browser: Browser, path: &Path) -> Result<UserDataDir, Error> {
    let entries = std::fs::read_dir(path).map_err(Error::ReadUserDataDir)?;
    let mut names = Vec::new();
    for entry in entries {
        let entry = entry.map_err(Error::ReadUserDataDir)?;
        let is_dir = entry.file_type().is_ok_and(|kind| kind.is_dir());
        if let Some(name) = entry.file_name().to_str()
            && is_dir
            && is_profile_name(name)
        {
            names.push(name.to_owned());
        }
    }
    names.sort();
    let profiles = names.into_iter().map(|name| Profile { name }).collect();
    Ok(UserDataDir {
        browser,
        path: path.to_owned(),
        profiles,
    })
}

fn is_profile_name(name: &str) -> bool {
    name == "Default"
        || name == "Guest Profile"
        || name == "System Profile"
        || name.starts_with("Profile ")
}

pub fn locate_storage(
    dir: &UserDataDir,
    profile: &Profile,
    extension_id: &str,
    kind: StorageKind,
) -> Result<Option<PathBuf>, Error> {
    let relative_path = storage_relative_path(profile, extension_id, kind)?;
    let storage_path = dir.path.join(&relative_path);
    let entries = match std::fs::read_dir(&storage_path) {
        Ok(entries) => entries,
        Err(source) if source.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(source) => {
            return Err(Error::ReadStorage {
                path: storage_path,
                source,
            });
        }
    };
    for entry in entries {
        let entry = entry.map_err(|source| Error::ReadStorage {
            path: storage_path.clone(),
            source,
        })?;
        if is_level_db_file(&entry) {
            return Ok(Some(relative_path));
        }
    }
    Err(Error::NotLevelDb { path: storage_path })
}

fn storage_relative_path(
    profile: &Profile,
    extension_id: &str,
    kind: StorageKind,
) -> Result<PathBuf, Error> {
    if extension_id.is_empty() {
        return Err(Error::EmptyExtensionId);
    }
    Ok(match kind {
        StorageKind::LocalExtensionSettings => Path::new(&profile.name)
            .join(LOCAL_EXTENSION_SETTINGS_DIR)
            .join(extension_id),
        StorageKind::IndexedDb => Path::new(&profile.name).join(INDEXED_DB_DIR).join(format!(
            "chrome-extension_{extension_id}_0.indexeddb.leveldb"
        )),
    })
}

fn is_level_db_file(entry: &std::fs::DirEntry) -> bool {
    if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
        return false;
    }
    let name = entry.file_name();
    let name = name.to_string_lossy();
    name == "CURRENT" || name.starts_with("MANIFEST-") || name.ends_with(".ldb")
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io;
    use std::path::{Path, PathBuf};

    use super::{discover, locate_storage, storage_relative_path};
    use crate::browser::{Browser, Profile, UserDataDir};
    use crate::storage::StorageKind;

    fn write_file(path: &Path) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, b"{}").unwrap();
    }

    fn profile(name: &str) -> Profile {
        Profile {
            name: name.to_owned(),
        }
    }

    #[test]
    fn discover_reads_the_profiles_of_a_user_data_dir() {
        let base = tempfile::tempdir().unwrap();
        for name in [
            "Profile 2",
            "Default",
            "Guest Profile",
            "System Profile",
            "Crashpad",
            "Snapshot",
        ] {
            fs::create_dir_all(base.path().join(name)).unwrap();
        }
        fs::write(base.path().join("Profile 3"), b"").unwrap();

        let dirs = discover(Browser::Chrome, Some(base.path())).unwrap();
        assert_eq!(
            dirs,
            vec![UserDataDir {
                browser: Browser::Chrome,
                path: base.path().to_owned(),
                profiles: vec![
                    profile("Default"),
                    profile("Guest Profile"),
                    profile("Profile 2"),
                    profile("System Profile"),
                ],
            }]
        );
    }

    #[test]
    fn discover_takes_a_profile_dir_as_that_profile_of_its_parent() {
        let base = tempfile::tempdir().unwrap();
        write_file(&base.path().join("Local State"));
        write_file(&base.path().join("Default/Preferences"));
        write_file(&base.path().join("Profile 1/Preferences"));

        let dirs = discover(Browser::Chrome, Some(&base.path().join("Profile 1"))).unwrap();
        assert_eq!(
            dirs,
            vec![UserDataDir {
                browser: Browser::Chrome,
                path: base.path().to_owned(),
                profiles: vec![profile("Profile 1")],
            }]
        );
    }

    #[test]
    fn discover_rejects_a_missing_user_data_dir_without_naming_it() {
        let base = tempfile::tempdir().unwrap();
        let missing = base.path().join("missing");
        let error = discover(Browser::Chrome, Some(&missing)).unwrap_err();
        let text = format!("{error}: {}", error.source_text());
        assert!(
            !text.contains("missing"),
            "the bundle keeps this text, and the path would name the user: {text}"
        );
    }

    #[test]
    fn storage_relative_path_uses_chrome_on_disk_names() {
        let extension_id = "nkbihfbeogaeaoehlefnkodbefgpgknn";
        let profile = profile("Default");
        assert_eq!(
            storage_relative_path(&profile, extension_id, StorageKind::LocalExtensionSettings)
                .unwrap(),
            PathBuf::from("Default/Local Extension Settings/nkbihfbeogaeaoehlefnkodbefgpgknn"),
        );
        assert_eq!(
            storage_relative_path(&profile, extension_id, StorageKind::IndexedDb).unwrap(),
            PathBuf::from(
                "Default/IndexedDB/chrome-extension_nkbihfbeogaeaoehlefnkodbefgpgknn_0.indexeddb.leveldb"
            ),
        );
    }

    #[test]
    fn storage_relative_path_rejects_an_empty_extension_id() {
        let profile = profile("Default");
        assert!(storage_relative_path(&profile, "", StorageKind::LocalExtensionSettings).is_err());
    }

    #[test]
    fn locate_storage_distinguishes_present_absent_and_empty() {
        let base = tempfile::tempdir().unwrap();
        let dir = UserDataDir {
            browser: Browser::Chrome,
            path: base.path().to_owned(),
            profiles: Vec::new(),
        };
        let profile = profile("Default");
        write_file(
            &base
                .path()
                .join("Default/Local Extension Settings/present/CURRENT"),
        );
        fs::create_dir_all(base.path().join("Default/Local Extension Settings/empty")).unwrap();

        assert_eq!(
            locate_storage(
                &dir,
                &profile,
                "present",
                StorageKind::LocalExtensionSettings
            )
            .unwrap(),
            Some(PathBuf::from("Default/Local Extension Settings/present")),
        );
        assert_eq!(
            locate_storage(
                &dir,
                &profile,
                "missing",
                StorageKind::LocalExtensionSettings
            )
            .unwrap(),
            None,
        );
        assert!(
            locate_storage(&dir, &profile, "empty", StorageKind::LocalExtensionSettings).is_err()
        );
    }

    impl super::Error {
        fn source_text(&self) -> String {
            use std::error::Error as _;
            self.source().map(ToString::to_string).unwrap_or_default()
        }
    }

    #[test]
    fn discover_missing_dir_is_a_not_found_io_error() {
        let base = tempfile::tempdir().unwrap();
        let error = discover(Browser::Chrome, Some(&base.path().join("missing"))).unwrap_err();
        assert!(
            matches!(
                error,
                super::Error::ReadUserDataDir(ref source) if source.kind() == io::ErrorKind::NotFound
            ),
            "{error:?}"
        );
    }
}
