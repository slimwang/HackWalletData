use std::collections::{BTreeMap, HashMap};
use std::fs::{DirBuilder, File, OpenOptions};
use std::io;
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, SystemTime};

use tempfile::TempDir;

use crate::{CancelToken, Canceled};

const COPY_ATTEMPTS: u32 = 4;
const COPY_RETRY_DELAY: Duration = Duration::from_millis(100);

#[derive(Debug)]
pub struct Snapshot {
    #[expect(
        dead_code,
        reason = "RAII guard: holds the temp dir alive, removed on Drop"
    )]
    dir: TempDir,
    copies: HashMap<PathBuf, PathBuf>,
    failures: HashMap<PathBuf, CopyError>,
}

impl Snapshot {
    pub fn capture(
        cancel: &CancelToken,
        user_data_dir: &Path,
        relative_paths: &[PathBuf],
    ) -> Result<Self, Error> {
        let dir = tempfile::Builder::new()
            .prefix("hwd-snapshot-")
            .tempdir()
            .map_err(Error::CreateDir)?;
        let mut copies = HashMap::new();
        let mut failures = HashMap::new();
        for relative_path in relative_paths {
            cancel.check()?;
            if copies.contains_key(relative_path) || failures.contains_key(relative_path) {
                continue;
            }
            let outcome = match local_path(relative_path) {
                Some(local) => capture_one(dir.path(), user_data_dir, &local),
                None => Err(CopyError::NotLocal(relative_path.clone())),
            };
            match outcome {
                Ok(copy) => {
                    copies.insert(relative_path.clone(), copy);
                }
                Err(error) => {
                    failures.insert(relative_path.clone(), error);
                }
            }
        }
        Ok(Self {
            dir,
            copies,
            failures,
        })
    }

    /// Where `relative_path` was copied, if its copy succeeded.
    pub fn path(&self, relative_path: &Path) -> Option<&Path> {
        self.copies.get(relative_path).map(PathBuf::as_path)
    }

    /// Hands over why each failed path could not be copied; the snapshot keeps
    /// only its copies.
    pub fn take_failures(&mut self) -> HashMap<PathBuf, CopyError> {
        std::mem::take(&mut self.failures)
    }
}

fn capture_one(root: &Path, user_data_dir: &Path, local: &Path) -> Result<PathBuf, CopyError> {
    let target = root.join(local);
    if let Some(parent) = target.parent() {
        create_private_dir_all(parent).map_err(|source| CopyError::CreateDir {
            path: parent.to_owned(),
            source,
        })?;
    }
    if let Err(error) = copy_dir(&user_data_dir.join(local), &target) {
        let _ = std::fs::remove_dir_all(&target);
        return Err(error);
    }
    Ok(target)
}

fn local_path(relative: &Path) -> Option<PathBuf> {
    let local = relative.is_relative()
        && relative
            .components()
            .all(|component| matches!(component, Component::Normal(_) | Component::CurDir));
    if !local || relative.as_os_str().is_empty() {
        return None;
    }
    Some(
        relative
            .components()
            .filter(|component| !matches!(component, Component::CurDir))
            .collect(),
    )
}

fn copy_dir(source: &Path, destination: &Path) -> Result<(), CopyError> {
    copy_dir_with(source, destination, &mut read_file_states)
}

/// Takes the state reader as a parameter so tests can make a pass see the source change.
fn copy_dir_with(
    source: &Path,
    destination: &Path,
    read_states: &mut impl FnMut(&Path) -> Result<FileStates, CopyError>,
) -> Result<(), CopyError> {
    let mut outcome = Ok(());
    for attempt in 0..COPY_ATTEMPTS {
        if attempt > 0 {
            std::thread::sleep(COPY_RETRY_DELAY);
            log::debug!(
                "{} changed while it was copied; copying again (attempt {} of {})",
                source.display(),
                attempt + 1,
                COPY_ATTEMPTS
            );
            std::fs::remove_dir_all(destination).map_err(|io_error| CopyError::Copy {
                path: destination.to_owned(),
                source: io_error,
            })?;
        }
        outcome = copy_dir_once(source, destination, read_states);
        if !matches!(outcome, Err(CopyError::SourceChanged(_))) {
            return outcome;
        }
    }
    outcome
}

fn copy_dir_once(
    source: &Path,
    destination: &Path,
    read_states: &mut impl FnMut(&Path) -> Result<FileStates, CopyError>,
) -> Result<(), CopyError> {
    let before = read_states(source)?;
    if before.is_empty() {
        return Err(CopyError::NoFiles);
    }
    create_private_dir_all(destination).map_err(|io_error| CopyError::CreateDir {
        path: destination.to_owned(),
        source: io_error,
    })?;
    for name in before.keys() {
        copy_file(&source.join(name), &destination.join(name))?;
    }
    let after = read_states(source)?;
    if before.len() != after.len() {
        return Err(CopyError::SourceChanged("file set".to_owned()));
    }
    for (name, first) in &before {
        match after.get(name) {
            Some(second) if second == first => {}
            _ => return Err(CopyError::SourceChanged(name.clone())),
        }
    }
    Ok(())
}

type FileStates = BTreeMap<String, FileState>;

#[derive(PartialEq, Eq)]
struct FileState {
    size: u64,
    mod_time: SystemTime,
}

fn read_file_states(dir: &Path) -> Result<FileStates, CopyError> {
    let entries = std::fs::read_dir(dir).map_err(|source| CopyError::Copy {
        path: dir.to_owned(),
        source,
    })?;
    let mut states = BTreeMap::new();
    for entry in entries {
        let entry = entry.map_err(|source| CopyError::Copy {
            path: dir.to_owned(),
            source,
        })?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let metadata = entry.metadata().map_err(|source| CopyError::Copy {
            path: dir.to_owned(),
            source,
        })?;
        if metadata.is_dir() || name == "LOCK" || !metadata.is_file() {
            continue;
        }
        let mod_time = metadata.modified().map_err(|source| CopyError::Copy {
            path: dir.to_owned(),
            source,
        })?;
        states.insert(
            name,
            FileState {
                size: metadata.len(),
                mod_time,
            },
        );
    }
    Ok(states)
}

fn copy_file(source: &Path, destination: &Path) -> Result<(), CopyError> {
    let mut reader = File::open(source).map_err(|io_error| CopyError::Copy {
        path: source.to_owned(),
        source: io_error,
    })?;
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut writer = options
        .open(destination)
        .map_err(|io_error| CopyError::Copy {
            path: destination.to_owned(),
            source: io_error,
        })?;
    io::copy(&mut reader, &mut writer).map_err(|io_error| CopyError::Copy {
        path: destination.to_owned(),
        source: io_error,
    })?;
    writer.sync_all().map_err(|io_error| CopyError::Copy {
        path: destination.to_owned(),
        source: io_error,
    })?;
    Ok(())
}

fn create_private_dir_all(path: &Path) -> io::Result<()> {
    let mut builder = DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path)
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("create snapshot dir")]
    CreateDir(#[source] io::Error),
    #[error("capture")]
    Stopped(#[from] Canceled),
}

#[derive(Debug, thiserror::Error)]
pub enum CopyError {
    #[error("{0:?} is outside the snapshot directory")]
    NotLocal(PathBuf),
    #[error("create {}", path.display())]
    CreateDir {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("storage directory holds no files")]
    NoFiles,
    #[error("source changed during copy: {0}")]
    SourceChanged(String),
    #[error("copy {}", path.display())]
    Copy {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
}

impl CopyError {
    pub fn is_absent(&self) -> bool {
        matches!(self, Self::Copy { source, .. } if source.kind() == io::ErrorKind::NotFound)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        COPY_ATTEMPTS, CopyError, FileState, Snapshot, copy_dir_with, local_path, read_file_states,
    };
    use crate::CancelToken;
    use std::path::{Path, PathBuf};
    use std::time::SystemTime;

    #[test]
    fn local_path_rejects_escapes() {
        assert!(local_path(Path::new("Default/Local Extension Settings/id")).is_some());
        assert!(local_path(Path::new("../escape")).is_none());
        assert!(local_path(Path::new("/absolute")).is_none());
        assert!(local_path(Path::new("")).is_none());
    }

    #[test]
    fn captures_leveldb_files_and_rejects_empty_storage() {
        let source = tempfile::tempdir().unwrap();
        let profile = source.path().join("Default/Local Extension Settings/id");
        std::fs::create_dir_all(&profile).unwrap();
        std::fs::write(profile.join("CURRENT"), b"MANIFEST-000001\n").unwrap();
        std::fs::write(profile.join("000003.ldb"), b"vault-bytes").unwrap();

        let relative = PathBuf::from("Default/Local Extension Settings/id");
        let cancel = CancelToken::default();
        let snapshot =
            Snapshot::capture(&cancel, source.path(), std::slice::from_ref(&relative)).unwrap();
        let copied = snapshot.path(&relative).unwrap();
        assert_eq!(
            std::fs::read(copied.join("000003.ldb")).unwrap(),
            b"vault-bytes"
        );

        let empty = PathBuf::from("Default/Local Extension Settings/empty");
        std::fs::create_dir_all(source.path().join(&empty)).unwrap();
        let mut snapshot =
            Snapshot::capture(&cancel, source.path(), std::slice::from_ref(&empty)).unwrap();
        assert!(snapshot.path(&empty).is_none());
        let failures = snapshot.take_failures();
        assert!(
            matches!(failures.get(&empty), Some(CopyError::NoFiles)),
            "{failures:?}"
        );
    }

    #[test]
    fn a_copy_starts_over_when_the_source_changes_mid_copy() {
        let source = tempfile::tempdir().unwrap();
        std::fs::write(source.path().join("000003.ldb"), b"vault-bytes").unwrap();
        let scratch = tempfile::tempdir().unwrap();
        let destination = scratch.path().join("copy");
        let mut reads = 0;
        copy_dir_with(source.path(), &destination, &mut |dir: &Path| {
            reads += 1;
            let mut states = read_file_states(dir)?;
            if reads == 2 {
                let appeared = FileState {
                    size: 1,
                    mod_time: SystemTime::UNIX_EPOCH,
                };
                states.insert("000004.log".to_owned(), appeared);
            }
            Ok(states)
        })
        .unwrap();
        assert_eq!(reads, 4, "one pass that saw a change, then one clean pass");
        assert_eq!(
            std::fs::read(destination.join("000003.ldb")).unwrap(),
            b"vault-bytes"
        );
    }

    #[test]
    fn a_copy_gives_up_on_a_source_that_keeps_changing() {
        let source = tempfile::tempdir().unwrap();
        std::fs::write(source.path().join("000003.ldb"), b"vault-bytes").unwrap();
        let scratch = tempfile::tempdir().unwrap();
        let mut reads = 0;
        let error = copy_dir_with(
            source.path(),
            &scratch.path().join("copy"),
            &mut |dir: &Path| {
                reads += 1;
                let mut states = read_file_states(dir)?;
                states.get_mut("000003.ldb").unwrap().size += reads;
                Ok(states)
            },
        )
        .unwrap_err();
        assert!(
            matches!(&error, CopyError::SourceChanged(name) if name == "000003.ldb"),
            "{error:?}"
        );
        assert_eq!(reads, 2 * u64::from(COPY_ATTEMPTS));
    }
}
