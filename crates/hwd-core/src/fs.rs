use std::io::{self, Write};
use std::path::{Path, PathBuf};

use tempfile::NamedTempFile;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("output path is required")]
    NoPath,
    #[error("output file already exists: {}", path.display())]
    Exists { path: PathBuf },
    #[error("write {}", path.display())]
    Write {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
}

/// Refuses an output path that names no file or already exists, before any work goes into it.
pub fn check_new(path: &Path) -> Result<(), Error> {
    if path.file_name().is_none() {
        return Err(Error::NoPath);
    }
    if path.symlink_metadata().is_ok() {
        return Err(Error::Exists {
            path: path.to_owned(),
        });
    }
    Ok(())
}

/// The directory a new file at `path` is written in; a bare file name is written in `.`.
pub fn parent_dir(path: &Path) -> &Path {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

pub fn write_new(path: &Path, data: &[u8]) -> Result<(), Error> {
    check_new(path)?;
    let mut file = NamedTempFile::new_in(parent_dir(path)).map_err(|source| Error::Write {
        path: path.to_owned(),
        source,
    })?;
    file.write_all(data).map_err(|source| Error::Write {
        path: path.to_owned(),
        source,
    })?;
    file.as_file().sync_all().map_err(|source| Error::Write {
        path: path.to_owned(),
        source,
    })?;
    file.persist_noclobber(path).map_err(|error| {
        if error.error.kind() == io::ErrorKind::AlreadyExists {
            Error::Exists {
                path: path.to_owned(),
            }
        } else {
            Error::Write {
                path: path.to_owned(),
                source: error.error,
            }
        }
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{Error, write_new};

    #[test]
    fn writes_a_new_file_and_refuses_to_overwrite() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("out.txt");
        write_new(&path, b"first").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"first");
        let error = write_new(&path, b"second").unwrap_err();
        assert!(matches!(error, Error::Exists { .. }), "{error:?}");
        assert_eq!(std::fs::read(&path).unwrap(), b"first");
    }
}
