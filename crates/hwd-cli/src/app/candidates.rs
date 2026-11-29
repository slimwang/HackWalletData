//! Reading the password-candidate file, kept apart from recovery so its
//! file-I/O errors do not mix with unlock errors.

use std::collections::HashSet;
use std::fs::File;
use std::io::{self, BufRead, BufReader};
use std::path::{Path, PathBuf};

use hwd_core::Password;

pub fn read_candidate_file(path: &Path) -> Result<Vec<Password>, Error> {
    let file = File::open(path).map_err(|source| Error::Open {
        path: path.to_owned(),
        source,
    })?;
    let mut seen = HashSet::new();
    let mut candidates = Vec::new();
    for line in BufReader::new(file).lines() {
        let line = line.map_err(|source| Error::Read {
            path: path.to_owned(),
            source,
        })?;
        if line.is_empty() {
            continue;
        }
        if seen.insert(line.clone()) {
            candidates.push(Password::new(line));
        }
    }
    if candidates.is_empty() {
        return Err(Error::NoCandidates);
    }
    Ok(candidates)
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("open {}", path.display())]
    Open {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("read {}", path.display())]
    Read {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("password file contains no candidates")]
    NoCandidates,
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::{Error, read_candidate_file};

    #[test]
    fn reads_candidates_deduped_in_order() {
        let mut file = tempfile::NamedTempFile::new().unwrap();
        writeln!(file, "one\n\ntwo\none\nthree").unwrap();
        let read = read_candidate_file(file.path()).unwrap();
        let words: Vec<&str> = read.iter().map(|c| c.as_str()).collect();
        assert_eq!(words, ["one", "two", "three"]);
    }

    #[test]
    fn rejects_a_candidate_file_with_no_entries() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let error = read_candidate_file(file.path()).unwrap_err();
        assert!(matches!(error, Error::NoCandidates), "{error:?}");
    }
}
