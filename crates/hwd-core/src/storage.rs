pub mod indexeddb;
pub mod snapshot;

use std::cell::RefCell;
use std::cmp::Ordering;
use std::fmt;
use std::marker::PhantomData;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use rusty_leveldb::{Cmp, DB, Options};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum StorageKind {
    LocalExtensionSettings,
    IndexedDb,
}

/// An open LevelDB. It borrows the directory it reads, so whatever owns that
/// directory (a snapshot's temporary copy) cannot be removed while it is open.
pub struct Storage<'dir> {
    db: RefCell<DB>,
    dir: PhantomData<&'dir Path>,
}

impl<'dir> Storage<'dir> {
    pub fn open(copy_path: &'dir Path, kind: StorageKind) -> Result<Self, Error> {
        let mut options = Options {
            create_if_missing: false,
            ..Options::default()
        };
        if matches!(kind, StorageKind::IndexedDb) {
            options.cmp = Rc::new(Box::new(IndexedDbOrder));
        }
        let db = DB::open(copy_path, options).map_err(|source| Error::Open {
            path: copy_path.to_owned(),
            source,
        })?;
        Ok(Self {
            db: RefCell::new(db),
            dir: PhantomData,
        })
    }

    /// rusty-leveldb swallows table read errors in lookups, so a corrupt table reads as no value.
    pub fn get(&self, key: &[u8]) -> Result<Option<Box<[u8]>>, Error> {
        let mut db = self.db.borrow_mut();
        let snapshot = db.get_snapshot();
        db.get_at(&snapshot, key)
            .map(|value| value.map(|bytes| Box::<[u8]>::from(bytes.as_ref())))
            .map_err(|source| Error::Get { source })
    }

    /// rusty-leveldb skips a data block it cannot read, so a corrupt block drops its entries.
    pub fn entries(&self) -> Result<Vec<Entry>, Error> {
        let mut db = self.db.borrow_mut();
        let mut iter = db.new_iter().map_err(|source| Error::Iterate { source })?;
        let mut entries = Vec::new();
        while let Some((key, value)) = rusty_leveldb::LdbIterator::next(&mut iter) {
            entries.push(Entry {
                key: key.into_boxed_slice(),
                value: value.into_boxed_slice(),
            });
        }
        Ok(entries)
    }
}

impl fmt::Debug for Storage<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Storage").finish_non_exhaustive()
    }
}

struct IndexedDbOrder;

impl Cmp for IndexedDbOrder {
    fn cmp(&self, a: &[u8], b: &[u8]) -> Ordering {
        indexeddb::compare(a, b)
    }

    fn find_shortest_sep(&self, from: &[u8], _: &[u8]) -> Vec<u8> {
        from.to_vec()
    }

    fn find_short_succ(&self, key: &[u8]) -> Vec<u8> {
        key.to_vec()
    }

    fn id(&self) -> &'static str {
        indexeddb::COMPARATOR_NAME
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub key: Box<[u8]>,
    pub value: Box<[u8]>,
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("open {}", path.display())]
    Open {
        path: PathBuf,
        #[source]
        source: rusty_leveldb::Status,
    },
    #[error("look up storage key")]
    Get {
        #[source]
        source: rusty_leveldb::Status,
    },
    #[error("iterate storage")]
    Iterate {
        #[source]
        source: rusty_leveldb::Status,
    },
}
