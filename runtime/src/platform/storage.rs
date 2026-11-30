//! The runtime's storage: its records, kept in transactions (ADR-003,
//! ADR-004).

use std::collections::BTreeMap;
use std::sync::Mutex;

/// A storage failure. A transaction that fails changes nothing.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StorageError {
    /// The backend failed (I/O, a corrupt page, a lost lock).
    #[error("storage: {0}")]
    Backend(String),
    /// The caller's transaction gave up; nothing it wrote is kept.
    #[error("transaction aborted: {0}")]
    Aborted(String),
}

/// Keys and values, in key order.
pub type Rows = Vec<(Vec<u8>, Vec<u8>)>;

/// The reads and writes of one transaction, on named tables of keys and
/// values.
pub trait Tx {
    /// The value under `key` in `table`, as this transaction sees it.
    ///
    /// # Errors
    ///
    /// [`StorageError::Backend`].
    fn get(&self, table: &str, key: &[u8]) -> Result<Option<Vec<u8>>, StorageError>;

    /// Write `value` under `key` in `table`.
    ///
    /// # Errors
    ///
    /// [`StorageError::Backend`].
    fn put(&mut self, table: &str, key: &[u8], value: &[u8]) -> Result<(), StorageError>;

    /// Delete `key` from `table`; whether it was there.
    ///
    /// # Errors
    ///
    /// [`StorageError::Backend`].
    fn delete(&mut self, table: &str, key: &[u8]) -> Result<bool, StorageError>;

    /// Every key and value in `table` whose key starts with `prefix`, in key
    /// order.
    ///
    /// # Errors
    ///
    /// [`StorageError::Backend`].
    fn scan(&self, table: &str, prefix: &[u8]) -> Result<Rows, StorageError>;
}

/// Where the runtime keeps its records. The processing journal (ADR-004)
/// relies on one property: what a transaction writes is kept all together
/// or not at all, whether the closure fails or the process dies in it.
///
/// A transaction is a **synchronous** closure: it can't `await`, so the
/// store lock is never held across an await, and so never while waiting
/// on a call into Python (spike A, rule 2; the crate docs).
pub trait Storage: Send + Sync {
    /// Run `f` as one transaction: everything it wrote is kept if it
    /// returns `Ok`, nothing if it returns `Err` or panics.
    ///
    /// # Errors
    ///
    /// What `f` returned, or [`StorageError::Backend`].
    fn transaction<R>(
        &self,
        f: impl FnOnce(&mut dyn Tx) -> Result<R, StorageError>,
    ) -> Result<R, StorageError>;
}

type Tables = BTreeMap<(String, Vec<u8>), Vec<u8>>;

/// [`Storage`] in memory, for tests: a transaction works on a copy and
/// replaces the original only when it succeeds.
#[derive(Debug, Default)]
pub struct MemoryStorage {
    tables: Mutex<Tables>,
}

impl MemoryStorage {
    /// An empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

struct MemoryTx {
    tables: Tables,
}

impl Tx for MemoryTx {
    fn get(&self, table: &str, key: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
        Ok(self.tables.get(&(table.to_owned(), key.to_vec())).cloned())
    }

    fn put(&mut self, table: &str, key: &[u8], value: &[u8]) -> Result<(), StorageError> {
        self.tables
            .insert((table.to_owned(), key.to_vec()), value.to_vec());
        Ok(())
    }

    fn delete(&mut self, table: &str, key: &[u8]) -> Result<bool, StorageError> {
        Ok(self
            .tables
            .remove(&(table.to_owned(), key.to_vec()))
            .is_some())
    }

    fn scan(&self, table: &str, prefix: &[u8]) -> Result<Rows, StorageError> {
        Ok(self
            .tables
            .range((table.to_owned(), prefix.to_vec())..)
            .take_while(|((t, k), _)| t == table && k.starts_with(prefix))
            .map(|((_, k), v)| (k.clone(), v.clone()))
            .collect())
    }
}

impl Storage for MemoryStorage {
    fn transaction<R>(
        &self,
        f: impl FnOnce(&mut dyn Tx) -> Result<R, StorageError>,
    ) -> Result<R, StorageError> {
        // A panic in an earlier transaction poisons the lock but never got
        // to write: the tables are as the last success left them.
        let mut tables = self
            .tables
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut tx = MemoryTx {
            tables: tables.clone(),
        };
        let out = f(&mut tx)?;
        *tables = tx.tables;
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put(s: &MemoryStorage, key: &str) -> Result<(), StorageError> {
        s.transaction(|tx| tx.put("t", key.as_bytes(), b"v"))
    }

    fn keys(s: &MemoryStorage) -> Vec<Vec<u8>> {
        s.transaction(|tx| Ok(tx.scan("t", b"")?.into_iter().map(|(k, _)| k).collect()))
            .unwrap()
    }

    #[test]
    fn a_transaction_keeps_all_or_nothing() {
        let s = MemoryStorage::new();
        put(&s, "a").unwrap();
        let r: Result<(), _> = s.transaction(|tx| {
            tx.put("t", b"b", b"v")?;
            tx.delete("t", b"a")?;
            Err(StorageError::Aborted("no".into()))
        });
        assert_eq!(r, Err(StorageError::Aborted("no".into())));
        assert_eq!(keys(&s), vec![b"a".to_vec()]);
    }

    #[test]
    fn a_panic_in_a_transaction_writes_nothing() {
        let s = MemoryStorage::new();
        put(&s, "a").unwrap();
        let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            s.transaction(|tx| -> Result<(), StorageError> {
                tx.put("t", b"b", b"v")?;
                panic!("a crash mid-transaction");
            })
        }));
        assert!(caught.is_err());
        assert_eq!(keys(&s), vec![b"a".to_vec()]);
        put(&s, "c").unwrap();
        assert_eq!(keys(&s), vec![b"a".to_vec(), b"c".to_vec()]);
    }

    #[test]
    fn reads_see_the_transactions_own_writes_and_scans_stay_in_their_table() {
        let s = MemoryStorage::new();
        s.transaction(|tx| {
            tx.put("t", b"k1", b"1")?;
            tx.put("t", b"k2", b"2")?;
            tx.put("t", b"x", b"3")?;
            tx.put("u", b"k3", b"4")?;
            assert_eq!(tx.get("t", b"k1")?, Some(b"1".to_vec()));
            assert_eq!(tx.get("u", b"k1")?, None);
            let found: Vec<_> = tx.scan("t", b"k")?.into_iter().map(|(k, _)| k).collect();
            assert_eq!(found, vec![b"k1".to_vec(), b"k2".to_vec()]);
            assert!(tx.delete("t", b"k1")?);
            assert!(!tx.delete("t", b"k1")?);
            Ok(())
        })
        .unwrap();
        assert_eq!(keys(&s), vec![b"k2".to_vec(), b"x".to_vec()]);
    }
}
