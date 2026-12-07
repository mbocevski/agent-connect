//! The restricted tier's daily budgets (ADR-007 Decision 6, `tier_budgets`),
//! as the Python store keeps them (`agentconnect.store`): kept in the store,
//! so a restart doesn't reset one.

use super::int;
use crate::platform::{SqlValue, StorageError, Tx};

/// One budget a message takes from: its key, how much, and the day's limit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Item {
    /// The budget's key, such as `sends/{group}`.
    pub key: String,
    /// How much the message takes.
    pub amount: i64,
    /// The most the day allows.
    pub limit: i64,
}

/// Take each item's amount on `day` (days since the epoch, UTC)
/// (`tier_budget_take`): all of them, or none when one would go past its
/// limit. A budget last used on another day starts again.
///
/// # Errors
///
/// [`StorageError::Backend`], also for a row the Python store wouldn't
/// write.
pub fn take(tx: &mut dyn Tx, items: &[Item], day: i64) -> Result<bool, StorageError> {
    let mut used: Vec<(&str, i64)> = Vec::new();
    for item in items {
        let rows = tx.query(
            "SELECT day, used FROM tier_budgets WHERE key = ?",
            &[SqlValue::Text(item.key.clone())],
        )?;
        let now = match rows.first() {
            Some(r) if int(&r[0], "day")? == day => int(&r[1], "used")?,
            _ => 0,
        };
        // A total past i64 (a corrupt stored `used`) is over any limit: it
        // fails closed, never wraps below the limit.
        let Some(total) = now.checked_add(item.amount).filter(|t| *t <= item.limit) else {
            return Ok(false);
        };
        // A message's items have distinct keys (`budget::items`).
        used.push((&item.key, total));
    }
    // All or none on any transaction, the caller's included: a store error
    // between two writes takes back the first, even if the caller then
    // commits (to keep a refusal's audit row, say).
    tx.execute("SAVEPOINT tier_budget_take", &[])?;
    let written = used.into_iter().try_for_each(|(key, value)| {
        tx.execute(
            "INSERT INTO tier_budgets (key, day, used) VALUES (?, ?, ?) \
             ON CONFLICT(key) DO UPDATE SET day = excluded.day, used = excluded.used",
            &[
                SqlValue::Text(key.to_owned()),
                SqlValue::Integer(day),
                SqlValue::Integer(value),
            ],
        )
        .map(drop)
    });
    if let Err(e) = written {
        // The savepoint stays open until released: roll back to it, then
        // release it, and report the write's error.
        tx.execute("ROLLBACK TO tier_budget_take", &[])?;
        tx.execute("RELEASE tier_budget_take", &[])?;
        return Err(e);
    }
    tx.execute("RELEASE tier_budget_take", &[])?;
    Ok(true)
}

/// Give back what a message took (the reverse of [`take`]): each item's
/// amount off its budget on `day`, never below 0. A budget last used on
/// another day is left as it is: its day has started again, and the message's
/// slot went with the day it was taken on. On the caller's transaction, so it
/// commits or rolls back with the caller's, as the take did.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn give_back(tx: &mut dyn Tx, items: &[Item], day: i64) -> Result<(), StorageError> {
    // All or none, as the take: a store error between two writes takes back
    // the first, even if the caller then commits.
    tx.execute("SAVEPOINT tier_budget_give_back", &[])?;
    let written = items.iter().try_for_each(|item| {
        tx.execute(
            "UPDATE tier_budgets SET used = MAX(used - ?, 0) WHERE key = ? AND day = ?",
            &[
                SqlValue::Integer(item.amount),
                SqlValue::Text(item.key.clone()),
                SqlValue::Integer(day),
            ],
        )
        .map(drop)
    });
    if let Err(e) = written {
        tx.execute("ROLLBACK TO tier_budget_give_back", &[])?;
        tx.execute("RELEASE tier_budget_give_back", &[])?;
        return Err(e);
    }
    tx.execute("RELEASE tier_budget_give_back", &[])?;
    Ok(())
}

/// Forget the budgets last used before `before_day` (`tier_budget_purge`).
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn purge(tx: &mut dyn Tx, before_day: i64) -> Result<(), StorageError> {
    tx.execute(
        "DELETE FROM tier_budgets WHERE day < ?",
        &[SqlValue::Integer(before_day)],
    )
    .map(drop)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::{Executed, MemoryStorage, Rows, Storage};

    /// The caller's transaction, whose `n`th write that starts with `on` fails.
    struct FailingWrite<'t> {
        tx: &'t mut dyn Tx,
        on: &'static str,
        writes: usize,
        fail_at: usize,
    }

    impl Tx for FailingWrite<'_> {
        fn query(&self, sql: &str, params: &[SqlValue]) -> Result<Rows, StorageError> {
            self.tx.query(sql, params)
        }

        fn execute(&mut self, sql: &str, params: &[SqlValue]) -> Result<Executed, StorageError> {
            if sql.starts_with(self.on) {
                self.writes += 1;
                if self.writes == self.fail_at {
                    return Err(StorageError::Backend("injected".into()));
                }
            }
            self.tx.execute(sql, params)
        }

        fn poison(&mut self) {
            self.tx.poison();
        }
    }

    fn item(key: &str) -> Item {
        Item {
            key: key.into(),
            amount: 1,
            limit: 5,
        }
    }

    fn used(db: &MemoryStorage) -> Rows {
        db.transaction(|tx| tx.query("SELECT key, used FROM tier_budgets ORDER BY key", &[]))
            .unwrap()
    }

    #[test]
    fn a_give_back_undoes_a_take_and_never_goes_below_zero_or_across_days() {
        let db = MemoryStorage::new();
        crate::store::schema::prepare(&db).unwrap();
        let items = [item("a"), item("b")];
        db.transaction(|tx| take(tx, &items, 7)).unwrap();
        db.transaction(|tx| give_back(tx, &items, 7)).unwrap();
        assert_eq!(
            used(&db),
            [
                [SqlValue::Text("a".into()), SqlValue::Integer(0)],
                [SqlValue::Text("b".into()), SqlValue::Integer(0)]
            ]
        );
        // Giving back more than is there stops at 0.
        db.transaction(|tx| give_back(tx, &items, 7)).unwrap();
        assert_eq!(used(&db)[0][1], SqlValue::Integer(0));
        // Another day's budget is left as it is, and a budget with no row
        // isn't made.
        db.transaction(|tx| take(tx, &items, 8)).unwrap();
        db.transaction(|tx| give_back(tx, &items, 7)).unwrap();
        assert_eq!(used(&db)[0][1], SqlValue::Integer(1));
        db.transaction(|tx| give_back(tx, &[item("never")], 8))
            .unwrap();
        assert_eq!(used(&db).len(), 2);
    }

    #[test]
    fn a_give_back_that_fails_midway_gives_back_nothing_even_if_the_caller_commits() {
        let db = MemoryStorage::new();
        crate::store::schema::prepare(&db).unwrap();
        let items = [item("tier/a"), item("tier/b")];
        db.transaction(|tx| take(tx, &items, 7)).unwrap();
        db.transaction(|tx| {
            let mut failing = FailingWrite {
                tx,
                on: "UPDATE tier_budgets",
                writes: 0,
                fail_at: 2,
            };
            let given = give_back(&mut failing, &items, 7);
            assert_eq!(given, Err(StorageError::Backend("injected".into())));
            // The caller keeps going, and commits.
            Ok(())
        })
        .unwrap();
        // The first item's update went with the second's failure.
        assert_eq!(
            used(&db),
            [
                [SqlValue::Text("tier/a".into()), SqlValue::Integer(1)],
                [SqlValue::Text("tier/b".into()), SqlValue::Integer(1)]
            ]
        );
        // A give back that goes through after, on the same kind of transaction.
        db.transaction(|tx| give_back(tx, &items, 7)).unwrap();
        assert_eq!(used(&db)[0][1], SqlValue::Integer(0));
    }

    #[test]
    fn a_take_that_fails_midway_takes_nothing_even_if_the_caller_commits() {
        let db = MemoryStorage::new();
        crate::store::schema::prepare(&db).unwrap();
        db.transaction(|tx| {
            let mut failing = FailingWrite {
                tx,
                on: "INSERT INTO tier_budgets",
                writes: 0,
                fail_at: 2,
            };
            let taken = take(&mut failing, &[item("tier/a"), item("tier/b")], 7);
            assert_eq!(taken, Err(StorageError::Backend("injected".into())));
            // The caller keeps going, and commits.
            Ok(())
        })
        .unwrap();
        assert_eq!(used(&db), Rows::new());
        // A take that goes through, on the same caller's transaction, after.
        db.transaction(|tx| {
            assert_eq!(take(tx, &[item("tier/a"), item("tier/b")], 7), Ok(true));
            Ok(())
        })
        .unwrap();
        assert_eq!(
            used(&db),
            [
                [SqlValue::Text("tier/a".into()), SqlValue::Integer(1)],
                [SqlValue::Text("tier/b".into()), SqlValue::Integer(1)],
            ]
        );
    }
}
