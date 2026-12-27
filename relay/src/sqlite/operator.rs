//! What the operator's commands do in the relay's database, and how the
//! running relay reads the blocks back.

use sqlx::Row;

use super::{SqliteStore, i64_of, u64_of};
use crate::blocks::{Block, Blocks, Target};
use crate::store::{StoreError, StoreResult};

fn target_of(kind: &str, value: &str) -> StoreResult<Target> {
    Target::parse(kind, value).map_err(|_| StoreError("a stored block can't be read".into()))
}

impl SqliteStore {
    /// Block `block.target`; a block it has already is replaced.
    ///
    /// # Errors
    ///
    /// Storage failures.
    pub async fn block(&self, block: &Block, now_secs: u64) -> StoreResult<()> {
        sqlx::query(
            "INSERT INTO blocks (kind, value, until, note, created_at) VALUES (?, ?, ?, ?, ?) \
             ON CONFLICT (kind, value) DO UPDATE SET until = excluded.until, \
             note = excluded.note, created_at = excluded.created_at",
        )
        .bind(block.target.kind())
        .bind(block.target.value())
        .bind(block.until.map(i64_of))
        .bind(&block.note)
        .bind(i64_of(now_secs))
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Take the block of exactly `target` away. False if there is none.
    ///
    /// # Errors
    ///
    /// Storage failures.
    pub async fn unblock(&self, target: &Target) -> StoreResult<bool> {
        let done = sqlx::query("DELETE FROM blocks WHERE kind = ? AND value = ?")
            .bind(target.kind())
            .bind(target.value())
            .execute(&self.pool)
            .await?;
        Ok(done.rows_affected() > 0)
    }

    /// The blocks that last at `now_secs`, the oldest first.
    ///
    /// # Errors
    ///
    /// Storage failures.
    pub async fn list_blocks(&self, now_secs: u64) -> StoreResult<Vec<Block>> {
        let rows = sqlx::query(
            "SELECT kind, value, until, note FROM blocks WHERE until IS NULL OR until > ? \
             ORDER BY created_at, kind, value",
        )
        .bind(i64_of(now_secs))
        .fetch_all(&self.reader)
        .await?;
        let block = |row: &sqlx::sqlite::SqliteRow| {
            Ok(Block {
                target: target_of(row.try_get("kind")?, row.try_get("value")?)?,
                until: row.try_get::<Option<i64>, _>("until")?.map(u64_of),
                note: row.try_get("note")?,
            })
        };
        rows.iter().map(block).collect()
    }

    /// Close a door, whoever owns it: its owner's mailbox, or `None` if the
    /// relay doesn't know the door.
    ///
    /// # Errors
    ///
    /// Storage failures.
    pub async fn close_any_door(&self, door_id: &str) -> StoreResult<Option<String>> {
        let sql = "UPDATE doors SET closed = 1 WHERE door_id = ? RETURNING owner_mailbox";
        let owner = sqlx::query_scalar(sql).bind(door_id);
        Ok(owner.fetch_optional(&self.pool).await?)
    }

    /// Revoke an invite, whoever made it: its inviter's mailbox, or `None` if
    /// the relay doesn't know the invite.
    ///
    /// # Errors
    ///
    /// Storage failures.
    pub async fn revoke_any_invite(&self, invite_id: &str) -> StoreResult<Option<String>> {
        let sql = "UPDATE invites SET revoked = 1 WHERE invite_id = ? RETURNING inviter_mailbox";
        let inviter = sqlx::query_scalar(sql).bind(invite_id);
        Ok(inviter.fetch_optional(&self.pool).await?)
    }

    /// The version of the blocks and the blocks, or `None` if the version is
    /// still `seen`.
    pub(super) async fn read_blocks(
        &self,
        seen: Option<i64>,
    ) -> StoreResult<Option<(i64, Blocks)>> {
        // One transaction: the version belongs to the blocks read with it.
        let mut tx = self.reader.begin().await?;
        let version: i64 = sqlx::query_scalar("SELECT n FROM blocks_version WHERE id = 1")
            .fetch_one(&mut *tx)
            .await?;
        if seen == Some(version) {
            return Ok(None);
        }
        let rows = sqlx::query("SELECT kind, value, until FROM blocks")
            .fetch_all(&mut *tx)
            .await?;
        let mut all = Vec::with_capacity(rows.len());
        for row in &rows {
            let until: Option<i64> = row.try_get("until")?;
            let target = target_of(row.try_get("kind")?, row.try_get("value")?)?;
            all.push((target, until.map(u64_of)));
        }
        Ok(Some((version, Blocks::new(all))))
    }

    /// Delete the blocks that ended by `now_secs`.
    pub(super) async fn purge_blocks(&self, now_secs: u64) -> StoreResult<()> {
        sqlx::query("DELETE FROM blocks WHERE until <= ?")
            .bind(i64_of(now_secs))
            .execute(&self.pool)
            .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::Store as _;

    fn block(kind: &str, value: &str, until: Option<u64>) -> Block {
        Block {
            target: Target::parse(kind, value).unwrap(),
            until,
            note: Some("spam".into()),
        }
    }

    fn mailbox() -> String {
        crate::proto::b64_encode(&[7; 16])
    }

    #[tokio::test]
    async fn only_a_change_to_the_blocks_makes_them_read_again() {
        let store = SqliteStore::in_memory().await.unwrap();
        let (mut seen, none) = store.read_blocks(None).await.unwrap().unwrap();
        assert_eq!(none.count(1), (0, 0));
        // The relay's own writes, and a purge with nothing to end.
        store.create_group("g", "a", 1).await.unwrap();
        store.purge_expired(1000).await.unwrap();
        assert!(store.read_blocks(Some(seen)).await.unwrap().is_none());

        let ending = block("address", "192.0.2.0/24", Some(10));
        let lasting = block("mailbox", &mailbox(), None);
        for (step, count) in [("add", (0, 1)), ("add too", (1, 1)), ("purge", (1, 0))] {
            match step {
                "add" => store.block(&ending, 1).await.unwrap(),
                "add too" => store.block(&lasting, 2).await.unwrap(),
                _ => drop(store.purge_expired(10_000).await.unwrap()),
            }
            let (now, all) = store.read_blocks(Some(seen)).await.unwrap().expect(step);
            assert_eq!(all.count(5), count, "{step}");
            assert!(store.read_blocks(Some(now)).await.unwrap().is_none());
            seen = now;
        }
        assert!(store.unblock(&lasting.target).await.unwrap());
        assert!(!store.unblock(&lasting.target).await.unwrap());
        let (_, all) = store.read_blocks(Some(seen)).await.unwrap().unwrap();
        assert_eq!(all.count(5), (0, 0));
    }

    #[tokio::test]
    async fn a_block_set_again_replaces_the_first() {
        let store = SqliteStore::in_memory().await.unwrap();
        // The same prefix, written in two ways.
        store
            .block(&block("address", "192.0.2.9/24", Some(10)), 1)
            .await
            .unwrap();
        let again = block("address", "192.0.2.0/24", Some(20));
        store.block(&again, 2).await.unwrap();
        assert_eq!(store.list_blocks(15).await.unwrap(), [again]);
        assert_eq!(store.list_blocks(20).await.unwrap(), []);
    }
}
