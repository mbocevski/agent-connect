-- An overflow episode lasts as long as its marker: the queue TTL (SPEC §8.3).
-- The purge deletes a row once it passes, and a row goes with its group.
-- Rows from before this column are past it (0) and go at the next purge.
ALTER TABLE overflow ADD COLUMN expires_at INTEGER NOT NULL DEFAULT 0;  -- unix milliseconds
CREATE INDEX overflow_expires ON overflow (expires_at);
CREATE INDEX overflow_group ON overflow (group_id);
