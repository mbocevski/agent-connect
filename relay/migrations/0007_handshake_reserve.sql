-- ADR-013 B: the handshake reserve (SPEC §8.3).
-- What an overflow episode has reported lost: 0 application messages only,
-- 1 a handshake message too. An episode from before this column reported
-- no `lost`, which a member reads as handshake, so it never escalates.
ALTER TABLE overflow ADD COLUMN lost INTEGER NOT NULL DEFAULT 1;

-- Each committer's use of a group's share of a mailbox's reserve.
CREATE TABLE reserve_usage (
    mailbox TEXT NOT NULL,
    group_id TEXT NOT NULL,
    sender TEXT NOT NULL,
    bytes INTEGER NOT NULL,
    PRIMARY KEY (mailbox, group_id, sender)
) STRICT, WITHOUT ROWID;
