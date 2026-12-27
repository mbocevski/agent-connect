-- What the operator blocked: a mailbox, or an address prefix as
-- `addr/prefix`, until an end time or for good. The relay's own commands write
-- it, from another process.
CREATE TABLE blocks (
    kind TEXT NOT NULL CHECK (kind IN ('mailbox', 'address')),
    value TEXT NOT NULL,
    until INTEGER,                      -- unix seconds; NULL: for good
    note TEXT,
    created_at INTEGER NOT NULL,        -- unix seconds
    PRIMARY KEY (kind, value)
) STRICT, WITHOUT ROWID;

-- Moves with every change to the blocks and with nothing else, so that a
-- running relay reads them again only then.
CREATE TABLE blocks_version (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    n INTEGER NOT NULL
) STRICT;
INSERT INTO blocks_version (id, n) VALUES (1, 0);
CREATE TRIGGER blocks_added AFTER INSERT ON blocks
BEGIN UPDATE blocks_version SET n = n + 1; END;
CREATE TRIGGER blocks_changed AFTER UPDATE ON blocks
BEGIN UPDATE blocks_version SET n = n + 1; END;
CREATE TRIGGER blocks_removed AFTER DELETE ON blocks
BEGIN UPDATE blocks_version SET n = n + 1; END;
