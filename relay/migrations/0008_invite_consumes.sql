-- SPEC 8.4: the msg_ids of the invite.consume frames that spent an
-- invite's uses, so a repeat (an outbox resending after a lost answer)
-- is answered again and spends nothing. A row goes with its invite.
CREATE TABLE invite_consumes (
    invite_id TEXT NOT NULL REFERENCES invites (invite_id) ON DELETE CASCADE,
    msg_id TEXT NOT NULL,
    PRIMARY KEY (invite_id, msg_id)
) STRICT, WITHOUT ROWID;
