CREATE TABLE groups (
    group_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    purpose TEXT NOT NULL,
    policy TEXT NOT NULL DEFAULT '{}',
    adapter TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    out_of_sync INTEGER NOT NULL DEFAULT 0,
    out_of_sync_reason TEXT,
    epoch INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    last_own_commit_at INTEGER NOT NULL,
    msgs_since_commit INTEGER NOT NULL DEFAULT 0,
    hidden INTEGER NOT NULL DEFAULT 0,
    origin TEXT,
    adapters TEXT
);
CREATE TABLE members (
    group_id TEXT NOT NULL,
    identity TEXT NOT NULL,
    display_name TEXT,
    role TEXT NOT NULL DEFAULT 'member',
    verified INTEGER NOT NULL DEFAULT 0,
    instances TEXT NOT NULL DEFAULT '[]',
    verified_epoch INTEGER,
    PRIMARY KEY (group_id, identity)
);
CREATE TABLE agent_cards (
    group_id TEXT NOT NULL,
    identity TEXT NOT NULL,
    card TEXT NOT NULL,
    PRIMARY KEY (group_id, identity)
);
CREATE TABLE invites (
    invite_id TEXT PRIMARY KEY,
    group_id TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    max_uses INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'open',
    replica INTEGER NOT NULL DEFAULT 0,
    instance TEXT
);
CREATE TABLE approvals (
    request_id TEXT PRIMARY KEY,
    invite_id TEXT NOT NULL,
    group_id TEXT NOT NULL,
    request TEXT NOT NULL,
    identity TEXT NOT NULL,
    display_name TEXT NOT NULL,
    mailbox_id TEXT NOT NULL,
    received_at INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    kp_ref TEXT,
    instance_id TEXT,
    possession_proven INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE trust_rules (
    name TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    enabled INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    changed_at INTEGER NOT NULL,
    caps TEXT NOT NULL,
    profile TEXT NOT NULL,
    purpose TEXT,
    fields TEXT NOT NULL
);
CREATE TABLE auto_connections (
    group_id TEXT NOT NULL,
    identity TEXT NOT NULL,
    rule TEXT NOT NULL,
    anchor TEXT NOT NULL,
    via TEXT NOT NULL,
    request_id TEXT NOT NULL,
    rule_hash TEXT NOT NULL,
    approved_at INTEGER NOT NULL,
    expires_at INTEGER,
    ended_at INTEGER,
    display_name TEXT,
    note TEXT,
    directory TEXT,
    name TEXT,
    ending TEXT,
    instances TEXT,
    PRIMARY KEY (group_id, identity)
);
CREATE INDEX auto_connections_rule ON auto_connections (rule, identity);
CREATE TABLE rule_uses (
    rule TEXT NOT NULL,
    at INTEGER NOT NULL
);
CREATE INDEX rule_uses_rule ON rule_uses (rule, at);
CREATE TABLE joins (
    invite_id TEXT PRIMARY KEY,
    meta TEXT NOT NULL,
    display_name TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    group_id TEXT
);
CREATE TABLE outbox (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL,
    group_id TEXT,
    payload TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT 'queued',
    created_at INTEGER NOT NULL
);
CREATE TABLE inbox (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    sender TEXT NOT NULL,
    msg_id TEXT NOT NULL,
    group_id TEXT,
    delivery TEXT,
    state TEXT NOT NULL,
    received_at INTEGER NOT NULL,
    hop INTEGER,
    unacked INTEGER NOT NULL DEFAULT 0,
    UNIQUE (sender, msg_id)
);
CREATE TABLE inbox_pending_bytes (
    group_id TEXT PRIMARY KEY,
    bytes INTEGER NOT NULL
);
CREATE TABLE sent_via (
    group_id TEXT NOT NULL,
    msg_id TEXT NOT NULL,
    adapter TEXT NOT NULL,
    at INTEGER NOT NULL,
    PRIMARY KEY (group_id, msg_id)
);
CREATE TABLE inbox_acks (
    inbox_seq INTEGER NOT NULL,
    adapter TEXT NOT NULL,
    PRIMARY KEY (inbox_seq, adapter)
);
CREATE TABLE event_acks (
    event_id TEXT NOT NULL,
    adapter TEXT NOT NULL,
    PRIMARY KEY (event_id, adapter)
);
CREATE TABLE events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    group_id TEXT,
    type TEXT NOT NULL,
    data TEXT NOT NULL,
    at INTEGER NOT NULL,
    event_id TEXT,
    notified INTEGER NOT NULL DEFAULT 0
, agent_seq INTEGER);
CREATE TABLE feed (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    key TEXT NOT NULL UNIQUE,
    group_id TEXT,
    payload TEXT NOT NULL,
    at INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE hops (
    group_id TEXT NOT NULL,
    msg_id TEXT NOT NULL,
    hop INTEGER NOT NULL,
    at INTEGER NOT NULL,
    PRIMARY KEY (group_id, msg_id)
);
CREATE TABLE task_requests (
    group_id TEXT NOT NULL,
    msg_id TEXT NOT NULL,
    task_id TEXT,
    asked TEXT NOT NULL,
    instance TEXT,
    at INTEGER NOT NULL,
    PRIMARY KEY (group_id, msg_id)
);
CREATE INDEX task_requests_at ON task_requests (at);
CREATE TABLE request_tasks (
    group_id TEXT NOT NULL,
    msg_id TEXT NOT NULL,
    responder TEXT NOT NULL,
    instance TEXT NOT NULL,
    task_id TEXT NOT NULL,
    triggered TEXT NOT NULL DEFAULT '[]',
    ended INTEGER NOT NULL DEFAULT 0,
    at INTEGER NOT NULL,
    PRIMARY KEY (group_id, msg_id, responder)
);
CREATE INDEX request_tasks_at ON request_tasks (at);
CREATE INDEX request_tasks_task ON request_tasks (group_id, task_id);
CREATE TABLE answered_tasks (
    group_id TEXT NOT NULL,
    task_id TEXT NOT NULL,
    msg_id TEXT NOT NULL,
    at INTEGER NOT NULL,
    PRIMARY KEY (group_id, task_id)
);
CREATE INDEX answered_tasks_at ON answered_tasks (at);
CREATE TABLE asked_requests (
    group_id TEXT NOT NULL,
    msg_id TEXT NOT NULL,
    task_id TEXT,
    sender TEXT,
    sent TEXT NOT NULL DEFAULT '[]',
    ended INTEGER NOT NULL DEFAULT 0,
    at INTEGER NOT NULL,
    PRIMARY KEY (group_id, msg_id)
);
CREATE INDEX asked_requests_at ON asked_requests (at);
CREATE TABLE a2a_agent_tasks (
    task_id TEXT PRIMARY KEY,
    group_id TEXT NOT NULL,
    requester TEXT NOT NULL,
    instance TEXT NOT NULL,
    msg_id TEXT NOT NULL,
    at INTEGER NOT NULL
);
CREATE INDEX a2a_agent_tasks_at ON a2a_agent_tasks (at);
CREATE INDEX a2a_agent_tasks_peer
    ON a2a_agent_tasks (group_id, requester, instance, at);
CREATE TABLE a2a_seen (
    h TEXT PRIMARY KEY,
    n INTEGER NOT NULL
);
CREATE INDEX a2a_seen_n ON a2a_seen (n);
CREATE TABLE kv (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE attempts (
    key TEXT PRIMARY KEY,
    n INTEGER NOT NULL,
    at INTEGER NOT NULL
);
CREATE TABLE floor_state (
    group_id TEXT PRIMARY KEY,
    holder TEXT,
    state TEXT NOT NULL
);
CREATE TABLE floor_writes (
    group_id TEXT NOT NULL,
    epoch INTEGER NOT NULL,
    counter INTEGER NOT NULL,
    sender TEXT NOT NULL,
    instance TEXT NOT NULL,
    kind TEXT NOT NULL,
    holder TEXT,
    PRIMARY KEY (group_id, epoch, counter, sender, instance)
);
CREATE TABLE group_safety (
    group_id TEXT PRIMARY KEY,
    settings TEXT NOT NULL
);
CREATE TABLE held (
    hold_id TEXT PRIMARY KEY,
    group_id TEXT NOT NULL,
    direction TEXT NOT NULL,
    sender TEXT NOT NULL,
    instance TEXT NOT NULL DEFAULT '',
    msg_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    size INTEGER NOT NULL,
    task_id TEXT,
    inbox_seq INTEGER,
    payload TEXT,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending'
);
CREATE TABLE task_decisions (
    group_id TEXT NOT NULL,
    sender TEXT NOT NULL,
    task_id TEXT NOT NULL,
    state TEXT NOT NULL,
    at INTEGER NOT NULL,
    PRIMARY KEY (group_id, sender, task_id)
);
CREATE TABLE audit (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    group_id TEXT NOT NULL,
    at INTEGER NOT NULL,
    direction TEXT NOT NULL,
    sender TEXT NOT NULL,
    msg_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    size INTEGER NOT NULL,
    decision TEXT NOT NULL,
    reason TEXT NOT NULL,
    class TEXT NOT NULL DEFAULT 'decision'
);
CREATE TABLE audit_suppressed (
    group_id TEXT NOT NULL,
    sender TEXT NOT NULL,
    decision TEXT NOT NULL,
    count INTEGER NOT NULL,
    first_at INTEGER NOT NULL,
    last_at INTEGER NOT NULL,
    PRIMARY KEY (group_id, sender, decision)
);
CREATE TABLE transcript_bytes (
    group_id TEXT PRIMARY KEY,
    bytes INTEGER NOT NULL
);
CREATE TABLE transcript (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    group_id TEXT NOT NULL,
    at INTEGER NOT NULL,
    direction TEXT NOT NULL,
    sender TEXT NOT NULL,
    msg_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    inner TEXT NOT NULL,
    size INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE adapter_events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    adapter TEXT NOT NULL,
    event_id TEXT NOT NULL,
    payload TEXT NOT NULL, group_id TEXT, addressed INTEGER NOT NULL DEFAULT 0,
    UNIQUE (adapter, event_id)
);
CREATE TABLE handled (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    key TEXT NOT NULL UNIQUE
);
CREATE TABLE listings (
    directory TEXT NOT NULL,
    name TEXT NOT NULL,
    state TEXT NOT NULL,
    content TEXT NOT NULL,
    token TEXT NOT NULL,
    token_expires_at INTEGER NOT NULL,
    owner_domain TEXT,
    seq INTEGER NOT NULL DEFAULT 0,
    max_signed_seq INTEGER NOT NULL DEFAULT 0,
    published BLOB,
    published_sha256 TEXT,
    published_at INTEGER,
    pending BLOB,
    pending_door TEXT,
    owner_state TEXT,
    next_renewal_at INTEGER,
    retry_at INTEGER,
    attempts INTEGER NOT NULL DEFAULT 0,
    failing_since INTEGER,
    stale_since INTEGER,
    last_error TEXT,
    token_warned INTEGER NOT NULL DEFAULT 0,
    restore_state TEXT,
    restore_renewal_at INTEGER,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (directory, name)
);
CREATE TABLE doors (
    door_id TEXT PRIMARY KEY,
    directory TEXT NOT NULL,
    name TEXT NOT NULL,
    secret BLOB,
    expires_at INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    state TEXT NOT NULL
);
CREATE TABLE knock_ledger (
    knock_id TEXT PRIMARY KEY,
    kp_ref TEXT NOT NULL,
    forget_after INTEGER NOT NULL
);
CREATE INDEX knock_ledger_until ON knock_ledger (forget_after);
CREATE TABLE join_ledger (
    request_id TEXT PRIMARY KEY,
    invite_id TEXT NOT NULL,
    kp_ref TEXT NOT NULL,
    forget_after INTEGER NOT NULL
);
CREATE INDEX join_ledger_until ON join_ledger (forget_after);
CREATE INDEX join_ledger_invite ON join_ledger (invite_id);
CREATE TABLE knock_requests (
    request_id TEXT PRIMARY KEY,
    knock_id TEXT NOT NULL UNIQUE,
    door_id TEXT NOT NULL,
    directory TEXT NOT NULL,
    name TEXT NOT NULL,
    identity TEXT NOT NULL,
    mailbox_id TEXT NOT NULL,
    kp_ref TEXT NOT NULL,
    display_name TEXT,
    note TEXT,
    ts INTEGER NOT NULL,
    lapses_at INTEGER NOT NULL,
    received_at INTEGER NOT NULL,
    knock BLOB,
    status TEXT NOT NULL,
    group_id TEXT,
    purpose TEXT,
    decided_at INTEGER,
    rule TEXT,
    anchor TEXT,
    rule_hash TEXT
);
CREATE INDEX knock_requests_status ON knock_requests (status, lapses_at);
CREATE TABLE knocks (
    knock_id TEXT PRIMARY KEY,
    directory TEXT NOT NULL,
    name TEXT NOT NULL,
    identity TEXT NOT NULL,
    door_id TEXT NOT NULL,
    listing BLOB NOT NULL,
    listing_sha256 TEXT NOT NULL,
    owner_domain TEXT,
    owner_state TEXT NOT NULL,
    display_name TEXT NOT NULL,
    secret BLOB,
    msg_id TEXT NOT NULL,
    ts INTEGER NOT NULL,
    gives_up_at INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    sent_once INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL,
    reason TEXT,
    group_id TEXT,
    ended_at INTEGER
);
CREATE TABLE listed_peers (
    group_id TEXT PRIMARY KEY,
    identity TEXT NOT NULL,
    directory TEXT NOT NULL,
    name TEXT NOT NULL,
    owner_domain TEXT,
    owner_state TEXT NOT NULL,
    listing_sha256 TEXT NOT NULL,
    recorded_at INTEGER NOT NULL
);
CREATE TABLE listings_seen (
    directory TEXT NOT NULL,
    name TEXT NOT NULL,
    hw_issued_at INTEGER,
    hw_identity TEXT,
    last BLOB,
    last_vouched_at INTEGER,
    last_negative_at INTEGER,
    last_negative TEXT,
    latest_at INTEGER,
    latest TEXT,
    seen_at INTEGER NOT NULL,
    PRIMARY KEY (directory, name)
);
CREATE TABLE sas_answered (
    group_id TEXT NOT NULL,
    epoch INTEGER NOT NULL,
    commitment BLOB NOT NULL,
    PRIMARY KEY (group_id, epoch, commitment)
);
CREATE TABLE sas_sent (
    group_id TEXT NOT NULL,
    epoch INTEGER NOT NULL,
    peer TEXT NOT NULL,
    commitment BLOB NOT NULL,
    at INTEGER NOT NULL,
    PRIMARY KEY (group_id, commitment)
);
CREATE TABLE sas_warnings (
    group_id TEXT NOT NULL,
    peer TEXT NOT NULL,
    count INTEGER NOT NULL,
    committers TEXT NOT NULL DEFAULT '[]',
    PRIMARY KEY (group_id, peer)
);
CREATE UNIQUE INDEX events_event_id ON events (event_id);
CREATE UNIQUE INDEX events_agent_seq ON events (agent_seq);
CREATE INDEX events_unnotified ON events (notified, group_id, seq);
CREATE INDEX inbox_pending ON inbox (state, group_id, seq);
CREATE INDEX inbox_unacked ON inbox (unacked, group_id);
CREATE INDEX adapter_events_group ON adapter_events (adapter, group_id, seq);
CREATE INDEX adapter_events_addressed ON adapter_events (adapter, addressed, group_id, seq);
CREATE INDEX audit_class ON audit (class, seq);
CREATE INDEX audit_group ON audit (group_id, class, seq);
CREATE INDEX audit_sender ON audit (group_id, sender, class, seq);
CREATE INDEX audit_security ON audit (group_id, sender, decision, seq) WHERE class = 'security';
CREATE INDEX transcript_group ON transcript (group_id, seq);
CREATE INDEX transcript_sender ON transcript (group_id, sender, seq);
