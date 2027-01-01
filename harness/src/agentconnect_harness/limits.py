"""The runtime's limits and kinds that scenarios count or wait on.

Each is a constant of the Rust runtime, by the same name.
``harness/tests/test_limits_of_the_runtime.py`` reads the Rust source and
fails for one that differs, or that the runtime no longer has.
"""

from __future__ import annotations

# approvals.rs, expire.rs, invites.rs, retention.rs
APPROVAL_TIMEOUT_SECS = 3600
JOIN_CLOSED_GRACE_SECS = 60
HOP_MEMORY_SECS = 7 * 86_400

# commit.rs, outbox.rs, inbound.rs
WELCOME_MARGIN_SECS = 30
NO_WINNER_LIMIT = 3
REBUILD_WAIT_SECS = 60.0
APP_HOLD_SECS = 60.0
MAX_COMMIT_ATTEMPTS = 8
RATE_WINDOW_SECS = 1.0
MAX_TRANSIENT_RETRIES = 8

# groups.rs, groups/cadence.rs, forkwatch.rs
LEAVE_COMMIT_GRACE_SECS = 60
TRANSFER_TIMEOUT_SECS = 10.0
UPDATE_AFTER_SECS = 86_400
UPDATE_AFTER_MESSAGES = 1000
FORK_GRACE_SECS = 60

# silent.rs
SILENT_AFTER_SECS = 86_400

# sas.rs
SAS_COMMIT = "control.sas_commit"
SAS_REVEAL = "control.sas_reveal"
SAS_CANCEL = "control.sas_cancel"
SAS_PAIR = "control.sas_pair"
SAS_EVENTS = (
    "sas_aborted",
    "sas_code",
    "sas_paired",
    "sas_requested",
    "sas_stopped",
    "sas_unpaired",
    "verifications_reset",
)
SAS_BUDGET = 12
SAS_RUN_TIMEOUT_SECS = 600
SAS_SAME_WINDOW_SECS = 600
SAS_ENDED_KEEP_SECS = 7 * 86_400
SAS_UNPAIRED_NOTICE_SECS = 60
SAS_UPDATE_DEFER_SECS = 600

# succession.rs
VOTE_KIND = "control.succession_vote"
VOTE_LIFETIME_SECS = 7 * 86_400
VOTES_PER_MINUTE = 10

# knocks
KNOCK_GIVE_UP_SECS = 3900
KNOCK_LAPSE_SECS = 3600

# delivery_queue.rs, limits.rs, schemas.rs
LEASE_SECS = 120.0
MAX_DEPTH = 64
MAX_RECIPIENTS = 50
MAX_SIGNATURES = 4

# invites.rs, relay.rs
INVITE_WARNING = (
    "This invite was already used or revoked. If you didn't expect this, "
    "the link may have been intercepted. Tell the sender."
)
REQUEST_TIMEOUT = 30.0
RELAY_CODES = (
    "auth_failed",
    "epoch_conflict",
    "not_member",
    "unknown_group",
    "invite_not_open",
    "door_not_open",
    "rate_limited",
    "too_large",
    "quota_exceeded",
    "storage_full",
    "over_budget",
    "bad_request",
    "internal",
)

# store/schema.rs
SCHEMA_VERSION = 10

# api_server
EVICT_AFTER_MS = 500
MAX_AGENT_REQUESTS = 48
MAX_POLLS = 4
MAX_PENDING = 32
MAX_PENDING_HARD = 128
MAX_PENDING_PER_PEER_HARD = 64
