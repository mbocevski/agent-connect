"""What the human is told about ownership succession (SPEC 7.3), by the
daemon's answer to a vote and by the CLI before it sets a quorum."""

from __future__ import annotations

#: What a vote's human is told when it casts one.
VOTE_NOTICE = (
    "This vote stays usable until you withdraw it or the owner commits anything, "
    "whatever its expiry: the expiry only decides which votes daemons keep."
)
#: What the human is told about a quorum of 1 before it sets one.
QUORUM_ONE_WARNING = (
    "With a quorum of 1, any single admin can take the group from its owner, whenever it wants to."
)
