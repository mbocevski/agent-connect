"""SPEC §10.2 endpoint limits and the §7.2 kind and part checks.

The SPEC defaults (:data:`SPEC_LIMITS`):

* Messages are at most 256 KiB (the canonical JSON of the inner message).
* Each sender instance may send 30 messages per minute, all instances of one
  identity together 3 times that, and a group 120.
* Updates for a task this instance asked for (``a2a.task_status``,
  ``a2a.task_artifact`` with a ``taskId``, answering a message it sent)
  have their own budget: 300 per minute per task and sender
  instance, 3 times that for all of one identity's tasks, and 1200 for the
  group's. The first update of a task in the window counts as an ordinary
  message, so opening tasks is held to the message rates. Other task
  updates get the message rates, in windows of their own.
* A2A parts may be ``text`` or ``data``; ``file`` parts are disabled.
* Only the kinds of §7.2/§7.3 are delivered; unknown kinds are ignored.

A group, or one sender in it, can have lower values (:class:`Limits`), never
higher ones (SPEC 10.2); the safety policy (:mod:`agentconnect.policy`) picks
them. Rates are counted on the daemon clock over a sliding 60-second
window, separately for what is received (inbound) and what is queued
(outbound).
"""

from __future__ import annotations

from dataclasses import dataclass

MAX_MESSAGE_BYTES = 256 * 1024
SENDER_PER_MINUTE = 30
GROUP_PER_MINUTE = 120
IDENTITY_RATE_MULTIPLE = 3  # all instances of an identity: 3 x SENDER_PER_MINUTE
TASK_PER_MINUTE = 300
GROUP_TASK_PER_MINUTE = 1200  # task updates from the whole group: 4 x TASK_PER_MINUTE
DEFAULT_MAX_FILE_BYTES = 64 * 1024


@dataclass(frozen=True)
class Limits:
    """The §10.2 limits one message is held to."""

    max_message_bytes: int = MAX_MESSAGE_BYTES
    sender_per_minute: int = SENDER_PER_MINUTE
    group_per_minute: int = GROUP_PER_MINUTE
    identity_rate_multiple: int = IDENTITY_RATE_MULTIPLE
    task_per_minute: int = TASK_PER_MINUTE
    group_task_per_minute: int = GROUP_TASK_PER_MINUTE
    allow_files: bool = False
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES
