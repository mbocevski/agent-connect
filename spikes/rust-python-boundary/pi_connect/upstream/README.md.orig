# pi-connect's inputs to ADR-011's spikes

pi-connect embeds the AgentConnect runtime (the embedded SDK) in its daemon,
`pi-connectd`. These are its inputs to agent-connect's ADR-011 spikes, taken
from the code at v0.1.0 (`daemon/src/pi_connect/`).

- `pi_connect_scenario.py`: the handlers pi-connect registers and the
  background work it runs, reduced to their awaits and runtime calls.
  Standard library only. `python pi_connect_scenario.py` runs it for 10 s
  against an in-memory runtime; spike A plugs in its own runtime instead
  (the `Runtime` protocol in the file).

## Spike A: what pi-connect's handlers do

**Three handlers:** `on_message`, `on_task` and `on_event`, all `async`.

| Handler, group | What it awaits | Calls back into the runtime from inside? | How long |
| --- | --- | --- | --- |
| `on_message`, the host's own group (a device's command) | a `tmux` subprocess for "start" and "resume" (no timeout of its own); a write to a local Unix socket for everything else | no: answers go to an outbox the batch loop sends | usually milliseconds; a start, up to about a second |
| `on_message`, the fleet group | a group read (the sender's role), on **every** message; accepting an invitation | yes: `human_group`, `human_accept` | a few local API round trips |
| `on_message`, another host's group (as a device) | nothing for news; the next catch-up page | yes: `human_send` for the next page | milliseconds |
| `on_task` (a watched session's live updates) | nothing: an in-memory apply | no | microseconds |
| `on_event` (membership) | listing and approving joins; reading the group and promoting devices; leaving a group | yes, several in a row: `human_join_requests`, `human_approve`, `human_group`, `human_set_role`, `human_leave`, `send` | a few round trips |

**Background work, outside handlers:**

- A batch loop per host: one message per host group at most every 5 s
  (entries, questions, answers), within 192 KiB.
- A stream loop: task artifacts (`reply_artifact`) at most every 250 ms per
  watched session, and `reply_status(..., "completed")` when a watch lapses
  (not renewed for 90 s).
- A relay check: the runtime's `status()` every 5 s.
- A fleet move (ADR-005 in pi-connect): started from a handler as a
  background task, never awaited there, because it may wait days for a
  join.

**Shutdown:** `close()` cancels the background tasks, waits for them, then
calls the runtime's `aclose()`, from the daemon's main task on SIGTERM.
**pi-connect never calls `aclose()` from inside a handler.** Spike A should
still test that path, since other SDK users may.

## Spike A: expectations

**Ordering:**

- Per group, messages reach `on_message` in order, one at a time. pi-connect
  relies on that for its commands to one session (a prompt, then an abort).
- Across groups, no order is assumed.
- Journal entries carry a sequence number per session, and devices dedupe by
  it, so a redelivered batch or catch-up page is harmless.

**Retries:**

- A handler that raises gets the same message delivered again. pi-connect
  depends on this being true, and so never raises for transient failures:
  it puts answers in its own outbox, which retries.
- "Start" and "resume" are deduplicated by request id, so a redelivery
  doesn't start Pi twice.
- A failed `send` in the batch loop is retried in the next round; nothing is
  dropped.

**What must never happen:**

- A message from anyone but the host itself, handled as that host's session
  news.
- A delivery to a handler after this machine left or was removed from the
  group. pi-connect also ignores everything from identities a fleet move left
  behind, and must keep being able to.
- A slow handler in one group holding up another group's deliveries. Today
  a start (`tmux`) holds up only its own group.
- `aclose()` returning while a handler still runs and can call back into the
  runtime.
- A handler's runtime call deadlocking because the runtime is waiting for
  that handler: pi-connect makes such calls in all three handlers.

## Load

| | Typical | Peak |
| --- | --- | --- |
| Machines per person | 4 (2 devices, 2 hosts) | 10 |
| Groups per device | 4 (fleet, its own, one per other host) | 11 |
| Groups per host | 2 (fleet, its own) | 3 (an old fleet during a move, or a pairing) |
| Members per host group | 3 (the host and 2 devices) | 5 |
| Pi sessions per host | 4 | 20 |
| Sessions watched live at once | 1 | 3 |

**Rates:**

- Per host group, one batched message every 5 s at most, and a heartbeat
  every 2 minutes: within AgentConnect's 30 messages a minute per sender.
- Per watched session, task artifacts at most every 250 ms (240 a minute):
  within the 300 task updates a minute per task.
- Commands from a device are human-paced: a prompt, an answer, a watch
  renewal every 60 s.
- After a restart or an outage, a device catches up: one history page per
  session with new entries, at most 160 KiB each.

**Sizes:** batches up to 192 KiB, history pages up to 160 KiB, one entry's
text up to 192 KiB. Stream artifacts are typically about 2 KiB, commands
about 0.5 KiB.

**So at peak, per device:** about 11 groups, 3 live task streams at 4 a
second each, one batch per host every 5 s, and bursts of up to 20 history
pages after a reconnect.

## Spike B: what pi-connect would target first

The owner should confirm. This is pi-connect's proposal:

- **iPhone, Safari, installed to the home screen as a PWA.** It's the hardest
  target and the one people ask for. Installed matters twice:
  - Safari deletes script-writable storage after 7 days of use without
    interaction with the site; a home-screen web app keeps its own count of
    days of use, so its storage survives as long as the app itself is used;
  - iOS offers Web Push only to home-screen web apps.

  So the spike should measure Safari both installed and not, and treat
  "installed" as the supported mode.
- **Android, Chrome**, installed as a PWA, with Web Push.
- **Desktop Chrome and Firefox**, as a convenience; desktops can run the
  daemon instead.

A browser member in pi-connect would be a **device** (it sees and drives
sessions), never a host, and, per ADR-011's decision on question 7, never
the owner of a group with device-held keys.
