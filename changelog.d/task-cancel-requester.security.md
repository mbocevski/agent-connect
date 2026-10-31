- Webhook, SSE and SDK agents get another member's `a2a.task_cancel` with
  `addressed_to_me` false: only the requester of the task the agent runs (the
  sender of the message its first update answered) can cancel it, as SPEC
  §7.2 requires. A cancel naming a task the agent doesn't run is context too.
  The A2A adapter already ignored them (SR-38).
