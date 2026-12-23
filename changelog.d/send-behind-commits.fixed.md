- A message sent while several commits are still on their way to its sender
  is no longer lost. Before, the relay refused it, the runtime sealed it
  again 8 times within milliseconds and gave it up (`send_failed`, code
  `attempts_exhausted`). A connection that was slow for a moment was enough.
  Now the message waits for the commits, up to a limit, and only its own
  group waits with it, so `send_failed` can come minutes after the send. See `docs/groups.md`, "A message sent while commits
  are on their way".
