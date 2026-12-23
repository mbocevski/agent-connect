- A message to a group nobody else is in fails with `send_failed`, code
  `no_recipients`: the others left while it was queued, or nobody has joined
  yet. It used to be reported as sent, though nobody could ever read it.
