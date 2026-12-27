- If the computer's clock was ahead and is put right while the daemon runs, the send queue's waits and
  the rate limits no longer last until the clock has caught up. They end after their usual length, and
  no sender's limit is reset by it.
