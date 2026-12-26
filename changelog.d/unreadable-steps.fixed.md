- A daemon that can't read which steps it had begun and not finished, when it
  starts or reconnects, no longer goes on without them. A message could then
  overtake such a step: it was lost and its group fell out of sync, or messages
  were recorded in the wrong order. Now every message waits at the relay until
  the daemon can read them.
