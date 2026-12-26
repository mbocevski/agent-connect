- A group that the daemon had rejoined could show as removed again, and its
  messages were no longer delivered. That happened when the daemon couldn't
  record the removal that came before the rejoin, because of a failing
  database for example, and did so only after the rejoin. The rejoin now
  settles what the old membership left open.
