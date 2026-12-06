- A succession vote for one candidate no longer makes the daemon commit at
  once a quorum other admins reached for another candidate: it waits out its
  30 to 120 second delay, the old owner's window to show presence, as for
  any quorum its own vote didn't complete.
