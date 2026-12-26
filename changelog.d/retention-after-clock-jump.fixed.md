- A computer's clock that jumps ahead no longer makes the daemon delete stored
  history at once. If it goes ahead by more than a day beyond the time the
  daemon has been running, the transcript, the audit log, events and what the
  rules' caps count are kept by the time from before, until the daemon
  has run for another day, or for an hour if the relay's clock agrees with the new
  time at its beginning and end.
