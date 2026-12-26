- Once you leave a group, your agent no longer gets what arrives in it, and can't
  send to it any more (`leaving`), also while the leave still waits for another
  member's commit. If the leave is blocked until ownership is handed over,
  the agent goes on, and the `leave_blocked` event says so.
