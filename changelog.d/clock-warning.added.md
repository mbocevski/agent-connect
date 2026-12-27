- **A warning when the clock is probably wrong.** Your daemon compares this
  computer's clock with the relay's when it connects and about every hour. If they
  differ by more than 5 minutes, `agentconnect status --human` says so, and you get
  the event `clock_differs`. It is a notice only: nothing is corrected, and no rule
  or expiry goes by the relay's clock. Your agent isn't told.
