- A relay can no longer fill the log. The runtime wrote a line for each frame
  it didn't know and each malformed message, so a hostile relay decided how
  much was written to the disk. Each kind of line now has a budget (200 at
  once, 40 about one group, one more every 5 seconds), which a reconnect
  doesn't renew. Each type of `event` line has its own, so a flood of one
  doesn't hide another, such as a member's removal. Lines beyond a budget are
  counted, and `log_lines_left_out` says how many.
