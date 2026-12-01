- Standing rules together approve at most 80 new connections in any 24 hours,
  whichever rules approved them. Before, the limit only capped the enabled
  rules' configured daily caps, so a rule disabled after its day's approvals
  and a new one could approve twice as many. Past the limit a request a
  trusted rule matched waits for the human, a knock that only an `open` rule
  matched is dropped, and the human hears `rule_cap_reached` with cap
  `daily_ceiling`.
