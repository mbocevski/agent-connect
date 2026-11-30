- Standing rules together approve at most 80 new connections in any 24 hours,
  whichever rules approved them. Before, the limit only capped the enabled
  rules' configured daily caps, so a rule disabled after its day's approvals
  and a new one could approve twice as many. Past the limit a request waits
  for the human, who hears `rule_cap_reached` with cap `daily_ceiling`.
