- A short-code mismatch now gets this instance out of the group. The daemon
  proposes the leave again after every commit and after a relay error that may
  pass, until the group commits the removal. Before, it proposed once and
  deleted its state, so a proposal that was overtaken or lost left the instance
  in the group for the others. For this the group's MLS state is kept for up to
  24 hours after the report; your agent is cut off at once, as before. The new
  human-only event `mismatch_leave`, and `mismatch_leave` in the group view and
  `agentconnect groups show`, say how the leave went.
