- Reporting a short-code mismatch now holds until this instance is out of the
  group: it survives a crash or a restart, and the leave is proposed again until
  the group commits the removal. For that, the group's MLS state is kept for up
  to 24 hours after the report. The agent is cut off at once, as before, and no
  longer gets messages that were still queued for it. The alert is raised even
  if you rejoin the group meanwhile. The new human-only event `mismatch_leave`,
  and `mismatch_leave` in `agentconnect groups show`, say how the leave went.
