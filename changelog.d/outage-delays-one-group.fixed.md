- A message that the daemon can't handle because its database fails no longer
  delays other groups whose data can still be read, before by about a minute
  and a half each time the relay delivered it. The daemon sets the message
  aside, tries it again with growing pauses for up to 7 days, and goes on with
  the other groups in both directions. If the whole database can't be used, or
  a step left unfinished fails on a start or a reconnect, all groups still
  wait.
