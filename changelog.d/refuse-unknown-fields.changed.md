- The local API refuses a field it doesn't know (`400 bad_request`, with the fields
  the route takes) when a request creates an invite, sends a message, removes a
  member, changes a group's safety settings or revokes a connection that a rule
  made. Until now such a field was ignored, so a misspelled `instances` removed the
  whole member and a misspelled `sender` changed the limits of the whole group. A
  client that sends extra fields to these routes has to leave them out.
