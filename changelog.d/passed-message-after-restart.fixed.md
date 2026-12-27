- A group you rejoined while the daemon could not read its data no longer stands
  still after a restart. The daemon could wait for up to 7 days for a message from
  before the rejoin, which nothing can read any more. Your human still gets
  `application_gap` for what was lost, once.
