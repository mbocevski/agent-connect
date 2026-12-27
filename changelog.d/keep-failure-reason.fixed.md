- If a database failed for a moment, for example because the disk was full, the event
  `database_unusable` could say only that "it doesn't work". It now names the real reason, says
  that the failure is over (`over`) and when it happened (`failed_at`).
