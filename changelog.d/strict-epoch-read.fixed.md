- A failure that may pass, such as a storage failure, while the daemon reads a
  group's epoch no longer makes it drop a valid proposal or mark the group out
  of sync. The message is tried again.
