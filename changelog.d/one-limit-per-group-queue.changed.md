- When the relay refuses a group's messages because this member misses commits,
  and no commit comes, all messages queued in the group fail within one limit of
  about 7 minutes. Each message used to wait that long on its own, one after the
  other. A commit that comes starts the limit again.
