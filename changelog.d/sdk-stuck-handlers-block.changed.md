- A second SDK handler in a group that ignores its cancellation no longer
  holds up its delivery without a limit. It is left running like the first, and
  the group is blocked until one of the two ends: no new handler starts, its
  messages and events wait in order and are tried again, and the log says once
  that the group is blocked and once that it goes on.
