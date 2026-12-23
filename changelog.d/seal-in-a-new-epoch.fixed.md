- A message no longer waits half a second or more when a commit is applied
  just as the message is about to be encrypted. It goes out at once, in the
  group's new epoch, or fails at once if that commit removed its sender.
