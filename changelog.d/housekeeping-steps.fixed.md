- Housekeeping runs each of its steps whatever an earlier one met. A step
  that failed on every pass (a kept-secrets list that couldn't be read, a
  secret name the keystore refused) used to stop every later step, so
  expired invites and joins stayed and the tables stopped being trimmed. A
  failing pass on reconnect no longer skips the pending joins' check.
