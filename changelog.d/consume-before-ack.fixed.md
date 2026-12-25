- A message whose journal entry could not be deleted, as on a full disk, is
  tried again. It was acknowledged to the relay as if done, without a log
  line, and its decrypted content stayed in the encrypted database until the
  next reconnect or restart.
