- A change the daemon committed is no longer reported as failed when telling
  the adapters about it fails afterwards; the event is handed on later, and
  a caller no longer retries, and repeats, what is already recorded.
