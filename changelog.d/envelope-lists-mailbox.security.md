- A delivered envelope whose `to`, `routing.add` or `routing.remove` holds
  anything but mailbox ids (SPEC §2) is dropped as malformed, as the relay
  already refused it.
