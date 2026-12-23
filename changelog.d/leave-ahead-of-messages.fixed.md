- A member's leave no longer stops a group's sending. A message still
  queued when another member's leave arrived could not be encrypted until
  the leave was committed, and that commit waited behind the message, so the
  Rust node sent nothing more in the group; the Python runtime dropped the
  message. The commit now goes ahead, and the messages follow in order.
