- A member's leave no longer stops a group's sending. A message still queued
  when another member's leave arrived can't be encrypted until the leave is
  committed; before, it was dropped. Now the commit goes ahead, and the messages
  follow in order.
