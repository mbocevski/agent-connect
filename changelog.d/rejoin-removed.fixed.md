- An instance invited back into a group it was removed from, or that it had
  left or fallen out of sync with, now becomes a member again. Before, a removed
  instance reported `joined` but its group stayed marked removed, and an
  out-of-sync one failed to join (`join_failed`). Nothing of the earlier
  membership carries over, and a send queued for it fails (`send_failed`,
  `code: "rejoined"`).
