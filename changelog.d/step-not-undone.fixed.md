- Messages of a group could be lost without a word after a disk error: if the
  daemon could neither save a change of the group nor undo it, it took the
  change for done and acknowledged the messages after it without recording
  them. The change is now handled again once the database works, and the
  messages after it arrive.
