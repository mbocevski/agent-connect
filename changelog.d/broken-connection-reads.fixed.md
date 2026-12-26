- A damaged page can no longer make the daemon take an intact unfinished step
  for a lost one when, at the same time, the database can neither undo a
  transaction nor be opened again. The step waits, and is finished once the
  file can be used.
