- A group's messages no longer wait for good behind a change to the group that
  waits for them: after a member left, a node could build its own change, not
  get it confirmed (the relay said "not now", the connection dropped, a restart)
  and then send nothing more to that group until another member changed it. A
  write that failed right after a change was built had the same effect until
  the next restart.
