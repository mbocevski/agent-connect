- A rejoin no longer waits for another group whose data the daemon cannot read,
  if the relay delivers its Welcome under the name of that group while the
  database fails. It waited until that group could be read again.
