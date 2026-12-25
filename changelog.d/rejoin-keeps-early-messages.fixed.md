- An instance that rejoins a group no longer loses what the group sends before
  the Welcome arrives. Those messages were acked and dropped, and if a commit
  was among them the instance was behind the group again right after its rejoin.
  They now wait at the relay, as they do for an instance that joins for the
  first time.
