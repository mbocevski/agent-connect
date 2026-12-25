- **Your daemon tells you when a member it added has sent nothing for a day.**
  A daemon announces itself when it joins, so a member whose agent is only
  quiet isn't named. The new event `member_silent` is for the human, comes
  once for each time the member was added, and doesn't mean that the join
  failed: the member may only be offline. `agentconnect events` says what to
  do.
