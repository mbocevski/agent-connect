- A change to a group that the relay says it refused is no longer given up:
  the relay may have handed it on all the same. `commit_failed` then has
  `outcome: unknown`, messages go on, and if the change lands after all, it is
  finished and `change_landed` corrects the failure. Before, such a member was
  out of sync and needed another instance of its owner to come back. A
  change that has neither landed nor failed after 10 minutes raises
  `change_waiting` for the human. While the relay keeps answering a commit
  with `internal`, the messages of that group wait for it: `change_waiting`
  then says how many, also for a key update that the daemon made by itself.
  After 15 minutes of that the change fails with `outcome: unknown`, and the
  messages go out. `agentconnect events` says in words what wasn't done and
  that it may have taken effect. `send_failed` has `sent: false` for a
  message that was never sent to the relay.
