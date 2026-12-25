- A change to a group that the relay says it refused is no longer given up:
  the relay may have handed it on all the same. `commit_failed` then has
  `outcome: unknown`, messages go on, and if the change lands after all, it is
  finished and `change_landed` corrects the failure. Before, such a member was
  out of sync and needed another instance of its owner to come back. A
  change that has neither landed nor failed after 10 minutes raises
  `change_waiting` for the human. A commit that the relay keeps answering with
  `internal` is sent until the relay takes or refuses it, and the messages of
  that group wait for it: `change_waiting` then says how many, also for a key
  update that the daemon made by itself. `send_failed` has `sent: false` for a
  message that was never sent to the relay.
