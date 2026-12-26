- After a reconnect, a change that you make doesn't take the place of a commit
  the relay said it refused until the relay's queue is read. The commit may be
  in there, and giving it up too soon could leave you out of sync.
