- A daemon checks again, when the answer to an accepted `--rejoin` invite
  arrives, that it is not a working member of that group. Before, it checked
  only when you accepted, so with two such invites for one group an older answer
  could take the daemon back to an earlier state of the group.
