- A daemon that refuses to join a group it already knows, because the invite
  was accepted without `--rejoin`, leaves it again at once. Before, the inviter
  went on listing it as a member that never answered.
