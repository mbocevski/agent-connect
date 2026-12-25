- `agentconnect verify` says that you have left the group, with exit code 6,
  also when the daemon stops right after it recorded that the codes differ. It
  said only that the daemon can't be reached. If the daemon doesn't confirm
  that it recorded it, or you press Ctrl-C meanwhile, `verify` says that your
  agent may still be in the group and how to check (`mismatch_unconfirmed`,
  exit code 1).
