- `commit_failed` names a joiner as `still_member` only when the daemon knows
  that it is still in the group. Before, it could also do so when only the relay
  said that the removal was refused, which may have landed all the same.
