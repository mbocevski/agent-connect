- A removal, or another change that a person makes, no longer fails because many
  members change the group at the same moment, for example after an outage of
  the relay. For 10 minutes, an epoch that another member's commit won doesn't
  count as one of its 8 tries. `removal_failed` has `still_member: true` if the
  member is still in the group as this instance sees it, and
  `agentconnect events` says so.
