- A clock that jumps ahead no longer ends a leave early that no other member has
  committed, which deleted the group's state. `groups.leave_timeout_secs` now
  counts only the time in which the daemon has been running. For a leave that is
  under way during the upgrade, the count begins at the first start afterwards.
