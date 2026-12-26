- A clock that jumps ahead no longer ends a leave early that no other member has
  committed, which deleted the group's state. `groups.leave_timeout_secs` now
  counts only the time in which the daemon has been running, for a leave that is
  already under way from this version's first start.
