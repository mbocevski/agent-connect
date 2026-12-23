- A join approved while the joiner's daemon was off now completes when the
  daemon comes back after the invite's expiry. The daemon ended the join as
  `expired` before it had read the Welcome waiting at the relay, and the
  others listed a member that wasn't in the group. A pending join now ends
  once the daemon has read what was waiting, and at the latest 7 days after
  the expiry.
