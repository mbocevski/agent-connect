- A JoinRequest without a `sig` is now dropped, with an audit row
  (`join_check:sig`), as one whose `sig` fails is: it no longer reaches a
  human marked "possession not proven", and `possession_proven` is gone from
  `approvals list` and `pending_approval`. Joiners from before the `sig` was
  added can't join until they upgrade.
