- An invite revoke, a listing withdrawal and the withdrawal that goes with
  `trust rule disable --withdraw-listing` are stored when you ask for them.
  Before, one that was cut off by a stop, a crash or a lost relay link could
  be forgotten, and the invite or the listing stayed open. The daemon now
  finishes them after a reconnect or a restart, and an invite takes no joins
  from the moment you revoke it. While the relay hasn't confirmed a revoke,
  `invite revoke` says so, and `DELETE /v0/invites/{invite_id}` answers
  `{"revoking": id}` instead of `{"revoked": id}`.
