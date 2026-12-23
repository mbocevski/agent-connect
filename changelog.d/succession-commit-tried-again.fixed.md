- An admin's daemon commits an owner succession again when its commit was
  refused. It used to try once in a round and then never again, so with no other
  admin online a lost or stolen owner device stayed the owner. It tries again
  after 30 to 120 seconds, then after twice as long each time, up to an hour;
  voting again commits at once. `commit_failed` is told once for them.
