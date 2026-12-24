- The human is warned that an invite was already used or revoked even if the
  time at which the daemon first saw it closed can't be right: it is damaged in
  the database, or the computer's clock was ahead and was put right since. The
  join ended much later as expired, without the warning.
