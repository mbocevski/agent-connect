- An invite made just as the runtime connects to the relay keeps working. The
  cleanup after a connect could take it for one that an earlier run had left
  unfinished and revoke it, so whoever used the link was told that it was
  already used or revoked and may have been intercepted.
