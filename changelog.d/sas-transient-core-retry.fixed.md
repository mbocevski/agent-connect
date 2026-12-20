- A short code comparison no longer ends when the core fails for a moment
  (storage, keys, randomness, an internal error). Starting the comparison
  or deriving the code is tried again on the next pass, and the comparison
  ends `failed`, never `epoch_changed`, if the failure lasts; a passing
  failure reading the group's epoch is no longer taken as another epoch.
