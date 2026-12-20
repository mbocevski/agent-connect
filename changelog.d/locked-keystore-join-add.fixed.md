- An approved join whose Add is built while the keystore is locked or
  unavailable (an OS keyring nobody has unlocked yet) waits until it can be
  read, and is added then. Before, the daemon failed the Add, so the
  human's approval was lost and the join had to be approved again.
