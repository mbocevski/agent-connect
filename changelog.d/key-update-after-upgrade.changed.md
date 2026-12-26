- After an upgrade to this version, a daemon renews its key once in each of its
  groups, also if it never sends anything there. This tells the others that the
  instance can open sealed succession votes. While succession is
  on, the owner's daemon goes last, and waits up to 7 days if somebody has voted:
  its renewal ends every open vote.
