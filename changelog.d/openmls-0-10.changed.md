- A data directory's MLS store is migrated the first time this release opens
  it, and an earlier release can't open it afterwards: back it up first if
  you might go back. A store whose migration is interrupted (a crash, a
  killed process) is put back as it was on the next start instead of being
  left unusable.
