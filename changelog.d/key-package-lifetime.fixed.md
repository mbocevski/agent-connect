- A member that was away while someone joined follows the group however long
  the joiner's KeyPackage lasts. It no longer checks that lifetime when it
  handles the join, which could leave it out of sync. Instead, the inviter
  adds only a KeyPackage with at least 14 days left. An approved join with
  less fails with the code `key_package_expiring`, and the joiner has to ask
  again.
