- With the Rust node, an invite accepted again keeps its secret when the secret of
  its earlier join was still waiting to be deleted, as after a locked keystore.
  Before, housekeeping deleted it, and the new join stayed pending for good. The
  secret goes once the new join has ended. A deletion put off while housekeeping
  runs is no longer forgotten, which left its secret in the keystore.
