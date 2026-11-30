- Deliveries carry `sender.trust` (`verified`, `auto` or `unverified`) and
  `sender.anchor`, and `trust_state` and `groups show` count `auto_members`. In
  the separate-OS-user mode a standing rule can now approve a knock, or a join
  request that proves it holds its KeyPackage, and the member it connects is
  `auto`, which counts as not verified; `verify` says that comparing codes
  with such a member doesn't widen its access. No kind of rule can be created
  yet, so nothing is approved this way today.
