- SPEC §9.5 specifies epoch freshness, a policy setting that stops a member
  sending while it hears beacons from too few other identities, so a relay
  that withholds a commit from it can't keep it writing to a removed
  member. The core reads and checks the new `freshness` policy field; the
  daemon does not send beacons yet.
