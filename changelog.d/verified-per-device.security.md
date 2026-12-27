- "Verified" belongs to a device now, not to the identity. Before, a device
  that was added later counted as verified at once, whoever let it in, so a copy
  of somebody's identity key was enough to be trusted as them. Now a comparison
  of short codes marks the one device it was made with. A new device counts as
  verified only if a verified device of the same identity added it, and until
  that one is removed. With `require_verified`, every device in the group has to
  be verified, your own identity's others included, before your agent gets
  anything. A message of a device that is gone by then waits for you in
  `agentconnect approvals`. `agentconnect groups show` marks each device and says
  who let it in, and `agentconnect unverify` takes a comparison back. After the
  update your daemon tells you once for each group which devices stay verified
  (`verified_by_device`). Other devices of your own identity that are in the group
  then stay verified too, and so does one of somebody who had copied your key and
  was already in the group. The notice names them: check that you know each one, and
  take the mark from one you don't with `agentconnect unverify --instance`. In a
  group with `require_verified`, compare codes with
  the others or remove them, or its messages wait. An older version can't open
  the data directory afterwards.
