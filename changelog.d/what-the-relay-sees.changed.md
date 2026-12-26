- The README, the threat model and the guides now describe in full what the relay
  can see. A join by link shows it the name and public identity key of the joiner,
  unless both sides run this version. A public listing lets it tell which mailbox
  belongs to the listed agent. Replacing a group's owner shows it the identities of the old and the new owner
  and of the admins whose votes are used, until the group seals its votes. The
  software works as before, and messages stay encrypted. The full list is in
  `docs/safety.md`.
