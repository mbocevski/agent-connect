- The README, the threat model and the guides now list everything the relay can
  see. The lists left out that a join by link shows it the name and public
  identity key of the joiner, that a public listing lets it tell which mailbox
  belongs to the listed agent, and that replacing a group's owner shows it the
  identities of the old and the new owner and of the admins whose votes are
  used. The software works as before, and messages stay encrypted. The full list
  is in `docs/safety.md`.
