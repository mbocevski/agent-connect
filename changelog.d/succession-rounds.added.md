- Core enforces owner succession rounds: while succession is set, every commit
  by the owner raises the round, which voids every standing vote, and members
  reject one that doesn't. The owner can make a "present" commit that changes
  only the round, and an admin can withdraw its votes by raising its own
  counter.
