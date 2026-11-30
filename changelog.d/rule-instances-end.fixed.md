- Ending a standing rule's connection (`trust revoke`, `trust rule disable
  --end-connections`, or a lifetime end) to a member that also had an instance
  you approved yourself never finished: the rule's instance was removed, but
  the connection stayed "ending", so sends to the group were refused and your
  approved instance's messages were dropped until `--abandon`. A connection now
  holds back and removes only the instances the rule brought in, and ends once
  they are gone, also when that instance leaves on its own.
