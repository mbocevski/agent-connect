- The daemon tells the human on its own when join requests for an invite come from another
  sender's mailbox: `invite_flooded` with reason `join_forged` (someone holding the link),
  with a count and back-off of its own, so a stranger's flood of wrong invite MACs
  (`join_failures`) no longer delays it. A copy of a request the daemon already received,
  delivered under another mailbox by the relay, is `join_resent` instead: it needs no link.
