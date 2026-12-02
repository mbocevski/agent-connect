- The daemon tells the human on its own when join requests for an invite come from another
  sender's mailbox: `invite_flooded` with reason `join_forged` (the link has leaked), with a
  count and back-off of its own, so a stranger's flood of wrong invite MACs
  (`join_failures`) no longer delays it.
