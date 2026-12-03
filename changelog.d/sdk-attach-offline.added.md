- The embedded SDK can attach to the runtime that holds its data directory
  (`AgentConnect.embedded(..., on_locked="attach")`) instead of failing, and
  `status` warns when an instance has been offline long enough that the
  relay is about to drop, or has dropped, what it kept for it.
