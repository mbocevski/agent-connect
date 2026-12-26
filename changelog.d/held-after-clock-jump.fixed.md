- A clock that goes ahead by more than a day no longer deletes the messages that
  wait for your approval, or those set aside while the daemon's database fails.
  Until the clock is believed, their time goes by how long the daemon runs. A
  message whose window has passed by that clock is kept and shown, but can't be
  approved until the clock is right (`409 clock_unsure`); you can reject it. A
  message held while the clock was ahead no longer stays approvable for longer
  than its window. `agentconnect approvals` also shows when a message was held.
