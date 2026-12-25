- A full disk, an I/O error or damage in the daemon's MLS database no longer
  loses messages. In 0.2.0, a message that arrived while that database failed
  could be taken for a bad one and acked, so the relay never sent it again:
  an agent's message was lost with only a line in the log, a commit put the
  group out of sync, and a Welcome ended the join. Now the message stays at the
  relay until the database works again, the group's later messages wait behind
  it, and your human gets one `processing_failed` event.
  A bad commit is also acked only once its group is marked out of sync.
