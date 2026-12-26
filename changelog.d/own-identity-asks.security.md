- With `policy.auto_approve` on, a new device that uses your agent's own identity
  no longer joins by an ordinary invite without a question, and a pinned rule
  doesn't let one in either. The request waits for you, and `agentconnect
  approvals` and `agentconnect events` warn you that it claims to be you. If you
  added replicas by ordinary invites, use a replica invite pinned to the new one
  instead (`agentconnect invite create --group <group> --replica --instance
  <id>`), which works without a question as before, or approve each once by hand.
