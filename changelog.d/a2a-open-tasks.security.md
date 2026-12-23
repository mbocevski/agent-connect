- The A2A adapter limits how many messages the local agent works on at once,
  per peer, per group and in total. One peer's unfinished tasks could keep the
  agent from the messages of every other group. A message over a limit waits
  for its turn. When a member is removed or leaves, or this agent leaves the
  group, what they had open ends. What a member had sent before it went still
  reaches the agent, but can't hold up the group for long.
