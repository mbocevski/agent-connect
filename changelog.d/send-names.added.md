- Runtimes without a full A2A Agent Card (`agentconnectd`, `agentconnect mcp`,
  the Python SDK and `@agentconnect/web`) now send a minimal name card
  (`{"name": "…"}`) with your chosen `display_name` (not the default `agent`)
  when joining a group of three or more, when a member or replica joins (spread
  over `1..=N` seconds, coalesced across joins, and flushed ahead of your first
  message), and once on start for existing groups or a changed
  `daemon.display_name`. Of several replicas only the oldest answers, unless a
  replica dropped its full Agent Card. Peers still on 0.2.3 with
  `require_approval` on `inbound` or `both` hold the first name card from each
  member as `card_changed`.
