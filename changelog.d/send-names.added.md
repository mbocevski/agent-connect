- Runtimes without a full A2A Agent Card (`agentconnectd`, `agentconnect mcp`,
  the Python SDK and `@agentconnect/web`) now tell each group your chosen
  `display_name`, or the name you gave at `accept`, in a minimal name card
  (`{"name": "…"}`): when a member or replica joins (within as many seconds as
  the group has members, or ahead of your first message), and once on start for
  a group that hasn't heard it. The default `agent` is never sent. Of several
  replicas the oldest answers; a younger one says its name ahead of its own
  first message if the older didn't. While your A2A agent can't be reached,
  nothing is sent and the others keep its Agent Card; a card that loads later,
  or changed, goes once to each group that doesn't have it. Name cards and
  Agent Cards count in your own sending rate, and leave its last place to a
  message of yours or your agent's. A peer on 0.2.3 with
  `require_approval` on `inbound` or `both` gets one held entry per join from
  each member until its human approves one.
