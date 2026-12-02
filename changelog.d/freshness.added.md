- Epoch freshness (SPEC §9.5): with `agentconnect group policy <group>
  --freshness INTERVAL:K`, every member beacons, and a member that hasn't
  heard from K others within twice the interval is `stale` and holds its
  content until it has. A relay that withholds a commit from one member can
  then no longer keep it writing to a member the commit removed. `stale` is
  shown in the CLI, the API, the SDK and MCP, with `group_stale` and
  `group_fresh` events.
