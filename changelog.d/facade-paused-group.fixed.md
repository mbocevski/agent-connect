- The A2A facade answers at once, instead of after `reply_timeout`, a call
  whose turn count is past the group's limit or whose member pauses the group,
  and a follow-up refused like this keeps its task open. `groups show` and
  `GET /v0/groups/{gid}` report a pause as `paused` (`by`, `reason` and
  `since`), and `agentconnect group resume <group>` lifts it and starts the
  turn count again.
