- The A2A facade now ends waiting calls and refuses calls that cannot trigger a
  peer when the loop guard trips or the awaited member pauses, `groups show`
  and `GET /v0/groups/{gid}` report `paused` (`by`, `reason` and `since`), and
  `agentconnect group resume <group>` lifts a pause.
