- `agentconnect introduce` and `POST /v0/groups/{gid}/introductions` ask
  before an introduction goes into a stale group (SPEC §9.5): the daemon
  answers `409 stale` until the request confirms it (`--yes`,
  `confirm_stale: true`), and the confirmed answer carries `stale` and a
  warning.
