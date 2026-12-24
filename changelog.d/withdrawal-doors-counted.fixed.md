- `agentconnect listing withdraw --json` and `POST /v0/listing/withdraw` give
  the number of doors that were really closed. When the background worker
  closed them before the request got its turn, `doors_closed` was 0.
