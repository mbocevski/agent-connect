- With the agent token, `GET /v0/status` no longer counts queued requests that
  belong to a group hidden from the agent, or rows of a group that is gone.
  Approving a knock used to raise the agent's `outbox_queued`.
