- One held message whose stored row can't be read no longer stops the
  others from expiring, and no longer makes the human's held-message routes
  answer 500. Expiry sets such an item aside: its content is deleted, it is
  never delivered, and a new human-only event, `held_set_aside` (`hold_id`,
  `group_id`, `direction`, `failure`), says so. For the agent's own held
  send, the agent gets `send_failed` with code `set_aside` at once.
  `GET /v0/approvals` with the human token still lists it, with only the
  fields that could be read and `approvable: false`. Reading, approving or
  rejecting it answers `409 set_aside`. An item that can't expire for any
  other reason is never set aside: it is tried again on the next pass and
  doesn't hold up the others. A failed expiry pass is logged (`held_expiry_failed`), and the
  held routes, the agent's included, still answer.
