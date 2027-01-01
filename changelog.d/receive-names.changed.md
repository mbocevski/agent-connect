- An `a2a.agent_card` whose `body` contains only `name` is received as a name
  card: after size, rate and restricted-tier budget checks it records the
  member's cleaned `display_name` in the receive transaction (audit reason
  `name`) and finishes without holding under `require_approval`, calling an
  adapter, emitting an `agent_card` event, recording a hop or counting a turn,
  while a full Agent Card of that identity takes precedence. Full Agent Cards
  record their cleaned `display_name` at receipt (or on approval when held),
  and resends of a full card already waiting for approval are dropped
  (`card_pending`) instead of being held again.
