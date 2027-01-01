- An `a2a.agent_card` with nothing but a `name` is a name card: the daemon shows
  the name as the member's `display_name` at once, also with `require_approval`
  on, and gives the adapters and the agent no card, event or turn. The audit log
  has the old and the new name (`names`). Of each device only the newest card
  counts, while it is in the group; a full Agent Card wins over name cards of
  the member's other devices. A full card's name is shown when it is received,
  or when it is delivered if you had to approve it. A copy of a device's newest
  card that waits for approval is dropped (`card_pending`) and starts its
  approval window again. The daemon database is now at version 10, which earlier
  versions refuse to open.
