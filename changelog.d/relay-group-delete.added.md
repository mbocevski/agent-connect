- The relay takes a new client frame, `group.delete`, with which a group's
  sole remaining member releases it at once instead of waiting for the idle
  sweep. It is refused while other members remain (`bad_request`), from a
  non-member (`not_member`) and for an unknown group (`unknown_group`).
  Messages already queued stay until delivered or expired. A new metric,
  `agentconnect_relay_groups_released_total`, counts the releases.
