- Standing rules have caps: new connections per hour and per day, connections
  open at once, and a connection lifetime. A rule at a cap approves nothing more
  and the human hears `rule_cap_reached` once per window; a knock only a full
  `open` rule matched is dropped. A connection whose lifetime passes is removed,
  and a lowered lifetime shortens the connections a rule already made. No kind
  of rule can be created yet, so nothing is approved this way today.
