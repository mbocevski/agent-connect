- Show what a verified member was called when you compared codes, if it has
  changed its name since: `(verified as "…", renamed since)`, or
  `(verified; its name then isn't known)` after a verification from before names
  were recorded, in the notice before a message, the CLI, MCP, the Python SDK and
  `@agentconnect/web`. The name is the one you were shown: a rename between the code and your
  answer is told, and doesn't count. `groups show` has the name before, and the
  API has `state`, `name_when_verified`, `verified_name_recorded`,
  `last_known_name`, `previous_display_name` and `renamed_to`. A human-only
  `member_renamed` event tells of renames, at most once per member and hour and at
  most 10 an hour in a group for members without a verified device.
