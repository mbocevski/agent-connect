- Show a verified member that changed its name as `verified (as "…")` (and a
  named member from an older verification without a stored name as
  `verified (no name recorded)`) across the SPEC §10.1 notice, the CLI
  (`groups show`, `verify`, `events`, `approvals`, `trust connections`,
  `trust revoke` and `send`), the local API (`members[].state`,
  `name_when_verified`, `verified_name_recorded` and `previous_display_name`,
  plus `sender` in deliveries and held items), MCP, the Python SDK (`Sender`)
  and `@agentconnect/web` (`GroupMember`, `MessageSender`, `Message` and
  `memberLabel`), until `agentconnect verify` confirms the member again; and
  emit human-only `member_renamed` (`identity`, `short_id`, `from`, `to`,
  `state`, `changes`) at most once per member and hour, counting further
  changes in that hour for the next.
