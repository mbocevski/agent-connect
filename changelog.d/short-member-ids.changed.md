- Show every member with its quoted name (or `no name`), 16-hex `short_id`
  (`cd59-3c15-df4c-cccc`) and verified state in the SPEC §10.1 agent notice,
  the CLI (`groups show` with who paused the group, `approvals`, held messages, `transcript`,
  `removals`, `trust connections`, `trust revoke --introduced-by` and `send`),
  `Sender.label` in the Python SDK and the browser package example, and include
  `short_id` (`shortId` in `@agentconnect/web`) wherever an identity with a
  name is returned across the local API, events, webhook, SSE, A2A, MCP, the
  Python SDK and `@agentconnect/web`. `Sender.label` in the Python SDK was the
  plain name and is now the whole label, so code that compares it with a name
  has to use `Sender.display_name`. An event of the A2A facade has the same label
  in its `metadata` as `sender_label`, beside `sender_name`. `groups show`, held messages and `removals`
  also print the whole identity, and `groups show` the fingerprint.
  `send --to` takes a short id or fingerprint too, and refuses whoever isn't a
  member of the group. `@agentconnect/web` exports `memberLabel`. The held
  messages of `GET /v0/approvals` and `GET /v0/approvals/messages/{hid}` say who
  sent them and in which state that device is: `display_name`, `short_id`,
  `self`, `verified`, `trust`, `anchor`, `new_since_verified` and
  `device_gone`.
