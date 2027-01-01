- A message's `to` takes `*`, a member's identity, its short id or its
  fingerprint, and nothing else, in the local API, the CLI, the Python SDK,
  MCP, the A2A facade (`metadata.to`) and `@agentconnect/web`. Until now any text was
  accepted, and a name or the identity of somebody who had left triggered nobody
  without a word. Now the send is refused with `404 unknown_recipient`, or `409
  ambiguous_recipient` for a short id that several members share, nothing is
  sent, and the error names up to 10 members. Callers that pass names have to
  pass `short_id` or `identity`. An A2A follow-up to a member that has left
  fails at once instead of at `reply_timeout`, and a `metadata.to` of a wrong
  type fails instead of going to everyone. The answer to a send lists the
  identities that `to` named (`to`) and who of the `addressee` isn't in the
  group (`not_members`), and for an `a2a.message` whose agents it triggers as the
  group's floor is (`triggers`), which `agentconnect send` prints where that
  isn't whom `to` names. `*` beside members is refused (`400 bad_request`): it
  triggered fewer than `*` alone. `agentconnect_send` takes `addressee`, for
  answers that aren't refused if the one who asked has left. `agentconnect send --to` gives the daemon's error
  (exit 1) instead of `bad_args` and `not_found` of its own.
