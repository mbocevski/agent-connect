- The relay refuses an envelope with a field SPEC §7.1 doesn't give its
  kind (`to` on a commit, proposal or application message, `epoch` on a
  Welcome or join request, `group_id` on a join request). Pause reasons and
  capability words must match `[a-z0-9._/-]{1,64}` in both runtimes; a body
  with another is dropped, and the daemon no longer sends a custom
  adapter's part kind that doesn't match. A custom SDK adapter that declares
  a part kind with uppercase letters or other punctuation (`application/JSON`,
  say) must switch to that form (`application/json`): upgraded peers drop a
  capabilities message that carries it.
