- The CLI sends as the human (`agentconnect send --as-human`), continues an
  A2A task (`send --task-id`, with `--context-id`), and closes a group
  (`agentconnect close <group> [--reason …]`, owner only; the daemon now
  refuses a `control.close` from anyone but the owner instead of sending one
  every member drops).
