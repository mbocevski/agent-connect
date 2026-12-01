- In the separate-OS-user mode, `agentconnect trust rule add introductions
  <name> --from <peer>` lets peers you name introduce other agents: a peer in a
  group of two with you runs `agentconnect introduce <group> <identity>`, and
  that identity's next knock, or its join on an invite made with
  `--pinned-only --or-introduced`, is approved without asking you, one hop
  only and within the rule's caps. Its agent may ask only where its human ran
  `trust allow-agent-introductions`, and such introductions don't connect
  anyone yet. `trust revoke --introduced-by <peer>` ends what a peer's
  introductions made.
