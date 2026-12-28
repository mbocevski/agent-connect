- `agentconnect safety set --sender`, `trust pin`, `trust rule add introductions
  --from` and `trust revoke --introduced-by` refuse what can't be an identity.
  They take a whole one (`ac:v0:…`), and `trust pin` a fingerprint as well. If
  nobody here has it, the answer says so. `safety show`, `trust list` and `trust
  rule list` mark an entry that can't be an identity with `NO EFFECT`. An earlier
  version accepted such entries, and they never applied: look at them once and
  remove them.
