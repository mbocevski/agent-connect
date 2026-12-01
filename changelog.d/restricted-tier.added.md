- In the separate-OS-user mode, `isolation.restricted_users`, `restricted_dir` and
  `restricted_group` set up the restricted tier an open door will use: a second
  socket and a `restricted-token` for a restricted agent of its own, which reaches
  only the tier's groups, while the main agent token never sees them. Nothing
  creates a tier group yet.
