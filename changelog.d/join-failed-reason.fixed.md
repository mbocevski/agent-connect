- A join refused because its group id is already in use, or because the
  invite is not for the group named with `--rejoin`, says so again in
  `join_failed` when the daemon runs on the Rust runtime. Before, the reason
  was only `welcome_mismatch`.
