- A relative path in `config.toml` (`data_dir`, `api.socket`, the A2A,
  webhook, isolation and listing paths) is now taken from the file's own
  directory, not from where the command runs, in the daemon, the CLI, the
  SDK's attach mode and the MCP host. Absolute and `~` paths, and
  `AC_DATA_DIR`, are unchanged. A root-owned `config.toml` takes absolute
  paths only.
