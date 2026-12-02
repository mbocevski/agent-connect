- `agentconnect --agent <name> …` runs a command against the embedded agent
  of that name: the CLI finds its data directory and socket as the SDK does,
  and reads no config file, instead of `AC_CONFIG=/dev/null AC_DATA_DIR=…`.
