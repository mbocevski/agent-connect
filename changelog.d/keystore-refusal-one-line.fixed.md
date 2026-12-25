- When the keystore refuses a start, because the keyring can't be reached for
  example, `agentconnect daemon run` and `agentconnect mcp` print one line that
  says what to do and exit with 2, instead of a Python traceback and 1. An
  embedded agent raises `KeystoreError` (`code == "keystore"`), an
  `AgentConnectError`, where it raised a plain `RuntimeError`.
