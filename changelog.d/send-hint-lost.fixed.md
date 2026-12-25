- `agentconnect send` reports a message that went out as sent also when the
  daemon can't be asked for the verification hint afterwards. It failed with the
  hint's error, as if the message hadn't been sent.
