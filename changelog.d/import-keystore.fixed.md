- After `agentconnect identity import`, the first start always uses the place the
  import put the keys in: the system keyring or key files. The two could choose
  differently, for example when one ran over SSH, and the start then made a new
  identity without saying so. `identity export` and `identity import` now use the
  same choice as every start, and an export never takes an identity that isn't
  the data directory's own.
