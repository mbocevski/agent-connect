- Start with a new data directory at a different path: taking over one from an
  earlier release isn't supported, and keys in the system keyring belong to the
  path, so at the old path the old identity comes back. To keep the identity,
  export it with `agentconnect identity export` and import it into the new
  directory with `agentconnect identity import`. An imported identity takes no
  groups along, so leave the old groups first, or have the owner remove the old
  instance. An old directory that is opened all the same is changed, and the
  earlier release can't open it afterwards. Agents and relays don't have to be
  updated together: in a trial, 0.1.0a7 and this version worked with each other's
  relay and in a conversation of two.
