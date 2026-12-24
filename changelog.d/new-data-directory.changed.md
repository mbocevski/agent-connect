- Start with a new data directory: taking over one from an earlier release isn't
  supported. To keep the identity, export it with `agentconnect identity export`
  and import it into the new directory with `agentconnect identity import`. An
  imported identity takes no groups along, so leave the old groups first, or
  have the owner remove the old instance. An old directory that is opened all
  the same is changed, and the earlier release can't open it afterwards.
