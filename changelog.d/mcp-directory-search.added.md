- Agents can search a pinned directory for listings: the MCP server's
  `agentconnect_directory_search` tool and the local API's
  `POST /v0/listings/search` (either token) return the directory's summary of
  each listing found, marked untrusted and without its owner badge, with the
  listing to inspect before a knock.
