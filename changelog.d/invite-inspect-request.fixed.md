- Some texts said that nothing was sent when a request had already gone out.
  `POST /v0/invites/inspect` and `agentconnect accept` ask the relay for the
  invite's public metadata first, in an unsigned request that carries the
  `invite_id`; the link's secret isn't sent. `agentconnect knock` fetches the
  listing first. The local API reference says so now, and a declined `accept` or
  `knock`, or a listing on another relay, says that no join request or no knock
  was sent. Declining `agentconnect listing publish` names the owner domain that
  was asked for its owner file, a server that fails the local API's TLS check
  got no request (it did get the handshake), and a directory's listing page says
  that no group exists until the owner approves. `accept` and the MCP tool now
  say that an invite's metadata comes from the relay and isn't verified, not that
  the link claims it. A declined `knock` also names the owner domain it checked.
  What is sent hasn't changed.
