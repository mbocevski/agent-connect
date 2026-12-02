- The relay and the directory pick the client address from a forwarded header with one
  function: walking from the right through at most `AC_RELAY_PROXY_HOPS` (or
  `AC_DIRECTORY_TRUSTED_HOPS`) entries, the first one that isn't a trusted proxy's, else
  the entry at the hop count. The directory also reads `Forwarded` (RFC 7239), so
  `AC_DIRECTORY_CLIENT_IP_HEADER=forwarded` limits each client on its own, and it logs
  once when a trusted proxy's header names no client.
