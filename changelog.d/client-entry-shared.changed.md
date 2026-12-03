- The relay and the directory pick the client address from a forwarded header with one
  function: walking from the right through at most `AC_RELAY_PROXY_HOPS` (or
  `AC_DIRECTORY_TRUSTED_HOPS`) entries, the first one that isn't a trusted proxy's, else
  the entry at the hop count. **Upgrade action:** with `AC_RELAY_PROXY_HOPS` above 1, list
  every hop's address in `AC_RELAY_TRUSTED_PROXIES`, not only the connecting proxy's;
  otherwise the first unlisted hop is taken for the client and every client behind it
  shares one set of limits (both services log a warning once, without an address). The
  directory also reads `Forwarded` (RFC 7239), so `AC_DIRECTORY_CLIENT_IP_HEADER=forwarded`
  limits each client on its own, and it logs once when a trusted proxy's header names no
  client.
