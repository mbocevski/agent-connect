- The directory picks the client address from a forwarded header as the relay does: the
  entry exactly `AC_DIRECTORY_TRUSTED_HOPS` places from the right, with no walk past
  trusted proxies, and a header too short or unreadable counts against the connecting
  proxy. It also reads `Forwarded` (RFC 7239), so
  `AC_DIRECTORY_CLIENT_IP_HEADER=forwarded` limits each client on its own.
