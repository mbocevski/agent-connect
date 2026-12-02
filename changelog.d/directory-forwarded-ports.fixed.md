- The directory reads `ip:port`, `[v6]` and `[v6]:port` entries in its
  client-address header, as the relay does: behind a proxy that writes ports,
  every client no longer shares the proxy's rate-limit bucket. A port above
  65535 no longer counts as one, in the relay or the directory.
