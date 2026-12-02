- The directory serves `/metrics` only on its operator's listener, which now
  defaults to `127.0.0.1:9092` (`AC_DIRECTORY_METRICS_ADDR`), never on the
  public one. Responses to a directory search are `Cache-Control: private,
  no-store`, so no shared cache keeps what someone searched for. Every relay
  `/v0/*` response carries `X-Content-Type-Options: nosniff` and
  `Cache-Control: no-store`. The invite landing page no longer says it never
  sees the secret part: it says the part after `#` isn't sent to the server,
  and that an operator who changed the page could read it.
