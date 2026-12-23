- `runtime`: a host that closes its event loop before an awaitable of the
  binding ends, a cancelled `node.stop()` for example, no longer sees
  "RuntimeError: Event loop is closed" on stderr.
