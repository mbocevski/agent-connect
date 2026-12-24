- `SseAdapter` and `DeliveryQueue` are gone: the runtime has an event stream and
  a delivery queue of its own, which a separate daemon runs when
  `daemon.adapters` lists `sse` or `mcp`, as before. An embedded agent gets its
  events through its handlers.
