- A runtime no longer takes an `SseAdapter` or a `DeliveryQueue` passed in by
  hand, in `extra_adapters` of an embedded SDK agent included: it raises a
  `ValueError` that points to `daemon.adapters`. A separate daemon runs its own
  when that list has `sse` or `mcp`, as before; an embedded agent gets its
  events through its handlers.
