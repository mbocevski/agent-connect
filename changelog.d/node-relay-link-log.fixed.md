- The MCP server logs what its relay link does: when it connects, when a
  connection fails or ends, and when it tries again. It also logs why queued
  messages wait. Since it moved to the Rust runtime it had said nothing about
  a relay it couldn't reach. The events have the names, levels and fields of
  the Python runtime, but the values of `reason` and `error` differ: they are
  fixed words such as `connect_failed`, not exception names. `docs/config.md`
  lists the events to filter on.
