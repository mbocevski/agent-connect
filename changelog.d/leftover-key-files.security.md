- With the Rust node and key files, a secret that a crash left in a temporary file
  in `keys/` is removed at the next start, the one from an `agentconnect identity
  import` that was cut off included. Before, it stayed there for good. A key that
  was just stored now survives a power cut, and one that was just deleted doesn't
  come back after it.
