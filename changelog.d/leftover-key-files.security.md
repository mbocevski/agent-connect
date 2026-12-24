- With key files, a secret that a crash left in a temporary file in `keys/` is
  removed at the next start. Before, it stayed there. A key that was just stored
  survives a power cut, and one that was just deleted doesn't come back after
  it.
