- With the Rust node and key files, a secret that a crash left in a temporary file
  in `keys/` is removed at the next start. Before, it stayed there for good. A
  stored key is now also kept across a power cut right after it was stored.
