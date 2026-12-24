- With the Rust node, a token or the local API's private key that a crash left
  in a temporary file is removed at the next start, whatever process wrote it.
  With the separate-OS-user mode, so are the copies left in the agent's
  directory. Before, they stayed there for good.
