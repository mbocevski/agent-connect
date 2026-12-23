- With the Rust node, a daemon that was killed while it wrote a token or
  certificate file for its local API starts again. Before, it failed with "File
  exists" at every start that had the same process id, which in a container is
  every start.
