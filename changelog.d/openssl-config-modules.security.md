- The OpenSSL built into the encrypted databases can no longer **load a
  module** (a shared library) that an OpenSSL config file names. Before,
  another user who could write to `/usr/local/ssl`, where it looks for that
  file, could have their code run in the daemon.
