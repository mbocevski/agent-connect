- When the Rust node can't bind its local API, because the port is in use or
  the socket's directory can't be written, the `OSError` now has the system's
  error number and names the address, so Python picks the matching subclass,
  such as `PermissionError`.
