- The Rust runtime follows no HTTP redirect when it connects to the relay's
  WebSocket; the Python one did. Set `relay.url` to the address the relay is
  at.
