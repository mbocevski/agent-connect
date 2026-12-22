- After a panic in handling a received message, the Rust runtime could call
  itself caught up with the relay although that message was still unhandled, and
  asked for no reconnect to get it again. It is now not caught up, and
  reconnects after a backoff to get the message again. If every handling
  panics, the message fails alone after the eighth and the reconnects stop.
