- The Rust runtime opens a new connection for each REST call to the relay.
  Before, it kept one for the next call, and when the network had gone away
  meanwhile, that call failed with `relay_unreachable` after 30 seconds.
