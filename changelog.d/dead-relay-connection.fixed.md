- The Rust runtime notices a relay connection that went dead without being
  closed (a network that went away, a laptop that slept). It pings the relay
  after 20 seconds without receiving anything, and reconnects when nothing has
  come 20 seconds later. Before, such a node could stay offline for many minutes
  while its status said it was connected.
