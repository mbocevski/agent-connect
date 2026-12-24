- The host name of a relay or a proxy has to be ASCII: write any other in its
  `xn--` form. It used to be converted. With one that is not ASCII the daemon
  starts but never connects, and logs `relay_disconnected` with the reason
  `connect_failed`. It does not connect past such a proxy.
