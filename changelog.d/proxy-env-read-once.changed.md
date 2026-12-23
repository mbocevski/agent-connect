- The daemon and an agent with an embedded runtime read the proxy variables
  (`HTTPS_PROXY`, `NO_PROXY` and so on) once, when they start, instead of at
  every connection to the relay. A change to them takes effect on the next
  start.
