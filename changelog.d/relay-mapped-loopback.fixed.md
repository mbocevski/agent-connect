- On Python 3.12.3 and earlier, a relay at an IPv4-mapped loopback address
  (`[::ffff:127.0.0.1]`) was reached through the proxy the environment names
  instead of directly; it is now reached directly on every Python version.
