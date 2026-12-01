- A delivery to a local A2A agent no longer waits out a retry when the
  agent closes an idle keep-alive connection just as the delivery goes out on
  it: it is sent once more at once. Retries the daemon does wait for now log
  the network or HTTP error underneath and the HTTP status.
