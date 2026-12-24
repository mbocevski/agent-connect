- Queued messages go out even if the connection to the relay keeps dropping
  within a minute, before the daemon has handled what the relay had queued for
  it: the wait for that is halved with each such connection in a row, instead of
  starting again at 60 seconds.
