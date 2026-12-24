- An error about a URL or host that the config refuses (`relay.url`,
  `relay.host`, `webhook.callback_url`, `a2a.local_agent_url`, `[[directory]]`,
  `AC_RELAY_URL`) shows its scheme, host and port at most, and `<redacted>` when
  it holds a user name or a password. It used to quote the whole URL, with any
  password in it, or a token in its path or query. With a `/` in the password,
  an error about the relay's host showed the part before it. The error goes to
  stderr, and so into the system log when the daemon runs as a service: change a
  password or token that got there this way.
