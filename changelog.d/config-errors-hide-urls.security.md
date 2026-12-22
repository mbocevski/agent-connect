- A config error about a refused URL (the relay, the webhook callback, the A2A
  agent or a directory) no longer shows the URL. It could hold a password or a
  token, and the error goes to stderr, where a service log may keep it. The error
  names the setting and what is wrong with it; a refused relay or
  directory host isn't shown either, as a URL may have been put there.
