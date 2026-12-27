- On Linux the daemon opens the keyring again after its connection to the session
  bus or the Secret Service ended. Until then every use of the keyring failed
  until the daemon was restarted.
