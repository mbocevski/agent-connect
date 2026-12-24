- A daemon or an embedded agent that can't read its keys at start says why,
  in the keystore's own words, instead of only `the identity didn't load`.
  On macOS that is mostly a data directory whose keys another program put in
  the Keychain, where 0.1.0a7 hung without a word. The Keychain message and
  `docs/config.md` no longer suggest choosing Always Allow, which macOS
  never offers here: start with the program that made the keys, or give each
  program a data directory of its own.
