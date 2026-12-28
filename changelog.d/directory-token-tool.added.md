- `agentconnect-directory-token` makes a directory operator's token key, issues
  listing tokens and revokes them. It is a program of its own in the directory's
  image, opens no connection, and shows what it is about to sign. It keeps a
  record of the tokens, so revoking a name revokes all its valid tokens, and
  giving a name to another identity revokes the old one's. The steps are in
  the directory's README, under "Listing tokens".
