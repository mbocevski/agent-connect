- A node whose pinned Agent Card keys file doesn't load now says why (it
  can't be read, isn't JSON, its `keys` isn't a list, a key's `alg` can't be
  used, or a key holds private key material), in fixed words that never
  include the file's content or a key's `kid`.
