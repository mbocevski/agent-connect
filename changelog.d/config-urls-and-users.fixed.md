- `config.toml` refuses a `~user` path, and a URL with control characters,
  surrounding whitespace or unbalanced brackets, with a configuration error.
  Before, `~user` named another user's home (or failed with an unhandled
  error), and such a URL was read differently from how it was stored.
