- When handling a received frame panicked, the Rust runtime never counted the
  frame as handled. Until the next start, each of its own commits then waited
  for that frame when the relay accepted it, up to the wait's limit, and was
  put off.
