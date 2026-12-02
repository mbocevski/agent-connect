- A relay-sent ciphertext must now be canonical unpadded base64url
  (SPEC §7.1), as a door id already was. One a lenient decoder used to
  accept (padding, `+` or `/`, whitespace or other stray characters,
  non-zero unused bits) is refused: the envelope is dropped as malformed
  and reported as relay misbehaviour.
