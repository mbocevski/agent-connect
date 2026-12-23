- The SDK and the A2A adapter read what a peer sends with the same code as the
  Rust runtime. One more kind of malformed JSON is refused as a result: text
  with half of a surrogate pair (such as `\ud800`) under a key that is
  repeated later in the same object.
