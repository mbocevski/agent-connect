- The SDK and the A2A adapter refuse one more kind of malformed JSON from a
  peer: text with half of a surrogate pair (such as `\ud800`) under a key that
  is repeated later in the same object.
