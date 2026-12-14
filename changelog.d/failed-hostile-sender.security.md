- A message that fails alone no longer records its sender as the peer sent it
  when that sender is empty, longer than 64 characters, or holds a control or
  format character (such as a bidirectional override or a zero-width
  character) or a line or paragraph separator: its records name a digest of
  it (`invalid:<hex>`), and its reports name `invalid`.
