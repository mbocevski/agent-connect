- A message that fails alone no longer records its sender as the peer sent it
  when that sender is empty, longer than 64 characters, or holds a control
  character or a line or paragraph separator: its records name a digest of
  it (`invalid:<hex>`), and its reports name `invalid`.
