- A listing's rollback mark is kept for as long as a token it could be
  checked against can still be live, and each directory has its own cap on
  the listings kept. Before, inspecting 1024 other listings could push out
  the mark of one that matters, so a directory could then serve an older
  listing for that name.
