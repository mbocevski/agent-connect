- With the Rust node, the keys of a group that was left, or that this instance
  was removed from, are erased while the node runs even if the first try fails:
  it tries again after a pause that grows to five minutes. Before, a failed try
  left them on disk until the next start.
