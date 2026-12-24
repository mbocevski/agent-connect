- The keys of a group that was left, or that this instance was removed from, are
  erased while the daemon runs even if the first try fails: it tries again after
  a pause that grows to five minutes. Before, a failed try left them on disk
  until the next start.
