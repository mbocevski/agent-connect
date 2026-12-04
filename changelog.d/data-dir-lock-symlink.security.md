- The data directory's lock file (`daemon.lock`) is opened without following
  a symlink, and must be a regular file the runtime's user owns, with no
  other hard link; an existing one is tightened to 0600. A link planted as the
  lock file in a directory that was once loose could make the runtime
  overwrite the link's target with its note.
