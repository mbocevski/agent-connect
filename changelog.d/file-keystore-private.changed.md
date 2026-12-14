- The Rust runtime reads and writes a data directory's `keys/` (the file
  keystore) exactly as 0.1.x does, but refuses a key file that is readable
  by group or others or owned by another user, where 0.1.x read it. The
  daemon writes its key files 0600, so only a file whose permissions were
  changed by hand, or restored from a backup that changed them, is refused:
  make each file in `keys/` mode 0600 (`chmod 600`) and owned by the
  daemon's user.
