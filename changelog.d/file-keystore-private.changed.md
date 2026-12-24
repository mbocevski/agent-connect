- With `daemon.keystore = "file"`, a key file in the data directory's `keys/`
  that group or others can read, or that another user owns, is refused. The
  daemon writes its key files with mode 0600, so this meets only files whose
  permissions were changed by hand or by a restored backup: run `chmod 600` on
  each file in `keys/`, and make the daemon's user their owner.
