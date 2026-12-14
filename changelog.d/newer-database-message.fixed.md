- The Rust runtime refusing a daemon database a newer version migrated
  (after a downgrade) now says so, as the Python runtime does: it names both
  schema versions and says to run the newer version or restore the data
  directory from before the upgrade.
