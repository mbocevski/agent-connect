- **Faster first start.** The first start in an empty data directory makes its
  databases with about 25 synced writes instead of about 200, so it takes far
  less time on a slow or busy disk. A start cut off while it makes or updates
  the daemon's database leaves the file as it was, and the next start does it.
