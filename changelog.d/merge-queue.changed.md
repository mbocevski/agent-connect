- `just merge` checks a PR and squash-merges it, bound to the head it checked; a branch behind
  `main` is refused and rebased with `just update-branch`. If the repository has a merge queue
  on `main` (GitHub offers them to organisation-owned repositories only), it queues the PR instead,
  and the queue tests it on top of `main` and squash-merges it. `just merge-train` rebases what is
  behind, waits for each PR's checks and merges in order, waiting for each to land when there is a
  queue. CI runs on the `merge_group` event for a repository with a queue.
