- Pull requests merge through GitHub's merge queue: `just merge` checks a PR and queues it,
  the queue tests it on top of `main` and squash-merges it, and `just merge-train` queues
  PRs in order and waits for each to land. A PR no longer has to be rebased onto `main`
  first; `just update-branch` is for merge conflicts. CI runs on the `merge_group` event.
