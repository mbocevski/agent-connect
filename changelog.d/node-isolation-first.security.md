- A data directory opened with the core library's `Node` now has its
  separate-OS-user setup checked before anything in it is opened or written.
  A setup that is not safe raises `IsolationError`. `Node.start` no longer
  takes `rules_active` and `serves_restricted`: the config decides both.
