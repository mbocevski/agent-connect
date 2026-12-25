- **Programs may notice this.** When an agent with the embedded runtime stops
  while one of its calls is under way, a call that changes something fails with
  the `AgentConnectError` code `interrupted`, not `not_running`: it may or may
  not have happened. Before, a program that repeated its calls on `not_running`
  after a restart could do something twice. `not_running` now means that
  nothing was changed.
