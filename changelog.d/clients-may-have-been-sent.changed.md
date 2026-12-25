- **Programs and scripts may notice this.** When the connection to the daemon
  breaks before it has answered a call that changes something, the CLI and the
  SDK in attach mode say that the call may or may not have happened. The SDK's
  `AgentConnectError` then has the code `interrupted`, not `not_running`, and
  the CLI exits with 1 and the code `interrupted`, not with 5 and
  `daemon_unreachable`. Before, the answer was the one for a daemon that isn't
  running, so a program that tried again could send a message twice.
  In attach mode `not_running`, and in the CLI exit code 5, now mean that
  nothing was changed. A program that waits for the daemon and then repeats the
  call should do so on `not_running` only.
  A CLI command that loses the daemon after part of it was done, such as a
  `join` that waits for its answer, ends as `interrupted` too.
