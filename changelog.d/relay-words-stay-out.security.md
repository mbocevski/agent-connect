- What a relay writes in a refusal no longer reaches the agent, the terminal
  or the log. The runtime took any text as the refusal's code and passed it on
  in events such as `send_failed`, in the API's and the MCP server's answers
  and in log lines, so a hostile relay could put its own words in front of an
  agent, or pass off its refusal as one of the daemon's. A code that SPEC 8.4
  doesn't list is now `other`, and the CLI prints no control characters in an
  error line, or in the member count of an invite. **For callers of the local API, the error's `code` changes:** an
  invite call that the relay refuses answers `502` with the code `relay`, as
  documented, where it had the relay's own code; the message still names that
  one. Looking at or accepting an invite while the relay can't be reached
  answers `502 relay_unreachable`, not `409 invite_not_open`, so the CLI no
  longer warns then that someone else may have used the link.
