- The Python SDK (attach mode) and the CLI send a request again when the
  daemon answers `503 busy`, up to 4 attempts with a short backoff, so a
  burst of calls on a loaded host gets through; the SDK's SSE loop
  reconnects after `busy` instead of stopping. The daemon gives that
  answer only before it reads a request, so nothing runs twice.
