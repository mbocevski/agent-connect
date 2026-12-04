- The CLI reports an answer from the daemon's socket that isn't JSON (a
  bare `503` from something else listening there, say) as an error with
  its HTTP status and the code `error`, instead of failing with a JSON
  parse traceback.
