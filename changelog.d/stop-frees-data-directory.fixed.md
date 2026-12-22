- A program that stops its Rust node and starts it again at once is no longer
  refused now and then because another runtime holds the data directory: the
  stop now waits for a read or write of the delivery queue or an event stream
  that was under way.
