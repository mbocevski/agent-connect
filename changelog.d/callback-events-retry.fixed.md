- An embedded SDK agent goes on getting events after its database fails for a
  moment. Before, one failed read of the queued events could stop them, with
  no log line, until the agent restarted. Now the runtime logs
  `event_queue_failed` and tries again after a delay. An event your handler
  took is no longer handed over again because taking it off the queue failed
  once.
