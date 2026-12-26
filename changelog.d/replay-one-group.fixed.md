- A step that the daemon had begun and not finished, and that its database
  fails for when it starts or reconnects, no longer makes every group wait.
  Only the step's own group does, and its messages stay in order.
