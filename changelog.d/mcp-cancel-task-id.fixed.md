- The MCP adapter names the task a task cancel targets: `task.task_id` was always
  null because it read `taskId`, and a cancel names the task in `id`.
