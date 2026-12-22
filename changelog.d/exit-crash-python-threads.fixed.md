- A process that runs the Rust node, such as `agentconnect mcp`, no longer
  sometimes crashes with a segmentation fault or an abort on Python 3.12 or
  3.13 because a thread of the node was still handing something to Python as
  the process exited. The exit waits for those threads, and stops a node its
  host left open. If such a thread is still busy after 5 seconds, a line on
  stderr says so and the exit goes on.
