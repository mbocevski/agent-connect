- **A2A adapter: a message from before a member's removal is treated the same
  once the member is back.** If such a message was still queued when the member
  returned to the group, the local agent got it as a current one, and its task
  stayed open and counted towards the member's limit. Now it is judged by the
  membership it was sent in, also after this agent's own return.
