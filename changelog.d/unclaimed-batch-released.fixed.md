- On the Rust node, a message that a waiting take was given but never claimed,
  for example because its MCP call was cancelled at that moment, is offered to
  the other waiting takes at once. In a process that was otherwise idle it
  could stay hidden for up to two minutes. What an adapter's handler held is
  also let go of as soon as the handler ends.
