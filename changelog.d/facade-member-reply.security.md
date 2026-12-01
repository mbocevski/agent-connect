- A request to the A2A facade on a member's path (`/g/<group_id>/m/<identity>/`)
  takes only that member's replies. In a `free` group every member is
  triggered by it, and the first reply from anyone used to answer it.
  Another member's reply now reaches the local agent like any other message:
  as context when it isn't addressed to this instance, and as a trigger when
  it is, as every message is in a `free` group (SR-37).
