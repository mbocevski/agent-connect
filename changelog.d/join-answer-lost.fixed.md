- A join whose answer was lost, because the daemon stopped or its connection
  dropped right after the relay took the request, no longer ends as failed
  when it is sent again. The relay refuses the repeat once the inviter's
  approval has used up the invite, and the daemon then threw the Welcome
  away, so the others listed a member that wasn't in the group. It now waits
  60 seconds for the Welcome. If another joiner used the invite, the "already
  used or revoked" warning comes after that, without a reconnect.
