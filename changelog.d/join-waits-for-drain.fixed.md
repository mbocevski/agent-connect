- A join approved while the daemon was away no longer ends with the "already
  used or revoked" warning when the messages waiting at the relay take longer
  than 60 seconds to arrive. The daemon could end it before the Welcome among
  them came, and the others listed a member that wasn't in the group. It now
  handles what was waiting first.
