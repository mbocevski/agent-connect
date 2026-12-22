- A group you rejoined is no longer lost if the daemon stops before it has
  recorded the rejoin. Until now the next start deleted the new membership:
  the group stayed `removed` for you, while its other members still counted
  you in and sent you messages that never arrived.
